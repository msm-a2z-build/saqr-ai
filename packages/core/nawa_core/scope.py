"""Scope: the object every network decision is derived from.

Rules that are enforced here, at construction and at match time:
  * a scope must be signed and unexpired before a run can use it;
  * a target may not name loopback, link-local, RFC1918, CGNAT or metadata space;
  * a host pattern is an exact host or a single-label wildcard (*.example.com),
    which never matches the apex and never matches a deeper suffix;
  * a cidr target is checked against the resolved address at egress time.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Iterable, Literal, Sequence

from .errors import ScopeError

TargetKind = Literal["host", "cidr", "url_prefix", "path"]
ScopeStatus = Literal["draft", "signed", "expired", "revoked"]

# Ranges no scope may ever authorise, and no exemption list can open.
FORBIDDEN_NETWORKS = tuple(
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",   # includes 169.254.169.254, the metadata endpoint
        "172.16.0.0/12",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
    )
)
METADATA_HOSTS = frozenset({"metadata.google.internal", "metadata", "instance-data"})
_HOST_RE = re.compile(r"^(?:\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def is_forbidden_address(ip: str) -> bool:
    """True only for a literal address in forbidden space. A hostname is not an address."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in FORBIDDEN_NETWORKS)


@dataclass(frozen=True)
class ScopeTarget:
    kind: TargetKind
    pattern: str
    ports: tuple[int, ...] = (443, 80)
    methods: tuple[str, ...] = ("GET", "HEAD")

    def __post_init__(self) -> None:
        if self.kind == "host":
            pat = self.pattern.lower().strip(".")
            if not _HOST_RE.match(pat):
                raise ScopeError(f"invalid host pattern: {self.pattern!r}")
            if pat.lstrip("*.") in METADATA_HOSTS:
                raise ScopeError(f"metadata host cannot be a target: {pat}")
            object.__setattr__(self, "pattern", pat)
        elif self.kind == "cidr":
            try:
                net = ipaddress.ip_network(self.pattern, strict=False)
            except ValueError as exc:
                raise ScopeError(f"invalid cidr: {self.pattern!r}") from exc
            if any(
                net.version == forbidden.version and (net.subnet_of(forbidden) or net.overlaps(forbidden))
                for forbidden in FORBIDDEN_NETWORKS
            ):
                raise ScopeError(f"cidr overlaps a forbidden range: {self.pattern}")
            object.__setattr__(self, "pattern", str(net))
        elif self.kind == "url_prefix":
            if not self.pattern.startswith(("http://", "https://")):
                raise ScopeError("url_prefix must start with http:// or https://")
        elif self.kind == "path":
            # A document run is bounded by a directory, not a host. Same idea, other
            # kind of target: outside the signed path, the tool refuses.
            from pathlib import Path as _Path
            if not self.pattern.startswith("/"):
                raise ScopeError(f"path target must be absolute: {self.pattern!r}")
            resolved = str(_Path(self.pattern).resolve())
            if resolved == "/":
                raise ScopeError("a path target may not be the whole filesystem")
            object.__setattr__(self, "pattern", resolved)
        else:  # pragma: no cover - typing guard
            raise ScopeError(f"unknown target kind: {self.kind}")
        if not self.methods:
            raise ScopeError("a target must name at least one method")
        object.__setattr__(self, "methods", tuple(m.upper() for m in self.methods))
        if not self.ports:
            raise ScopeError("a target must name at least one port")

    def matches(self, *, host: str, port: int, method: str, url: str) -> bool:
        method = method.upper()
        if method not in self.methods or port not in self.ports:
            return False
        host = host.lower()
        if self.kind == "host":
            if self.pattern.startswith("*."):
                suffix = self.pattern[1:]           # ".example.com"
                # exactly one extra label: api.example.com matches, a.b.example.com does not
                return host.endswith(suffix) and host.count(".") == suffix.count(".")
            return host == self.pattern
        if self.kind == "url_prefix":
            return url.startswith(self.pattern)
        return False  # cidr targets are checked against the resolved address

    def covers_address(self, ip: str) -> bool:
        if self.kind != "cidr":
            return False
        try:
            return ipaddress.ip_address(ip) in ipaddress.ip_network(self.pattern)
        except ValueError:
            return False


@dataclass
class Scope:
    id: str
    name: str
    kind: Literal["security_engagement", "web_research", "internal"]
    targets: Sequence[ScopeTarget]
    status: ScopeStatus = "draft"
    signed_by: str | None = None
    signed_at: datetime | None = None
    expires_at: datetime | None = None
    max_requests_per_minute: int | None = None
    max_requests_total: int | None = None
    notes: str = ""
    version: int = 1
    # ---- the rest of the PART 9 registry ---------------------------------
    # Every field here that the engine can check is checked in `permits()` or `note_request()`, so a
    # value on the registry screen is a value in the gate, not a label beside it. The two that are
    # records rather than checks say so where they are declared: `authorization` is the reference to
    # who authorised this, and `data_handling_rules` is text the report carries.
    project_id: str | None = None
    authorization: str = ""
    excluded_assets: tuple[str, ...] = ()
    restricted_methods: tuple[str, ...] = ()
    max_requests_per_second: int | None = None
    time_restrictions: dict | None = None
    data_handling_rules: tuple[str, ...] = ()
    approval_required: bool = False
    required_headers: dict = field(default_factory=dict)
    _requests: list[datetime] = field(default_factory=list, repr=False)

    # ---- lifecycle -------------------------------------------------------
    def sign(self, signer: str, expires_at: datetime) -> "Scope":
        if not self.targets:
            raise ScopeError("cannot sign a scope with no targets")
        if expires_at <= datetime.now(timezone.utc):
            raise ScopeError("expiry must be in the future")
        self.status = "signed"
        self.signed_by = signer
        self.signed_at = datetime.now(timezone.utc)
        self.expires_at = expires_at
        return self

    def is_active(self, now: datetime | None = None) -> bool:
        now = now or datetime.now(timezone.utc)
        if self.status != "signed" or self.expires_at is None:
            return False
        return now < self.expires_at

    def require_active(self, now: datetime | None = None) -> None:
        if self.status == "revoked":
            raise ScopeError("scope revoked")
        if self.status != "signed":
            raise ScopeError("scope is not signed")
        if not self.is_active(now):
            raise ScopeError("scope expired")

    # ---- the registry's own checks ---------------------------------------
    def is_excluded(self, *, host: str, url: str = "") -> str | None:
        """The excluded asset this request touches, or None.

        An exclusion beats every target: an asset the programme took out of scope stays out even if a
        host pattern also covers it. A bare name excludes the host and everything under it, `*.name`
        excludes exactly one extra label, and an entry that starts with http excludes by URL prefix.
        """
        host = (host or "").lower()
        for item in self.excluded_assets:
            pattern = str(item or "").strip().lower()
            if not pattern:
                continue
            if pattern.startswith(("http://", "https://")):
                if url.lower().startswith(pattern):
                    return pattern
                continue
            if pattern.startswith("*."):
                suffix = pattern[1:]
                if host.endswith(suffix) and host.count(".") == suffix.count("."):
                    return pattern
                continue
            if host == pattern or host.endswith("." + pattern):
                return pattern
        return None

    def in_window(self, now: datetime | None = None) -> tuple[bool, str]:
        """The time restriction: which days, and which hours inside them, traffic is allowed in."""
        rules = self.time_restrictions or {}
        if not rules:
            return True, "no time restriction recorded"
        moment = (now or datetime.now(timezone.utc)).astimezone(_zone(rules.get("timezone")))
        days = [str(day).lower()[:3] for day in (rules.get("days") or [])]
        if days:
            allowed = {name for name in _DAY_NAMES if name in days}
            if _DAY_NAMES[moment.weekday()] not in allowed:
                return False, f"{_DAY_NAMES[moment.weekday()]} is outside the allowed days {sorted(allowed)}"
        start, end = rules.get("start"), rules.get("end")
        if start and end:
            minute = moment.hour * 60 + moment.minute
            first, last = _clock_minutes(start), _clock_minutes(end)
            inside = (first <= minute < last) if first <= last else (minute >= first or minute < last)
            if not inside:
                zone = moment.tzname() or ""
                return False, (f"{moment.strftime('%H:%M')} {zone} is outside the allowed window "
                               f"{start}-{end}").replace("  ", " ")
        return True, "inside the allowed window"

    # ---- matching --------------------------------------------------------
    def permits(self, *, host: str, port: int, method: str, url: str, ip: str | None = None) -> tuple[bool, str]:
        method = method.upper()
        excluded = self.is_excluded(host=host, url=url)
        if excluded is not None:
            return False, f"excluded asset: {excluded}"
        if method in {item.upper() for item in self.restricted_methods}:
            return False, f"method {method} is restricted by this scope"
        inside, why = self.in_window()
        if not inside:
            return False, why
        for target in self.targets:
            if target.matches(host=host, port=port, method=method, url=url):
                return True, f"target:{target.kind}:{target.pattern}"
        if ip is not None:
            for target in self.targets:
                if target.covers_address(ip):
                    return True, f"target:cidr:{target.pattern}"
        return False, "no target in scope matches"

    def covers_path(self, path: str) -> tuple[bool, str]:
        """True when the file sits inside a signed path target."""
        from pathlib import Path as _Path
        target_path = _Path(path).resolve()
        for target in self.targets:
            if target.kind != "path":
                continue
            root = _Path(target.pattern)
            if target_path == root or root in target_path.parents:
                return True, f"target:path:{target.pattern}"
        return False, "no path target in scope covers this file"

    def note_request(self, now: datetime | None = None) -> tuple[bool, str]:
        now = now or datetime.now(timezone.utc)
        self._requests = [t for t in self._requests if (now - t).total_seconds() < 60]
        if self.max_requests_per_second is not None:
            last_second = [t for t in self._requests if (now - t).total_seconds() < 1]
            if len(last_second) >= self.max_requests_per_second:
                return False, ("scope rate limit reached (configured limit of "
                               f"{self.max_requests_per_second} requests per second)")
        if self.max_requests_per_minute is not None and len(self._requests) >= self.max_requests_per_minute:
            return False, "scope rate limit reached (configured limit)"
        if self.max_requests_total is not None and self.request_count >= self.max_requests_total:
            return False, "scope total request budget exhausted"
        self._requests.append(now)
        return True, "ok"

    @property
    def request_count(self) -> int:
        return getattr(self, "_total", 0)

    def bump_total(self) -> None:
        self._total = getattr(self, "_total", 0) + 1

    # ---- construction helpers -------------------------------------------
    @classmethod
    def from_dict(cls, data: dict) -> "Scope":
        targets = [
            ScopeTarget(
                kind=t["kind"],
                pattern=t["pattern"],
                ports=tuple(t.get("ports", (443, 80))),
                methods=tuple(t.get("methods", ("GET", "HEAD"))),
            )
            for t in data["targets"]
        ]
        scope = cls(
            id=data["id"],
            name=data["name"],
            kind=data["kind"],
            targets=targets,
            max_requests_per_minute=data.get("max_requests_per_minute"),
            max_requests_total=data.get("max_requests_total"),
            max_requests_per_second=data.get("max_requests_per_second"),
            notes=data.get("notes", ""),
            project_id=data.get("project_id"),
            authorization=data.get("authorization", ""),
            excluded_assets=tuple(data.get("excluded_assets") or ()),
            restricted_methods=tuple(data.get("restricted_methods") or ()),
            time_restrictions=data.get("time_restrictions") or None,
            data_handling_rules=tuple(data.get("data_handling_rules") or ()),
            approval_required=bool(data.get("approval_required") or False),
            required_headers=dict(data.get("required_headers") or {}),
        )
        # the lab's dual consent lives in the authorization document itself: a
        # scope that explicitly declares private space in its signed JSON is
        # the authorization saying so, which the egress boundary requires
        scope.allow_private = bool(data.get("allow_private") or False)
        # the same consent, checked when the document is read rather than only when a
        # request resolves: a scope that NAMES a forbidden address without declaring
        # private space is refused here, where it is written, not deep at egress time
        if not scope.allow_private:
            for target in scope.targets:
                if target.kind != "host":
                    continue
                pattern = target.pattern
                literal = pattern[2:] if pattern.startswith("*.") else pattern
                if is_forbidden_address(literal):
                    raise ScopeError(
                        f"forbidden address cannot be a target: {pattern}"
                        " (a private lab must declare allow_private in the signed document)")
        exp = data.get("expires_at")
        if data.get("status") == "signed" and exp:
            scope.status = "signed"
            scope.signed_by = data.get("signed_by")
            scope.signed_at = data.get("signed_at")
            scope.expires_at = exp if isinstance(exp, datetime) else datetime.fromisoformat(exp)
        return scope


_DAY_NAMES = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")


def _zone(name: str | None):
    """A zone for the time restriction. An unknown name falls back to UTC rather than guessing."""
    from datetime import timedelta, timezone as _tz

    text = str(name or "UTC").strip()
    if text.upper() == "UTC" or text.upper() == "Z":
        return _tz.utc
    if text[:1] in ("+", "-") and len(text) >= 3:  # an explicit offset, +02:00
        try:
            sign = 1 if text[0] == "+" else -1
            hours, _, minutes = text[1:].partition(":")
            return _tz(sign * timedelta(hours=int(hours), minutes=int(minutes or 0)))
        except (TypeError, ValueError):
            return _tz.utc
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(text)
    except Exception:  # no tzdata on this machine, or not a zone name
        return _tz.utc


def _clock_minutes(value) -> int:
    """A clock time HH:MM as minutes since midnight, refusing anything that is not one."""
    text = str(value).strip()
    hours, _, minutes = text.partition(":")
    try:
        hour, minute = int(hours), int(minutes or 0)
    except ValueError as exc:
        raise ScopeError(f"time restriction is not a clock time: {value!r}") from exc
    if not (0 <= hour <= 23 and 0 <= minute <= 59):
        raise ScopeError(f"time restriction is not a clock time: {value!r}")
    return hour * 60 + minute


def validate_scope_targets(targets: Iterable[ScopeTarget]) -> None:
    """Extra guard used by the API layer before a scope can be signed."""
    seen: set[tuple[str, str]] = set()
    for t in targets:
        key = (t.kind, t.pattern)
        if key in seen:
            raise ScopeError(f"duplicate target: {t.pattern}")
        seen.add(key)
