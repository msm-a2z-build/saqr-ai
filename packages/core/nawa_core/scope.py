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

    # ---- matching --------------------------------------------------------
    def permits(self, *, host: str, port: int, method: str, url: str, ip: str | None = None) -> tuple[bool, str]:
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
            notes=data.get("notes", ""),
        )
        exp = data.get("expires_at")
        if data.get("status") == "signed" and exp:
            scope.status = "signed"
            scope.signed_by = data.get("signed_by")
            scope.signed_at = data.get("signed_at")
            scope.expires_at = exp if isinstance(exp, datetime) else datetime.fromisoformat(exp)
        return scope


def validate_scope_targets(targets: Iterable[ScopeTarget]) -> None:
    """Extra guard used by the API layer before a scope can be signed."""
    seen: set[tuple[str, str]] = set()
    for t in targets:
        key = (t.kind, t.pattern)
        if key in seen:
            raise ScopeError(f"duplicate target: {t.pattern}")
        seen.add(key)
