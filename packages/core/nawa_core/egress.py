"""The egress boundary.

Every network byte the agent causes goes through this object. It resolves the
name itself, refuses forbidden space, checks the resolved address against the
scope, and then connects to the address it validated, so a second DNS answer
cannot move the connection (the rebinding case).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import socket
import time
from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlsplit

import httpx

from .scope import METADATA_HOSTS, Scope, is_forbidden_address


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    reason: str
    host: str
    port: int
    resolved: tuple[str, ...] = ()


@dataclass
class EgressResponse:
    ok: bool
    status: int = 0
    headers: dict = field(default_factory=dict)
    text: str = ""
    body_sha256: str = ""
    final_url: str = ""
    refused_reason: str | None = None
    hops: list = field(default_factory=list)


class PinnedTransport(httpx.HTTPTransport):
    """Connect to the validated address while keeping the original Host and SNI."""

    def __init__(self, pinned: dict[str, str], **kwargs) -> None:
        self._pinned = pinned
        super().__init__(**kwargs)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        ip = self._pinned.get(host)
        if ip:
            headers = request.headers.copy()
            headers["host"] = request.headers.get("host") or host
            request.headers = headers
            request.extensions = dict(request.extensions or {})
            request.extensions["sni_hostname"] = host
            request.url = request.url.copy_with(host=ip)
        return super().handle_request(request)


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    out = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out


class EgressGuard:
    def __init__(
        self,
        scope: Scope | None,
        resolver: Callable[[str], list[str]] = default_resolver,
        allow_private: bool = False,
        timeout: float = 10.0,
        max_hops: int = 3,
        user_agent: str = "SaqrAI/0.1 (+policy-enforced)",
        live_checks: list | None = None,
    ) -> None:
        self.scope = scope
        self.resolver = resolver or default_resolver
        self.allow_private = allow_private
        self.timeout = timeout
        self.max_hops = max_hops
        self.user_agent = user_agent
        #: zero-arg callables returning (rule, reason) or None, run before every check so a
        #: kill switch thrown mid-fetch stops the next hop, not the next run
        self.live_checks = list(live_checks or [])
        self.log: list[dict] = []

    # ------------------------------------------------------------------
    def check(self, method: str, url: str) -> EgressDecision:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if parts.scheme == "https" else 80)
        method = method.upper()

        # the person's switches come first: an engaged kill switch outranks everything here,
        # including the metadata refusal, because the reason a call is stopped should name
        # the switch that stopped it
        for check in self.live_checks:
            verdict = check()
            if verdict is not None:
                rule, reason = verdict
                return self._refuse(host, port, f"{rule}: {reason}")

        if not host:
            return self._refuse(host, port, "no host in url")
        if host in METADATA_HOSTS:
            return self._refuse(host, port, "metadata hostname")
        if host.startswith("169.254."):
            return self._refuse(host, port, "metadata or link-local address refused: " + host)
        if self.scope is None:
            return self._refuse(host, port, "no scope")
        try:
            self.scope.require_active()
        except Exception as exc:
            return self._refuse(host, port, f"scope inactive: {exc}")

        try:
            resolved = tuple(self.resolver(host))
        except Exception as exc:
            return self._refuse(host, port, f"resolution failed: {exc}")
        if not resolved:
            return self._refuse(host, port, "no addresses returned")

        for ip in resolved:
            if ip.startswith("169.254."):
                return self._refuse(host, port, f"link-local or metadata address refused: {ip}")
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback or addr.is_private:
                # two keys to open private space, not one: the runtime flag alone is not
                # enough — the signed scope itself must declare that private space is part
                # of the authorization. A stray flag on a tool call cannot open the lab.
                if not (self.allow_private and bool(getattr(self.scope, "allow_private", False))):
                    return self._refuse(host, port, f"private or loopback address refused: {ip}")
                self._log("private-allowed", host, port, ip,
                          "private address allowed by dual consent (scope + runtime)")
                continue
            if is_forbidden_address(ip):
                return self._refuse(host, port, f"forbidden address refused: {ip}")

        ok, why = self.scope.permits(host=host, port=port, method=method, url=url, ip=resolved[0])
        if not ok:
            return self._refuse(host, port, why)
        return EgressDecision(True, why, host, port, resolved)

    def _refuse(self, host: str, port: int, reason: str) -> EgressDecision:
        self._log("refuse", host, port, "", reason)
        return EgressDecision(False, reason, host, port)

    def _log(self, decision: str, host: str, port: int, ip: str, reason: str, **extra) -> None:
        self.log.append(
            {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "decision": decision,
                "host": host,
                "port": port,
                "ip": ip,
                "reason": reason,
                **extra,
            }
        )

    # ------------------------------------------------------------------
    def fetch(
        self,
        method: str,
        url: str,
        headers: dict | None = None,
        content: bytes | None = None,
    ) -> EgressResponse:
        current = url
        hops: list[dict] = []
        for _ in range(self.max_hops):
            decision = self.check(method, current)
            if not decision.allowed:
                return EgressResponse(ok=False, refused_reason=decision.reason, final_url=current, hops=hops)
            pinned = {decision.host: decision.resolved[0]}
            # the scope's own headers go on every request and win over anything a tool passes: a
            # programme that identifies traffic by a header is identified on every hop of this fetch
            required = dict(getattr(self.scope, "required_headers", None) or {})
            req_headers = {"user-agent": self.user_agent, **(headers or {}), **required}
            try:
                with httpx.Client(
                    transport=PinnedTransport(pinned, verify=True),
                    timeout=self.timeout,
                    follow_redirects=False,
                    trust_env=False,
                ) as client:
                    resp = client.request(method, current, headers=req_headers, content=content)
            except Exception as exc:
                self._log("error", decision.host, decision.port, decision.resolved[0], f"{type(exc).__name__}: {exc}")
                return EgressResponse(ok=False, refused_reason=f"transport error: {exc}", final_url=current, hops=hops)

            body = resp.content or b""
            hops.append(
                {
                    "url": current,
                    "ip": decision.resolved[0],
                    "status": resp.status_code,
                    "bytes": len(body),
                    "location": resp.headers.get("location"),
                }
            )
            self._log(
                "allow",
                decision.host,
                decision.port,
                decision.resolved[0],
                decision.reason,
                method=method,
                status=resp.status_code,
                bytes=len(body),
            )

            if resp.is_redirect and resp.headers.get("location"):
                current = urljoin(current, resp.headers["location"])
                continue

            return EgressResponse(
                ok=True,
                status=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                text=body.decode(resp.encoding or "utf-8", errors="replace"),
                body_sha256="sha256:" + hashlib.sha256(body).hexdigest(),
                final_url=current,
                hops=hops,
            )
        return EgressResponse(ok=False, refused_reason="too many redirects", final_url=current, hops=hops)

    def dump_log(self) -> str:
        return "\n".join(json.dumps(row, ensure_ascii=False) for row in self.log)
