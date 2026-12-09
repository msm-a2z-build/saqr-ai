"""The scope gate. Every outbound request passes through here, or it does not happen.

Rules, in order, deny by default:
  1. scheme must be listed for the matching scope entry
  2. host must match the entry exactly, or be a subdomain of a "*.host" entry
  3. port must be listed for that entry
  4. path must sit under one of the entry's path prefixes (no traversal)
  5. method must be one of the engagement's passive methods
  6. the host must resolve, and every resolved address must be public
     unless the entry explicitly sets allow_private_ip
The gate returns the resolved IP so the client connects to the address it
checked, which closes the DNS-rebinding gap between check and connect.
"""
from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from dataclasses import dataclass

DEFAULT_PORTS = {"http": 80, "https": 443}

_EXTRA_BLOCKED = [
    ipaddress.ip_network(n)
    for n in ("100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "198.18.0.0/15")
]


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if any(addr in net for net in _EXTRA_BLOCKED):
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _normalize_path(path: str):
    p = path or "/"
    for _ in range(2):
        p = urllib.parse.unquote(p)
    if "\x00" in p or "\\" in p:
        return None
    if not p.startswith("/"):
        p = "/" + p
    segments = p.split("/")
    if ".." in segments:
        return None
    return p


def _host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    host = host.strip().lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]  # ".example.com"
        return host.endswith(suffix) and len(host) > len(suffix)
    return pattern == host


def _path_matches(prefixes, path: str) -> bool:
    for prefix in prefixes:
        norm = _normalize_path(prefix) or "/"
        if norm == "/":
            return True
        if path == norm or path.startswith(norm.rstrip("/") + "/"):
            return True
    return False


@dataclass
class Decision:
    allowed: bool
    reason: str
    ip: str = ""
    host: str = ""
    port: int = 0
    scheme: str = ""

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "ip": self.ip,
            "host": self.host,
            "port": self.port,
            "scheme": self.scheme,
        }


class ScopeGate:
    def __init__(self, engagement, resolver=None):
        self.engagement = engagement
        self.resolver = resolver or socket.getaddrinfo
        self.methods = {m.upper() for m in engagement.allow_methods}

    # ---- public API -------------------------------------------------
    def check(self, url: str, method: str = "GET") -> Decision:
        method = method.upper()
        try:
            parts = urllib.parse.urlsplit(url)
        except ValueError:
            return Decision(False, "unparseable URL")
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower()
        if not scheme or not host:
            return Decision(False, "URL has no scheme or host")
        if parts.username or parts.password:
            return Decision(False, "URL carries embedded credentials", host=host, scheme=scheme)
        try:
            port = parts.port or DEFAULT_PORTS.get(scheme, 0)
        except ValueError:
            return Decision(False, "URL has an invalid port", host=host, scheme=scheme)
        path = _normalize_path(parts.path)
        if path is None:
            return Decision(False, "path traversal or illegal characters in path",
                            host=host, port=port, scheme=scheme)

        entries = [e for e in self.engagement.scope if _host_matches(e.host, host)]
        if not entries:
            return Decision(False, f"host {host} is not in the authorized scope",
                            host=host, port=port, scheme=scheme)

        scheme_ok = [e for e in entries if scheme in [s.lower() for s in e.schemes]]
        if not scheme_ok:
            return Decision(False, f"scheme {scheme} is not authorized for {host}",
                            host=host, port=port, scheme=scheme)
        port_ok = [e for e in scheme_ok if port in [int(p) for p in e.ports]]
        if not port_ok:
            return Decision(False, f"port {port} is not authorized for {host}",
                            host=host, port=port, scheme=scheme)
        path_ok = [e for e in port_ok if _path_matches(e.paths, path)]
        if not path_ok:
            return Decision(False, f"path {path} is outside the authorized paths for {host}",
                            host=host, port=port, scheme=scheme)
        if method not in self.methods:
            return Decision(False, f"method {method} is not permitted by this engagement",
                            host=host, port=port, scheme=scheme)

        entry = path_ok[0]
        ip, err = self._resolve(host)
        if err:
            return Decision(False, f"could not resolve {host}: {err}",
                            host=host, port=port, scheme=scheme)
        if not entry.allow_private_ip and not is_public_ip(ip):
            return Decision(
                False,
                f"{host} resolves to non-public address {ip}; private targets need an "
                "explicit allow_private_ip on the scope entry",
                host=host, port=port, scheme=scheme,
            )
        return Decision(True, "in scope", ip=ip, host=host, port=port, scheme=scheme)

    # ---- internals --------------------------------------------------
    def _resolve(self, host: str):
        try:
            infos = self.resolver(host, None)
        except socket.gaierror as exc:
            return "", str(exc)
        except OSError as exc:
            return "", str(exc)
        if not infos:
            return "", "no addresses"
        addrs = []
        for info in infos:
            addr = info[4][0]
            if addr not in addrs:
                addrs.append(addr)
        # every resolved address must be acceptable; connect to the first IPv4 if possible
        for addr in addrs:
            if not is_public_ip(addr) and not any(
                e.allow_private_ip for e in self.engagement.scope if _host_matches(e.host, host)
            ):
                return "", f"resolves to non-public address {addr}"
        v4 = [a for a in addrs if ":" not in a]
        return (v4 or addrs)[0], ""

    def attestation(self) -> list:
        """Scope as the report states it, in plain language."""
        rows = []
        for e in self.engagement.scope:
            rows.append(
                {
                    "host": e.host,
                    "schemes": "/".join(e.schemes),
                    "ports": ", ".join(str(p) for p in e.ports),
                    "paths": ", ".join(e.paths),
                    "private_ip_allowed": e.allow_private_ip,
                    "note": e.note,
                }
            )
        return rows
