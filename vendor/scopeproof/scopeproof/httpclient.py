"""Gated HTTP client.

There is no other way out of this process: every request is checked by the scope
gate, connected to the address the gate validated, recorded as evidence, and
written to the audit log. Redirects are followed by hand so each hop is checked
again, and a hop that leaves scope is refused instead of chased.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from . import killswitch, scope

SENSITIVE_HEADERS = {
    "authorization", "cookie", "set-cookie", "proxy-authorization",
    "x-api-key", "api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
}
REDIRECT_CODES = (301, 302, 303, 307, 308)


def _redact_cookie(value: str) -> str:
    """Keep the cookie name and its attributes, drop only the value.

    Attributes (Path, Domain, Expires, SameSite, Secure, HttpOnly) are not
    secrets and the cookie checks need them to judge the flags.
    """
    parts = [p.strip() for p in value.split(";") if p.strip()]
    if not parts:
        return "<redacted>"
    name = parts[0].split("=", 1)[0].strip()
    return "; ".join([f"{name}=<redacted>"] + parts[1:])


def redact_headers(pairs) -> list:
    out = []
    for name, value in pairs:
        low = name.lower()
        if low == "set-cookie":
            out.append([name, _redact_cookie(value)])
        elif low in SENSITIVE_HEADERS:
            out.append([name, "<redacted>"])
        else:
            out.append([name, value])
    return out


class _Stop:
    """A decision-shaped object for the kill switch, so the message reads the same."""

    def __init__(self, note: str):
        self.allowed = False
        self.reason = "kill switch engaged: " + note


class Blocked(Exception):
    def __init__(self, decision, url: str):
        self.decision = decision
        self.url = url
        super().__init__(f"blocked: {decision.reason}")


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to the IP the gate checked, keeps the real hostname for SNI and Host."""

    def __init__(self, host: str, ip: str, port: int, timeout: float, context=None):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip
        self.cert_info = {}

    def connect(self):
        raw = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        cert = {}
        try:
            cert = self.sock.getpeercert() or {}
        except Exception:  # noqa: BLE001 - a missing cert must not break the request
            cert = {}
        self.cert_info = _describe_cert(cert)


def _describe_cert(cert: dict) -> dict:
    def first(node, key):
        for rdn in node or ():
            for pair in rdn:
                if pair[0] == key:
                    return pair[1]
        return ""

    not_after = cert.get("notAfter", "")
    days = None
    if not_after:
        try:
            from email.utils import parsedate_to_datetime

            expires = parsedate_to_datetime(not_after)
            days = (expires - datetime.now(timezone.utc)).days
        except Exception:  # noqa: BLE001
            days = None
    return {
        "subject": first(cert.get("subject"), "commonName"),
        "issuer": first(cert.get("issuer"), "commonName"),
        "not_after": not_after,
        "days_to_expiry": days,
        "self_signed": first(cert.get("subject"), "commonName")
        == first(cert.get("issuer"), "commonName")
        and bool(cert.get("subject")),
    }


class GatedClient:
    def __init__(self, engagement, gate, store, audit, timeout: float = 15.0,
                 max_redirects: int = 3,
                 user_agent: str = "ScopeProof/0.1 (authorized passive assessment)",
                 default_headers: dict | None = None):
        self.engagement = engagement
        self.gate = gate
        self.store = store
        self.audit = audit
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        # headers every request carries, no matter which tool asked for the fetch:
        # a bug bounty program can require its correlation header (X-HackerOne-Handle)
        # on all HTTP traffic, and a requirement stated once here is kept everywhere
        self.default_headers = dict(default_headers or {})
        self._ctx = ssl.create_default_context()
        self._lock = threading.Lock()
        self._last_by_host = {}
        self.allowed_count = 0
        self.blocked_count = 0

    # ---- public ------------------------------------------------------
    def fetch(self, url: str, method: str = "GET", extra_headers=None) -> dict:
        method = method.upper()
        run_dir = killswitch.data_dir_for_store(self.store)
        if killswitch.engaged(run_dir):
            self.audit.append({"event": "kill_switch", "url": url, "method": method,
                               "reason": killswitch.reason(run_dir)})
            raise Blocked(_Stop(killswitch.reason(run_dir)), url)
        chain = []
        current = url
        redirects = 0
        while True:
            decision = self.gate.check(current, method)
            self.audit.append(
                {
                    "event": "gate",
                    "method": method,
                    "url": current,
                    "decision": decision.to_dict(),
                }
            )
            if not decision.allowed:
                with self._lock:
                    self.blocked_count += 1
                raise Blocked(decision, current)
            if self.allowed_count >= self.engagement.max_requests:
                with self._lock:
                    self.blocked_count += 1
                raise Blocked(
                    type(decision)(False, f"request budget of {self.engagement.max_requests} spent"),
                    current,
                )
            self._throttle(decision.host)
            with self._lock:
                self.allowed_count += 1
            rec = self._one(method, current, decision, extra_headers)
            chain.append({"url": current, "status": rec["status"]})
            rec["redirect_chain"] = chain
            location = dict((k.lower(), v) for k, v in rec["resp_headers"]).get("location")
            if rec["status"] in REDIRECT_CODES and location:
                # Every hop is its own exchange: what the server said at this step
                # is evidence, and the page a client plans against is the address
                # that answered, not only the last one in the chain.
                rec["hop"] = True
                rec["final_url"] = current
                nxt = urllib.parse.urljoin(current, location)
                if redirects >= self.max_redirects:
                    # one exchange per hop: the same record persisted twice would put the same
                    # request in the store as two events
                    return self._persist(rec)
                nxt_decision = self.gate.check(nxt, "GET" if rec["status"] == 303 else method)
                self.audit.append(
                    {
                        "event": "redirect",
                        "from": current,
                        "to": nxt,
                        "decision": nxt_decision.to_dict(),
                    }
                )
                if not nxt_decision.allowed:
                    rec["final_url"] = current
                    rec["redirect_blocked"] = {"to": nxt, "reason": nxt_decision.reason}
                    return self._persist(rec)
                self._persist(rec)
                redirects += 1
                method = "GET" if rec["status"] == 303 else method
                current = nxt
                continue
            rec["final_url"] = current
            return self._persist(rec)

    # ---- internals ---------------------------------------------------
    def _throttle(self, host: str) -> None:
        gap = max(self.engagement.min_interval_ms, 0) / 1000.0
        now = time.time()
        last = self._last_by_host.get(host, 0.0)
        if now - last < gap:
            time.sleep(gap - (now - last))
        self._last_by_host[host] = time.time()

    def _one(self, method: str, url: str, decision, extra_headers) -> dict:
        parts = urllib.parse.urlsplit(url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        host_header = decision.host
        if decision.port not in (80, 443):
            host_header = f"{decision.host}:{decision.port}"
        headers = {
            "Host": host_header,
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en",
            "Connection": "close",
        }
        headers.update(self.default_headers)
        if extra_headers:
            headers.update(extra_headers)
        if decision.scheme == "https":
            conn = _PinnedHTTPS(decision.host, decision.ip, decision.port, self.timeout, self._ctx)
        else:
            conn = http.client.HTTPConnection(decision.ip, decision.port, timeout=self.timeout)
        started = time.time()
        status, resp_headers, body, note = 0, [], "", ""
        try:
            conn.request(method, target, headers=headers)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = list(resp.getheaders())
            raw = resp.read(self.engagement.max_body_bytes + 1)
            if len(raw) > self.engagement.max_body_bytes:
                raw = raw[: self.engagement.max_body_bytes]
                note = "response body truncated at max_body_bytes"
            body = raw.decode("utf-8", "replace")
        except (socket.timeout, TimeoutError):
            note = "timeout"
        except (ssl.SSLError, OSError, http.client.HTTPException) as exc:
            note = f"transport error: {type(exc).__name__}: {exc}"
        finally:
            elapsed = int((time.time() - started) * 1000)
            tls = getattr(conn, "cert_info", {}) or {}
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass
        rec = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "method": method,
            "url": url,
            "req_headers": redact_headers(headers.items()),
            "req_body": None,
            "status": status,
            "resp_headers": redact_headers(resp_headers),
            "resp_body": body,
            "body_bytes": len(body.encode("utf-8", "replace")),
            "elapsed_ms": elapsed,
            "tls": tls,
            "note": note,
        }
        self.audit.append(
            {
                "event": "request",
                "method": method,
                "url": url,
                "ip": decision.ip,
                "status": status,
                "bytes": rec["body_bytes"],
                "elapsed_ms": elapsed,
                "note": note,
            }
        )
        return rec

    def _persist(self, rec: dict) -> dict:
        rec["evidence_id"] = self.store.add_exchange(self.engagement.id, rec)
        return rec
