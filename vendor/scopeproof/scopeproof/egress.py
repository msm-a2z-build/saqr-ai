"""Egress: the only way out, for the agent and for the worker it drives.

Two things live here and they share one authorization function:

  * `fetch()` - a full HTTP client. Every method, request headers, a request body,
    a cookie jar, TLS verification, and the scope decision taken on the URL and on
    the address the name resolves to before a socket is opened.
  * `serve_unix()` / `serve_tcp()` - forward proxies. The isolated worker has no
    route off the machine and no resolver, so curl or Chrome inside it can only
    reach a target by asking this proxy. The proxy runs the same authorization,
    resolves the name itself, connects to the address it validated, and refuses
    anything outside the authorized scope with a reason in the audit chain.

A refusal is not an error the agent can retry around: the decision is recorded and
the answer is 403 with the reason.
"""
from __future__ import annotations

import http.client
import json
import os
import socket
import ssl
import threading
import time
import urllib.parse
from datetime import datetime, timezone

from .httpclient import SENSITIVE_HEADERS, redact_headers
from .scope import ScopeGate

REDIRECT_CODES = (301, 302, 303, 307, 308)
BODY_CAP = 400_000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Egress:
    def __init__(self, engagement, store, audit, timeout: float = 25.0):
        self.engagement = engagement
        self.store = store
        self.audit = audit
        self.gate = ScopeGate(engagement)
        self.timeout = timeout
        self.cookies = {}          # host -> {name: value}
        self.requests = 0
        self.refused = 0
        self._lock = threading.Lock()
        self._ctx = ssl.create_default_context()
        self._last_by_host = {}

    # ---- authorization ------------------------------------------------
    def authorize(self, url: str, method: str, origin: str = "agent"):
        decision = self.gate.check(url, method.upper())
        with self._lock:
            if decision.allowed:
                self.requests += 1
            else:
                self.refused += 1
        self.audit.append({
            "event": "egress_allowed" if decision.allowed else "egress_denied",
            "method": method.upper(), "url": url, "ip": getattr(decision, "ip", ""),
            "reason": decision.reason, "origin": origin,
        })
        return decision

    def _pace(self, host: str) -> None:
        gap = max(self.engagement.min_interval_ms, 0) / 1000.0
        now = time.time()
        last = self._last_by_host.get(host, 0.0)
        if now - last < gap:
            time.sleep(gap - (now - last))
        self._last_by_host[host] = time.time()

    # ---- full HTTP client --------------------------------------------
    def fetch(self, method: str, url: str, headers=None, body=None, follow: bool = False,
              use_cookies: bool = True, origin: str = "agent") -> dict:
        method = (method or "GET").upper()
        headers = dict(headers or {})
        payload = b""
        if body is not None:
            payload = body.encode() if isinstance(body, str) else bytes(body)
        chain = []
        current = url
        hops = 0
        while True:
            decision = self.authorize(current, method, origin)
            if not decision.allowed:
                return {
                    "blocked": True, "reason": decision.reason, "url": current,
                    "status": 0, "headers": [], "body": "", "note": "refused by the egress gate",
                }
            host = urllib.parse.urlsplit(current).hostname or ""
            if self.requests > self.engagement.max_requests:
                self.audit.append({"event": "egress_denied", "url": current,
                                   "reason": "request budget spent", "origin": origin})
                return {"blocked": True, "reason": "request budget spent", "url": current,
                        "status": 0, "headers": [], "body": "", "note": "budget"}
            self._pace(host)
            record = self._one(method, current, decision, headers, payload, use_cookies)
            chain.append({"url": current, "status": record["status"]})
            record["redirect_chain"] = chain
            location = dict((k.lower(), v) for k, v in record["resp_headers"]).get("location")
            if follow and record["status"] in REDIRECT_CODES and location and hops < 5:
                nxt = urllib.parse.urljoin(current, location)
                hops += 1
                method = "GET" if record["status"] == 303 else method
                payload = b""
                current = nxt
                continue
            record["final_url"] = current
            record["evidence_id"] = self.store.add_exchange(self.engagement.id, record)
            return record

    def _one(self, method, url, decision, headers, payload, use_cookies) -> dict:
        parts = urllib.parse.urlsplit(url)
        target = parts.path or "/"
        if parts.query:
            target += "?" + parts.query
        send = {
            "Host": decision.host if decision.port in (80, 443) else f"{decision.host}:{decision.port}",
            "User-Agent": headers.pop("User-Agent", "ScopeProof-agent/0.3"),
            "Accept": headers.pop("Accept", "*/*"),
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        send.update(headers)
        if use_cookies and decision.host in self.cookies and "Cookie" not in send:
            jar = self.cookies[decision.host]
            if jar:
                send["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
        if payload and "Content-Type" not in send:
            send["Content-Type"] = "application/x-www-form-urlencoded"

        started = time.time()
        status, resp_headers, body, note, tls = 0, [], "", "", {}
        try:
            if decision.scheme == "https":
                conn = http.client.HTTPSConnection(decision.host, decision.port,
                                                   timeout=self.timeout, context=self._ctx)
                conn._create_connection = lambda addr, *a, **k: socket.create_connection(
                    (decision.ip, decision.port), self.timeout)
            else:
                conn = http.client.HTTPConnection(decision.host, decision.port, timeout=self.timeout)
                conn._create_connection = lambda addr, *a, **k: socket.create_connection(
                    (decision.ip, decision.port), self.timeout)
            conn.request(method, target, body=payload or None, headers=send)
            resp = conn.getresponse()
            status = resp.status
            resp_headers = list(resp.getheaders())
            raw = resp.read(BODY_CAP + 1)
            if len(raw) > BODY_CAP:
                raw, note = raw[:BODY_CAP], "body truncated at 400 KB"
            body = raw.decode("utf-8", "replace")
            if decision.scheme == "https" and conn.sock is not None:
                try:
                    cert = conn.sock.getpeercert() or {}
                    tls = {"subject": dict(x[0] for x in cert.get("subject", [])).get("commonName", ""),
                           "issuer": dict(x[0] for x in cert.get("issuer", [])).get("commonName", ""),
                           "not_after": cert.get("notAfter", "")}
                except Exception:  # noqa: BLE001
                    tls = {}
            if use_cookies:
                jar = self.cookies.setdefault(decision.host, {})
                for name, value in resp_headers:
                    if name.lower() != "set-cookie":
                        continue
                    first = value.split(";")[0]
                    if "=" in first:
                        cname, cval = first.split("=", 1)
                        jar[cname.strip()] = cval.strip()
            conn.close()
        except (socket.timeout, TimeoutError):
            note = "timeout"
        except ssl.SSLError as exc:
            note = f"tls error: {exc}"
        except (OSError, http.client.HTTPException) as exc:
            note = f"transport error: {type(exc).__name__}: {exc}"
        elapsed = int((time.time() - started) * 1000)
        self.audit.append({"event": "request", "method": method, "url": url, "ip": decision.ip,
                           "status": status, "elapsed_ms": elapsed, "note": note})
        return {
            "ts": _now(), "method": method, "url": url,
            "req_headers": redact_headers(send.items()),
            "req_body": payload.decode("utf-8", "replace") if payload else None,
            "status": status, "resp_headers": redact_headers(resp_headers),
            "resp_body": body, "body_bytes": len(body.encode("utf-8", "replace")),
            "elapsed_ms": elapsed, "tls": tls, "note": note,
        }

    # ---- proxy for the isolated worker -------------------------------
    def _proxy_line(self, method, url, origin) -> tuple:
        decision = self.authorize(url, method, origin)
        if not decision.allowed:
            return None, (f"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
                          f"X-ScopeProof-Reason: {decision.reason}\r\nContent-Length: "
                          f"{len(decision.reason) + 1}\r\nConnection: close\r\n\r\n"
                          f"{decision.reason}\n").encode()
        return decision, None

    def _handle_client(self, conn: socket.socket, origin: str) -> None:
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                head += chunk
            header_text, _, rest = head.partition(b"\r\n\r\n")
            lines = header_text.decode("latin-1").split("\r\n")
            request_line = lines[0].split()
            if len(request_line) < 2:
                return
            method, target = request_line[0], request_line[1]
            if method.upper() == "CONNECT":
                host, _, port = target.partition(":")
                url = f"https://{host}:{port or 443}/"
                decision, refusal = self._proxy_line("GET", url, origin)
                if refusal:
                    conn.sendall(refusal)
                    return
                upstream = socket.create_connection((decision.ip, decision.port), self.timeout)
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                self.audit.append({"event": "tunnel", "host": host, "port": port,
                                   "ip": decision.ip, "origin": origin})
                self._splice(conn, upstream)
                return
            url = target if target.startswith(("http://", "https://")) else f"http://{target}"
            decision, refusal = self._proxy_line(method, url, origin)
            if refusal:
                conn.sendall(refusal)
                return
            self._forward_http(conn, method, url, decision, lines[1:], rest)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _forward_http(self, conn, method, url, decision, header_lines, rest) -> None:
        parts = urllib.parse.urlsplit(url)
        target = (parts.path or "/") + (("?" + parts.query) if parts.query else "")
        headers = {}
        for line in header_lines:
            if ":" in line:
                name, value = line.split(":", 1)
                if name.lower() not in ("proxy-connection", "connection", "host"):
                    headers[name.strip()] = value.strip()
        body = rest
        length = headers.get("Content-Length") or headers.get("content-length")
        if length:
            need = int(length) - len(rest)
            while need > 0:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                body += chunk
                need -= len(chunk)
        record = self._one(method, url, decision, dict(headers), body, use_cookies=True)
        record["final_url"] = url
        record["evidence_id"] = self.store.add_exchange(self.engagement.id, record)
        reason = f"HTTP {record['status']}"
        payload = (record["resp_body"] or "").encode("utf-8", "replace")
        out = [f"HTTP/1.1 {record['status'] or 502} {reason.split(' ', 1)[-1]}"]
        for name, value in record["resp_headers"]:
            if name.lower() in ("content-length", "transfer-encoding", "connection"):
                continue
            out.append(f"{name}: {value}")
        out.append(f"Content-Length: {len(payload)}")
        out.append("Connection: close")
        conn.sendall(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + payload)

    @staticmethod
    def _splice(left: socket.socket, right: socket.socket) -> None:
        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        thread = threading.Thread(target=pump, args=(left, right), daemon=True)
        thread.start()
        pump(right, left)
        thread.join(timeout=1.0)
        try:
            right.close()
        except OSError:
            pass

    def serve_unix(self, path: str) -> None:
        if os.path.exists(path):
            os.unlink(path)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(path)
        srv.listen(32)

        def loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                threading.Thread(target=self._handle_client, args=(conn, "worker"),
                                 daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()

    def serve_tcp(self, host: str = "127.0.0.1", port: int = 0) -> int:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(32)
        bound = srv.getsockname()[1]

        def loop():
            while True:
                try:
                    conn, _ = srv.accept()
                except OSError:
                    return
                threading.Thread(target=self._handle_client, args=(conn, "browser"),
                                 daemon=True).start()

        threading.Thread(target=loop, daemon=True).start()
        return bound

    def stats(self) -> dict:
        return {"requests": self.requests, "refused": self.refused,
                "cookies": {host: sorted(jar) for host, jar in self.cookies.items()}}
