"""Ports and services: which ones answer, on hosts that are in scope.

A port scan is the most intrusive thing this package does, so the rules come first:

  * every host and port is checked against the scope gate before a socket is opened, and a
    refused check is recorded with its reason and nothing is sent;
  * one connection at a time, waiting the engagement's own minimum interval between them, so
    a scan never outruns the rate the client agreed to;
  * the scan is a TCP connect scan. It needs no root and it leaves the same trace in the
    target's logs as a browser would, which is the honest trade: SYN scanning needs root and
    this box runs as an unprivileged user;
  * an open port is a lead. A banner says what answered, not what is vulnerable.
"""
from __future__ import annotations

import json
import socket
import time
from datetime import datetime, timezone

# There is no default port list here on purpose. The engagement names the ports, or there is
# no scan: a range nobody chose is how an authorized test turns into an incident.

#: what a first line of banner usually means
BANNERS = (
    ("ssh-", "ssh"), ("smtp", "smtp"), ("ftp", "ftp"), ("imap", "imap"),
    ("http/", "http"), ("redis", "redis"), ("mysql", "mysql"), ("postgres", "postgres"),
    ("mongo", "mongodb"), ("elastic", "elasticsearch"),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def service_from_banner(banner: str) -> str:
    """What the service called itself in the bytes it sent. Nothing is guessed from a port."""
    lower = (banner or "").lower()
    for needle, name in BANNERS:
        if needle in lower:
            return name
    return ""


def allowed_ports(scope_ports, requested) -> tuple:
    """Which requested ports the scope entry for this host actually authorizes.

    A scope entry that names no ports authorizes none of them for a scan: the engagement's
    scan_ports list is a request, and the scope entry is what the client signed. Where the
    two disagree, the narrower one wins and the rest is refused with its reason.
    """
    signed = [int(port) for port in (scope_ports or [])]
    allowed, refused = [], []
    for port in requested:
        if signed and int(port) in signed:
            allowed.append(int(port))
        else:
            refused.append({"port": int(port),
                            "reason": ("the scope entry for this host names no ports"
                                       if not signed else
                                       "the scope entry for this host does not authorize "
                                       "this port")})
    return allowed, refused


def probe(host: str, port: int, timeout: float = 2.0, banner: bool = True) -> dict:
    """One TCP connect. open, closed, or filtered when nothing answered in time."""
    started = time.time()
    row = {"host": host, "port": port, "state": "closed", "banner": "", "service": ""}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            row["state"] = "open"
            if banner:
                sock.settimeout(min(timeout, 1.5))
                try:
                    data = sock.recv(512)
                    text = data.decode("latin-1", "replace")
                    row["banner"] = " ".join(text.split())[:120]
                except (socket.timeout, OSError):
                    row["banner"] = ""
    except socket.timeout:
        row["state"] = "filtered"
    except OSError as exc:
        if getattr(exc, "errno", None) in (111, 61):
            row["state"] = "closed"
        else:
            row["state"] = "filtered"
    row["service"] = service_from_banner(row["banner"])
    row["elapsed_ms"] = int((time.time() - started) * 1000)
    return row


def scan(hosts, ports=None, gate=None, audit=None, timeout: float = 2.0,
         min_interval_ms: int = 0, banner: bool = True, budget: int = 0) -> dict:
    """Scan the ports the engagement named, on the hosts the gate allows, one at a time.

    ``budget`` is the hard ceiling on connection attempts for the whole run. When it is
    spent, the remaining pairs are recorded as "not scanned, budget spent" and returned in
    ``skipped``: a scan that stops silently reads like a clean result.
    """
    ports = [int(port) for port in (ports or [])]
    if not ports:
        return {"hosts": list(hosts), "ports": [], "results": [], "refused": [], "skipped": [],
                "refused_reason": "the engagement named no ports, so no scan was attempted",
                "counts": {"attempted": 0, "open": 0, "closed": 0, "filtered": 0,
                           "refused": 0, "skipped": 0}}
    if budget <= 0:
        return {"hosts": list(hosts), "ports": ports, "results": [], "refused": [],
                "skipped": [{"host": host, "port": port, "reason": "not scanned, budget spent"}
                            for host in hosts for port in ports],
                "refused_reason": "the engagement declared no attempt budget, so no scan ran",
                "counts": {"attempted": 0, "open": 0, "closed": 0, "filtered": 0,
                           "refused": 0, "skipped": len(hosts) * len(ports)}}
    rows, refused, skipped = [], [], []
    attempts = 0
    for host in hosts:
        for port in ports:
            if gate is not None:
                verdict = gate.check(f"https://{host}:{port}/", "GET")
                if not getattr(verdict, "allowed", False):
                    reason = getattr(verdict, "reason", "") or "outside the scope"
                    refused.append({"host": host, "port": port, "reason": reason})
                    if audit is not None:
                        audit.append({"event": "port_scan_refused", "host": host, "port": port,
                                      "reason": reason})
                    continue
            if attempts >= budget:
                skipped.append({"host": host, "port": port,
                                "reason": "not scanned, budget spent"})
                if audit is not None:
                    audit.append({"event": "port_scan_skipped", "host": host, "port": port,
                                  "reason": "not scanned, budget spent"})
                continue
            attempts += 1
            row = probe(host, port, timeout=timeout, banner=banner)
            row["ts"] = _now()
            rows.append(row)
            if audit is not None:
                audit.append({"event": "port_scan", "host": host, "port": port,
                              "state": row["state"], "service": row["service"]})
            if min_interval_ms:
                time.sleep(min_interval_ms / 1000.0)
    open_rows = [row for row in rows if row["state"] == "open"]
    return {"hosts": list(hosts), "ports": ports, "results": rows, "refused": refused,
            "skipped": skipped, "budget": budget, "attempts": attempts,
            "counts": {"attempted": len(rows), "open": len(open_rows),
                       "closed": sum(1 for r in rows if r["state"] == "closed"),
                       "filtered": sum(1 for r in rows if r["state"] == "filtered"),
                       "refused": len(refused), "skipped": len(skipped)},
            "open": open_rows}


def write(result: dict, path: str) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)
    return path
