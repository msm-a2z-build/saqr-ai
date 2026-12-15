#!/usr/bin/env python3
"""Corporate Tools — the surface hour: TCP connects and deep DNS, still no HTTP.

The handle gate holds every HTTP request until the researcher's handle is
bound. A bare TCP connect carries no HTTP message and a DNS record lookup
carries nothing at all, so the attack surface is mapped completely before
that gate opens: which ports answer on which live host, what each zone's
TXT/MX/NS/CAA/SOA says about the services behind the names. Those are the
raw materials the HTTP hour consumes the moment it is allowed to run.

Volume: at most 8 connects and 5 DNS queries per live host — 184 hosts,
checkpointed, 30 workers, scalar timeouts. Nothing state-changing, nothing
at application layer.

Output: runs/corporatetools/active-surface.json. Checkpoint:
runs/corporatetools/active-surface.jsonl.
"""

from __future__ import annotations

import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "core"))

from nawa_core.tools.recon_expanded import dns_query  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs" / "corporatetools"
TARGETS = RUN / "targets"
CHECKPOINT = RUN / "active-surface.jsonl"
OUTPUT = RUN / "active-surface.json"

WORKERS = 30
CONNECT_TIMEOUT = 3.0
DNS_TIMEOUT = 2.5
RESOLVERS = ("1.1.1.1", "8.8.8.8")

PORTS = (80, 8000, 8008, 8080, 8443, 8888, 9000, 3000)

QTYPE_MX, QTYPE_TXT, QTYPE_NS, QTYPE_SOA, QTYPE_CAA = 15, 16, 2, 6, 257


def load_live() -> list[str]:
    path = TARGETS / "live.txt"
    hosts = [l.strip().lower() for l in path.read_text().splitlines()
             if l.strip() and not l.startswith("#")]
    return sorted(set(hosts))


def ask(qtype: int, name: str) -> dict | None:
    for resolver in RESOLVERS:
        try:
            return dns_query(name, qtype, resolver, DNS_TIMEOUT)
        except (OSError, ValueError):
            continue
    return None


def answers(message: dict | None, qtype: str) -> list[str]:
    if not message:
        return []
    return [a["value"] for a in message.get("answers", []) if a.get("type") == qtype]


def port_check(host: str, port: int) -> dict:
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT):
            return {"port": port, "open": True, "ms": round((time.monotonic() - t0) * 1000)}
    except OSError as exc:
        return {"port": port, "open": False, "reason": type(exc).__name__}


def check_host(host: str) -> dict:
    """8 connects and 5 record lookups for one live host."""
    row: dict = {"host": host,
                 "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    ports = [port_check(host, p) for p in PORTS]
    row["open_ports"] = [p["port"] for p in ports if p["open"]]
    row["port_detail"] = ports

    mx_msg = ask(QTYPE_MX, host)
    txt_msg = ask(QTYPE_TXT, host)
    ns_msg = ask(QTYPE_NS, host)
    soa_msg = ask(QTYPE_SOA, host)
    caa_msg = ask(QTYPE_CAA, host)
    mx = answers(mx_msg, "MX")
    txt = answers(txt_msg, "TXT")
    ns = answers(ns_msg, "NS")
    soa = answers(soa_msg, "SOA")
    caa = answers(caa_msg, "CAA")
    if mx:
        row["mx"] = mx
    if txt:
        row["txt"] = txt[:12]
    if ns:
        row["ns"] = ns
    if soa:
        row["soa"] = soa
    if caa:
        row["caa"] = caa
    if row["open_ports"]:
        row["state"] = "surface"
    else:
        row["state"] = "ports_closed"
    return row


def notable_txt(txt: list[str]) -> list[str]:
    """Service fingerprints hidden in TXT records, without the full value."""
    marks = []
    for value in txt:
        for token in ("google-site-verification", "facebook-domain-verification",
                      "v=spf1", "v=DMARC1", "_domainkey", "atlassian",
                      "zoho", "sendgrid", "mailgun", "aws", "stripe",
                      "mongodb", "circleci", "onboarding", "slack",
                      "pardot", "dynatrace", "statuspage", "knowbe4"):
            if token.lower() in value.lower():
                marks.append(token)
    return sorted(set(marks))


def main() -> int:
    hosts = load_live()
    done: dict[str, dict] = {}
    if CHECKPOINT.exists():
        for line in CHECKPOINT.read_text().splitlines():
            try:
                row = json.loads(line)
                done[row["host"]] = row
            except (json.JSONDecodeError, KeyError):
                continue
    todo = [h for h in hosts if h not in done]
    print(f"live hosts: {len(hosts)}, checkpointed: {len(done)}, to probe: {len(todo)}")

    log = CHECKPOINT.open("a")
    started = time.time()
    for i, row in enumerate(
        ThreadPoolExecutor(max_workers=WORKERS).map(check_host, todo), 1
    ):
        done[row["host"]] = row
        log.write(json.dumps(row, separators=(",", ":")) + "\n")
        log.flush()
        if i % 50 == 0:
            print(f"  [{i}/{len(todo)}] in {time.time() - started:.0f}s")

    with_surface = sorted(h for h, r in done.items() if r.get("open_ports"))
    port_map: dict[int, list[str]] = {}
    for h in with_surface:
        for p in done[h]["open_ports"]:
            port_map.setdefault(p, []).append(h)
    for p in port_map:
        port_map[p].sort()

    service_marks: dict[str, list[str]] = {}
    for h, r in done.items():
        marks = notable_txt(r.get("txt", []))
        if marks:
            service_marks[h] = marks

    mx_hosts = sorted({h for h, r in done.items() if r.get("mx")})
    caa_hosts = sorted({h for h, r in done.items() if r.get("caa")})

    OUTPUT.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "handle_header_sent": False,
        "method": "bare TCP connects (no application bytes) + DNS record lookups; "
                  "no HTTP request was sent to any program asset",
        "counts": {
            "probed": len(done),
            "hosts_with_open_ports": len(with_surface),
            "ports_closed_only": len(done) - len(with_surface),
            "total_open_endpoints": sum(len(v) for v in port_map.values()),
        },
        "port_map": port_map,
        "hosts_with_open_ports": with_surface,
        "mx_hosts": mx_hosts,
        "caa_hosts": caa_hosts,
        "txt_service_marks": service_marks,
        "detail": {h: {k: v for k, v in r.items() if k != "at"}
                   for h, r in sorted(done.items())},
    }, indent=1) + "\n")

    print(f"DONE in {time.time() - started:.0f}s: {len(with_surface)} hosts with open ports, "
          f"{sum(len(v) for v in port_map.values())} open endpoints")
    for p in sorted(port_map):
        print(f"  port {p}: {len(port_map[p])} hosts")
    print(f"output: {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
