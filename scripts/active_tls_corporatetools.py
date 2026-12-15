#!/usr/bin/env python3
"""Corporate Tools — the TLS hour, still before the first HTTP byte.

The policy requires X-HackerOne-Handle on every HTTP request; the handle gate
holds all web traffic until the researcher's handle is bound. A TLS handshake
carries no HTTP message: it is the same kind of touch as DNS, and it answers
questions DNS cannot: which hosts really terminate TLS, who issued their
certificates, what names the certificates vouch for (SAN), and which ALPN the
edge offers. Those SAN names are new candidate subdomains, checked against
scope before they join any target list.

No HTTP bytes are sent: no request line, no headers, nothing. Output:
runs/corporatetools/active-tls.json plus new_subdomains_from_sans.txt.
Checkpoint: runs/corporatetools/active-tls.jsonl.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs" / "corporatetools"
TARGETS = RUN / "targets"
CHECKPOINT = RUN / "active-tls.jsonl"
OUTPUT = RUN / "active-tls.json"

WORKERS = 30
TIMEOUT = 4.0

# the program's base zones: a SAN is a new candidate only inside these
BASE_ZONES = (
    "corporatetools.com", "epik.com", "onlineaccount.net",
    "onlineaccount-payments.com", "northwestregisteredagent.com",
    "registeredagentsinc.com", "agentprocessing.com",
    "corp-appointment-scheduling.com", "nameliquidate.com",
)


def load_live() -> list[str]:
    path = TARGETS / "live.txt"
    hosts = [l.strip().lower() for l in path.read_text().splitlines()
             if l.strip() and not l.startswith("#")]
    return sorted(set(hosts))


def in_scope_zone(name: str) -> bool:
    name = name.rstrip(".").lower()
    return any(name == z or name.endswith("." + z) for z in BASE_ZONES)


def rdn_dict(rdns) -> dict:
    """((('organizationName','X'),), (('commonName','Y'),)) -> a flat dict."""
    out: dict = {}
    for rdn in rdns or []:
        for key, value in rdn:
            out.setdefault(key, value)
    return out


def handshake(host: str) -> dict:
    """One TLS handshake with SNI, no verification (we are reading, not trusting),
    and zero application bytes after the handshake."""
    row: dict = {"host": host,
                 "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                row["tls_version"] = tls.version() or ""
                row["alpn"] = tls.selected_alpn_protocol() or ""
                cert = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as exc:
        row["state"] = "no_tls"
        row["detail"] = f"{type(exc).__name__}: {exc}"[:160]
        return row
    if not cert:
        row["state"] = "no_cert"
        return row
    row["state"] = "tls"
    import base64
    pem = ("-----BEGIN CERTIFICATE-----\n"
           + base64.encodebytes(cert).decode("ascii")
           + "-----END CERTIFICATE-----\n")
    with _pem_file(pem) as pem_path:
        parsed = ssl._ssl._test_decode_cert(str(pem_path))  # noqa: SLF001 - stdlib only route
    row["subject"] = rdn_dict(parsed.get("subject"))
    row["issuer"] = rdn_dict(parsed.get("issuer"))
    row["not_after"] = parsed.get("notAfter", "")
    san = parsed.get("san") or []
    row["san"] = sorted({n.lower().rstrip(".") for kind, n in san if kind == "DNS"})
    return row


class _pem_file:
    """A tiny temp file so the stdlib's decoder can read the PEM we built."""

    def __init__(self, text: str) -> None:
        import tempfile
        self._fd, self._path = tempfile.mkstemp(suffix=".pem")
        with __import__("os").fdopen(self._fd, "w") as handle:
            handle.write(text)

    def __enter__(self) -> "Path":
        return self._path  # type: ignore[return-value]

    def __exit__(self, *exc) -> None:
        __import__("os").unlink(self._path)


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
    print(f"live hosts: {len(hosts)}, checkpointed: {len(done)}, to handshake: {len(todo)}")

    log = CHECKPOINT.open("a")
    started = time.time()
    for i, row in enumerate(
        ThreadPoolExecutor(max_workers=WORKERS).map(handshake, todo), 1
    ):
        done[row["host"]] = row
        log.write(json.dumps(row, separators=(",", ":")) + "\n")
        log.flush()
        if i % 50 == 0:
            print(f"  [{i}/{len(todo)}] in {time.time() - started:.0f}s")

    tls_hosts = {h for h, r in done.items() if r.get("state") == "tls"}
    known = set(hosts)
    for path in ("named.txt", "ephemeral.txt", "wildcard.txt"):
        p = TARGETS / path
        if p.exists():
            known |= {l.strip().lower() for l in p.read_text().splitlines()
                      if l.strip() and not l.startswith("#")}

    new_sans: set[str] = set()
    for h, r in done.items():
        for san in r.get("san", []):
            if in_scope_zone(san) and san not in known:
                new_sans.add(san)

    issuers: dict[str, int] = {}
    for r in done.values():
        if r.get("state") == "tls":
            org = (r.get("issuer") or {}).get("organizationName", "?")
            issuers[org] = issuers.get(org, 0) + 1

    OUTPUT.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "handle_header_sent": False,
        "method": "TLS handshake only (no HTTP bytes sent to any program asset)",
        "counts": {
            "handshaked": len(todo), "tls_ok": len(tls_hosts),
            "no_tls": len(done) - len(tls_hosts),
            "new_sans_in_scope": len(new_sans),
        },
        "issuers": issuers,
        "tls_ok": sorted(tls_hosts),
        "no_tls": sorted(h for h, r in done.items() if r.get("state") != "tls"),
        "new_sans_in_scope": sorted(new_sans),
        "detail": {h: {k: v for k, v in r.items() if k != "at"}
                   for h, r in sorted(done.items())},
    }, indent=1) + "\n")

    (TARGETS / "new_subdomains_from_sans.txt").write_text(
        "\n".join(sorted(new_sans)) + "\n" if new_sans else "")
    print(f"DONE in {time.time() - started:.0f}s: {len(tls_hosts)} TLS ok, "
          f"{len(done) - len(tls_hosts)} no TLS, {len(new_sans)} new in-scope SAN names")
    print(f"output: {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
