#!/usr/bin/env python3
"""Corporate Tools — pass 3: the anonymous API surface hour.

Every endpoint the client code names, plus the Keycloak configuration the
identity setup publishes, probed anonymously (GET-only, handle header on
every request). The questions this pass answers: which of the 105 extracted
endpoints answer without a session, what the three account realms expose in
their OpenID configuration (issuer, grant types, registration endpoints),
and what builder's env-config.js carries.

Caps (scope-guard): one GET per endpoint, a handful of configuration files,
30 workers, scalar timeout, checkpoint line per request, JSON bodies stored
only under 20 KB and only when they carry no personal data — if a body looks
like PI, the snippet is redacted to its shape and the report flags it.

Output: runs/corporatetools/active-http-pass3.json. Checkpoint:
runs/corporatetools/active-http-pass3.jsonl.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs" / "corporatetools"
ENDPOINTS = RUN / "endpoints.txt"
CHECKPOINT = RUN / "active-http-pass3.jsonl"
OUTPUT = RUN / "active-http-pass3.json"

sys.path.insert(0, str(ROOT / "scripts"))
import active_http_corporatetools as pass1  # noqa: E402  (gates reuse)

WORKERS = 30
TIMEOUT = 10.0
HANDLE = ""
PI_MARK = re.compile(
    r"(email|phone|address|first_name|last_name|dob|ssn|birth)[\"':\s]", re.I)


def get(session: requests.Session, url: str) -> dict:
    headers = {
        "X-HackerOne-Handle": HANDLE,
        "User-Agent": f"SAQR-AI api-pass HackerOne-research (handle:{HANDLE})",
        "Accept": "application/json,text/html;q=0.8,*/*;q=0.5",
    }
    t0 = time.monotonic()
    try:
        response = session.get(url, headers=headers, timeout=TIMEOUT,
                               allow_redirects=False)
    except requests.RequestException as exc:
        return {"url": url, "error": type(exc).__name__[:60],
                "ms": round((time.monotonic() - t0) * 1000)}
    body = ""
    if len(response.content) <= 20_000:
        body = response.text
    row = {
        "url": url, "status": response.status_code,
        "ms": round((time.monotonic() - t0) * 1000),
        "len": len(response.content),
        "content_type": response.headers.get("content-type", "")[:60],
        "server": response.headers.get("server", ""),
        "location": response.headers.get("location", "")[:120],
        "h1_handle_sent": True,
    }
    if body and response.status_code == 200 and PI_MARK.search(body):
        row["body_shape"] = "contains PI-looking keys - redacted, flagged for review"
        row["pi_flag"] = True
    elif body and response.status_code == 200:
        row["body"] = body[:4000]
    return row


def probe_endpoint(ref: str) -> dict:
    """endpoints.txt rows are host+path; pick https first, fall back to http."""
    host, _, path = ref.partition("/")
    url = f"https://{host}/{path}" if path else f"https://{host}/"
    result = get(requests.Session(), url)
    result["ref"] = ref
    return result


def main() -> int:
    global HANDLE
    HANDLE = (os.environ.get("SAQR_H1_HANDLE", "") or "").strip()
    if not HANDLE:
        print("SAQR: بوابة الهاندل - مفيش أي طلب اتبعت")
        return 2
    print(f"handle bound: X-HackerOne-Handle: {HANDLE}")

    done: dict[str, dict] = {}
    if CHECKPOINT.exists():
        for line in CHECKPOINT.read_text().splitlines():
            try:
                row = json.loads(line)
                done[row.get("ref") or row.get("url")] = row
            except json.JSONDecodeError:
                continue

    todo: list[str] = []
    refs = [l.strip() for l in ENDPOINTS.read_text().splitlines()
            if l.strip() and pass1.in_scope(l.strip().split("/")[0])]
    for ref in refs:
        if ref not in done:
            todo.append(ref)

    extras = [
        "builder.corporatetools.com/env-config.js",
        "sso.corporatetools.com/",
        "sso.corporatetools.com/.well-known/openid-configuration",
        "oauth.at.two.onlineaccount.net/",
        "oauth.at.two.onlineaccount.net/.well-known/openid-configuration",
        "accounts.epik.com/realms/epik/.well-known/openid-configuration",
        "accounts.epik.com/realms/corporatetools/.well-known/openid-configuration",
        "accounts.northwestregisteredagent.com/realms/northwest/.well-known/openid-configuration",
        "accounts.northwestregisteredagent.com/realms/master/.well-known/openid-configuration",
        "www.onlineaccount.net/.well-known/openid-configuration",
        "www.onlineaccount.net/api/config",
        "www.onlineaccount.net/api/v1/config",
    ]
    todo += [ref for ref in extras if ref not in done]

    print(f"probes planned: {len(todo)} (endpoints {len(refs)} + extras {len(extras)})")

    log = CHECKPOINT.open("a")
    started = time.time()
    for i, row in enumerate(
        ThreadPoolExecutor(max_workers=WORKERS).map(probe_endpoint, todo), 1
    ):
        key = row.get("ref") or row.get("url")
        done[key] = row
        log.write(json.dumps(row, separators=(",", ":")) + "\n")
        log.flush()
        if i % 40 == 0:
            print(f"  [{i}/{len(todo)}] in {time.time() - started:.0f}s")

    open_rows = [r for r in done.values()
                 if r.get("status") in (200, 203, 206) and not r.get("error")]
    json_open = [r for r in open_rows if "json" in r.get("content_type", "")]
    pi_flags = [r for r in done.values() if r.get("pi_flag")]
    oidc = {r["url"]: r["body"] for r in done.values()
            if r.get("status") == 200 and "openid-configuration" in r.get("url", "") and r.get("body")}

    OUTPUT.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "handle": HANDLE, "handle_header_sent": True,
        "method": "anonymous GET-only probing of extracted endpoints + OIDC "
                  "discovery; no session, no parameters, no state change",
        "counts": {
            "probed": len(done),
            "open_200": len(open_rows),
            "open_json_200": len(json_open),
            "oidc_documents": len(oidc),
            "pi_flagged": len(pi_flags),
            "requests_sent": len(done),
        },
        "open_200": [{"url": r["url"], "len": r["len"],
                      "content_type": r["content_type"]} for r in open_rows],
        "oidc": oidc,
        "pi_flagged": [{"url": r["url"], "len": r["len"]} for r in pi_flags],
        "detail": {r["ref"]: r for r in sorted(done.values(),
                    key=lambda x: x.get("ref", x.get("url", "")))},
    }, indent=1) + "\n")

    print(f"DONE in {time.time() - started:.0f}s: {len(done)} probed, "
          f"{len(open_rows)} open-200, {len(oidc)} OIDC docs, {len(pi_flags)} PI-flagged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
