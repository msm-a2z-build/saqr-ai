#!/usr/bin/env python3
"""Corporate Tools — pass 2: the code-analysis hour.

The master rule: analyze the code first, understand, then test. The client
code of a web estate is its JavaScript. Pass 1 kept the script tags of every
reachable root page; this pass fetches those files (GET-only, handle header
on every request), reads them, and extracts what the client actually calls:
API paths, versioned endpoints, graphql routes, AWS references, internal
hostnames — plus robots.txt's disallowed paths and every sitemap <loc>.

Caps (scope-guard): at most 6 GETs per host, 200 KB per JS file, 30 workers,
scalar timeout, one checkpoint line per fetched item, evidence snippets
captured. Nothing is injected in this pass; the extracted endpoints feed the
exploit passes that follow.

Output: runs/corporatetools/active-http-pass2.json, endpoints.txt,
js_hosts_found.txt. Checkpoint: runs/corporatetools/active-http-pass2.jsonl.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs" / "corporatetools"
TARGETS = RUN / "targets"
CHECKPOINT = RUN / "active-http-pass2.jsonl"
OUTPUT = RUN / "active-http-pass2.json"
ENDPOINTS = RUN / "endpoints.txt"
JS_HOSTS = RUN / "js_hosts_found.txt"

WORKERS = 30
TIMEOUT = 10.0
JS_PER_HOST_CAP = 4
JS_SIZE_CAP = 200_000
PER_HOST_CAP = 6

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import active_http_corporatetools as pass1  # noqa: E402  (reuses its gates)

BASE_ZONES = pass1.BASE_ZONES

API_PATH = re.compile(r"['\"`](/[a-zA-Z0-9_\-]{2,40}(?:/[a-zA-Z0-9_\-{}.]{1,40}){1,4})['\"`]")
VERSIONED = re.compile(r"['\"`](/(?:api|v[0-9]+|rest|graphql|internal)/[a-zA-Z0-9_\-{}./]{2,80})['\"`]")
GRAPHQL = re.compile(r"(graphql[a-zA-Z0-9_\-/]{0,30})", re.I)
AWS_REF = re.compile(r"(https://[a-zA-Z0-9_\-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com[^\s'\"<>]*)")
CLOUD_REF = re.compile(r"(https://[a-zA-Z0-9_.\-]+\.(?:r2\.cloudflarestorage\.com|cloudfront\.net|blob\.core\.windows\.net|storage\.googleapis\.com|firebaseio\.com|supabase\.co)[^\s'\"<>]*)")
SECRET_MARK = re.compile(r"(api[_-]?key|apikey|secret|password|bearer|authorization|token)['\"\s:=]{1,4}['\"]([A-Za-z0-9_\-\.]{8,64})['\"]", re.I)
ROBOTS_DISALLOW = re.compile(r"^(?:disallow|allow)\s*:\s*(.+)$", re.I | re.M)
SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)


def fetch(session: requests.Session, url: str, handle: str) -> dict:
    headers = {
        "X-HackerOne-Handle": handle,
        "User-Agent": f"SAQR-AI code-pass HackerOne-research (handle:{handle})",
        "Accept": "*/*",
    }
    t0 = time.monotonic()
    try:
        response = session.get(url, headers=headers, timeout=TIMEOUT, allow_redirects=False)
    except requests.RequestException as exc:
        return {"url": url, "error": f"{type(exc).__name__}"[:60],
                "ms": round((time.monotonic() - t0) * 1000)}
    return {
        "url": url, "status": response.status_code,
        "ms": round((time.monotonic() - t0) * 1000),
        "len": len(response.content),
        "body": response.text if len(response.content) <= JS_SIZE_CAP else "",
        "h1_handle_sent": True,
    }


def js_urls_for_host(scripts: list[str], base: str) -> list[str]:
    out: list[str] = []
    for src in scripts:
        url = urljoin(base, src)
        if url.split("?")[0].endswith((".js", ".mjs")) and url not in out:
            out.append(url)
    return out[:JS_PER_HOST_CAP]


def analyze_js(body: str) -> dict:
    api = sorted({m for m in API_PATH.findall(body) if len(m) > 4})[:40]
    versioned = sorted(set(VERSIONED.findall(body)))[:30]
    aws = sorted({m.split("?")[0] for m in AWS_REF.findall(body)})[:10]
    cloud = sorted({m.split("?")[0] for m in CLOUD_REF.findall(body)})[:10]
    secrets = sorted({m.group(1) for m in SECRET_MARK.finditer(body)})[:10]
    secret_hits = [
        {"kind": m.group(1).lower(), "evidence": body[max(0, m.start() - 40):m.end() + 20]}
        for m in SECRET_MARK.finditer(body)
    ][:6]
    gq = sorted({m for m in GRAPHQL.findall(body) if "/" in m})[:6]
    hosts = sorted({
        urlsplit(m).hostname or ""
        for m in re.findall(r"https://[a-zA-Z0-9_.\-]+[^\s'\"<>]*", body)
        if urlsplit(m).hostname and pass1.in_scope(urlsplit(m).hostname or "")
    })[:20]
    return {
        "api_paths": api, "versioned": versioned, "graphql": gq,
        "aws_refs": aws, "cloud_refs": cloud,
        "secret_kinds_found": secrets,
        "secret_candidates": secret_hits,
        "in_scope_hosts_referenced": hosts,
    }


def process_host(host: str, handle: str, root_scripts: list[str]) -> dict:
    session = requests.Session()
    session.trust_env = False
    base = f"https://{host}"
    row: dict = {"host": host,
                 "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    requests_made = 0

    intel: dict = {"robots_paths": [], "sitemap_urls": [], "security_txt": "",
                   "js_analyzed": [], "in_scope_hosts_referenced": []}

    for path, key in (("/robots.txt", "robots_paths"),
                      ("/sitemap.xml", "sitemap_urls"),
                      ("/.well-known/security.txt", "security_txt")):
        response = fetch(session, base + path, handle)
        requests_made += 1
        if response.get("status") == 200 and response.get("body"):
            body = response["body"]
            if key == "robots_paths":
                intel[key] = sorted({m.strip() for m in ROBOTS_DISALLOW.findall(body)
                                     if m.strip()})[:40]
            elif key == "sitemap_urls":
                intel[key] = sorted({SITEMAP_LOC.search(m).group(1)
                                     for m in [body] if SITEMAP_LOC.search(body)})[:50]
            else:
                intel[key] = body[:600]

    for url in js_urls_for_host(root_scripts or [], base + "/"):
        if requests_made >= PER_HOST_CAP:
            break
        response = fetch(session, url, handle)
        requests_made += 1
        if response.get("status") == 200 and response.get("body"):
            analysis = analyze_js(response["body"])
            intel["js_analyzed"].append({
                "url": url, "len": response["len"], **analysis})
            intel["in_scope_hosts_referenced"] = sorted(
                set(intel["in_scope_hosts_referenced"])
                | set(analysis["in_scope_hosts_referenced"]))[:30]

    row["requests_made"] = requests_made
    row["intel"] = intel
    interesting = bool(intel["robots_paths"] or intel["sitemap_urls"]
                       or intel["js_analyzed"] or intel["security_txt"])
    row["state"] = "analyzed" if interesting else "nothing_found"
    return row


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--handle", default=os.environ.get("SAQR_H1_HANDLE", ""))
    args = parser.parse_args()
    handle = (args.handle or "").strip()
    if not handle:
        print("SAQR: بوابة الهاندل - مفيش أي طلب اتبعت")
        return 2

    first = [json.loads(l) for l in (RUN / "active-http.jsonl").read_text().splitlines()]
    plans = {}
    for row in first:
        host = row["host"]
        if not pass1.in_scope(host):
            continue
        scripts = (row.get("root") or {}).get("scripts") or []
        reachable = row.get("state") == "http_ok"
        if reachable or scripts:
            plans[host] = {"scripts": scripts,
                           "reachable": reachable}

    todo_hosts = sorted(plans)
    print(f"handle bound: X-HackerOne-Handle: {handle} on every request")
    print(f"hosts planned: {len(todo_hosts)} (reachable or holding script tags)")

    done: dict[str, dict] = {}
    if CHECKPOINT.exists():
        for line in CHECKPOINT.read_text().splitlines():
            try:
                row = json.loads(line)
                done[row["host"]] = row
            except (json.JSONDecodeError, KeyError):
                continue
    todo = [h for h in todo_hosts if h not in done]
    print(f"checkpointed: {len(done)}, to analyze: {len(todo)}")

    log = CHECKPOINT.open("a")
    started = time.time()

    def work(host: str) -> dict:
        return process_host(host, handle, plans[host]["scripts"])

    for i, row in enumerate(ThreadPoolExecutor(max_workers=WORKERS).map(work, todo), 1):
        done[row["host"]] = row
        log.write(json.dumps(row, separators=(",", ":")) + "\n")
        log.flush()
        if row["intel"]["js_analyzed"]:
            print(f"  [{i}/{len(todo)}] {row['host']}: "
                  f"{sum(len(j['api_paths']) for j in row['intel']['js_analyzed'])} api paths")
        if i % 30 == 0:
            print(f"  [{i}/{len(todo)}] in {time.time() - started:.0f}s")

    endpoint_set: set[str] = set()
    host_refs: set[str] = set()
    secret_hits: list[dict] = []
    js_files = 0
    for row in done.values():
        for js in row["intel"]["js_analyzed"]:
            js_files += 1
            endpoint_set |= {f"{row['host']}{p}" for p in js["api_paths"]}
            endpoint_set |= {f"{row['host']}{p}" for p in js["versioned"]}
            host_refs |= set(js["in_scope_hosts_referenced"])
            for candidate in js.get("secret_candidates", []):
                secret_hits.append({"host": row["host"], "url": js["url"],
                                    **candidate})

    robots_map = {h: r["intel"]["robots_paths"] for h, r in sorted(done.items())
                  if r["intel"]["robots_paths"]}
    ENDPOINTS.write_text("\n".join(sorted(endpoint_set)) + "\n" if endpoint_set else "")
    (TARGETS / "js_hosts_found.txt").write_text(
        "\n".join(sorted(h for h in host_refs if pass1.in_scope(h))) + "\n" if host_refs else "")
    OUTPUT.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "handle": handle, "handle_header_sent": True,
        "method": "GET-only code pass: robots/sitemap/security.txt bodies + up to 4 "
                  "JS files per host, static analysis only, nothing injected",
        "counts": {
            "hosts_processed": len(done),
            "js_files_read": js_files,
            "endpoints_extracted": len(endpoint_set),
            "new_in_scope_hosts_from_js": len(host_refs),
            "secret_candidates": len(secret_hits),
            "requests_sent": sum(r.get("requests_made", 0) for r in done.values()),
        },
        "robots": robots_map,
        "secret_candidates": secret_hits,
        "new_in_scope_hosts_from_js": sorted(h for h in host_refs if pass1.in_scope(h)),
        "detail": {h: r["intel"] for h, r in sorted(done.items())},
    }, indent=1) + "\n")

    print(f"DONE in {time.time() - started:.0f}s: {js_files} JS files, "
          f"{len(endpoint_set)} endpoints, {len(host_refs)} hosts referenced in JS, "
          f"{len(secret_hits)} secret candidates")
    print(f"output: {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
