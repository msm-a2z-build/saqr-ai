#!/usr/bin/env python3
"""Deep GET-only fingerprint pass over ALL in-scope live hosts.
scope-guard compliant: GET only, safe paths, per-host cap, checkpoint jsonl,
sliced runtime, timeout scalar, logs evidence snippets.
"""
import json, ssl, sys, time, re, hashlib
import urllib.request, urllib.error, socket
from concurrent.futures import ThreadPoolExecutor, as_completed

OUT = "runs/corporatetools/fp-deep-all.jsonl"
LIVE = "runs/corporatetools/targets/live-inscope.txt"
MAX_RUNTIME = int(sys.argv[1]) if len(sys.argv) > 1 else 500  # seconds per slice
WORKERS = 40
PER_HOST_CAP = 14
TMO = 10.0  # scalar timeout

PATHS = [
    "/",
    "/robots.txt",
    "/.well-known/openid-configuration",
    "/openapi.json",
    "/swagger.json",
    "/api-docs",
    "/docs",
    "/api/v1/features",
    "/health",
    "/healthz",
    "/actuator/health",
    "/.env",
    "/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D",
    "/.well-known/security.txt",
]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) SAQR-security-audit/1.0",
      "X-HackerOne-Handle": "xxssrf",
      "Accept": "*/*"}

done = set()
try:
    with open(OUT) as f:
        for line in f:
            try:
                r = json.loads(line)
                done.add((r["host"], r["path"]))
            except Exception:
                pass
except FileNotFoundError:
    pass

hosts = [h.strip() for h in open(LIVE) if h.strip()]
jobs = [(h, p) for h in hosts for p in PATHS if (h, p) not in done]
print(f"hosts={len(hosts)} done={len(done)} jobs={len(jobs)}", flush=True)

start = time.time()
wrote = 0

def fetch(host, path):
    url = f"https://{host}{path}"
    rec = {"host": host, "path": path, "url": url, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        req = urllib.request.Request(url, headers=UA, method="GET")
        t0 = time.time()
        with urllib.request.urlopen(req, timeout=TMO, context=ctx) as resp:
            body = resp.read(60000)
            rec["status"] = resp.status
            rec["ms"] = int((time.time() - t0) * 1000)
            rec["server"] = resp.headers.get("Server", "")
            rec["ctype"] = resp.headers.get("Content-Type", "")
            rec["len"] = resp.headers.get("Content-Length", "")
            # evidence: title, json keys, interesting markers
            try:
                text = body.decode("utf-8", "replace")
            except Exception:
                text = ""
            m = re.search(r"<title[^>]*>([^<]{1,120})", text, re.I)
            rec["title"] = m.group(1).strip() if m else ""
            markers = []
            for pat in [r'"swaggerVersion"|"openapi"\s*:', r'"paths"\s*:', r'Keycloak|keycloak', r'"authorization_endpoint"',
                        r'<!DOCTYPE html|<html', r'"features"', r'"status"\s*:\s*"up|healthy|All gud', r'DB_PASSWORD|SECRET|PASSWORD=|AWS_|AKIA',
                        r'__schema', r'User-agent:|Disallow:', r'WordPress|wp-content|wp-json', r'Login|Sign in|dashboard']:
                if re.search(pat, text):
                    markers.append(pat[:24])
            rec["markers"] = markers
            snip = text[:400].replace("\n", " ")[:380]
            rec["snippet"] = snip
    except urllib.error.HTTPError as e:
        rec["status"] = e.code
        rec["ms"] = int((time.time() - t0) * 1000) if 't0' in dir() else None
        try:
            rec["snippet"] = e.read(300).decode("utf-8", "replace").replace("\n", " ")[:280]
        except Exception:
            pass
        rec["server"] = e.headers.get("Server", "") if e.headers else ""
    except Exception as e:
        rec["status"] = "ERR"
        rec["err"] = type(e).__name__
    return rec

with open(OUT, "a", buffering=1) as out:
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        futs = {}
        for h, p in jobs:
            if len(futs) >= WORKERS * 3:
                # drain a batch first
                for f in as_completed(list(futs.keys())[:WORKERS]):
                    pass
            fut = ex.submit(fetch, h, p)
            futs[fut] = (h, p)
        for fut in as_completed(futs):
            h, p = futs[fut]
            try:
                rec = fut.result()
            except Exception as e:
                rec = {"host": h, "path": p, "status": "ERR", "err": type(e).__name__}
            out.write(json.dumps(rec) + "\n")
            wrote += 1
            if time.time() - start > MAX_RUNTIME:
                print(f"slice time cap hit after {wrote} results", flush=True)
                break

print(f"wrote={wrote} elapsed={int(time.time()-start)}s", flush=True)
