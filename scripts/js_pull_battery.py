#!/usr/bin/env python3
"""Battery D: pull JS/config from priority SPAs + retry 503 hosts.
GET-only. Extract API hints from bundles."""
import json, ssl, re, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

OUT = "runs/corporatetools/js-pull-battery.jsonl"
TMO = 15.0
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
UA = {"User-Agent": "Mozilla/5.0 SAQR-security-audit/1.0", "X-HackerOne-Handle": "xxssrf", "Accept": "*/*"}

JOBS = [
    # Jitsi configs
    ("meet2.corporatetools.com", "/config.js"),
    ("meet2.corporatetools.com", "/interface_config.js"),
    ("meet2.corporatetools.com", "/external_api.js"),
    ("meet2.corporatetools.com", "/body.html"),
    # Dub.co qr app: probe API routes with JSON accept
    ("qr.corporatetools.com", "/api/links"),
    ("qr.corporatetools.com", "/api/workspaces"),
    ("qr.corporatetools.com", "/api/user"),
    ("qr.corporatetools.com", "/api/track/outbound"),
    ("qr.corporatetools.com", "/api/domains"),
    ("qr.corporatetools.com", "/api/analytics"),
    ("qr.corporatetools.com", "/api/qr"),
    # esign specifics
    ("esign.corporatetools.com", "/"),
    ("esign.corporatetools.com", "/api/health"),
    ("esign.corporatetools.com", "/api/session"),
    # quickpay JS pull (payment logic!)
    ("quickpay.northwestregisteredagent.com", "/"),
    ("quickpay.northwestregisteredagent.com", "/main.js"),
    ("quickpay.corporatetools.com", "/"),
    # nameliquidate JS
    ("nameliquidate.com", "/main.js"),
    ("nameliquidate.com", "/api/status"),
    # v2-legal SPA
    ("v2-legal.corporatetools.com", "/main.js"),
    # digitalwallets 498 host
    ("digitalwallets.corporatetools.com", "/"),
    ("digitalwallets.corporatetools.com", "/api/v1/wallets"),
    ("digitalwallets.corporatetools.com", "/api/v1/"),
    # mobile-messaging-api / accounting / contacts / cartographer / corp-appointment single pages
    ("mobile-messaging-api.corporatetools.com", "/"),
    ("accounting.corporatetools.com", "/"),
    ("contacts.corporatetools.com", "/"),
    ("cartographer.corporatetools.com", "/"),
    ("corp-appointment-scheduling.com", "/"),
    ("profiler.corporatetools.com", "/"),
    # retries: 503 hosts with different headers
    ("tokenizer.onlineaccount.net", "/"),
    ("tokenizer.onlineaccount.net", "/health"),
    ("tokenizer.onlineaccount.net", "/api/v1/features"),
    ("tokenizertest.corporatetools.com", "/"),
    ("securepay.onlineaccount-payments.com", "/"),
    ("securepay.onlineaccount-payments.com", "/health"),
    ("api.agentprocessing.com", "/"),
    ("api.agentprocessing.com", "/health"),
    ("api.agentprocessing.com", "/api/"),
    ("workflows.corporatetools.com", "/"),
    ("workflows.corporatetools.com", "/health"),
    ("workflows-qa.corporatetools.com", "/"),
    ("v2-workflows-public.corporatetools.com", "/"),
    ("m1.corporatetools.com", "/"),
    ("sso.corporatetools.com", "/env-config.js"),
    # Epik docs SPA main bundle discovery
    ("docs-userapi.epik.com", "/"),
    # industry insights api 401 path
    ("industry-insights-api.corporatetools.com", "/insights"),
    ("industry-insights-api.corporatetools.com", "/api/v1/insights"),
]

done = set()
try:
    for line in open(OUT):
        try:
            r = json.loads(line); done.add((r["host"], r["path"]))
        except Exception: pass
except FileNotFoundError: pass
jobs = [(h, p) for h, p in JOBS if (h, p) not in done]
print("jobs:", len(jobs), flush=True)

def fetch(host, path):
    rec = {"host": host, "path": path, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    t0 = time.time()
    try:
        req = urllib.request.Request(f"https://{host}{path}", headers=UA, method="GET")
        with urllib.request.urlopen(req, timeout=TMO, context=ctx) as resp:
            body = resp.read(400000)
            txt = body.decode("utf-8", "replace")
            rec["status"] = resp.status; rec["ms"] = int((time.time()-t0)*1000)
            rec["ctype"] = resp.headers.get("Content-Type", "")
            rec["len"] = len(txt)
            rec["snippet"] = txt[:500].replace("\n", " ")
            # extract API endpoint hints from JS
            if "javascript" in rec["ctype"] or "application/json" in rec["ctype"] or "config" in path:
                eps = set(re.findall(r'["\'](/api/[a-zA-Z0-9_\-/\.]{2,60})["\']', txt))
                urls = set(re.findall(r'https://[a-zA-Z0-9_\-\.]+\.(?:corporatetools|epik|onlineaccount|onlineaccount-payments|northwestregisteredagent|registeredagentsinc)[a-zA-Z0-9_\-\.]*/[a-zA-Z0-9_\-/\.]{1,40}', txt))
                rec["api_hints"] = sorted(eps)[:60]
                rec["url_hints"] = sorted(urls)[:60]
                # secrets patterns
                secrets = set(re.findall(r'(?:api[_-]?key|apikey|token|secret|password)["\']?\s*[:=]\s*["\'][A-Za-z0-9_\-\.]{8,}["\']', txt[:200000], re.I))
                rec["secret_like"] = sorted(secrets)[:20]
    except urllib.error.HTTPError as e:
        rec["status"] = e.code; rec["ms"] = int((time.time()-t0)*1000)
        try: rec["snippet"] = e.read(600).decode("utf-8", "replace").replace("\n", " ")
        except Exception: pass
    except Exception as e:
        rec["status"] = "ERR"; rec["err"] = type(e).__name__
    return rec

with open(OUT, "a", buffering=1) as out:
    with ThreadPoolExecutor(max_workers=24) as ex:
        futs = {ex.submit(fetch, h, p): (h, p) for h, p in jobs}
        for fut in as_completed(futs):
            h, p = futs[fut]
            try: rec = fut.result()
            except Exception as e:
                rec = {"host": h, "path": p, "status": "ERR", "err": type(e).__name__}
            out.write(json.dumps(rec) + "\n")
print("done", flush=True)
