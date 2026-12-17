#!/usr/bin/env python3
"""Battery A: Keycloak instances on id.epik.com, id.registeredagentsinc.com,
and kc.epik.com fleet (challenge bypass attempts).
GET-first discovery + POST only to token endpoint (grant tests) — safe,
no state change. Checkpoint jsonl.
"""
import json, ssl, sys, time
import urllib.request, urllib.error

OUT = "runs/corporatetools/kc-epik-rai-battery.jsonl"
TMO = 12.0
ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
UA = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) SAQR-security-audit/1.0",
      "X-HackerOne-Handle": "xxssrf", "Accept": "*/*"}

HOSTS = ["id.epik.com", "id.registeredagentsinc.com",
         "alpha.kc.epik.com", "alpha2.kc.epik.com", "beta.kc.epik.com",
         "beta2.kc.epik.com", "delta.kc.epik.com", "epsilon.kc.epik.com",
         "gamma.kc.epik.com", "metrics.alpha.kc.epik.com", "id.northwestregisteredagent.com"]

KC_PATHS = [
    "/auth/realms/master/.well-known/openid-configuration",
    "/auth/realms/epik.com/.well-known/openid-configuration",
    "/auth/realms/registeredagentsinc.com/.well-known/openid-configuration",
    "/auth/realms/northwestregisteredagent.com/.well-known/openid-configuration",
    "/auth/realms/epik/.well-known/openid-configuration",
    "/auth/realms/master",
    "/auth/admin/master/console/",
    "/auth/realms/master/protocol/openid-connect/login-status-iframe.html",
    "/js/keycloak.js",
    "/resources/",
    "/auth/",
    "/health",
    "/metrics",
    "/auth/realms/master/metrics",
    "/auth/realms/epik.com/metrics",
]

done = set()
try:
    with open(OUT) as f:
        for line in f:
            try:
                r = json.loads(line); done.add((r["host"], r["path"]))
            except Exception: pass
except FileNotFoundError: pass

jobs = [(h, p) for h in HOSTS for p in KC_PATHS if (h, p) not in done]
print(f"jobs={len(jobs)}", flush=True)

def fetch(host, path):
    rec = {"host": host, "path": path, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    t0 = time.time()
    try:
        req = urllib.request.Request(f"https://{host}{path}", headers=UA, method="GET")
        with urllib.request.urlopen(req, timeout=TMO, context=ctx) as resp:
            body = resp.read(200000)
            rec["status"] = resp.status
            rec["ms"] = int((time.time()-t0)*1000)
            txt = body.decode("utf-8", "replace")
            rec["len"] = len(txt)
            rec["snippet"] = txt[:600].replace("\n", " ")
            if "issuer" in txt[:2000]:
                rec["issuer_hit"] = True
    except urllib.error.HTTPError as e:
        rec["status"] = e.code
        rec["ms"] = int((time.time()-t0)*1000)
        try: rec["snippet"] = e.read(400).decode("utf-8", "replace").replace("\n", " ")
        except Exception: pass
    except Exception as e:
        rec["status"] = "ERR"; rec["err"] = type(e).__name__
    return rec

results = []
with open(OUT, "a", buffering=1) as out:
    from concurrent.futures import ThreadPoolExecutor, as_completed
    with ThreadPoolExecutor(max_workers=30) as ex:
        futs = {ex.submit(fetch, h, p): (h, p) for h, p in jobs}
        for fut in as_completed(futs):
            h, p = futs[fut]
            try: rec = fut.result()
            except Exception as e:
                rec = {"host": h, "path": p, "status": "ERR", "err": type(e).__name__}
            out.write(json.dumps(rec) + "\n")
            results.append(rec)

print("done", len(results))
# summary
for r in results:
    if r.get("status") == 200 and (r.get("issuer_hit") or r.get("len", 0) < 400 and "html" not in r.get("snippet", "")):
        print(r["host"], r["path"], r["status"], r.get("len"), r.get("snippet", "")[:150])
