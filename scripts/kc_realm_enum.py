#!/usr/bin/env python3
"""Battery A2: realm enumeration + client-registration + MFA extension +
registration-enabled checks on the 3 brand Keycloak hosts.
GET-only discovery; no account creation (no state change)."""
import json, ssl, time
from collections import defaultdict
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

OUT = "runs/corporatetools/kc-realm-enum.jsonl"
TMO = 12.0
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
UA = {"User-Agent": "Mozilla/5.0 SAQR-security-audit/1.0", "X-HackerOne-Handle": "xxssrf", "Accept": "*/*"}

HOSTS = ["id.epik.com", "id.registeredagentsinc.com", "id.northwestregisteredagent.com"]
REALMS = ["master", "epik", "epik.com", "registeredagentsinc", "registeredagentsinc.com",
          "northwestregisteredagent", "northwestregisteredagent.com", "corporatetools",
          "corporatetools.com", "employee", "onlineaccount", "internal", "testing"]

PATHS_T = [
    "/clients-registrations/openid-config",          # anonymous dynamic client registration?
    "/protocol/openid-connect/registrations",        # registration page
    "/protocol/openid-connect/auth?client_id=account-console&response_type=code&redirect_uri=https://example.com/callback&scope=openid",  # client enum via error
    "/mfa/credentials",                              # MFA extension present?
    "/mfa/credentials/00000000-0000-0000-0000-000000000000",  # MFA extension DELETE target GET
    "/protocol/openid-connect/token",                # token endpoint GET (method check)
    "/.well-known/openid-configuration",
]

jobs = [(h, f"/auth/realms/{r}{p}") for h in HOSTS for r in REALMS for p in PATHS_T]
done = set()
try:
    for line in open(OUT):
        try:
            r = json.loads(line); done.add((r["host"], r["path"]))
        except Exception: pass
except FileNotFoundError: pass
jobs = [(h, p) for h, p in jobs if (h, p) not in done]
print("jobs:", len(jobs), flush=True)

def fetch(host, path):
    rec = {"host": host, "path": path, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    t0 = time.time()
    try:
        req = urllib.request.Request(f"https://{host}{path}", headers=UA, method="GET")
        with urllib.request.urlopen(req, timeout=TMO, context=ctx) as resp:
            txt = resp.read(60000).decode("utf-8", "replace")
            rec["status"] = resp.status; rec["ms"] = int((time.time()-t0)*1000)
            rec["len"] = len(txt); rec["snippet"] = txt[:500].replace("\n", " ")
    except urllib.error.HTTPError as e:
        rec["status"] = e.code; rec["ms"] = int((time.time()-t0)*1000)
        try: rec["snippet"] = e.read(500).decode("utf-8", "replace").replace("\n", " ")
        except Exception: pass
    except Exception as e:
        rec["status"] = "ERR"; rec["err"] = type(e).__name__
    return rec

res = []
with open(OUT, "a", buffering=1) as out:
    with ThreadPoolExecutor(max_workers=30) as ex:
        futs = {ex.submit(fetch, h, p): (h, p) for h, p in jobs}
        for fut in as_completed(futs):
            h, p = futs[fut]
            try: rec = fut.result()
            except Exception as e:
                rec = {"host": h, "path": p, "status": "ERR", "err": type(e).__name__}
            out.write(json.dumps(rec) + "\n"); res.append(rec)

# summary: which realms exist (openid-config 200), which have client-registration open, MFA ext
realms_ok = defaultdict(list)
for r in res:
    if r["path"].endswith("/.well-known/openid-configuration") and r.get("status") == 200:
        host = r["host"]; realm = r["path"].split("/realms/")[1].split("/")[0]
        realms_ok[host].append(realm)
for h, rs in realms_ok.items():
    print(h, "->", rs)
print("\n== notable responses ==")
for r in res:
    p = r["path"]
    if p.endswith(("/clients-registrations/openid-config", "/mfa/credentials", "/protocol/openid-connect/registrations")) and r.get("status") not in (404, 403, 400, "ERR", 401):
        print(r["host"], p, r.get("status"), r.get("len"), r.get("snippet", "")[:200])
    if "/mfa/credentials" in p and r.get("status") == 401:
        print("MFA-EXT-PRESENT(401):", r["host"], p, r.get("snippet", "")[:120])
