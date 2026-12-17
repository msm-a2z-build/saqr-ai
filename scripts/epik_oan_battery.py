#!/usr/bin/env python3
"""Battery B: Epik API surface recon (docs-userapi + api + usersapiv2 + registrar)
+ onlineaccount.net infra host probing. GET-only."""
import json, ssl, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

OUT = "runs/corporatetools/epik-oan-battery.jsonl"
TMO = 12.0
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
UA = {"User-Agent": "Mozilla/5.0 SAQR-security-audit/1.0", "X-HackerOne-Handle": "xxssrf", "Accept": "*/*"}

JOBS = []
# docs-userapi.epik.com: pull docs pages
for p in ["/", "/v1/", "/docs", "/swagger", "/openapi.json", "/swagger.json", "/api-docs",
          "/wp-json/", "/robots.txt", "/userapi/", "/v2/", "/#/"]:
    JOBS.append(("docs-userapi.epik.com", p))
# api.epik.com: common API roots
for p in ["/", "/v1/", "/v2/", "/api/", "/ping", "/health", "/status", "/docs", "/openapi.json",
          "/robots.txt", "/usersapi/", "/v1/account", "/v1/domains", "/.well-known/openid-configuration"]:
    JOBS.append(("api.epik.com", p))
# usersapiv2.epik.com
for p in ["/", "/v2/", "/users/", "/api/", "/docs", "/openapi.json", "/health", "/ping", "/robots.txt"]:
    JOBS.append(("usersapiv2.epik.com", p))
# registrar.epik.com: API-ish paths
for p in ["/api/", "/api/v1/", "/api/v2/", "/robots.txt", "/wp-login.php", "/wp-json/wp/v2/users",
          "/.env", "/admin/", "/api-docs"]:
    JOBS.append(("registrar.epik.com", p))
# my.epik.com: default nginx — probe real app + misconfig
for p in ["/", "/api/", "/api/v1/", "/admin/", "/login", "/auth/", "/.git/config", "/robots.txt",
          "/nginx_status", "/stub_status", "/server-status"]:
    JOBS.append(("my.epik.com", p))
# escrow / adm / con-troll / suspended
for p in ["/", "/api/", "/robots.txt", "/login", "/admin/", "/openapi.json"]:
    JOBS.append(("escrow.epik.com", p))
    JOBS.append(("adm.epik.com", p))
    JOBS.append(("con-troll.epik.com", p))
for p in ["/", "/api/", "/status", "/robots.txt"]:
    JOBS.append(("suspended.epik.com", p))
# rdap servers: RFC RDAP paths (public data)
for p in ["/domain/test.com", "/ip/8.8.8.8", "/help", "/.well-known/rdap-server"]:
    JOBS.append(("rdap.epik.com", p))
    JOBS.append(("rdapd.epik.com", p))
    JOBS.append(("rdap-whois.epik.com", p))
# onlineaccount.net infra
for h in ["sentry.onlineaccount.net", "us1.netdata.onlineaccount.net", "webclock.onlineaccount.net",
          "rp.onlineaccount.net", "rs.onlineaccount.net", "slog.onlineaccount.net",
          "status.onlineaccount.net", "oauth.at.two.onlineaccount.net", "www.ms1.onlineaccount.net",
          "chat.onlineaccount.net", "at.onlineaccount.net", "at.one.onlineaccount.net",
          "at.two.onlineaccount.net"]:
    for p in ["/", "/api/", "/health", "/healthz", "/robots.txt", "/openapi.json", "/api/v1/features",
              "/login", "/.well-known/openid-configuration"]:
        JOBS.append((h, p))
# sentry specifics
for p in ["/api/0/", "/api/0/organizations/", "/auth/login/", "/sentry/"]:
    JOBS.append(("sentry.onlineaccount.net", p))
# netdata specifics (often unauth dash)
for p in ["/api/v1/info", "/api/v1/charts", "/api/v1/allmetrics", "/dashboard.html", "/v0/"]:
    JOBS.append(("us1.netdata.onlineaccount.net", p))
# webclock
for p in ["/clock", "/api/clock", "/time", "/employees", "/punch"]:
    JOBS.append(("webclock.onlineaccount.net", p))
# id-1/id-2/id.epik.com extras
for h in ["id-1.epik.com", "id-2.epik.com", "id.epik.com"]:
    for p in ["/", "/auth/", "/auth/realms/epik.com/protocol/openid-connect/auth?client_id=web&redirect_uri=https://epik.com&response_type=code&scope=openid",
              "/auth/realms/epik/protocol/openid-connect/auth?client_id=web&redirect_uri=https://epik.com&response_type=code&scope=openid",
              "/robots.txt", "/health"]:
        JOBS.append((h, p))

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
            txt = resp.read(120000).decode("utf-8", "replace")
            rec["status"] = resp.status; rec["ms"] = int((time.time()-t0)*1000)
            rec["len"] = len(txt); rec["snippet"] = txt[:700].replace("\n", " ")
    except urllib.error.HTTPError as e:
        rec["status"] = e.code; rec["ms"] = int((time.time()-t0)*1000)
        try: rec["snippet"] = e.read(600).decode("utf-8", "replace").replace("\n", " ")
        except Exception: pass
    except Exception as e:
        rec["status"] = "ERR"; rec["err"] = type(e).__name__
    return rec

with open(OUT, "a", buffering=1) as out:
    with ThreadPoolExecutor(max_workers=32) as ex:
        futs = {ex.submit(fetch, h, p): (h, p) for h, p in jobs}
        for fut in as_completed(futs):
            h, p = futs[fut]
            try: rec = fut.result()
            except Exception as e:
                rec = {"host": h, "path": p, "status": "ERR", "err": type(e).__name__}
            out.write(json.dumps(rec) + "\n")
print("done", flush=True)
