#!/usr/bin/env python3
"""Battery C: CT service fleet sweep — esign, digitalwallets, notifications x4,
workflows x4, v2 hosts, ats-api, icarus x2, m1, ct-reports, data-map-client-docs,
industry-insights-api, mobile-messaging-api, legal-portal, comms x2, profiler,
scout, dipswitch, cartographer, contacts, accounting, qr, meet2, 2fa-enroll,
tokenizertest, tokenizertest, quickpay x3, agentprocessing, nameliquidate, corp-appointment.
GET-only, checkpointed."""
import json, ssl, time
import urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

OUT = "runs/corporatetools/ct-services-sweep.jsonl"
TMO = 12.0
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
UA = {"User-Agent": "Mozilla/5.0 SAQR-security-audit/1.0", "X-HackerOne-Handle": "xxssrf", "Accept": "*/*"}

SERVICES = {
    "esign.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/api/v1/features", "/login", "/robots.txt", "/docs"],
    "digitalwallets.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/api/v1/features", "/login", "/robots.txt"],
    "notifications.corporatetools.com": ["/", "/api/", "/health", "/healthz", "/openapi.json", "/api/v1/", "/api/v1/notifications", "/docs", "/actuator/health", "/metrics"],
    "notifications-coverage.corporatetools.com": ["/", "/api/", "/health", "/healthz", "/openapi.json", "/docs", "/api/v1/"],
    "notifications-docs.corporatetools.com": ["/", "/openapi.json", "/docs", "/swagger.json", "/api/v1/"],
    "notifications-gem.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/docs"],
    "workflows.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/api/v1/", "/docs", "/login"],
    "workflows-frontend-livechat.corporatetools.com": ["/", "/api/", "/health", "/openapi.json"],
    "workflows-livechat.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/docs"],
    "workflows-qa.corporatetools.com": ["/", "/api/", "/health", "/openapi.json"],
    "v2-workflows-public.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/docs"],
    "v2-api-docs.corporatetools.com": ["/", "/openapi.json", "/docs", "/swagger.json", "/api/"],
    "v2-api.corporatetools.com": ["/", "/api/", "/api/v2/", "/api/v1/", "/openapi.json", "/docs", "/api/v1/features", "/health", "/login", "/robots.txt"],
    "v2-beta.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/login"],
    "v2-chat.corporatetools.com": ["/", "/api/", "/health", "/openapi.json"],
    "v2.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/login"],
    "v2-legal.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/api/v1/", "/login", "/robots.txt"],
    "ats-api.corporatetools.com": ["/", "/api/", "/api/v1/", "/openapi.json", "/docs", "/health", "/healthz", "/jobs", "/api/jobs"],
    "icarus-callbacks.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/callback", "/webhook", "/docs"],
    "icarus-public.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/docs", "/api/v1/"],
    "m1.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/docs", "/robots.txt"],
    "ct-reports.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/docs", "/login"],
    "data-map-client-docs.corporatetools.com": ["/", "/openapi.json", "/docs", "/swagger.json", "/robots.txt"],
    "industry-insights-api.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/docs", "/insights", "/api/v1/insights"],
    "mobile-messaging-api.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/docs", "/send", "/status"],
    "legal-portal.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/login", "/robots.txt"],
    "comms-email-webhooks.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/webhook", "/callback", "/docs"],
    "comms-livechat.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/ws", "/socket.io/", "/docs"],
    "profiler.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/login", "/robots.txt"],
    "scout.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/login", "/robots.txt"],
    "dipswitch.corporatetools.com": ["/", "/api/", "/health", "/openapi.json", "/api/v1/features", "/flags", "/admin"],
    "cartographer.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/docs", "/maps", "/api/v1/maps"],
    "contacts.corporatetools.com": ["/", "/api/", "/api/v1/", "/healthz", "/openapi.json", "/docs"],
    "accounting.corporatetools.com": ["/", "/api/", "/api/v1/", "/healthz", "/openapi.json", "/docs", "/invoices"],
    "qr.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/links", "/api/links", "/dashboard", "/login", "/robots.txt", "/.well-known/security.txt"],
    "meet2.corporatetools.com": ["/", "/api/", "/config.js", "/interface_config.js", "/external_api.js", "/robots.txt", "/_api/", "/colibri/"],
    "2fa-enroll.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/login", "/enroll", "/robots.txt"],
    "tokenizertest.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/mint", "/tokenize", "/robots.txt"],
    "quickpay.corporatetools.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/login", "/pay", "/robots.txt", "/.env"],
    "www.agentprocessing.com": ["/", "/api/", "/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt", "/.env", "/admin/"],
    "api.agentprocessing.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/docs", "/robots.txt"],
    "nameliquidate.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/login", "/robots.txt", "/search", "/.env"],
    "corp-appointment-scheduling.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/login", "/robots.txt", "/slots"],
    "quickpay.registeredagentsinc.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/login", "/robots.txt"],
    "quickpay.northwestregisteredagent.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/login", "/robots.txt"],
    "securepay.onlineaccount-payments.com": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/docs", "/robots.txt", "/api/v1/features"],
    "tokenizer.onlineaccount.net": ["/", "/api/", "/api/v1/", "/health", "/openapi.json", "/docs", "/tokenizer.js", "/sdk.js", "/robots.txt", "/.well-known/openid-configuration"],
    "embed.securepay.onlineaccount-payments.com": ["/", "/api/", "/health", "/payform", "/cvv", "/sdk.js", "/openapi.json"],
    "static.onlineaccount.net": ["/", "/robots.txt", "/.env", "/index.html"],
    "static.corporatetools.com": ["/", "/robots.txt", "/.env", "/index.html", "/config.js"],
    "www.northwestregisteredagent.com": ["/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt", "/xmlrpc.php", "/.env", "/wp-json/"],
    "www.registeredagentsinc.com": ["/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt", "/xmlrpc.php", "/.env", "/wp-json/"],
    "www.epik.com": ["/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt", "/xmlrpc.php", "/.env", "/api/"],
    "epik.com": ["/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt", "/.env", "/api/"],
    "northwestregisteredagent.com": ["/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt", "/.env"],
    "registeredagentsinc.com": ["/wp-login.php", "/wp-json/wp/v2/users", "/robots.txt", "/.env"],
    "get-a-free-account.northwestregisteredagent.com": ["/", "/robots.txt"],
    "sso.corporatetools.com": ["/", "/env-config.js", "/.well-known/openid-configuration", "/robots.txt"],
}

JOBS = [(h, p) for h, paths in SERVICES.items() for p in paths]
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
            rec["ctype"] = resp.headers.get("Content-Type", "")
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
