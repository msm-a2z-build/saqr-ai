#!/usr/bin/env python3
"""Full-body pulls for high-value pages (saved to runs/corporatetools/pull-full/)."""
import json, ssl, os, re
import urllib.request, urllib.error

OUTDIR = "runs/corporatetools/pull-full"
os.makedirs(OUTDIR, exist_ok=True)
TMO = 20.0
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
UA = {"User-Agent": "Mozilla/5.0 SAQR-security-audit/1.0", "X-HackerOne-Handle": "xxssrf", "Accept": "*/*"}

TARGETS = {
    "quickpay-nwra-index.html": ("quickpay.northwestregisteredagent.com", "/"),
    "quickpay-ct-index.html": ("quickpay.corporatetools.com", "/"),
    "quickpay-rai-index.html": ("quickpay.registeredagentsinc.com", "/"),
    "meet2-config.js": ("meet2.corporatetools.com", "/config.js"),
    "meet2-interface_config.js": ("meet2.corporatetools.com", "/interface_config.js"),
    "esign-health.json": ("esign.corporatetools.com", "/api/health"),
    "cartographer-index.html": ("cartographer.corporatetools.com", "/"),
    "docs-userapi-epik-index.html": ("docs-userapi.epik.com", "/"),
    "qr-ct-index.html": ("qr.corporatetools.com", "/"),
    "v2-legal-index.html": ("v2-legal.corporatetools.com", "/"),
    "nameliquidate-index.html": ("nameliquidate.com", "/"),
    "digitalwallets-wallets.json": ("digitalwallets.corporatetools.com", "/api/v1/wallets"),
    "industry-insights-insights.txt": ("industry-insights-api.corporatetools.com", "/api/v1/insights"),
}

for name, (host, path) in TARGETS.items():
    try:
        req = urllib.request.Request(f"https://{host}{path}", headers=UA, method="GET")
        with urllib.request.urlopen(req, timeout=TMO, context=ctx) as resp:
            body = resp.read(2000000)
            open(os.path.join(OUTDIR, name), "wb").write(body)
            print(f"{name}: {len(body)} bytes ({resp.status})")
    except urllib.error.HTTPError as e:
        body = e.read(500000)
        open(os.path.join(OUTDIR, name), "wb").write(body)
        print(f"{name}: HTTP {e.code}, {len(body)} bytes")
    except Exception as ex:
        print(f"{name}: ERR {type(ex).__name__}")
