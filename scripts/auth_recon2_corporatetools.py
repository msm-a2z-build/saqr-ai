#!/usr/bin/env python3
"""SAQR auth phase 2: registration API extraction + Keycloak realm discovery.
GET-only, handle header on every request. No credential submission here.
"""
import json, re, sys, time
from pathlib import Path
import requests

HANDLE = "xxssrf"
RUN = Path("/home/z/my-project/saqr-ai/runs/corporatetools")
SNAP = RUN / "auth-snapshots"
S = requests.Session()
S.trust_env = False
H = {"X-HackerOne-Handle": HANDLE,
     "User-Agent": f"SAQR-AI auth-recon HackerOne-research (handle:{HANDLE})",
     "Accept": "*/*"}


def get(url, note=""):
    out = {"url": url, "note": note}
    try:
        t0 = time.time()
        r = S.get(url, headers=H, timeout=20, allow_redirects=True)
        out.update(status=r.status_code, ms=int((time.time()-t0)*1000),
                   len=len(r.text), ctype=r.headers.get("content-type", ""),
                   final=r.url)
        return out, r
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out, None


def main():
    report = {"handle": HANDLE, "method": "GET-only"}

    # 1. FreeAccountApp.js — registration driver used by BOTH brands
    body = None
    for brand, url in [("ct", "https://www.corporatetools.com/wp-content/plugins/frontend-wp-corptools-plugin/dist/FreeAccountApp.js"),
                       ("nw", "https://www.northwestregisteredagent.com/wp-content/plugins/frontend-wp-corptools-plugin/dist/FreeAccountApp.js")]:
        meta, r = get(url, "registration SPA bundle")
        if r is not None and r.status_code == 200:
            body = r.text
            (SNAP / f"FreeAccountApp-{brand}.js").write_text(body[:600000])
            meta["sha_len"] = len(body)
        report[f"freeaccount_{brand}"] = meta
        time.sleep(1)

    if body:
        urls = sorted({u for u in re.findall(r'https?://[A-Za-z0-9.\-_/{}$]+', body)})[:40]
        apis = sorted({a for a in re.findall(r'["\'](/api/[A-Za-z0-9.\-_/${}]+)', body)})[:40]
        kws = sorted({k for k in re.findall(r'["\']([A-Za-z0-9_/\-]*(?:account|register|create|signup|user|sso|login|token)[A-Za-z0-9_/\-]*)["\']', body, re.I)})[:40]
        report["freeaccount_urls"] = urls
        report["freeaccount_api_paths"] = apis
        report["freeaccount_kw_strings"] = kws

    # 2. Keycloak well-known discovery (GET only)
    wk = [
        ("nw_id_realm_brand", "https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent/.well-known/openid-configuration"),
        ("nw_id_root", "https://id.northwestregisteredagent.com/auth/"),
        ("oa_realm_corporatetools", "https://www.onlineaccount.net/realms/corporatetools/.well-known/openid-configuration"),
        ("oa_realm_onlineaccount", "https://www.onlineaccount.net/realms/onlineaccount/.well-known/openid-configuration"),
        ("oa_realm_ct", "https://www.onlineaccount.net/realms/ct/.well-known/openid-configuration"),
    ]
    report["wellknown"] = {}
    for key, url in wk:
        meta, r = get(url, "oidc discovery")
        if r is not None and r.status_code == 200 and "json" in meta.get("ctype", ""):
            try:
                j = r.json()
                meta["issuer"] = j.get("issuer")
                meta["grant_types"] = j.get("grant_types_supported")
                meta["code_challenge_methods"] = j.get("code_challenge_methods_supported")
                meta["registration_endpoint_present"] = bool(j.get("registration_endpoint"))
                meta["token_endpoint"] = j.get("token_endpoint")
                meta["authorization_endpoint"] = j.get("authorization_endpoint")
            except Exception as e:
                meta["parse_error"] = str(e)
        report["wellknown"][key] = meta
        time.sleep(1)

    (RUN / "auth-recon2.json").write_text(json.dumps(report, indent=2, ensure_ascii=False))
    print(json.dumps(report, indent=2, ensure_ascii=False)[:6000])
    return 0


if __name__ == "__main__":
    sys.exit(main())
