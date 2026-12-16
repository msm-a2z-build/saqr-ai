#!/usr/bin/env python3
"""SAQR authenticated-phase: ctapi3 GET-only endpoint probe.

Uses the RESEARCHER'S OWN b@ session token (from browser cookies dump) to
enumerate which documented API surface is reachable for a normal 'user' role.
GET-only: no state mutation, no brute force, single request per endpoint.
Results sanitized (emails/tokens masked) before printing.
"""
import base64, json, subprocess, sys, time
from pathlib import Path
import requests

HANDLE = "xxssrf"
BASE = "https://accounts.northwestregisteredagent.com"
OUT = Path("/home/z/my-project/saqr-ai/runs/corporatetools/api-probe-b.json")
EVID = Path("/home/z/my-project/saqr-ai/runs/corporatetools/auth-attempts.jsonl")

PATHS = [
    "/api/v3/client/account/summary",
    "/api/v3/client/account_access_keys",
    "/api/v3/client/account_whitelisted_ips",
    "/api/v3/client/account/account_notification_preferences",
    "/api/v3/client/person",
    "/api/v3/client/person_emails",
    "/api/v3/client/person_phones",
    "/api/v3/client/person_addresses",
    "/api/v3/client/companies.jsonapi?filter[accessible_eq]=true&page[size]=10",
    "/api/v3/client/orders",
    "/api/v3/client/invoices",
    "/api/v3/client/payment_methods",
    "/api/v3/client/client_documents",
    "/api/v3/client/drafts",
    "/api/v3/client/compliance_events",
    "/api/v3/client/registrations",
    "/api/v3/client/websites",
    "/api/v3/client/shopping_baskets",
    "/api/v3/client/agent_chat",
    "/api/v3/client/public_api_docs",
    "/api/v3/jurisdictions",
]


def browser_cookies():
    txt = subprocess.run(["agent-browser", "cookies"], capture_output=True,
                         text=True).stdout
    jar = {}
    for line in txt.strip().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            jar[k.strip()] = v.strip().strip('"')
    return jar


def mask(s: str) -> str:
    import re
    s = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+", "***@***", s)
    s = re.sub(r"eyJ[A-Za-z0-9_-]{20,}", "JWT_REDACTED", s)
    return s


def main():
    jar = browser_cookies()
    token = jar.get("token", "")
    if not token:
        print(json.dumps({"error": "NO_TOKEN_COOKIE"}))
        return 1
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))
    ua = subprocess.run(["agent-browser", "eval", "navigator.userAgent"],
                        capture_output=True, text=True).stdout.strip().strip('"')
    H = {
        "X-HackerOne-Handle": HANDLE,
        "User-Agent": ua or "SAQR-AI HackerOne-research (handle:xxssrf)",
        "Accept": "application/json",
        "Referer": f"{BASE}/",
        "Origin": BASE,
    }
    cookie_hdr = "; ".join(f"{k}={v}" for k, v in jar.items() if k != "token")
    S = requests.Session()
    S.trust_env = False
    results = []
    for p in PATHS:
        row = {"path": p}
        try:
            r = S.get(BASE + p, headers={**H, "Authorization": f"Bearer {token}",
                                         "Cookie": cookie_hdr},
                      timeout=20, allow_redirects=False)
            body = r.text or ""
            row.update({
                "status": r.status_code,
                "ctype": r.headers.get("content-type", "")[:60],
                "len": len(body),
                "snippet": mask(body[:280]),
            })
        except Exception as e:
            row.update({"status": 0, "error": f"{type(e).__name__}: {e}"})
        results.append(row)
        print(f"{row.get('status')} {p[:70]} len={row.get('len')}")
        time.sleep(0.4)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({
        "captured": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "account_id": claims.get("account_id"),
        "azp": claims.get("azp"),
        "results": results}, indent=2))
    OUT.chmod(0o600)
    with EVID.open("a") as fh:
        fh.write(json.dumps({
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "target": "accounts.northwestregisteredagent.com/api/v3",
            "action": "GET-ONLY_PROBE", "account": "b (researcher account)",
            "endpoints": len(PATHS),
            "statuses": {str(r.get("status")): 1 for r in results}}) + "\n")
    print(json.dumps({"saved": str(OUT)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
