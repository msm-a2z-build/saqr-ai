#!/usr/bin/env python3
"""SAQR CT portal authenticated session manager.
Logs in via the WP ajax flow, consumes the one-time login_url, stores the
cookie jar locally (chmod 600, never committed), verifies /api/v1/session.
Every HTTP request carries the HackerOne handle header.

Usage:
  python3 auth_session_ct.py login <a|b>     # fresh login, save jar
  python3 auth_session_ct.py whoami <a|b>    # verify saved session
"""
import json, sys, time
from pathlib import Path
import requests

HANDLE = "xxssrf"
SECRETS = Path("/home/z/my-project/secrets")
SECRETS.mkdir(parents=True, exist_ok=True)
EVID = Path("/home/z/my-project/saqr-ai/runs/corporatetools/auth-attempts.jsonl")

S = requests.Session()
S.trust_env = False
UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
      "Chrome/158.0.0.0 Safari/537.36 SAQR-H1(handle:xxssrf)")


def handle_headers(extra=None):
    h = {"X-HackerOne-Handle": HANDLE, "User-Agent": UA}
    if extra:
        h.update(extra)
    return h


def log_evidence(rec):
    rec = dict(rec)
    rec["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with EVID.open("a") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


def load_creds():
    import re
    text = (SECRETS / "corporatetools-accounts.yaml").read_text()
    email = {"a": "a@tolvix.xyz", "b": "b@tolvix.xyz"}[sys.argv[2]]
    m = re.search(r"password: \"([^\"]+)\"", text)
    return email, m.group(1)


def login(label):
    email, password = load_creds()
    rec = {"target": "corporatetools.com", "action": "login", "label": label, "email": email}
    r = S.post("https://www.corporatetools.com/wp-admin/admin-ajax.php",
               headers=handle_headers({"X-Requested-With": "XMLHttpRequest",
                                       "Origin": "https://www.corporatetools.com",
                                       "Referer": "https://www.corporatetools.com/login/",
                                       "Accept": "application/json"}),
               files={"action": (None, "process_login"), "formType": (None, "LoginForm"),
                      "pageID": (None, "230"),
                      "loginData": (None, json.dumps({"url": "www.corporatetools.com",
                                                      "username": email, "password": password}))},
               timeout=30, allow_redirects=False)
    j = r.json()
    res = j.get("result", {})
    rec.update({"status": r.status_code, "success": res.get("success"),
                "account_id": res.get("account_id")})
    if not res.get("success"):
        log_evidence(rec)
        print(json.dumps(rec))
        return 1
    r1 = S.get(res["login_url"], headers=handle_headers(), timeout=30, allow_redirects=True)
    rec["token_hop"] = r1.status_code
    jar = SECRETS / f"ct-session-{label}.json"
    jar.write_text(json.dumps({"cookies": requests.utils.dict_from_cookiejar(S.cookies),
                               "account_id": res.get("account_id"), "email": email}, indent=2))
    jar.chmod(0o600)
    log_evidence(rec)
    print(json.dumps(rec))
    return 0


def whoami(label):
    jar_path = SECRETS / f"ct-session-{label}.json"
    if not jar_path.exists():
        print(json.dumps({"error": "no session", "label": label}))
        return 1
    cookies = json.loads(jar_path.read_text())["cookies"]
    S.cookies.update(cookies)
    r = S.get("https://corporatetools.onlineaccount.net/api/v1/session",
              headers=handle_headers({"Accept": "application/json"}), timeout=30)
    out = {"label": label, "status": r.status_code, "len": len(r.text)}
    try:
        j = r.json()
        # my own session data - fine to print structure and my own fields
        out["keys"] = sorted(j.keys()) if isinstance(j, dict) else f"list[{len(j)}]"
        out["body_head"] = json.dumps(j, ensure_ascii=False)[:800]
    except Exception:
        out["body_head"] = r.text[:200]
    print(json.dumps(out, ensure_ascii=False))
    return 0 if r.status_code == 200 else 1


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    label = sys.argv[2] if len(sys.argv) > 2 else "a"
    if cmd == "login":
        sys.exit(login(label))
    elif cmd == "whoami":
        sys.exit(whoami(label))
    else:
        print("usage: auth_session_ct.py login|whoami <a|b>")
        sys.exit(2)
