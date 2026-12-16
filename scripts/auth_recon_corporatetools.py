#!/usr/bin/env python3
"""SAQR auth-surface recon for the account phase (GET-only).
Fetches the two registration pages + login candidates, extracts forms and
auth flow hints. Every request carries the HackerOne handle header.
Output: runs/corporatetools/auth-recon.json + saved HTML snapshots.
"""
import json, re, sys, time
from pathlib import Path
import requests

HANDLE = "xxssrf"
RUN = Path("/home/z/my-project/saqr-ai/runs/corporatetools")
SNAP = RUN / "auth-snapshots"
SNAP.mkdir(exist_ok=True)

HEADERS = {
    "X-HackerOne-Handle": HANDLE,
    "User-Agent": f"SAQR-AI auth-recon HackerOne-research (handle:{HANDLE})",
    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}

PAGES = [
    ("ct_create_account", "https://www.corporatetools.com/create-account/"),
    ("nw_get_free_account", "https://www.northwestregisteredagent.com/get-a-free-account"),
    ("ct_login", "https://www.corporatetools.com/login/"),
    ("nw_login", "https://www.northwestregisteredagent.com/login"),
    ("oa_root", "https://www.onlineaccount.net/"),
    ("oa_login", "https://www.onlineaccount.net/login"),
    ("nw_accounts_root", "https://accounts.northwestregisteredagent.com/"),
]

SESSION = requests.Session()
SESSION.trust_env = False  # EgressGuard posture: no ambient proxy env

FORM_RE = re.compile(r"<form[^>]*>", re.I)
INPUT_RE = re.compile(r"<input[^>]*>", re.I)
ACTION_RE = re.compile(r'action=["\']([^"\']+)', re.I)
NAME_RE = re.compile(r'name=["\']([^"\']+)', re.I)
TYPE_RE = re.compile(r'type=["\']([^"\']+)', re.I)
JS_RE = re.compile(r'src=["\']([^"\']+\.js[^"\']*)', re.I)
KC_RE = re.compile(r"keycloak|openid|oauth|realm|client_id|redirect_uri", re.I)


def probe(key, url):
    out = {"url": url, "key": key}
    try:
        t0 = time.time()
        r = SESSION.get(url, headers=HEADERS, timeout=20, allow_redirects=True)
        out["status"] = r.status_code
        out["ms"] = int((time.time() - t0) * 1000)
        out["final_url"] = r.url
        out["len"] = len(r.text)
        out["server"] = r.headers.get("server", "")
        body = r.text
        snap = SNAP / f"{key}.html"
        snap.write_text(body[:400000], encoding="utf-8")
        # forms
        forms = []
        for ftag in FORM_RE.findall(body):
            forms.append({
                "tag": ftag[:200],
                "action": (ACTION_RE.search(ftag) or [None, ""])[1] if ACTION_RE.search(ftag) else "",
            })
        inputs = []
        for itag in INPUT_RE.findall(body):
            nm = NAME_RE.search(itag)
            tp = TYPE_RE.search(itag)
            inputs.append({"name": nm.group(1) if nm else "", "type": tp.group(1) if tp else ""})
        out["forms"] = forms[:10]
        out["inputs"] = inputs[:40]
        out["js"] = list({m for m in JS_RE.findall(body)})[:20]
        out["auth_markers"] = sorted({w for w in ("keycloak", "openid", "oauth", "realm", "client_id", "redirect_uri") if w in body.lower()})
        out["kc_json"] = bool(re.search(r"keycloak", body, re.I)) and ("auth" in body.lower())
        # visible text hints around login/register
        out["title"] = (re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S) or [None, ""])[1].strip()[:120] if re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S) else ""
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
    return out


def main():
    results = {}
    for key, url in PAGES:
        results[key] = probe(key, url)
        print(json.dumps({k: results[key].get(k) for k in ("key", "status", "ms", "final_url", "len", "title", "auth_markers", "error")}, ensure_ascii=False))
        time.sleep(1.0)
    out = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "handle": HANDLE, "method": "GET-only recon", "results": results}
    (RUN / "auth-recon.json").write_text(json.dumps(out, indent=2, ensure_ascii=False))
    print("SAVED runs/corporatetools/auth-recon.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
