#!/usr/bin/env python3
"""Mint fresh NWRA bearer tokens via auth-code exchange using saved a@ SSO cookies.
Usage: nwra_mint.py            -> writes /tmp/a-nw-tok.txt (and /tmp/kc-tokens-a.json)
Requires: secrets/nwra-a-cookies.json (live SSO session cookies).
"""
import requests, json, secrets, hashlib, base64, time, os, sys

AUTH = "https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent.com/protocol/openid-connect/auth"
TK = "https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent.com/protocol/openid-connect/token"

def mint(label="a", cookie_file="secrets/nwra-a-cookies.json"):
    ck = json.load(open(cookie_file))
    s = requests.Session(); s.trust_env = True
    s.headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/158.0.0.0"
    for c in ck:
        if 'northwestregisteredagent' in (c.get('domain') or ''):
            s.cookies.set(c['name'], c['value'], domain=c.get('domain'), path=c.get('path','/'))
    ver = secrets.token_urlsafe(64)
    chal = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b'=').decode()
    st = f"saqr{int(time.time())}"
    auth = (f"{AUTH}?client_id=ctfrontend&redirect_uri=https%3A%2F%2Faccounts.northwestregisteredagent.com%2F"
            f"&state={st}&response_mode=fragment&response_type=code&scope=openid&nonce=n{int(time.time())}"
            f"&code_challenge={chal}&code_challenge_method=S256")
    r = s.get(auth, allow_redirects=False, timeout=20)
    if r.status_code not in (302, 303):
        return {"error": f"no redirect: {r.status_code}", "hint": "SSO session dead - browser re-login needed"}
    loc = r.headers.get('Location', '')
    import urllib.parse as up
    frag = up.parse_qs(up.urlparse(loc).fragment)
    code = (frag.get('code') or [None])[0]
    if not code:
        return {"error": "no code in fragment", "loc_head": loc[:100]}
    r2 = s.post(TK, data={"grant_type": "authorization_code", "code": code, "client_id": "ctfrontend",
                          "redirect_uri": "https://accounts.northwestregisteredagent.com/",
                          "code_verifier": ver}, timeout=20)
    if r2.status_code != 200:
        return {"error": f"exchange failed {r2.status_code}", "body": r2.text[:200]}
    j = r2.json()
    path = f"/tmp/{label}-nw-tok.txt"
    open(path, 'w').write(j["access_token"]); os.chmod(path, 0o600)
    json.dump(j, open(f"/tmp/kc-tokens-{label}.json", 'w')); os.chmod(f"/tmp/kc-tokens-{label}.json", 0o600)
    return {"ok": True, "expires_in": j.get("expires_in"), "refresh_expires_in": j.get("refresh_expires_in")}

if __name__ == "__main__":
    print(json.dumps(mint(sys.argv[1] if len(sys.argv) > 1 else "a")))
