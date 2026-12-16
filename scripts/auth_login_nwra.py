#!/usr/bin/env python3
"""SAQR authenticated-phase: Keycloak login attempt (auth-code + PKCE, S256).
Logs in like a researcher's browser would. NEVER logs or commits the password
or tokens. Tokens land in /home/z/my-project/secrets/tokens/ (chmod 600).
Evidence written to runs/corporatetools/auth-attempts.jsonl is sanitized
(verdict + status codes + timings only).

Usage: python3 auth_login_nwra.py <email> <password> <label>
"""
import base64, hashlib, json, re, secrets, sys, time
from pathlib import Path
from urllib.parse import urlencode, urlparse, parse_qs
import requests

HANDLE = "xxssrf"
KC_BASE = "https://id.northwestregisteredagent.com/auth"
REALM = "northwestregisteredagent.com"
CLIENT = "keycloak-welcomelogin"
REDIRECT_URI = "https://id.northwestregisteredagent.com/auth/"
SECRETS = Path("/home/z/my-project/secrets/tokens")
SECRETS.mkdir(parents=True, exist_ok=True)
EVID = Path("/home/z/my-project/saqr-ai/runs/corporatetools/auth-attempts.jsonl")

S = requests.Session()
S.trust_env = False
H = {"X-HackerOne-Handle": HANDLE,
     "User-Agent": f"SAQR-AI auth-test HackerOne-research (handle:{HANDLE})",
     "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
     "Accept-Language": "en-US,en;q=0.9"}


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def log_evidence(record):
    record = dict(record)
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    record.pop("password", None)
    record.pop("token_summary", None)
    with EVID.open("a") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def main():
    email, password, label = sys.argv[1], sys.argv[2], sys.argv[3]
    rec = {"target": "northwestregisteredagent.com", "realm": REALM,
           "email": email, "label": label, "method": "auth-code+PKCE S256"}

    verifier = b64url(secrets.token_bytes(64))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)

    auth_url = (f"{KC_BASE}/realms/{REALM}/protocol/openid-connect/auth?"
                + urlencode({"client_id": CLIENT, "redirect_uri": REDIRECT_URI,
                             "response_type": "code", "scope": "openid",
                             "state": state, "nonce": nonce,
                             "code_challenge": challenge,
                             "code_challenge_method": "S256"}))
    try:
        r1 = S.get(auth_url, headers=H, timeout=25, allow_redirects=True)
        rec["step1_status"] = r1.status_code
        rec["step1_url"] = r1.url[:160]
    except Exception as e:
        rec["verdict"] = "FLOW_ERROR"
        rec["error"] = f"{type(e).__name__}: {e}"
        log_evidence(rec)
        print(json.dumps(rec))
        return 1

    body = r1.text
    if "cf-challenge" in body.lower() or "just a moment" in body.lower():
        rec["verdict"] = "CF_CHALLENGED"
        log_evidence(rec); print(json.dumps(rec)); return 1

    # login action: custom Vue theme exposes data-url-login-action (no HTML form)
    m_action = re.search(r'data-url-login-action="([^"]+)"', body) \
        or re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', body) \
        or re.search(r'<form[^>]*action="([^"]*login-actions[^"]*)"', body)
    if not m_action:
        rec["verdict"] = "NO_LOGIN_FORM"
        rec["page_marker"] = ("register" if "register" in body.lower() else "?")
        rec["len"] = len(body)
        log_evidence(rec); print(json.dumps(rec)); return 1
    action = m_action.group(1).replace("&amp;", "&")
    if action.startswith("/"):
        action = f"{KC_BASE.split('/auth')[0]}{action}"

    hidden = dict(re.findall(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"', body))
    hidden2 = dict((n, v) for n, v in re.findall(r'<input[^>]*name="([^"]+)"[^>]*type="hidden"[^>]*value="([^"]*)"', body))
    hidden.update(hidden2)

    data = {"username": email, "password": password, "credentialId": ""}
    data.update({k: v for k, v in hidden.items() if k not in data})
    base_origin = KC_BASE.split("/auth")[0]
    r2 = S.post(action, headers={**H, "Content-Type": "application/x-www-form-urlencoded",
                                 "Origin": base_origin,
                                 "Referer": r1.url},
                data=data, timeout=25, allow_redirects=False)
    rec["step2_status"] = r2.status_code
    rec["step2_location"] = (r2.headers.get("location") or "")[:160]
    # fallback: Vue themes may post JSON to the same action
    if r2.status_code == 200 and "Invalid" not in r2.text and "error" not in r2.headers:
        r2j = S.post(action, headers={**H, "Content-Type": "application/json",
                                      "Origin": base_origin, "Referer": r1.url,
                                      "X-Requested-With": "XMLHttpRequest"},
                     json=data, timeout=25, allow_redirects=False)
        if r2j.status_code in (301, 302, 303) or r2j.status_code != 200:
            r2 = r2j
            rec["step2_mode"] = "json"
            rec["step2_status"] = r2j.status_code
            rec["step2_location"] = (r2j.headers.get("location") or "")[:160]

    verdict = None
    code = None
    if r2.status_code in (301, 302, 303):
        loc = r2.headers.get("location", "")
        if "error=" in loc:
            rec["verdict"] = "AUTH_ERROR"
            rec["oauth_error"] = parse_qs(urlparse(loc).query).get("error", [""])[0]
            verdict = rec["verdict"]
        elif "code=" in loc:
            code = parse_qs(urlparse(loc).query).get("code", [None])[0]
            rec["verdict"] = "AUTH_SUCCESS"
            verdict = "AUTH_SUCCESS"
        else:
            # Keycloak may chain redirects (required actions, cookie checks)
            nxt = loc
            for _ in range(5):
                rr = S.get(nxt if nxt.startswith("http") else f"{KC_BASE.split('/auth')[0]}{nxt}",
                           headers=H, timeout=25, allow_redirects=False)
                loc2 = rr.headers.get("location", "")
                if rr.status_code in (301, 302, 303) and "code=" in loc2:
                    code = parse_qs(urlparse(loc2).query).get("code", [None])[0]
                    verdict = "AUTH_SUCCESS"; break
                if rr.status_code in (301, 302, 303) and loc2:
                    nxt = loc2; continue
                if rr.status_code == 200 and ("kc-form-login" in rr.text or "login-actions" in rr.url):
                    verdict = "INVALID_CREDS"; break
                verdict = f"CHAIN_{rr.status_code}"; break
            if verdict is None:
                verdict = "CHAIN_END"
    elif r2.status_code == 200:
        if "Invalid username or password" in r2.text:
            verdict = "INVALID_CREDS"
        elif "Account is not fully set up" in r2.text:
            verdict = "ACCOUNT_NOT_SETUP"
        elif "otp" in r2.text.lower() or "one-time" in r2.text.lower():
            verdict = "OTP_REQUIRED"
        else:
            verdict = "FORM_200_UNKNOWN"
    else:
        verdict = f"HTTP_{r2.status_code}"
    rec["verdict"] = verdict

    tokens = None
    if code:
        tok_url = f"{KC_BASE}/realms/{REALM}/protocol/openid-connect/token"
        r3 = S.post(tok_url, headers={**H, "Content-Type": "application/x-www-form-urlencoded"},
                    data={"grant_type": "authorization_code", "code": code,
                          "client_id": CLIENT, "redirect_uri": REDIRECT_URI,
                          "code_verifier": verifier}, timeout=25)
        rec["token_status"] = r3.status_code
        if r3.status_code == 200:
            tokens = r3.json()
            rec["token_summary"] = {
                "has_access_token": bool(tokens.get("access_token")),
                "token_type": tokens.get("token_type"),
                "session_state": (tokens.get("session_state") or "")[:8],
                "scope": tokens.get("scope"),
            }
            # decode access token payload (no signature verification needed for own session)
            try:
                payload = tokens["access_token"].split(".")[1]
                payload += "=" * (-len(payload) % 4)
                claims = json.loads(base64.urlsafe_b64decode(payload))
                rec["claims_keys"] = sorted(claims.keys())
                rec["preferred_username"] = claims.get("preferred_username")
                rec["realm_roles"] = (claims.get("realm_access") or {}).get("roles", [])[:20]
            except Exception as e:
                rec["claims_error"] = str(e)
        else:
            rec["token_error"] = r3.text[:200]

    log_evidence(rec)
    if tokens:
        out = SECRETS / f"nwra-{label}.json"
        out.write_text(json.dumps(tokens, indent=2))
        out.chmod(0o600)
    print(json.dumps({k: v for k, v in rec.items() if k not in ("password", "token_summary")}, ensure_ascii=False))
    return 0 if verdict == "AUTH_SUCCESS" else 1


if __name__ == "__main__":
    sys.exit(main())
