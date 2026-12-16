#!/usr/bin/env python3
"""SAQR authenticated-phase: NWRA Keycloak login with email-OTP, two phases.

phase1: auth-code+PKCE S256 -> POST credentials -> OTP page -> SAVE session
        cookies + OTP form action/fields + PKCE verifier to a state file
        (chmod 600, under secrets/, gitignored). This triggers the OTP email.
phase2: restore session, POST the OTP code, follow redirect chain, exchange
        authorization code for tokens. Tokens -> secrets/tokens/ (chmod 600).

No password/token ever printed or committed. Evidence JSONL is sanitized.

Usage:
  python3 auth_otp_nwra.py phase1 <email> <password> <label>
  python3 auth_otp_nwra.py phase2 <label> <code>
"""
import base64, hashlib, json, re, secrets, sys, time
from pathlib import Path
from urllib.parse import urlencode, urlparse, parse_qs
import requests

HANDLE = "xxssrf"
KC_BASE = "https://id.northwestregisteredagent.com/auth"
ORIGIN = "https://id.northwestregisteredagent.com"
REALM = "northwestregisteredagent.com"
CLIENT = "keycloak-welcomelogin"
REDIRECT_URI = "https://id.northwestregisteredagent.com/auth/"
TOKDIR = Path("/home/z/my-project/secrets/tokens")
TOKDIR.mkdir(parents=True, exist_ok=True)
EVID = Path("/home/z/my-project/saqr-ai/runs/corporatetools/auth-attempts.jsonl")

H = {"X-HackerOne-Handle": HANDLE,
     "User-Agent": f"SAQR-AI auth-test HackerOne-research (handle:{HANDLE})",
     "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
     "Accept-Language": "en-US,en;q=0.9"}


def new_session():
    s = requests.Session()
    s.trust_env = False
    return s


def log_evidence(record):
    record = dict(record)
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for k in ("password", "token_summary", "otp_code"):
        record.pop(k, None)
    with EVID.open("a") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def dump(obj, path: Path):
    path.write_text(json.dumps(obj, indent=2))
    path.chmod(0o600)


def extract_hidden(body):
    hidden = dict(re.findall(
        r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"', body))
    hidden.update(dict(re.findall(
        r'<input[^>]*name="([^"]+)"[^>]*type="hidden"[^>]*value="([^"]*)"', body)))
    return hidden


def find_otp_form(body):
    """Return (action_url_or_None, visible_input_name_or_None)."""
    # form blocks
    for m in re.finditer(r'<form\b[^>]*>(.*?)</form>', body, re.S | re.I):
        block = m.group(0)
        if re.search(r'name="(otp|code)"', block, re.I) or \
           re.search(r'enter.{0,40}code', block, re.I | re.S):
            a = re.search(r'<form\b[^>]*action="([^"]+)"', block, re.I)
            act = a.group(1).replace("&amp;", "&") if a else None
            # visible named input (not hidden)
            vis = None
            for im in re.finditer(r'<input\b[^>]*>', block, re.I):
                tag = im.group(0)
                nm = re.search(r'name="([^"]+)"', tag)
                if nm and 'type="hidden"' not in tag:
                    vis = nm.group(1)
            if vis is None:
                vm = re.search(r'name="(otp|code|oneTimeCode)"', block, re.I)
                vis = vm.group(1) if vm else "otp"
            return act, vis
    # fallback: page-level
    vm = re.search(r'<input[^>]*name="(otp|code|oneTimeCode)"[^>]*>', body, re.I)
    a = re.search(r'<form\b[^>]*action="([^"]+)"', body, re.I)
    return (a.group(1).replace("&amp;", "&") if a else None), \
           (vm.group(1) if vm else "otp")


def save_cookies(s, state):
    cookies = [
        {"name": c.name, "value": c.value, "domain": c.domain,
         "path": c.path, "secure": c.secure} for c in s.cookies]
    state["cookies"] = cookies
    state["cookie_header"] = "; ".join(
        f"{c['name']}={c['value']}" for c in cookies)


def restore_cookies(s, cookies):
    from requests.cookies import create_cookie
    for c in cookies:
        ck = create_cookie(c["name"], c["value"], domain=c["domain"],
                           path=c.get("path") or "/")
        if c.get("secure"):
            ck.secure = True
        s.cookies.set_cookie(ck)


def exchange_token(s, code, verifier, rec):
    tok_url = f"{KC_BASE}/realms/{REALM}/protocol/openid-connect/token"
    r = s.post(tok_url, headers={**H, "Content-Type": "application/x-www-form-urlencoded"},
               data={"grant_type": "authorization_code", "code": code,
                     "client_id": CLIENT, "redirect_uri": REDIRECT_URI,
                     "code_verifier": verifier}, timeout=25)
    rec["token_status"] = r.status_code
    if r.status_code != 200:
        rec["token_error"] = r.text[:200]
        return None
    tokens = r.json()
    rec["token_summary"] = {
        "has_access_token": bool(tokens.get("access_token")),
        "token_type": tokens.get("token_type"),
        "session_state": (tokens.get("session_state") or "")[:8],
        "scope": tokens.get("scope")}
    try:
        payload = tokens["access_token"].split(".")[1]
        payload += "=" * (-len(payload) % 4)
        claims = json.loads(base64.urlsafe_b64decode(payload))
        rec["claims_keys"] = sorted(claims.keys())
        rec["preferred_username"] = claims.get("preferred_username")
        rec["realm_roles"] = (claims.get("realm_access") or {}).get("roles", [])[:20]
    except Exception as e:
        rec["claims_error"] = str(e)
    return tokens


def follow_chain(s, loc, rec):
    """Follow redirect chain from a Location header; return auth code or None."""
    nxt = loc
    for _ in range(6):
        url = nxt if nxt.startswith("http") else f"{ORIGIN}{nxt}"
        rr = s.get(url, headers=H, timeout=25, allow_redirects=False)
        loc2 = rr.headers.get("location", "")
        rec[f"chain_{rr.status_code}"] = url[:120]
        if rr.status_code in (301, 302, 303) and "code=" in loc2:
            return parse_qs(urlparse(loc2).query).get("code", [None])[0]
        if rr.status_code in (301, 302, 303) and loc2:
            nxt = loc2
            continue
        if rr.status_code == 200 and ("incorrect" in rr.text.lower()):
            rec["otp_verdict_page"] = "INCORRECT_CODE_PAGE"
            return None
        return None
    return None


def phase1(email, password, label):
    rec = {"target": "northwestregisteredagent.com", "realm": REALM,
           "email": email, "label": label, "method": "auth-code+PKCE S256+email-OTP",
           "phase": 1}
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
    s = new_session()
    r1 = s.get(auth_url, headers=H, timeout=25, allow_redirects=True)
    rec["step1_status"] = r1.status_code
    body = r1.text
    m_action = re.search(r'data-url-login-action="([^"]+)"', body) \
        or re.search(r'<form[^>]*action="([^"]*login-actions[^"]*)"', body)
    if not m_action:
        rec["verdict"] = "NO_LOGIN_FORM"
        log_evidence(rec); print(json.dumps(rec, ensure_ascii=False)); return 1
    action = m_action.group(1).replace("&amp;", "&")
    if action.startswith("/"):
        action = f"{ORIGIN}{action}"
    hidden = extract_hidden(body)
    data = {"username": email, "password": password, "credentialId": ""}
    data.update({k: v for k, v in hidden.items() if k not in data})
    r2 = s.post(action, headers={**H, "Content-Type": "application/x-www-form-urlencoded",
                                 "Origin": ORIGIN, "Referer": r1.url},
                data=data, timeout=25, allow_redirects=False)
    rec["step2_status"] = r2.status_code
    rec["step2_location"] = (r2.headers.get("location") or "")[:140]

    # Case A: direct success (no OTP required)
    if r2.status_code in (301, 302, 303):
        loc = r2.headers.get("location", "")
        if "code=" in loc:
            code = parse_qs(urlparse(loc).query).get("code", [None])[0]
            tokens = exchange_token(s, code, verifier, rec)
            rec["verdict"] = "AUTH_SUCCESS_NO_OTP"
            rec["phase"] = "done"
            log_evidence(rec)
            if tokens:
                out = TOKDIR / f"nwra-{label}.json"
                dump(tokens, out)
            print(json.dumps({k: v for k, v in rec.items()
                              if k not in ("password", "token_summary")},
                             ensure_ascii=False))
            return 0
        code = follow_chain(s, loc, rec)
        if code:
            tokens = exchange_token(s, code, verifier, rec)
            rec["verdict"] = "AUTH_SUCCESS_NO_OTP_CHAIN"
            rec["phase"] = "done"
            log_evidence(rec)
            if tokens:
                dump(tokens, TOKDIR / f"nwra-{label}.json")
            print(json.dumps({k: v for k, v in rec.items()
                              if k not in ("password", "token_summary")},
                             ensure_ascii=False))
            return 0
        rec["verdict"] = "CHAIN_END_NO_CODE"
        log_evidence(rec); print(json.dumps(rec, ensure_ascii=False)); return 1

    body2 = r2.text if r2.status_code == 200 else ""
    if r2.status_code == 200 and "Invalid username or password" in body2:
        rec["verdict"] = "INVALID_CREDS"
        log_evidence(rec); print(json.dumps(rec, ensure_ascii=False)); return 1

    otp_action, otp_field = find_otp_form(body2)
    if r2.status_code != 200 or not otp_action and "code" not in body2.lower():
        rec["verdict"] = f"UNEXPECTED_{r2.status_code}"
        rec["page_len"] = len(body2)
        log_evidence(rec); print(json.dumps(rec, ensure_ascii=False)); return 1

    # normalize otp action
    if otp_action and otp_action.startswith("/"):
        otp_action = f"{ORIGIN}{otp_action}"
    if not otp_action:
        otp_action = r2.url if r2.url.startswith("http") else f"{ORIGIN}{r2.url}"
    otp_hidden = extract_hidden(body2)
    st = {"label": label, "email": email, "otp_action": otp_action,
          "otp_field": otp_field, "otp_hidden": otp_hidden,
          "verifier": verifier, "state": state, "referer": r2.url,
          "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    save_cookies(s, st)
    dump(st, TOKDIR / f"nwra-otp-state-{label}.json")
    rec["verdict"] = "OTP_PAGE_SAVED"
    rec["otp_field"] = otp_field
    rec["otp_action"] = otp_action[:120]
    rec["hidden_fields"] = sorted(otp_hidden.keys())
    log_evidence(rec)
    print(json.dumps({k: v for k, v in rec.items() if k != "password"},
                     ensure_ascii=False))
    return 0


def phase2(label, code):
    rec = {"target": "northwestregisteredagent.com", "realm": REALM,
           "label": label, "phase": 2, "mode": "cookie-header"}
    sp = TOKDIR / f"nwra-otp-state-{label}.json"
    if not sp.exists():
        rec["verdict"] = "NO_STATE_FILE"
        log_evidence(rec); print(json.dumps(rec, ensure_ascii=False)); return 1
    st = json.loads(sp.read_text())
    cur = {}
    for pair in (st.get("cookie_header") or "").split("; "):
        if "=" in pair:
            k, v = pair.split("=", 1)
            cur[k] = v
    if not cur:
        cur = {c["name"]: c["value"] for c in st.get("cookies") or []}

    def hdr():
        return {**H, "Cookie": "; ".join(f"{k}={v}" for k, v in cur.items())}

    def merge(r):
        for c in r.cookies:
            cur[c.name] = c.value

    s = new_session()
    data = dict(st.get("otp_hidden") or {})
    data[st.get("otp_field") or "otp"] = code
    r = s.post(st["otp_action"],
               headers={**hdr(), "Content-Type": "application/x-www-form-urlencoded",
                        "Origin": ORIGIN, "Referer": st.get("referer") or ORIGIN},
               data=data, timeout=25, allow_redirects=False)
    merge(r)
    rec["otp_status"] = r.status_code
    rec["otp_location"] = (r.headers.get("location") or "")[:140]
    body = r.text
    (TOKDIR / f"debug-otp-{label}.html").write_text(body)
    rec["page_markers"] = [m for m in ("login-page-expired", "incorrect",
                                       "invalid", "oops", "expired")
                           if m in body.lower()]
    verdict = None
    code_auth = None
    if r.status_code in (301, 302, 303):
        loc = r.headers.get("location", "")
        if "error=" in loc:
            rec["verdict"] = "AUTH_ERROR"
            rec["oauth_error"] = parse_qs(urlparse(loc).query).get("error", [""])[0]
            verdict = rec["verdict"]
        elif "code=" in loc:
            code_auth = parse_qs(urlparse(loc).query).get("code", [None])[0]
        else:
            nxt = loc
            for _ in range(6):
                u = nxt if nxt.startswith("http") else f"{ORIGIN}{nxt}"
                rr = s.get(u, headers=hdr(), timeout=25, allow_redirects=False)
                merge(rr)
                loc2 = rr.headers.get("location", "")
                if rr.status_code in (301, 302, 303) and "code=" in loc2:
                    code_auth = parse_qs(urlparse(loc2).query).get("code", [None])[0]
                    break
                if rr.status_code in (301, 302, 303) and loc2:
                    nxt = loc2; continue
                if rr.status_code == 200:
                    (TOKDIR / f"debug-otp-{label}.html").write_text(rr.text)
                break
    elif r.status_code == 200:
        low = body.lower()
        if "login-page-expired" in low or "expired" in low:
            rec["verdict"] = "SESSION_EXPIRED"
            verdict = "SESSION_EXPIRED"
        elif "incorrect" in low or "invalid" in low or "oops" in low:
            rec["verdict"] = "OTP_INVALID"
            verdict = "OTP_INVALID"
        else:
            a = re.search(r'<form\b[^>]*action="([^"]+)"', body, re.I)
            rec["otp_page_form_action"] = (a.group(1)[:160] if a else None)
            rec["verdict"] = "OTP_PAGE_200"
            verdict = "OTP_PAGE_200"
    else:
        rec["verdict"] = f"OTP_HTTP_{r.status_code}"
        verdict = rec["verdict"]

    tokens = None
    if code_auth:
        tr = s.post(f"{KC_BASE}/realms/{REALM}/protocol/openid-connect/token",
                    headers={**hdr(), "Content-Type": "application/x-www-form-urlencoded"},
                    data={"grant_type": "authorization_code", "code": code_auth,
                          "client_id": CLIENT, "redirect_uri": REDIRECT_URI,
                          "code_verifier": st["verifier"]}, timeout=25)
        rec["token_status"] = tr.status_code
        if tr.status_code == 200:
            tokens = tr.json()
            rec["token_summary"] = {
                "has_access_token": bool(tokens.get("access_token")),
                "token_type": tokens.get("token_type"),
                "session_state": (tokens.get("session_state") or "")[:8],
                "scope": tokens.get("scope")}
            try:
                payload = tokens["access_token"].split(".")[1]
                payload += "=" * (-len(payload) % 4)
                claims = json.loads(base64.urlsafe_b64decode(payload))
                rec["preferred_username"] = claims.get("preferred_username")
                rec["realm_roles"] = (claims.get("realm_access") or {}).get("roles", [])[:20]
            except Exception as e:
                rec["claims_error"] = str(e)
        else:
            rec["token_error"] = tr.text[:200]
        if tokens:
            rec["verdict"] = "AUTH_SUCCESS"
            verdict = "AUTH_SUCCESS"
    log_evidence(rec)
    if tokens:
        dump(tokens, TOKDIR / f"nwra-{label}.json")
        sp.unlink(missing_ok=True)
    print(json.dumps({k: v for k, v in rec.items()
                      if k not in ("password", "token_summary", "otp_code")},
                     ensure_ascii=False))
    return 0 if verdict == "AUTH_SUCCESS" else 1


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "phase1":
        sys.exit(phase1(sys.argv[2], sys.argv[3], sys.argv[4]))
    elif mode == "phase2":
        sys.exit(phase2(sys.argv[2], sys.argv[3]))
    else:
        print("usage: auth_otp_nwra.py phase1|phase2 ...")
        sys.exit(2)
