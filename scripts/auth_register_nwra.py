#!/usr/bin/env python3
"""SAQR authenticated-phase: Keycloak registration attempt (policy-compliant).
Program policy: First Name "HackerOne", Last Name "<H1 username>", max 3
accounts per researcher, email-as-username. Password/tokens NEVER logged or
committed; tokens go to /home/z/my-project/secrets/tokens (chmod 600).

Usage: python3 auth_register_nwra.py <email> <password> <label>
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
     "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
     "Accept-Language": "en-US,en;q=0.9"}


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def log_evidence(record):
    record = dict(record)
    record["ts"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    record.pop("password", None)
    with EVID.open("a") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def main():
    email, password, label = sys.argv[1], sys.argv[2], sys.argv[3]
    first, last = "HackerOne", HANDLE  # policy-mandated account naming
    rec = {"target": "northwestregisteredagent.com", "action": "registration",
           "email": email, "label": label, "name": f"{first} {last}"}

    verifier = b64url(secrets.token_bytes(64))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())

    auth_url = (f"{KC_BASE}/realms/{REALM}/protocol/openid-connect/auth?"
                + urlencode({"client_id": CLIENT, "redirect_uri": REDIRECT_URI,
                             "response_type": "code", "scope": "openid",
                             "state": secrets.token_urlsafe(16),
                             "nonce": secrets.token_urlsafe(16),
                             "code_challenge": challenge,
                             "code_challenge_method": "S256"}))
    try:
        r1 = S.get(auth_url, headers=H, timeout=25)
        rec["step1_status"] = r1.status_code
        m = re.search(r'data-url-registration="([^"]+)"', r1.text)
        if not m:
            rec["verdict"] = "NO_REG_URL"
            rec["len"] = len(r1.text)
            log_evidence(rec); print(json.dumps(rec)); return 1
        reg_url = m.group(1).replace("&amp;", "&")
        if reg_url.startswith("/"):
            reg_url = KC_BASE.split("/auth")[0] + reg_url
        r2 = S.get(reg_url, headers=H, timeout=25)
        rec["step2_status"] = r2.status_code
        m2 = re.search(r'data-url-registration-action="([^"]+)"', r2.text)
        if not m2:
            rec["verdict"] = "NO_REG_ACTION"
            log_evidence(rec); print(json.dumps(rec)); return 1
        action = m2.group(1).replace("&amp;", "&")
        origin = KC_BASE.split("/auth")[0]

        data = {
            "firstName": first, "lastName": last,
            "email": email, "username": email,
            "password": password, "password-confirm": password,
        }
        r3 = S.post(action, headers={**H, "Content-Type": "application/x-www-form-urlencoded",
                                     "Origin": origin, "Referer": reg_url},
                    data=data, timeout=25, allow_redirects=False)
        rec["step3_status"] = r3.status_code
        loc = r3.headers.get("location") or ""

        code = None
        if r3.status_code in (301, 302, 303):
            if "code=" in loc:
                code = parse_qs(urlparse(loc).query).get("code", [None])[0]
                rec["verdict"] = "REGISTERED_AND_LOGGED_IN"
            elif "error=" in loc:
                rec["verdict"] = "REG_ERROR_REDIRECT"
                rec["oauth_error"] = parse_qs(urlparse(loc).query).get("error", [""])[0]
            else:
                # follow one hop (cookie checks)
                rr = S.get(loc if loc.startswith("http") else origin + loc,
                           headers=H, timeout=25, allow_redirects=False)
                loc2 = rr.headers.get("location") or ""
                if "code=" in loc2:
                    code = parse_qs(urlparse(loc2).query).get("code", [None])[0]
                    rec["verdict"] = "REGISTERED_AND_LOGGED_IN"
                else:
                    rec["verdict"] = f"CHAIN_{rr.status_code}"
                    rec["chain_loc"] = loc2[:120]
        elif r3.status_code == 200:
            t = r3.text
            if "already exists" in t.lower() or "Email already exists" in t:
                rec["verdict"] = "EMAIL_ALREADY_EXISTS"
            elif "Please specify" in t or "required" in t.lower():
                rec["verdict"] = "VALIDATION_ERROR"
                err = re.search(r'class="[^"]*error[^"]*"[^>]*>([^<]{5,120})', t)
                rec["err_text"] = err.group(1).strip() if err else ""
            elif "Invalid password" in t or "password policy" in t.lower():
                rec["verdict"] = "PASSWORD_POLICY"
            else:
                rec["verdict"] = "REG_200_UNKNOWN"
                rec["len"] = len(t)
        else:
            rec["verdict"] = f"HTTP_{r3.status_code}"

        tokens = None
        if code:
            r4 = S.post(f"{KC_BASE}/realms/{REALM}/protocol/openid-connect/token",
                        headers={**H, "Content-Type": "application/x-www-form-urlencoded"},
                        data={"grant_type": "authorization_code", "code": code,
                              "client_id": CLIENT, "redirect_uri": REDIRECT_URI,
                              "code_verifier": verifier}, timeout=25)
            rec["token_status"] = r4.status_code
            if r4.status_code == 200:
                tokens = r4.json()
                rec["scope"] = tokens.get("scope")
        log_evidence(rec)
        if tokens:
            out = SECRETS / f"nwra-{label}.json"
            out.write_text(json.dumps(tokens, indent=2))
            out.chmod(0o600)
        print(json.dumps(rec, ensure_ascii=False))
        return 0 if rec["verdict"].startswith("REGISTERED") else 1
    except Exception as e:
        rec["verdict"] = "FLOW_ERROR"
        rec["error"] = f"{type(e).__name__}: {e}"
        log_evidence(rec); print(json.dumps(rec))
        return 1


if __name__ == "__main__":
    sys.exit(main())
