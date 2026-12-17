#!/usr/bin/env python3
"""SAQR helper: read the latest NWRA OTP code from tolvix.xyz webmail (self-serve).

Usage:
  python3 webmail_otp.py list <account>            # latest 5 subjects
  python3 webmail_otp.py code <account> [min_age]  # extract newest verification code

account: a or b (maps to a@tolvix.xyz / b@tolvix.xyz).
Credentials come from secrets/mail-tolvix-credentials.yaml (never printed).
Output: JSON {id, date, subject, code} - safe to log (code is ephemeral).
"""
import json
import re
import sys

import requests
import yaml

HOST = "http://mail.tolvix.xyz"
CREDS = "/home/z/my-project/saqr-ai/secrets/mail-tolvix-credentials.yaml"
H = {
    "X-HackerOne-Handle": "xxssrf",
    "User-Agent": "SAQR-AI webmail OTP reader (handle:xxssrf)",
    "Origin": HOST,
    "Referer": HOST + "/",
}


def sess(account: str) -> tuple:
    label = {"a": "a@tolvix.xyz", "b": "b@tolvix.xyz"}[account]
    cfg = yaml.safe_load(open(CREDS))
    pw = next(x["password"] for x in cfg["accounts"] if x["email"] == label)
    r = requests.post(
        HOST + "/api/login",
        json={"email": label, "password": pw},
        headers=H,
        timeout=20,
    )
    r.raise_for_status()
    return r.cookies["sess"], label


def api(sess_val: str, path: str, **kw):
    return requests.get(
        HOST + path, headers={**H, "Cookie": "sess=" + sess_val}, timeout=20, **kw
    )


def main():
    mode, account = sys.argv[1], sys.argv[2]
    sess_val, label = sess(account)
    rows = api(sess_val, "/api/list").json()["rows"]
    if mode == "list":
        for m in rows[:5]:
            print(m["id"], "|", m["date"][:19], "|", m["subject"][:70])
        return
    # code mode: newest message matching verification-code pattern
    for m in rows:
        if "code" not in m["subject"].lower():
            continue
        body = None
        for ep in ("/api/msg", "/api/message", "/api/read", "/api/mail", "/api/view"):
            r = api(sess_val, ep, params={"id": m["id"]})
            if r.status_code == 200 and len(r.text) > 200:
                body = r.text
                break
        raw = body if body else json.dumps(m)
        # code block context: the 6-digit number on its own line after the
        # "verification code below" phrase (avoids phone numbers/footer)
        ctx = re.search(r"verification code below(.*?)(?:This code will expire|expira)", raw, re.S | re.I)
        segment = ctx.group(1) if ctx else raw
        codes = re.findall(r"\b(\d{6})\b", segment)
        print(
            json.dumps(
                {
                    "id": m["id"],
                    "date": m["date"][:19],
                    "subject": m["subject"],
                    "code": codes[0] if codes else None,
                    "body_endpoint": ep if body else None,
                }
            )
        )
        return
    print(json.dumps({"error": "no verification-code message found", "label": label}))


if __name__ == "__main__":
    main()
