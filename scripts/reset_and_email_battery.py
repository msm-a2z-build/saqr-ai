#!/usr/bin/env python3
"""Session 5 — remaining escalation probes:
A) NWRA forgot-password token structure (own a@ account)
B) person_emails add-email verification model (own a@ account)
Evidence: runs/corporatetools/reset-email-battery.json
"""
import json, time, requests

A = "https://accounts.northwestregisteredagent.com"
K = "https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent.com"
OUT = "runs/corporatetools/reset-email-battery.json"
H1 = "xxssrf"
res = {"captured": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": []}

def rec(name, r):
    body = r.text[:300]
    res["results"].append({"test": name, "status": r.status_code, "body": body})
    print(f"[{r.status_code}] {name}: {body[:130]}".replace("\n", " "))

# ---------- B: add a second email (verification model) ----------
TA = open("/tmp/a-nw-api-tok.txt").read().strip()
H = {"Authorization": f"Bearer {TA}", "Content-Type": "application/json",
     "Origin": A, "X-HackerOne-Handle": H1, "Accept": "application/json"}
for shape, payload in (
    ("jsonapi", {"data": {"type": "person_email", "attributes": {
        "email_address": "saqr-probe@tolvix.xyz"}}}),
    ("flat", {"email_address": "saqr-probe@tolvix.xyz"}),
):
    r = requests.post(f"{A}/api/v3/client/person_emails", headers=H,
                      json=payload, timeout=20)
    rec(f"add_email[{shape}]", r)

# read back emails list (what does it expose?)
r = requests.get(f"{A}/api/v3/client/person_emails", headers=H, timeout=20)
rec("list_person_emails", r)

# ---------- A: NWRA forgot-password token ----------
# the SPA exposes /api/v3/client/auth/forgot_password
r = requests.post(f"{A}/api/v3/client/auth/forgot_password",
                  headers={"Content-Type": "application/json", "Origin": A,
                           "X-HackerOne-Handle": H1},
                  json={"email": "a@tolvix.xyz"}, timeout=20)
rec("forgot_password_trigger", r)

json.dump(res, open(OUT, "w"), indent=1)
import os
os.chmod(OUT, 0o644)
print("saved", OUT)
