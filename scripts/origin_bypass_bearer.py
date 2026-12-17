#!/usr/bin/env python3
"""Origin validation bypass battery — Bearer mode (read-only discovery endpoint).
Question: does the API enforce the Origin check on Bearer-authed requests too?
Evidence: runs/corporatetools/origin-bypass-bearer.json
"""
import json, time, requests, os

A = "https://accounts.northwestregisteredagent.com"
OUT = "runs/corporatetools/origin-bypass-bearer.json"
H1 = "xxssrf"
PB = "59332ca7-0a85-4021-8b49-ea16f7c4ac36"  # b@ person_id (ours)
TOK = open("/tmp/b-nw-api-tok.txt").read().strip()

origins = [
    ("exact-portal", "https://accounts.northwestregisteredagent.com"),
    ("suffix-evil", "https://northwestregisteredagent.com.evil.tld"),
    ("no-match", "https://evil.tld"),
    ("null", "null"),
    ("userinfo", "https://northwestregisteredagent.com@evil.tld"),
    ("none", None),
]
res = {"captured": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "results": []}
for name, o in origins:
    h = {"Authorization": f"Bearer {TOK}", "Content-Type": "application/json",
         "X-HackerOne-Handle": H1}
    if o:
        h["Origin"] = o
    r = requests.post(f"{A}/api/v3/client/person_emails/totp/deletion_methods",
                      headers=h,
                      json={"person_id": PB, "email_address": "b@tolvix.xyz"}, timeout=20)
    res["results"].append({"test": f"bearer_origin[{name}]", "status": r.status_code,
                           "body": r.text[:200]})
    print(f"[{r.status_code}] {name}: {r.text[:90]}".replace("\n", " "))

# Bearer in the JS-readable cookie shape the SPA itself uses at boot (cookie named token)
r = requests.post(f"{A}/api/v3/client/person_emails/totp/deletion_methods",
                  cookies={"token": TOK},
                  headers={"Origin": "https://accounts.northwestregisteredagent.com",
                           "Content-Type": "application/json",
                           "X-HackerOne-Handle": H1},
                  json={"person_id": PB, "email_address": "b@tolvix.xyz"}, timeout=20)
res["results"].append({"test": "kc_token_as_cookie", "status": r.status_code,
                       "body": r.text[:200]})
print(f"[{r.status_code}] kc_token_as_cookie: {r.text[:90]}".replace("\n", " "))

json.dump(res, open(OUT, "w"), indent=1)
os.chmod(OUT, 0o644)
print("saved", OUT)
