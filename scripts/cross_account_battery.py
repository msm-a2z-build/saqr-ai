#!/usr/bin/env python3
"""Cross-account invitation + identity battery (researcher-owned a@/b@ only).
Run AFTER a@ browser login: dump a@ token to /tmp/a-nw-tok.txt, b@ token to
/tmp/b-nw-tok.txt (mint via browser open accounts.nwra.com). GET-first; the
only POSTs are accept/resend/decline authz probes on OUR OWN invitation.
"""
import json, time, requests

BASE = "https://accounts.northwestregisteredagent.com"
H1H = {"X-HackerOne-Handle": "xxssrf"}
s = requests.Session(); s.trust_env = True; s.headers["User-Agent"] = "Mozilla/5.0"

def tok(p):
    return open(p).read().strip()

A = tok("/tmp/a-nw-tok.txt")
B = tok("/tmp/b-nw-tok.txt")
HA = {**H1H, "Accept": "application/json", "Authorization": "Bearer " + A}
HB = {**H1H, "Accept": "application/json", "Authorization": "Bearer " + B}
INV = json.load(open("/tmp/nw-inv.json"))  # {invite_id, company_id}
INV_ID = INV["invite_id"]; COMP = INV["company_id"]

res = {"captured": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
       "invite_id": INV_ID, "company_id": COMP, "tests": []}
def req(method, url, tag, headers, body=None):
    r = s.request(method, url, headers=headers, json=body, timeout=12)
    res["tests"].append({"test": tag, "method": method, "status": r.status_code,
                         "len": len(r.text), "body": r.text[:400]})
    print(f"{tag:44} {method:5} {r.status_code} {r.text[:170]}".replace(chr(10), ' '))
    return r

# a@ (invitee side, no token): reads + authz probes on b@'s invite
req("GET", f"{BASE}/api/v3/client/invitations.jsonapi?type=Shared%20with%20You", "a_invites_in_notoken", HA)
req("GET", f"{BASE}/api/v3/client/invitations.jsonapi?type=Shared%20with%20Others", "a_invites_out_cross", HA)
req("POST", f"{BASE}/api/v3/client/invitations/{INV_ID}/accept", "a_accept_notoken", HA,
    {"verification_method": "email"})
req("POST", f"{BASE}/api/v3/client/invitations/{INV_ID}/decline", "a_decline_notoken", HA)
req("POST", f"{BASE}/api/v3/client/invitations/{INV_ID}/resend", "a_resend_cross_authz", HA)
req("GET", f"{BASE}/client/companies/{COMP}/access_rules", "a_access_rules_cross", HA)
req("GET", f"{BASE}/api/v3/client/companies.jsonapi", "a_companies_own", HA)
req("GET", f"{BASE}/api/v3/client/person_emails", "a_person_emails_own", HA)
req("GET", f"{BASE}/api/v3/client/person_phones", "a_person_phones_own", HA)
# b@ owner side: resend on own invite is a CONTROL (sends email to a@ mailbox - researcher owned)
req("POST", f"{BASE}/api/v3/client/invitations/{INV_ID}/resend", "b_resend_own_CONTROL", HB)

json.dump(res, open("runs/corporatetools/cross-invite-battery.json", "w"), indent=1)
