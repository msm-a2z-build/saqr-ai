#!/usr/bin/env python3
"""Exchange a fresh ctfrontend token (from nwra_mint) for the ctapi3-audience token
the v3 API expects. Writes /tmp/{label}-nw-api-tok.txt."""
import sys, json, requests

TK = "https://id.northwestregisteredagent.com/auth/realms/northwestregisteredagent.com/protocol/openid-connect/token"

def exchange(label):
    subj = open(f"/tmp/{label}-nw-tok.txt").read().strip()
    r = requests.post(TK, data={
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": subj,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "client_id": "ctfrontend",
    }, timeout=20)
    if r.status_code != 200:
        return {"error": r.status_code, "body": r.text[:200]}
    j = r.json()
    open(f"/tmp/{label}-nw-api-tok.txt", "w").write(j["access_token"])
    return {"ok": True, "expires_in": j.get("expires_in")}

if __name__ == "__main__":
    print(json.dumps(exchange(sys.argv[1] if len(sys.argv) > 1 else "a")))
