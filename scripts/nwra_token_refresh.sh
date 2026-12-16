#!/bin/bash
# Refresh a@ NWRA bearer token from live browser session (SSO cookies keep it alive).
# Usage: nwra_token_refresh.sh [label]   -> writes /tmp/<label>-nw-tok.txt
LABEL="${1:-a}"
agent-browser cookies --json 2>/dev/null | python3 -c "
import json, sys, os
d = json.load(sys.stdin)
ck = d['data']['cookies'] if isinstance(d.get('data'), dict) else d.get('data', [])
val = None
for c in ck:
    if c.get('name') == 'token' and 'northwest' in c.get('domain',''):
        val = c['value']; break
if not val:
    print('NO_TOKEN'); sys.exit(1)
p = val.split('.')[1]; p += '='*(-len(p)%4)
import base64
claims = json.loads(base64.urlsafe_b64decode(p))
import time
if claims.get('exp', 0) < time.time() + 30:
    print('TOKEN_STALE', claims.get('exp'), time.time()); sys.exit(2)
open(f'/tmp/{os.environ.get(\"LABEL\",\"a\")}-nw-tok.txt','w').write(val)
os.chmod(f'/tmp/{os.environ.get(\"LABEL\",\"a\")}-nw-tok.txt', 0o600)
print('OK exp_in', int(claims['exp']-time.time()), 's')
"
