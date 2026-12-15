# Scope incident — 2026-12-16 — nested test/staging labels

What happened: the first exclusion patterns only matched test/staging in the
label immediately before the zone apex. Six hosts with the marker in a
NESTED label slipped through to the first HTTP mapping pass (5 GETs each,
headers/robots/sitemap/security.txt only, no parameters, no state change),
and 9 were listed in the target files. tokenizertest.corporatetools.com is
NOT part of this incident: the policy itself names it in scope for pentest
use.

Hosts touched by an HTTP request (each exactly 5 GETs, handle header sent,
GET-only):
- k8s-mcp.staging.cornfield.corporatetools.com (403, no content of interest)
- k8s-mcp.test.cornfield.corporatetools.com (403, no content of interest)
- test.profiler.corporatetools.com
- test1.klab1.corporatetools.com
- test2.klab1.corporatetools.com
- test3.klab1.corporatetools.com

Hosts only in the target lists, never queried: test.dsm, test2.dsm,
testlab.cornfield.

Correction applied (same day, before any further testing):
1. programs/corporatetools-exclusions.yaml: patterns now match the marker
   in ANY label at ANY depth (verified: all 9 refuse, the 12 spot-checks
   that must pass still pass).
2. All target lists rebuilt; live.txt 184 -> 178.
3. scripts/active_http_corporatetools.py now applies the full exclusion
   gate at input, not just zone membership.
4. All summary JSONs regenerated without the quarantined hosts; the raw
   checkpoint files keep the evidence for this record.

Volume of the breach: 30 GET requests total, zero POSTs, zero parameters,
zero state changes, handle header present on every request as the policy
requires. Recorded here because honesty outruns convenience.
