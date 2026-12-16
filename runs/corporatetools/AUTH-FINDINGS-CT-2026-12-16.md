# Authenticated phase findings — CT portal — 2026-12-16 (day 1)

All tests below used the researcher's own two accounts only (a@ / b@ on the
tolvix domain). Handle header on every request. Evidence sanitized.

## Login architecture (verified end to end)
1. www.corporatetools.com/login/ -> WordPress ajax
   POST /wp-admin/admin-ajax.php, action=process_login,
   loginData={"url":"www.corporatetools.com","username":...,"password":...}
   -> {"success":true,"login_url":"https://corporatetools.onlineaccount.net
      /api/v1/signups/login/<token>","account_id":"<uuid>"}
2. The portal's own login form (#/login) works directly and is simpler.
3. login_url consumption sets JWT cookies on .corporatetools.onlineaccount.net:
   token + secure_token (HS256, roles:["user"], group:["/v3-users"],
   aud:[ctweb,ctapi3], iss:api-legacy, lifetime 11h, claims include
   account_id / reseller_id / ptl / pol_ver / eml).

## Tests and honest results
| test | result |
|---|---|
| JWT signature corruption | 401 - signature verified |
| JWT alg:none (own claims) | 401 - rejected |
| JWT alg:none + forged cross-account id (our own a@ id from b@ session) | 401 - rejected |
| JWT alg:none + admin role | 401 - rejected |
| HS256 weak-secret offline check (26 common candidates) | no match |
| Direct ID routes (/person/<id>.jsonapi, /account/<id>) | 404 - routes not exposed |
| Cross-account email search (person.jsonapi search from b@ for a@) | 0 records - scoped |
| login_url replay (same URL second GET) | 404 - single use |
| login_url consumed from a different HTTP context | no session granted (WP session binding) |
| CT token on NW portal API | 403 - brand isolation holds |
| Cookie flags | Secure=true, SameSite=Strict, HttpOnly=false (note below) |
| Mark AI chat (chat-agent.corporatetools.com/chat/stream) | "Not delivered" - service erroring for our session (their backend), endpoint + payload schema recorded |

## Notes
- HttpOnly=false on the session JWTs: any XSS in the portal or its third-
  party scripts (Hotjar-style insp, matomo, GA, FontAwesome kit, old
  Angular 1.4.8 stack) can read the session. Severity: Low (hardening),
  given Secure+Strict flags are present.
- First tamper pass in-browser produced four false 200s (cookie override
  did not apply - two cookies same name, domain one won). Caught by the
  returned-account-id check before reporting; rerun with precise cookie
  control gave the real 401s. Recorded here because honesty outruns a
  clean log.
- New in-scope hosts observed during authenticated phase:
  chat-agent.corporatetools.com (AI chat backend, POST /chat/stream,
  agent_id=ai-chat-client-portal, client-supplied context object).
- Still pending: NWRA logins require OTP code (researcher will supply);
  invitation role-escalation tests require a company object (wizard flow);
  filing-order state-machine tests (stop before payment, per policy).
