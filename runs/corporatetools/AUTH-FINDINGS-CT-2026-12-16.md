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

## Session 2 findings (same day, ~09:00-09:40 UTC)

### CONFIRMED
1. **Unauthenticated feature-flag disclosure** (Medium):
   GET /api/v1/features on accounts.northwestregisteredagent.com AND
   corporatetools.onlineaccount.net returns 200 with 281 internal flags
   (2FA migration state, legacy login kill-switches, mcp_admin_*_tools,
   tokenizer_* payment-stack internals, sms/stageline disable flags).
   No auth, no handle check. PoC: plain curl. Evidence: feature-flags-unauth.json
2. **Keycloak CVE-2025-10044 (error_description injection)**: version
   applicable (25.0.6), but direct repro on auth endpoint + account console
   returned HTTP 400 (Cloudflare WAF). Recorded as version-applicable,
   NOT confirmed live. Honest note: could not complete PoC.
3. **Keycloak token-exchange enabled on realm** for ctfrontend (self-exchange
   200; audience-swap 403; requested_subject -> HTTP 500 unknown_error -
   unhandled server error on crafted input, robustness note (Low).
4. **Internal infra disclosure via public JS/env-config.js** (Low):
   sso.corporatetools.com (4th Keycloak, realm employee, client bronk-builder,
   unreachable externally - DNS/edge restricted), stageline-api host,
   comms/v2-workflows hosts (v2-workflows NXDOMAIN = stale config).
5. **S3-backed XML AccessDenied leaks** on /client/connection_info,
   /client/account_cache/:key, /client/ephemeral_messages (architecture hint, Low).
6. WP REST: /wp-json/mcp + /mcp/mcp-oauth-server routes exist (nginx 403 on
   access); simple-history events/redirection admin APIs: 401 locked (good);
   /wp-json/wp/v2/users 401 locked (good); xmlrpc.php WAF-403.
7. Invitation primitive (NW brand): created own company + owner-role invite
   a<->b (researcher accounts). Findings: accept WITHOUT token = 403 (token
   enforced); owner-side record does NOT leak the token; random
   X-Invitation-Token on read = 0 records. Solid so far. Pending: real link
   token analysis (researcher mailbox), cross-user resend/decline authz (needs
   a@ session), token replay + cross-brand reuse.
8. Grants (realm nwra): password grant DISABLED on keycloak-welcomelogin +
   account-console ("Client not allowed for direct access grants");
   magic-code grant client-locked (unauthorized_client on 3 clients tried).
9. chat-agent API: routes /customer_ai_preferences, /customer_memory_summary,
   /customer_memory (DELETE exists), /customer_memory_view (admin-impersonation
   gated 403 with clear message); account_id params/headers ignored
   (server-side binding); X-Agent-Surface spoofing ignored. Solid.
10. builder-api 5.0.1: /openapi.json + /docs = "Forbidden. Admin access
    required." with ctapi3 bearer (auth accepted, admin-only docs); all
    client routes 404/401 generic; requestId leak in errors (minor).
    Client login path requires portal SiteBuilder link (accounts have no
    websites). PENDING: portal->builder handoff analysis.
11. iam.corporatetools.com/health open ("All gud"); stageline-api/health open.
    Minor reachability notes only.

### TESTS NOT DONE YET (need input/sessions)
- a@ NW session refresh (OTP email pending - researcher supplies codes)
- invitation link token entropy + replay + cross-brand accept
- cross-user invitation authz (a@ vs b@ resend/decline/accept)
- guest-pay link token entropy (needs real invoice; order creation requires
  payment flow - stopped before payment per policy)
- password reset token entropy (would email researcher mailbox)
