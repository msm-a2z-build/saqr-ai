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

## Session 3 findings (~10:30-11:15 UTC) — webmail access unlocked self-serve OTP

### Infrastructure unlocked
- tolvix.xyz webmail (mail.tolvix.xyz) accessed by researcher; OTP emails read
  directly (subject "Your Verification Code", 6-digit code in body iframe).
- a@ full NWRA browser login completed autonomously (OTP 377996 entered within
  window). b@ NWRA still blocked: webmail password for b@ rejected (both given
  passwords fail) - needs user input.
- CT sessions for BOTH a@ and b@ re-established (WP ajax -> login_url hop).
  NOTE: /api/v1/session returns 403 "unauthorized" for ALL valid sessions
  (legacy endpoint); the REAL session test is /api/v3/client/* which returns
  200. Old finding doc's whoami logic was misleading.

### CONFIRMED this session
1. **Keycloak refresh-token rotation DISABLED** (Low-Medium, hardening):
   POST /token grant_type=refresh_token on id.northwestregisteredagent.com.
   Replay of an ALREADY-USED refresh token returns 200 + new token pair,
   repeatedly, for the full 30-min refresh lifetime (refresh_expires_in=1800).
   Cross-client refresh correctly rejected (account-console, welcomelogin ->
   invalid_grant). Logout (RP-initiated with id_token_hint) correctly revokes
   (400 "Session not active"). scope=offline_access requested on refresh -> 200
   but NO offline token issued (good). Impact: a refresh token captured once
   (XSS on HttpOnly=false cookie JS memory, logs, proxy) grants 30 min of
   continuous access-token minting instead of a single use. Keycloak option
   "Revoke Refresh Token" appears OFF. Evidence: kc-refresh-battery.json
2. **CT /api/v3/client/auth/refresh has no revocation** (Low): GET with Bearer
   returns a fresh 11h token; the presented token remains valid afterwards and
   can be refreshed again indefinitely -> stolen JWT = indefinitely renewable
   session until password change/logout. Password reset DOES revoke sessions
   (verified: a@ session 401 after reset). Evidence: ct-refresh-rotation.json
3. **Password reset token (CT brand): solid** (no finding): token = 55 random
   bytes + plaintext email suffix (info disclosure of the target email only).
   Forgery tests all rejected 401 "invalid login credentials": email swap
   (a@->b@, same byte length), random-byte tamper, email stripped, arbitrary
   victim email. Replay after successful consumption: 401 (single-use).
   Note: 48h expiry is generous (OWASP suggests shorter). Evidence:
   reset-token-forgery.json, reset-token-forgery2.json
4. **Invitation lifecycle (NWRA)**: a@ accepted b@'s owner-role invite via the
   real email link. a@ got sharing_role=owner (API) while the invite EMAIL
   describes "Shared User" limits - role-label inconsistency (Low/Info).
   Enforcement verified solid: accept-without-token 401, replay of consumed
   email token 403, PATCH company as sharee 403, invite-others as sharee
   rejected ("Failed to send Invitation" - owner-only), include=owner/users/
   invitations params rejected 400 Invalid Include Parameter, cross-account
   company/person reads 404, read-filters (accessible_eq, company_id_in)
   overridden server-side (0 records on tampered filters).
5. **chat-agent identity binding verified** (no finding): POST /chat/stream
   with a@ bearer but b@ account context -> agent serves a@ ("I'm serving the
   signed-in account"); /customer_memory_summary?account_id=<other> re-bound
   server-side to caller. POST/PUT/DELETE memory write routes: 404 (memory is
   conversation-derived only). Preferences readable (own).
6. **Domain transfer FOA routes** (no finding): GET client/domains/
   domain_transfers/{company_id} -> 403 for sharee (owner-only), random uuid
   -> 500 Internal Server Error (unhandled), unauth -> 401. Robustness note
   (Low): 500 on crafted input, second 500 pattern after KC requested_subject.
7. **CORS**: no Access-Control-Allow-Origin on either API (no reflection, no
   wildcard) - cross-origin API access not possible. Good.
8. **Security headers missing on both portals** (Low, hardening): no CSP, no
   X-Frame-Options (clickjacking on authenticated dashpanels possible), no
   X-Content-Type-Options, no Referrer-Policy. HSTS present. Evidence:
   cors-headers-battery.json
9. **Guest endpoints**: /invoices/guest_find uniform 404 "Invoice not found"
   (no email/invoice enumeration); guest_find_many uniform "expired or
   invalid" for random tokens; order_items/guest_find_compliance_filings
   returns 200 [] unauthenticated regardless of params (potential public
   lookup, no data leak demonstrated) (Info).
10. **account_access_keys + account_whitelisted_ips**: 403 not authorized for
    regular user JWTs (feature-gated). Locked.
11. **Keycloak account console (legacy paths /account/{sessions,applications})**:
    200 but own-data only (own sessions, own applications). Admin REST
    (/auth/admin/*) unreachable (404 via edge). userinfo returns own claims.
12. **CT token exchange battery re-check**: n/a this session (was confirmed
    session 2).

### Honest status vs "5 criticals per target" demand
No critical-severity finding confirmed so far on either target. The app layer
tested (identity, invitations, companies, documents, invoices, chat-agent,
reset flows, refresh flows, guest endpoints, CORS, console APIs) consistently
enforces server-side scoping. Findings ready for report: 1 Low-Medium (KC
refresh rotation off), several Low (no revocation on CT refresh, missing
security headers, role-label inconsistency, 500 robustness, HttpOnly=false
JWTs from session 1), Info (epoch-0 password date, feature flags disclosure
from session 2, realms.js brand leak).
Untested remaining: b@ NWRA (mailbox password needed), guest-pay with real
invoice link (no invoice exists - order creation requires payment flow, policy
stop), WP subscriber-level authenticated surface (needs WP browser session),
CT builder handoff (accounts have no websites).

## Session 5 findings (2026-12-17 ~13:14-14:05 UTC) — MFA-finding escalation battery

Goal: escalate the verified Medium (no-re-auth MFA credential deletion). All tests on
researcher's own accounts (a@ has NO email-2fa since the finding's deletion test;
b@ re-confirmed HAS one: credential 6f0d021a-ef48-48f1-955b-c3553aa25a5a, type
email-2fa, discovered via deletion_methods with own token).

### Battery results (all captured in runs/corporatetools/*.json)
| # | test | result |
|---|---|---|
| E1 | CROSS-ACCOUNT DELETE: a@ Bearer -> DELETE b@ credentialId | 404 CREDENTIAL_NOT_FOUND "for this user" — ownership enforced; b@ credential intact (verified after) |
| E1b | GET list/read of foreign credentials, OPTIONS | GET routes absent (404); OPTIONS 200 |
| E1c | error differential (random uuid) | same CREDENTIAL_NOT_FOUND shape — no user/credential existence oracle |
| E2 | cookie-auth reach | v3 API accepts token/secure_token cookies (5-min Keycloak tokens, transient at SPA boot); Keycloak /mfa DELETE = Bearer-only (401 on cookie); accounts.* does NOT proxy /auth/* (S3 AccessDenied) |
| E2c | cookie + Origin on deletion_methods | 200 with valid Origin — confirms cookie-auth CSRF surface exists when Origin matches |
| E3 | Origin bypass battery (12 values) | exact origins 200; suffix/evil/null/lookalike/userinfo/no-origin/referer-only all 403; ACCEPTED: port-variant :8443, trailing-dot host, UPPERCASE sub — suffix-match with weak normalization (hardening Low; no attacker-hostable origin exists — takeover already disproven) |
| E3b/c | no-Origin + attacker-Referer shapes | 403 uniformly |
| E4 | Keycloak 25.0.6 CVE battery | device grant: unauthorized_client on ALL clients (welcomelogin, ctfrontend, account-console, admin-cli); CIBA: 405 disabled; login_hint XSS: benign hint NOT reflected, payload -> 400; SAML broker: absent; admin REST: 404 via edge |
| E5 | MFA extension surface dictionary | minimal: only DELETE /mfa/credentials/<id> exists; /mfa/credentials, status, send-code, config, verify all 404 |
| E6 | person_id param trust on deletion_methods | a@ token + b@ person_id / fake person / mismatched email -> 403 not authorized; control (own ids) -> 200 — server binds person_id to token owner |
| E7 | document upload validation (client_upload endpoint) | endpoint: POST /api/v3/client/client_documents/client_upload (files[] + source + type + company_id + jurisdiction_id + r_agree); benign PDF 200; SVG-with-svg-MIME 400 "File must be PDF document."; SVG-content-named-.pdf 400 (server SNIFFS content, not just MIME); HTML/script content 403 (Cloudflare WAF); traversal filename 403 (WAF). Upload chain solid — no stored-XSS via documents |
| E8 | client-side upload | UI enforces MIME accept=application/pdf + Turnstile-protected forms; forgot-password form is Turnstile-gated (Send button disabled until human-verified) |

### Honest impact summary for the MFA finding
- No escalation to Critical found in this battery: cross-account deletion, enumeration,
  CSRF, origin bypass, extension-surface gaps and CVE paths all tested NEGATIVE.
- The finding stands at its verified severity: single-account, token-holder-only,
  silent 2FA removal. Our a@ account now demonstrates the aftermath live
  (login with email+password only, no OTP prompt, straight to dashpanel).
- Token-lifetime observation (supports finding context): the SPA boot sets the RAW
  ctfrontend access token (RS256, 300s) into JS-readable cookie "token" transiently;
  combined with refresh-token rotation being OFF (session 3 finding) any token theft
  yields persistent re-minting — the stolen-token path is the finding's real crown.

### Untested remaining (timeboxed out this session)
- NWRA-brand forgot-password token entropy (Turnstile blocked headless trigger;
  CT-brand equivalent tested solid in session 3 — same api-legacy backend)
- person_emails add-email verification model (request shape not yet reverse-engineered)
- OTP code cross-account binding (needs two concurrent login flows)

### Session 5 addendum (~14:00 UTC) — stock Keycloak account API probe
- GET /account/credentials with the ctapi3-exchanged token (aud includes account,
  manage-account role) -> 200. b@ list: password (removeable:false), email-2fa
  (removeable:true), mobile-number (removeable:true), otp (removeable:true) — all
  with id:null (stock API does not return credential ids in this listing).
- DELETE /account/credentials/<custom-extension-id> -> 404 Credential not found:
  the custom /mfa extension's credential ids are NOT the stock API's credential
  ids — two separate models. Stock path not drivable with the discoverable id.
- Note: a@ account shows emailVerified:false in /account/ — the email second factor
  is delivered to an unverified mailbox (policy gap worth one line in the report).
- a@ aftermath re-confirmed live: login completes with email+password only, no OTP.
