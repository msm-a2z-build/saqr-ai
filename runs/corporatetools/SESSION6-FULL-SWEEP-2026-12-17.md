# Session 6 findings — full-domain sweep — 2026-12-17 (~14:20-16:25 UTC)

Scope covered: ALL 178 in-scope live hosts fingerprinted (fp-deep-all.jsonl, 2492 GETs),
then deep batteries on the previously untested zones: Epik fleet, onlineaccount.net infra,
payment stack, CT service fleet, quickpay portals, RAI, meeting/Jitsi, QR/Dub, legacy v2-api.

## Method
- Fingerprint pass: 14 safe GET paths x 178 hosts (scripts/fp_deep_all.py, checkpointed).
- Targeted batteries: kc_epik_rai_battery, kc_realm_enum, epik_oan_battery, ct_services_sweep,
  js_pull_battery, pull_full_bodies, upload_battery_v2, admin-endpoints probes,
  corptools-realm-probe, tokenizer-securepay-retry, quickpay-public-api-probe.
- All requests carried X-HackerOne-Handle: xxssrf. GET-first; POST/PUT/DELETE only on
  researcher-owned accounts/objects (login, upload, delete-own-docs, grant attempts with
  nonexistent creds, guest_pay with zero-UUIDs).

## CONFIRMED (new this session)
1. **Unauthenticated `/api/v3/client/websites/by_subdomain/<sub>`** (Low-Medium):
   No auth on accounts.northwestregisteredagent.com, corporatetools.onlineaccount.net,
   quickpay.northwestregisteredagent.com, quickpay.corporatetools.com,
   quickpay.registeredagentsinc.com. Returns website UUID, name, url, subdomain,
   login_url, tos_url, **billing phone_numbers**, and the full
   enabled_portal_features matrix. Random subs 404 uniformly (enumeration possible via
   wordlist; only the 4 brand sites resolve in our deterministic sample).
   Evidence: runs/corporatetools/by-subdomain-unauth-nwra.json, quickpay-public-api-probe.json.

2. **Unauthenticated conference join (guest) on meet2.corporatetools.com (Jitsi)** (Medium
   candidate, Medium-High if real meetings use guessable room names):
   Browser join of /saqrtestroom123 with a display name succeeded with NO auth prompt
   ("Join meeting" screen). Guest lands inside the conference and waits
   ("Waiting for a moderator… If you'd like to become a moderator please log-in").
   A moderator is required to start, but the guest is already in the room; if a staff
   member later starts a real meeting, the anonymous lurker hears everything.
   Moderation itself requires login (no moderator takeover without creds).
   Evidence: runs/corporatetools/evidence/jitsi-unauth-join-waiting.png.
   Not proven: whether staff meetings use predictable room names (needs their usage data).

3. **Hidden Keycloak realm `corptools`** (Low, recon): exists on id.northwestregisteredagent.com,
   id.registeredagentsinc.com, id.corporatetools.com (NOT id.epik.com). Serves realms
   epik.com + nwra + rai + corptools on one backend. Clients seen: corptools
   (cartographer.corporatetools.com's client), bronk-builder (confidential — invalid_client
   without secret). registration_endpoint advertised but anonymous registration NOT open
   (404 "Client registration provider not found"). MFA extension not enabled for corptools
   realm (404 {"error":"HTTP 404 Not Found"} = extension present, realm-scoped route off).
   magic-code grant client-locked on corptools + account-console (unauthorized_client);
   bronk-builder needs client secret. Evidence: corptools-realm-probe.json, kc-realm-enum.jsonl.

4. **Feature-flag disclosure surface extension** (supports the existing Medium):
   GET /api/v1/features (281 flags, unauth) now confirmed on 11 ADDITIONAL named-scope
   hosts: at/at.one/at.two.onlineaccount.net, chat/rp/rs/slog/status/sentry/www.ms1/
   webclock/us1.netdata.onlineaccount.net, oauth.at.two.onlineaccount.net,
   v2-api.corporatetools.com, quickpay x3. Evidence: fp-deep-all.jsonl,
   epik-oan-battery.jsonl, ct-services-sweep.jsonl.

5. **S3 presigned download URLs for client documents expire after 432000s (5 days)** (Low-Medium,
   hardening): GET /api/v3/client/client_documents/<id>/download returns a presigned
   corporate-tools-client-documents S3 URL, response-content-disposition=attachment,
   X-Amz-Expires=432000. Any leaked URL (logs/referer/sharing) works 5 days.
   Note: upload validation is solid — content-sniffing (PDF-only enforced at 400), wrong
   doc_type/source rejected, foreign company 404, filenames sanitized server-side
   (RTLO "FDP\u202erev.pdf" stored as "FDP-rev.pdf", traversal "../../" also stored/rejected
   in list view), served as attachment (no inline rendering).
   Evidence: upload-battery-v2.jsonl, upload-doc-records.json.

6. **id.epik.com /auth/realms/master/* → HTTP 418 teapot JSON** (Info): custom WAF rule
   returns {"Type":"Sing-Along","Title":"Little Teapot","Lyrics":...} for master-realm paths;
   brand realms still answer normally. Confirms custom edge rules on the Epik ID host.

## NEGATIVE (verified solid this session — do not re-test)
- Epik Domains API v2 (usersapiv2.epik.com/v2): every endpoint 401 without key; SQLi-looking
  payloads WAF-challenged (403); old v1 API returns "Deprecated method" XML only.
- api.epik.com: 403 nginx on everything (IP-allowlisted internal). adm/con-troll.epik.com 403.
- my.epik.com: default nginx welcome page (vhost misconfig, Info) — no app behind it.
- Epik/RAI Keycloak: client registration closed; registrations page 400 (needs client+redirect);
  no MFA extension on epik.com realm (404 custom); password/magic grants locked.
- kc.epik.com fleet (alpha/alpha2/beta/beta2/delta/epsilon/gamma + metrics.*): behind
  Webscale anti-bot interstitial ("One moment, please...") failing webdriverCheck/
  userAgentCheck/appVersionCheck in headless; all paths 200 HTML. Coverage gap noted honestly.
- onlineaccount.net infra hosts (sentry/webclock/netdata/rp/rs/slog/status/www.ms1): all serve
  the same portal app (same 281 flags); netdata API 403; no unauth holes beyond the flags.
- tokenizer.onlineaccount.net + tokenizertest.corporatetools.com: 503 backend down today
  (named Critical-tier asset currently unavailable — honest coverage note).
- embed.securepay.onlineaccount-payments.com: /embed/v1/{payment_method_form,signup_form,
  cvv_verification_form} all 401 without token. Tokenizer SDK reviewed: origin validation
  correct (event.origin !== baseOrigin rejected; postMessage never uses "*"). securepay root
  RemoteDisconnected (edge drop).
- digitalwallets.corporatetools.com: /api/* uniformly 498 {"error":"Unauthorized"} (auth before
  routing); portal ctapi3 JWT rejected → separate token type (tokenizer-minted). Gated.
- admin.corporatetools.com + ct-reports/scout/notifications*/v2/v2-beta/data-map-client-docs:
  edge-level `{error:"access Denied"}` (VPN-bound, /api/v1/session self-identifies
  "is_vpn_session"). Admin financial-report endpoints discovered in legacy bundle
  (/api/v3/admin/financial_reports/*, credit_wallet_entries, v1_lockdown) are VPN-gated.
- esign.corporatetools.com: /api/health open (status+timestamp only), every other /api/* 404
  catch-all; no route discovery possible unauth.
- qr.corporatetools.com (Dub.co): SPA catch-all on GET; POST /api/links 307 (auth required).
- Legacy v1 login (v2-api + gateway): disabled — uniform 400 "incorrect credentials" for
  real AND nonexistent emails (no enumeration, matches 2fa_disable_legacy_logins flag).
- guest_pay unauth: uniform 400 "These invoices cannot be paid together..." for random
  tokens AND no-token (no enumeration); notify_guest_payment 404 unauth.
- chat.corporatetools.com: 403 Forbidden (admin rules). workflows*/m1/sso/comms: unreachable
  (URLError/NXDOMAIN — stale configs noted in session 2 remain).
- Jitsi moderation: login required for moderator role (no moderator takeover unauth).

## Honest bottom line vs "5 criticals per target"
No Critical or High confirmed this session across the full 178-host sweep. The estate is
consistently hardened at the edge (WAF/bot-gates/VPN-gates) and in the app layer (uniform
errors, server-side scoping, content sniffing). The strongest new finding is the Jitsi
unauth guest join (Medium candidate; would rise to High with proof a real meeting used a
guessable room name). The flagship engagement finding remains the MFA deletion without
re-auth (Medium, CVSS 4.3, session 5).
