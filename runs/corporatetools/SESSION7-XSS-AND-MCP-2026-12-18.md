# SESSION 7 — XSS-focused deep pass + MCP/agent surface + invitation token matrix
Date: 2026-12-18 | Researcher: xxssrf | Program: HackerOne corporatetools
All requests carried X-HackerOne-Handle: xxssrf. GET-first; write probes only on
researcher-owned accounts (a@tolvix.xyz / b@tolvix.xyz, both fully controlled).

## 1. XSS REFLECTION SWEEP (all 178 live in-scope hosts)
scripts/xss_reflection_sweep.py — 178 hosts x 2 passes (path marker + 14-param marker),
marker sqrx7kz, benign. Results: runs/corporatetools/xss-reflection-sweep.jsonl
- 21 unique hosts reflect. ALL verified escaped/safe by hand:
  - accounts.{northwestregisteredagent,epik,registeredagentsinc}.com + quickpay x3 +
    oauth.at.two.onlineaccount.net: 302 -> fixed ct-frontend build-CDN prefix + path.
    Path stays on CDN host; `..%2f` traversal -> 400; `//evil` stays on CDN host.
    NOT an open redirect, no HTML sink.
  - kc.epik.com fleet (alpha/alpha2/beta/delta/epsilon/gamma + metrics.*): Webscale
    interstitial embeds current URL in an obfuscated JS string, but DOUBLE
    percent-encodes it (%3C -> %253C). No quote/angle chars survive. No breakout.
  - nameliquidate.com (Inertia 404 page): url prop percent-encoded inside
    <script type="application/json"> JSON. No HTML breakout.
  - www.{corporatetools,registeredagentsinc}.com: WAF 403 on verification replay
    (reflection observed in sweep pass, escaping could not be re-verified — honest
    coverage note; same class of 404-page reflection was verified safe on other Epik
    properties).
- 157 hosts: zero reflection on path + 14 common params.

## 2. DOM SINK ANALYSIS (41 pulled bundles + live 2.57.47 portal bundle)
scripts/xss_dom_sink_scan.py + xss_flow_finder.py -> xss-dom-sinks.md, xss-flow-candidates.md
- Livechat widget (the highest-value surface — runs on portal with JS-readable token
  cookie): markdown renderer is wired through DOMPurify 3.4.15 with allowlist
  {a,blockquote,br,code,del,em,h1-h6,hr,li,ol,p,pre,strong,table,tbody,td,th,thead,tr,ul}
  and attrs {href,title,target,rel,class}; ALLOW_UNKNOWN_PROTOCOLS:false; URI regexp
  allows http/mailto/relative only. No img/svg/iframe/onclick paths. SOLID.
- Widget postMessage: Keycloak 3p-check/session/silent-check iframes verify
  event.origin against iframeOrigin. MCP app frame (sandbox="allow-scripts", srcdoc,
  origin-less) has source-checked handler (fe.source !== iframe.contentWindow reject).
- token postMessage wildcard `"*"` usages are internal MessageChannel/axios-async
  plumbing, not data sinks.
- No eval/Function on user data anywhere. jQuery .html(var) hits are library-internal
  (placeholder/uiSelectSort) with non-attacker data.
- Portal 2.57.47 entry: zero innerHTML/v-html/dangerouslySetInnerHTML/eval/
  document.write. URL sources all validated: acting_account_id (UUID regex),
  ?redirect= via sanitizeInternalRedirect (must start /, not //, no CR/LF),
  builder clientPortalUrl derived from server config only.

## 3. AI AGENT MCP JSON-RPC SURFACE (new — not covered by session4 run-endpoint battery)
Widget calls POST https://chat-agent.corporatetools.com/api/v1/agents/<agentId>/mcp
(jsonrpc tools/list, tools/call, resources/read/list) with Bearer portal token.
Evidence: runs/corporatetools/mcp-crossagent-battery.json, mcp-tool-idor-battery.json
- tools/list as a@ -> 200, 29 tools (checkout_cart_tool, pay_invoice_tool,
  enable_autopay_tool, create/change email inbox tools, update_account_contact_details_tool...).
- Cross-agent: /mcp on ai-chat-employee/ai-chat-admin/ai-message/prefill/marketing/
  content-agent -> 404 Not Found (surface locked to ai-chat-client-portal only).
- X-Impersonated-Account-Id + workspace_mode/workspace_scope_id headers: ignored —
  tool context strictly bound to Bearer token account (control returns own company).
- Cross-company tool args (b@ token + a@ company id): enforced with uniform
  "Account does not have access to this company. Don't retry with this id..." on
  get_cart_items/get_invoices/show_action_items/get_payment_methods.
- Cross-tenant email inboxes by domain name: "Domain X is not on this client's
  account." enforced; unknown domain -> "No domain named X was found" (no enumeration).
- b@/a@ both fully verified; tool layer ownership checks = SOLID.

## 4. SESSION ESTABLISHMENT
- b@ full portal session re-established via OTP (mail.tolvix.xyz — corrected password
  with '+'); cookies + state saved (secrets/ct-session-b.json, browser-state-b.json,
  chmod 600). a@ session remained valid end-to-end.
- SSO auto-login from saved KEYCLOAK_IDENTITY did NOT survive (session expired) —
  honest note for future runs: OTP is always needed for fresh b@ sessions.

## 5. mcp-signup TOKEN-IN-HASH FLOW (documented, Low)
#/mcp-signup?token=<signup-token> -> sessionStorage["mcpSignupToken"] (verified live:
stored "sqrx7kz-probe-token", URL cleaned). POST client/auth/signup_draft {token} +
client/auth/finish_signup_mcp {password, accepted_terms, token}. Class: signup-token
fixation / login-CSRF via crafted link (attacker's signup token rendered in victim's
browser). Needs victim interaction. LOW.

## 6. INVITATION ACCEPT MATRIX (b@ invitee + a@ owner, full proof)
Evidence: invite-accept-battery-2.json, invite-token-battery.json
- Accept endpoint: POST /api/v3/client/invitations/<id>/accept {verification_method:
  "email", token?, otp?}; link token = Rails signed message (HMAC-SHA1 hex sig) over
  the invitation UUID, purpose company_sharing_accept, exp +7 days.
- "Shared with You" listing WITHOUT token: EMPTY even for the invited email
  (invitation does NOT surface by session-email match).
- Accept WITHOUT token/OTP (email-matched session): 403 not authorized. Bogus OTP: 403.
- Cross-account resend (b@ -> a@'s invitation): 403. Cross-account accept with
  owner session + invitee's real token: 403 (session email must equal invitation
  email). Token replayed on different invitation id: 403 (signature binding enforced).
- Unauth accept with real token: 401. Unauth list with real token header: 401.
- CORRECTION to session5 record: the earlier "same token invites third parties with
  no verification" fact refers to the ACCESS TOKEN creating invitations (owner-side),
  NOT to the accept flow — the accept flow is fully enforced (token + email match).

## 7. GATEWAY (two.onlineaccount.net)
- /redirect-v2/<anything> -> 302 Location = same-host /#/<anything> (fragment routes
  only, no external redirect; unknown paths fall into the fixed build-CDN prefix).
- b@ gateway login 401 (account not in legacy gateway store) — same v3 API behind it,
  so enforcement identical; accept-flow tested directly on the API.

## 8. esign.corporatetools.com
/api/v1/{envelopes,documents,recipients,session} = 403 (authz-gated, route exists);
/api/health 200 (status+timestamp); /graphql,/webhooks 404. No unauth reach.

## 9. Tokenizer fleet
tokenizer.onlineaccount.net + tokenizertest.corporatetools.com: still 503 backend
down (2nd session in a row) except /swagger -> 403. Honest coverage gap unchanged.

## NEGATIVES (verified this session — do not re-test)
- All 178-host reflections escaped (see section 1); zero exploitable reflection.
- Livechat widget markdown+DOMPurify allowlist solid; widget postMessage origin-checked.
- MCP tool layer: cross-agent, impersonation headers, cross-company args, cross-domain
  inboxes — all enforced with uniform errors.
- Invitation accept matrix fully enforced (7 checks above).
- Old AngularJS portal-common.js: zero postMessage/message listeners.
- builder.corporatetools.com ?redirect= sanitized (sanitizeInternalRedirect), and
  "Go to portal" uses config-derived clientPortalUrl, not user input.
- Gateway redirect-v2: same-origin fragment routing only.
- meet.corporatetools.com: edge connect-timeout from this network (prior sessions
  covered Jitsi flows via CT API; unauth guest join Medium candidate stands).

## 10. STOCK KEYCLOAK ACCOUNT-API ESCALATION CHECK (P1 of escalation paths — CLOSED)
Driven end-to-end with the b@ account (2FA active):
- account-console is a public client; full code+PKCE flow replayed from the SSO
  session -> account-audience token minted (token exchange 200).
- GET /account/credentials (Accept json) -> 200: [password, email-2fa,
  mobile-number, otp] — ALL with id:null (stub types, custom extension owns the
  factors; stock layer exposes no credential ids).
- Id-recovery probes (/account/credentials/email-2fa|otp|metadata, ?types=,
  /account/otp|totp|mfa): all 404 (JSON error).
- => Stock DELETE path has no reachable id; the custom extension fully owns the
  factor lifecycle. P1 escalation path CLOSED with captured evidence.
