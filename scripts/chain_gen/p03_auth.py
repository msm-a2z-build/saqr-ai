"""Phase 03 — Authentication, session, and access control.

The account gate lives here in practice: many steps need real accounts and stop the
chain to ask for them, by role. Outer-behavior steps (what an anonymous visitor can
learn) run first; everything that needs to act as a user waits for the operator's
credentials, exactly as the operator asked: the chain stops, names what it needs,
and continues when the accounts arrive.
"""
from base import PHASE, Seq

s = Seq(3, "FLOW")

FLOW = [
    s("Test username enumeration on login",
      """On the login endpoint, compare responses for a likely-existing username and a
likely-nonexistent one (same password): different error text, different timing
patterns, different response codes. Record the exact responses. A distinguishable
difference is the finding; identical responses within noise is the honest result.""",
      flags={"auth": True}, refs="CWE-204"),
    s("Test username enumeration on registration",
      """Attempt registration with a likely-existing email vs a fresh one: compare
error messages and response timing. Record the exact differences. Email-verified
realms leak membership lists through this door.""",
      flags={"auth": True}, refs="CWE-203"),
    s("Test username enumeration on password reset",
      """Trigger password reset for existing vs nonexistent accounts; compare the
endpoint's immediate response (not the email content you cannot see). Record the
response shapes. Uniform response is the honest pass; differences are the finding.""",
      flags={"mail_feature": True}, refs="CWE-204"),
    s("Map the login rate limiter and lockout policy",
      """Test the login limiter with a small sequence of wrong-password attempts
(5-10, then stop): does it lock, throttle, CAPTCHA, or nothing? Record observed
behavior with counts. No limiter on login is a finding candidate; the exact observed
threshold is the evidence.""",
      flags={"auth": True}),
    s("Test password policy truth vs claims",
      """If registration is public, try registering with weak passwords the policy
should reject (short, common, email-as-password). Record what is actually accepted
and the validation responses. The accepted set is the evidence; the UI's claim is
not.""",
      flags={"auth": True}),
    s("Test the remember-me token lifecycle",
      """If remember-me exists (needs an account), log in with it enabled, record the
token, log out, and test whether the token still works. Non-rotated, non-revoked
remember-me tokens survive logout — record the observed lifecycle precisely.""",
      flags={"auth": True, "cookies": True}, accounts=True, account_kind="web"),
    s("Test login CSRF",
      """Attempt a cross-site login form submission pattern: does the login endpoint
accept a POST without CSRF token, and does it set the session on the requester?
Record the endpoint's requirements. Login CSRF pins victims to attacker sessions —
the mechanics recorded here feed the CSRF family in Phase 05.""",
      flags={"auth": True, "forms": True}),
    s("Test the registration-to-authenticated transition",
      """If registration is public, register one test account per the program rules,
and record exactly what state the new session has: verified or not, role, visible
endpoints. The transition defines the baseline identity every later account-bearing
step uses.""",
      flags={"auth": True}, accounts=True, account_kind="web"),
    s("Test password reset token handling",
      """Request a reset for the test account (needs mail access or the operator's
help), and record: token entropy shape (length, charset), single-use behavior,
expiry behavior, and whether the reset URL host is the target or a parameter. A
token accepted twice or a URL built from a Host header are named candidates with
their evidence.""",
      flags={"mail_feature": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test password change logic",
      """As the test account, change password: does it require the current one, does
it invalidate other sessions, does it invalidate remember-me tokens? Record observed
behavior. Missing current-password checks and surviving sessions are the candidates.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test email change flow",
      """As the test account, change email: is confirmation required on both sides,
does the old email get notified, can the flow be replayed? Record the flow's exact
states. An unconfirmed email change is account takeover via any user-touching XSS
or CSRF.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the invite/registration-by-invite flow",
      """If invites exist, record their token shapes and consumption behavior from
any observable surface (expired link responses, reuse). Token reuse and
guessable-shape tokens are the candidates; actual token forging is not attempted
without evidence of weak randomness.""",
      flags={"auth": True}),
    s("Test logout behavior everywhere it exists",
      """As the test account, log out from every surface (web, API, all-logout if
present): which sessions die, which survive, which tokens keep working? Record per
token type. Survivors are the finding — with their exact requests as evidence.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test account recovery paths for logic gaps",
      """Map every recovery path (reset, security questions, support, identity
proofing). For each, record the trust decisions: what proves identity, what the
operator can socially verify. Logic gaps here are recorded as flow descriptions —
exploitation against real users is out of bounds.""",
      flags={"auth": True}),
    s("Test cross-account state contamination on shared caches",
      """After logging out and in as a different identity (if two accounts exist),
compare cached pages and pre-fetch behavior: does any cached authenticated content
survive identity switches? Record exact URLs and response bodies. Surviving cached
auth content is the web-cache-deception candidate.""",
      flags={"auth": True, "accounts": True, "cache": True},
      accounts=True, account_kind="web"),
    s("Test session fixation acceptance at login",
      """Pre-login, record the session id the app set; post-login, check whether it
rotated. If not rotated, test whether a chosen pre-auth session id survives login.
Non-rotating, attacker-choosable session ids are the fixation finding — record the
exact token lifecycle.""",
      flags={"auth": True, "cookies": True}, accounts=True, account_kind="web",
      refs="CWE-384"),
    s("Test the MFA enrollment flow for bypasses",
      """As the test account, enroll MFA: record the enrollment endpoint's trust
model (can enrollment be skipped, can the flow be aborted after password), and the
backup-code shapes. Enrollment-time bypasses (remember-device abuse, skip buttons)
are recorded with their exact steps.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the MFA verification flow for bypasses",
      """With MFA enabled on the test account, probe the verification state machine:
does the pre-OTP session already see data, can the OTP step be skipped by direct
navigation, is the 'remember this device' token strong? Record every state the flow
exposes before OTP completion.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test OTP verification logic",
      """With the test account's OTP, test: code length and charset (from a real
code), attempt limits, expiry behavior, and reuse. Record the observed limits. An
unlimited-attempt 4-digit code is a finding with the observed counter evidence.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test recovery-code handling",
      """If backup codes exist, record their format, single-use behavior, and
regeneration behavior. Reusable recovery codes and their exposure in responses are
the candidates.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the SSO redirect round-trip",
      """For each SSO provider, walk the redirect chain and record every URL and
parameter (state, redirect_uri, code handling). Record where the app trusts the
return URL. The exact parameter list defines the OAuth probes in Phase 06.""",
      flags={"sso": True}),
    s("Test session termination on password reset",
      """After a successful reset on the test account, check whether prior sessions
were invalidated. Sessions surviving password reset are the takeover-persistence
finding — record which token types survived.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test account deletion completeness",
      """If deletion exists, record what survives: sessions, tokens, API keys,
personal data in responses. Incomplete deletion is a privacy finding candidate;
record exactly what survived where.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the auth flow's error handling under abnormal input",
      """Send malformed inputs through login/register/reset: wrong types, huge
strings, unicode confusables, null bytes. Record whether errors leak stack traces,
internal identifiers, or database shapes. Leak shapes join the register; stack
leaks are findings.""",
      flags={"auth": True}, refs="CWE-209"),
    s("Summarize the authentication surface honestly",
      """Record the auth surface summary: flows tested, findings with evidence,
passes, and what needs accounts that were not provided. The summary names exactly
what the chain still needs if the gate stopped it — the operator's next action is
written here.""",
      flags={"auth": True}),
]

s = Seq(3, "SESSION")

SESSION = [
    s("Record cookie attributes across all cookies",
      """For every cookie the app sets (anonymous and authenticated), record: Secure,
HttpOnly, SameSite, Path, Domain, and prefix (__Host-, __Secure-). Missing Secure
on session cookies and over-broad Domains are the named candidates with the exact
Set-Cookie lines as evidence.""",
      flags={"cookies": True}, refs="CWE-1004"),
    s("Test session cookie scoping against sibling subdomains",
      """If Domain is set broadly, compute which sibling subdomains could receive
the cookie. Record the exposure window (which hosts could read it). Actual
cross-subdomain attacks are out of bounds; the exposure analysis is the finding's
impact statement.""",
      flags={"cookies": True}),
    s("Analyze session token entropy",
      """Collect several session ids (fresh anonymous sessions) and record their
shape: length, charset, structure (timestamps embedded?), increments. Structure
that leaks state or suggests weak generation is the candidate; generation proofs
need either code evidence or many samples — record which you have.""",
      flags={"cookies": True}),
    s("Test JWT signature enforcement",
      """If JWTs are used, take a real token, alter the payload (keep the header),
and submit: does the server verify? Then test alg:none and HS/RS confusion ONLY if
the code map or error behavior suggests the validator accepts them. Each test is
one request; the response decides. Signature bypass is critical — the evidence
must be the accepted tampered token.""",
      flags={"auth_jwt": True}, accounts=True, account_kind="web", refs="CWE-347"),
    s("Test JWT claim enforcement",
      """With a valid token, tamper claims the server should enforce (exp, nbf,
iss, aud, role). Record which claims the server actually checks. exp-ignoring
tokens and role-claim trust without verification are the named candidates.""",
      flags={"auth_jwt": True}, accounts=True, account_kind="web"),
    s("Test JWT key-injection parameters",
      """If the code map showed jku/jwk/kid handling, test each: kid path traversal
candidates and jku URL substitution against a key the run controls, one probe each,
recorded honestly. Only validator-confirmed acceptance counts as a finding.""",
      flags={"auth_jwt": True}, accounts=True, account_kind="web"),
    s("Test session invalidation completeness",
      """As the test account, collect every token type the app issued (session,
refresh, API key, remember-me), then trigger invalidation (logout-all if present).
Test each token after: which still work? Survivors are recorded with their exact
requests.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test session-per-request binding (anti-fixation)",
      """Check whether privileged actions re-bind or re-verify the session (reauth
for sensitive operations). Absent re-verification is context for the CSRF and
logic phases; present re-verification gets recorded as a pass.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test cookie tossing between flows",
      """If sibling-subdomain cookie overlap exists (from the scoping analysis),
record which app flows read which cookie names. The toss analysis is recorded as
exposure; exploitation against third parties is out of bounds.""",
      flags={"cookies": True}),
    s("Test token-in-URL handling",
      """Record whether any flow places tokens in URLs (reset links, invite links,
download tokens). Token-in-URL leaks via Referer, logs, and history — each flow
found is the candidate with its URL shape as evidence.""",
      flags={"auth": True}, refs="CWE-598"),
    s("Test API key generation and revocation",
      """As the test account, generate and revoke API keys: record entropy shape,
whether revoked keys actually stop working, and whether the key list leaks the
full key back. Revocation failures and key re-display are the candidates.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test concurrent session policy",
      """If the app advertises session limits, test them: login from multiple
contexts and record what the policy actually does. Absent advertised limits is
recorded as a pass; broken advertised limits are the finding.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test session expiry truth",
      """Record the session's claimed expiry (cookie Max-Age, docs) and test the
actual server-side expiry with the run's oldest token. Claimed-but-not-enforced
expiry is the candidate with both facts recorded.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test pre-auth session data exposure",
      """Record what the anonymous session can see that should require auth: direct
navigation to known authenticated routes (from the endpoint register) as an
anonymous session. Anything that renders data without auth is the finding; 401s
are the pass.""",
      flags={"endpoints": True}),
    s("Test session reuse across client types",
      """If both web and mobile API surfaces exist, test whether web session tokens
work on the API surface and vice versa. Cross-accepted tokens are surface facts
that widen every other finding's impact — record the acceptance matrix.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the CSRF token model",
      """Record how CSRF tokens are issued and validated: per-request, per-session,
or absent; whether token binding to the session is enforced; whether the token is
required on state-changing requests. Absent or session-independent tokens are the
named candidates for Phase 05's CSRF probes.""",
      flags={"forms": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test SameSite enforcement behavior",
      """From cookie attributes (recorded earlier), compute the cross-site request
behavior each cookie actually gets. Record which state-changing endpoints a
cross-site POST would reach if SameSite is None/Lax-with-GET. This analysis feeds
Phase 05's CSRF probes with reality, not assumption.""",
      flags={"cookies": True}),
    s("Test the authorization header model on the API",
      """Record how the API expects identity: Bearer tokens, cookies, custom headers,
API keys. Where multiple mechanisms are accepted, record the precedence — precedence
confusion is the candidate the access-control probes exploit.""",
      flags={"api": True}),
    s("Test token audience separation",
      """If tokens carry audience/scope claims, record whether web tokens and API
tokens are separated. A shared token across audiences is the finding with the
token's claims as evidence.""",
      flags={"auth_jwt": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Summarize the session surface with findings and passes",
      """Record the session summary: every cookie and token's lifecycle as observed,
findings with evidence, honest passes, and open questions. The digest carries this
forward — later phases reference token behavior constantly.""",
      flags={"auth": True}),
]

s = Seq(3, "ACCESS")

ACCESS = [
    s("Build the role/permission matrix from observed reality",
      """With the provided accounts (roles per operator), record what each role can
actually reach: endpoints, panels, actions. The matrix is observed, not guessed —
each cell carries the request that proved it. This matrix is what the vertical and
horizontal probes test against.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web",
      refs="WSTG-ATHZ"),
    s("Test vertical access control on admin surfaces",
      """As the lowest-privilege provided account, request each admin endpoint and
panel route from the register. Record which answer with data (403/401 expected).
Any admin route serving a plain user is the finding with the exact request as
evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test hidden-admin-parameter access escalation",
      """If the role matrix showed a role field anywhere client-side, test as the
low account whether server endpoints accept role changes (JSON body role=admin on
profile/update). Acceptance that actually escalates is critical — prove with the
escalated session's own subsequent request, and revert immediately.""",
      flags={"accounts": True}, accounts=True, account_kind="web",
      refs="CWE-269"),
    s("Test horizontal access control on object reads",
      """With two provided accounts (if given), record whether account A can read
account B's objects: same endpoint, B's identifiers. Sequential-id objects get
adjacent-id probes; GUID objects get probes only if B's ids leaked somewhere
(recorded in Phase 02). Every successful cross-read is the IDOR finding with both
requests as evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web",
      refs="CWE-639"),
    s("Test horizontal access control on object writes",
      """With two accounts, test whether account A can modify account B's objects:
PUT/PATCH/DELETE with B's ids and A's session. Writes are more sensitive than
reads — one probe per object type, reverted immediately after, with both requests
recorded.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test access control on exports and files",
      """For every export/download endpoint, test cross-account access with the
other account's ids. File and export endpoints often skip ownership checks the UI
enforces — every successful cross-read is the finding with its URL.""",
      flags={"accounts": True, "upload": True}, accounts=True, account_kind="web"),
    s("Test access control behind parameter-based tenant switching",
      """On multi-tenant patterns (org ids in URLs/bodies), test whether the low
account can switch tenant context by changing the org id. Cross-tenant reads and
writes are the finding; the tenant model recorded in Phase 02 defines the probe.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test indirect object reference leaks",
      """From every list endpoint the low account can see, record whether other
users'/orgs' object identifiers leak (in responses, counts, error messages). Leaked
ids feed the horizontal probes — each leak is recorded with its source endpoint.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test access control on the mobile-API surface",
      """Repeat the object read/write probes against the mobile-API surface with
mobile-appropriate auth. Mobile surfaces skipping web checks are the finding — the
acceptance matrix from Phase 03 defines which tokens to use.""",
      flags={"mobile_api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test access control on versioned API paths",
      """For every API version that answers (from Phase 02), repeat the horizontal
read probe. Old versions often lack the newer checks — per-version findings are
recorded separately with their paths.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test access control on GraphQL resolvers",
      """If GraphQL exists (probes come in Phase 06 but ownership matters now),
record whether resolver-level ownership checks exist by comparing two accounts'
query results on shared types. Resolver-level IDOR is recorded for the GraphQL
phase's targeted probes.""",
      flags={"graphql": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test admin-surface enumeration via error differences",
      """As the low account, compare responses for admin endpoints that exist vs
invented ones: 403-vs-404 differences map the real admin surface without touching
it. The map is context for vertical probes — existence leaks are recorded.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test forced browsing into known authenticated routes",
      """As the low account, navigate directly to every authenticated route from the
register the matrix says it should not reach. Record what renders. Data-rendering
routes are the finding; redirects to login/denied pages are the pass.""",
      flags={"accounts": True, "endpoints": True}, accounts=True, account_kind="web"),
    s("Test function-level access on state-changing endpoints",
      """For each state-changing endpoint the low account should not reach, send the
real request shape (from the register). Acceptance that actually changes state is
critical — revert immediately, record both requests.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test data-level filters on list endpoints",
      """On list endpoints, compare the low account's list results against what the
register says exists globally (from public content shapes): does the server filter
or only the UI? Server-side absence of filtering is the finding with the observed
list as evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test access control after role demotion",
      """If the operator permits: as an account whose role changed downward (or a
revoked token), record whether old access survives. Stale-privilege survival is
the finding; immediate cutoff is the pass. Only with operator-provided role
transitions.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test access control on cross-feature boundaries",
      """Where features intersect (comment on any object, share to any org, attach
to any record), test whether the low account can attach its data to objects it
does not own. Cross-boundary attachments are the finding — the code map's missing
ownership filters predicted exactly these.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Summarize the access-control verdicts per matrix cell",
      """Record the access-control summary: matrix, per-cell verdicts (enforced,
broken with evidence, untestable without accounts), and the account asks that
remain. If the gate stopped the chain for more roles, this summary is the ask.""",
      flags={"auth": True}),
]

s = Seq(3, "OTP")

OTP = [
    s("Probe the OTP entry point's response shapes",
      """On the OTP/2FA verify endpoint (anonymous-reachable surface), compare
responses: wrong code, expired code, correct-length-but-wrong code, right code
wrong user. Record the response matrix. Distinguishable responses (user exists,
code expired) are the enumeration candidates.""",
      flags={"mfa": True}),
    s("Test OTP attempt limiting",
      """With a real OTP flow the operator authorized, send a bounded sequence of
wrong codes (10-20) and record whether attempts are limited, the session locks, or
nothing happens. Unlimited attempts on a short code is the finding with the
observed counter behavior as evidence.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test OTP expiry and reuse",
      """With the test account's OTP, record expiry behavior (wait past expiry,
retry) and single-use enforcement (replay the accepted code). Replayable or
long-lived codes are the candidates with both observations.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test OTP verification race window",
      """Send N parallel verify requests with the same valid code (N small, per the
rate rules) and record whether more than one succeeds. Double-acceptance is the
race finding — the code phase tests this pattern on other endpoints too.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the pre-OTP session state",
      """Record (from the enrollment/verification flow map) what the session can do
between password and OTP: which endpoints return data with the pre-OTP session.
Data access before OTP completion is the bypass finding with the exact endpoints.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test OTP brute-force via response timing",
      """If attempts are limited but not atomic, test whether the limiter can be
reset (new session, cookie refresh) and record the reset behavior. Limiter-reset
via session refresh is the finding — bounded tests only, honest counts.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the MFA-disabling flow's trust model",
      """As the test account with MFA, record what disabling requires: password
only, current OTP, support contact? Password-only disabling is the finding
candidate — one factor down means both are down.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test device-remember token strength",
      """If 'remember this device' exists, record the token's shape and whether it
survives logout/password change. Weak remember tokens defeat the second factor —
the token lifecycle is the evidence.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test OTP transmission channel logic",
      """Record how codes are delivered (email, SMS) and whether the delivery
endpoint leaks the code in responses or logs (from the code map). Server-side
code leakage is the finding; delivery-channel choice is context.""",
      flags={"mfa": True, "mail_feature": True}),
    s("Summarize the OTP surface",
      """Record the OTP summary: limits observed, bypasses found with evidence,
passes, and the exact remaining asks. The auth phase closes here — the digest
carries its verdicts.""",
      flags={"mfa": True}),
]

STEPS = FLOW + SESSION + ACCESS + OTP

PHASE_DEF = PHASE(
    3, "Authentication, Session, and Access Control",
    "Every way identity is earned, carried, and enforced — tested with real accounts "
    "the operator provides, and honestly recorded when none exist.",
    STEPS)
