"""Phase 05 — Logic and state: where the server's own rules are the vulnerability.

The code map's business-rule inventory aims this phase. IDOR probes use the
operator's own accounts only; race probes stay bounded; SSRF probes use the
run's callback channel only where the program permits one. The register's
decisions are behavioral facts, never wishful exploitation.
"""
from base import PHASE, Seq

s = Seq(5, "IDOR")

IDOR = [
    s("Build the object-id inventory from the provided accounts' data",
      """With the provided accounts, enumerate the object ids each account owns or
can see (lists, exports, API responses). Record the id shapes: sequential,
GUID, slug. Sequential shapes define the probe space; GUID shapes note where
ids leak (Phase 02's register).""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe sequential-id object reads across accounts",
      """For each object type with sequential ids, request adjacent ids with each
provided account and record which foreign objects return with real content.
Every returned foreign object is the IDOR finding with both requests as
evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web", refs="CWE-639"),
    s("Probe sequential-id object writes across accounts",
      """For each writable object type, attempt modification of a foreign object
with a harmless field change, then revert. Acceptance that persists is the
finding — the before/after responses are the evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web", refs="CWE-639"),
    s("Probe deletion authorization across accounts",
      """For deletable object types, attempt foreign-object deletion via the
API shape, observing the response (and NOT confirming destructive deletion on
production data — a 200 to a dry-run-shaped request is recorded, destructive
confirmation is not).""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe leaked-GUID object access",
      """For GUID-keyed objects whose ids leaked (from lists, error messages,
exports), request the leaked foreign GUIDs with the other account. Returned
foreign content is the finding — the leak source and the access request are
both evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe export/download references across accounts",
      """For export/download endpoints, test the other account's references
(ids, tokens, file names). Served foreign exports are the finding — exports
often carry whole-account data, so the impact statement is bigger.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe message/attachment references across accounts",
      """For messaging/attachment surfaces, test cross-account references (ids
in URLs, attachment tokens). Served foreign attachments are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe per-object sharing tokens across accounts",
      """Where objects have share tokens, record token entropy (from the
randomness inventory) and test whether shared-token access exceeds the shared
scope (unshared objects of the same owner via token tampering).""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe cross-role object access (admin-shaped data as user)",
      """With role-differentiated accounts, test whether user-level requests to
admin-owned objects return content (the vertical/horizontal intersection).
Returned admin data at user privilege is the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe object access via bulk endpoints",
      """For bulk/list operations accepting multiple ids, test foreign ids
inside the bulk payload. Bulk handlers often skip per-item authorization —
per-item foreign returns are the finding.""",
      flags={"accounts": True, "api": True}, accounts=True, account_kind="api"),
    s("Probe object access on mobile-API shapes",
      """Repeat the cross-account probes on the mobile surface with mobile auth
(acceptance matrix). Per-surface verdicts — mobile surfaces skipping web
checks are the finding.""",
      flags={"mobile_api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Probe object access through pagination manipulation",
      """On paginated lists, test whether pagination parameters (offset, cursor)
reveal foreign objects beyond the account's scope. Foreign rows in lists are
the finding — filter-absence per Phase 03's data-level tests.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe object access via search across accounts",
      """On search endpoints, test whether foreign objects appear in results for
the low account when queried by exact ids/titles. Foreign objects in search
results are the finding.""",
      flags={"search": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Probe object access via GraphQL resolvers",
      """Where GraphQL exists, query shared types with foreign ids from the low
account. Returned foreign nodes are the resolver-level finding — the operation
list from Phase 02 supplies the queries.""",
      flags={"graphql": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Probe reference-id tampering in workflow actions",
      """For workflow actions (approve, assign, transfer) that take object
references, test foreign references in the action payload. Actions applied to
foreign objects are the finding — the state change is the evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe file-reference IDOR in previews and thumbnails",
      """For preview/thumbnail endpoints that take file ids, test foreign file
references. Served foreign previews are the finding — previews sometimes skip
the checks the download path has.""",
      flags={"upload": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Probe audit/log endpoints for cross-account data",
      """For audit/log/history endpoints, test cross-account references in
queries. Foreign audit rows are the finding — audit trails often leak other
users' activity.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Probe notification/reference endpoints for cross-account data",
      """For notifications and activity feeds, test whether foreign events leak
ids and content (per-user filtering absence). Foreign events are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Record the IDOR verdict matrix",
      """Record the IDOR register: object types × accounts × verdicts, each
verdict with its request pair. The matrix is the phase's product — chaining
steps use it to build the multi-step exploits.""",
      flags={"accounts": True}),
]

s = Seq(5, "LOGIC")

LOGIC = [
    s("Inventory the money-touching flows from the code map",
      """List every flow with money attached (checkout, subscription, refund,
coupon, invoice, credit) from the code map's business-rule inventory. Each
flow gets its rule set recorded: what the code says must hold. The probes
below attack exactly these rules.""",
      flags={"payment": True, "code": True}),
    s("Test price tampering on client-supplied amounts",
      """Where amounts come from the client (API bodies, hidden fields), test a
harmless modified amount on a sandbox/test purchase path only (per operator
permission) and record whether the server honors the client value. Honored
client amounts are the finding — production purchases are NOT made.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test quantity and unit manipulation",
      """Test negative quantities, zero, fractional units, and overflow values
in cart/update flows (sandbox paths), and record server acceptance and
computed totals. Accepted negative quantities are the finding.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test coupon and discount stacking",
      """Apply coupons in combinations (multiple codes, reuse after removal,
expired code replay) and record what the server accepts. Accepted invalid
combinations are the finding with the final totals as evidence.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test currency and rounding logic",
      """Where currency selection exists, test switching currency mid-flow and
rounding behaviors (fractions at boundaries). Recorded computations that
contradict the code map's stated rules are the finding.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the refund/void state machine",
      """Test refund flows' states (refund after refund, void after refund,
partial-then-full) with sandbox transactions only, and record what the server
accepts. Accepted impossible states are the finding.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test quota and limit enforcement",
      """From the rule inventory, test every limit (API quotas, upload counts,
invitation limits, free-tier caps) at and beyond its boundary with the test
account, recording where enforcement actually happens. Absent enforcement is
the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test entitlement gates on features",
      """For plan-gated features, test direct endpoint access with a free-tier
account (the UI's gate vs the server's gate). Server-side missing gates are
the finding — the matrix's feature list defines the probes.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test workflow state-machine bypasses",
      """For multi-step workflows (onboarding, KYC, approvals), test skipping
and reordering steps by direct endpoint access. Accepted out-of-order states
are the finding with the state trace.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test approval flows for self-approval",
      """Where approvals exist (org admin approving member actions), test
self-approval shapes (the same account approving its own request) where the
role model permits. Accepted self-approval is the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test duplicate-resource creation races (honest single-run)",
      """Test whether the server accepts duplicate creations (same email
register, same unique slug) via sequential attempts, recording dedup
behavior. Race-based duplicates are Phase RACE's probes; this step records
sequential dedup truth.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test transfer/invite ownership semantics",
      """For transfers and invites, test transferring to nonexistent users,
inviting yourself across orgs, and re-inviting revoked members. Accepted
invalid transfers are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test trial/plan boundary manipulation",
      """Where trials exist, test trial-extension shapes (re-register under the
same identity markers the app uses) ONLY via observations of server-tracked
identity (no disposable identity farming without operator permission). Recorded
server-trust facts are the finding basis.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test comment/vote/interaction limits",
      """For interaction features, test rate/limit enforcement (votes, reactions,
repeated actions) with bounded counts, recording where limits actually apply.
Absent server-side limits are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test order/status transitions client-side control",
      """Where order states move via client calls (cancel, ship), test calling
out-of-model transitions directly. Accepted invalid transitions are the
finding with the state trace.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test multi-currency/tax computation consistency",
      """Where tax/fees compute server-side, test edge inputs (addresses that
flip rates, quantities at boundaries) and record computations that contradict
the stated rules. Contradictions are the finding.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test gift/credit balance flows",
      """Where balances exist (credits, gift cards), test negative-value
applications, balance-then-cancel flows, and balance stacking. Accepted
balance-increasing invalid flows are the finding.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test subscription tier downgrade data retention",
      """Test what remains accessible after downgrade (sandbox plan changes):
features that should gate but don't are the finding — the entitlement matrix
defines what should gate.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test cancellation-then-consume flows",
      """Test consuming a resource then cancelling the transaction that bought
it (sandbox paths): accepted consume-then-cancel is the finding with the
timeline as evidence.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test email/username uniqueness enforcement",
      """Test registration with case-variant, plus-addressed, and
unicode-confusable duplicates of existing names. Accepted near-duplicates that
defeat the uniqueness rule are the finding.""",
      flags={"auth": True}),
    s("Test role-assignment through invite flows",
      """Where invites carry roles, test invite payloads with elevated roles
(invite as admin from a member account). Accepted elevation via invite is the
finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test API-rate-limit quota accounting",
      """Record whether quota accounting is per-key, per-user, per-IP, or
absent, by observing quota headers/errors under bounded bursts. Per-IP-only
accounting for per-user limits is the finding.""",
      flags={"api": True}, sets=["rate_limit"]),
    s("Test file-export data completeness versus entitlement",
      """Test whether exports include data the account should not see (fields
trimmed in UI but full in export). Full-data exports to under-privileged
accounts are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test business-logic bypass via parameter echoing",
      """Where the app echoes parameters into state (status updates by string),
test alternative value shapes (case, synonyms, numeric vs string). Accepted
alternative shapes that change state are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Record the business-logic findings with rule references",
      """Record the logic register: rule (from code map), probe, verdict,
evidence. Every finding cites the rule it broke — that citation is what makes
logic findings real to the triager.""",
      flags={"code": True}),
]

s = Seq(5, "RACE")

RACE = [
    s("Identify the race-susceptible state operations",
      """From the rule inventory, name the operations where double-execution
matters (redeem, withdraw, vote, OTP consume, coupon apply, invite accept).
Each is a candidate with its endpoint recorded.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test bounded parallel requests on the top candidate",
      """For the top candidate, send a small parallel burst (3-5 requests, one
state-changing payload each, rate rules respected) and record how many
succeeded. Multiple successes on a once-only operation is the finding — the
burst size and the success count are the evidence.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test single-packet-style parallelism where the edge allows",
      """Where the edge coalesces sequential requests, test whether parallel
connections still interleave (bounded burst again), recording success counts.
This distinguishes true atomicity from sequential-only defenses.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test OTP/coupon consume race specifically",
      """For once-only codes, race the consume endpoint with a small burst and
record multi-acceptance. Multi-accepted single-use codes are the finding.""",
      flags={"mfa": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test balance-deduction ordering",
      """For balance-consuming operations, race two bounded operations that
together exceed the balance and record whether both land. Both-landing is the
finding — sandbox balances only.""",
      flags={"payment": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test limit-reset races on quota endpoints",
      """At a quota boundary, race the boundary-crossing request with the
reset/refresh behavior and record over-quota acceptance. Over-quota acceptance
is the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test registration uniqueness races",
      """Race duplicate registrations for the same unique identifier (harmless
name) and record whether multiple accounts land. Multiple lands are the
finding.""",
      flags={"auth": True}),
    s("Test file-upload name collision races",
      """Race same-name uploads and record whether mixed-content collisions
land (one account's content under another's name). Landed collisions are the
finding.""",
      flags={"upload": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test workflow-state transition races",
      """Race opposing transitions (cancel while approving) and record the
final states. Inconsistent final states are the finding — the state machine's
rules say which are impossible.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Record the race findings with burst methodology",
      """Record the race register: operation, burst methodology, success counts,
and the state evidence. Every finding states its bounded methodology — the
honesty of the burst is what makes the finding credible.""",
      flags={"accounts": True}),
]

s = Seq(5, "SSRF")

SSRF = [
    s("Inventory the outbound-request surfaces",
      """From the sink inventory and feature map, list every feature the server
fetches on behalf of user input: URL previews, imports, webhooks, avatars,
integrations, callback validators. Each is a probe target with its parameter
recorded.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Establish the callback channel the program permits",
      """Record the callback channel this run may use (operator-provided
listener, permitted public endpoint). Without a permitted channel, the blind
probes below record 'skipped — no callback channel' honestly.""",
      flags={"webhook": True}),
    s("Test basic external callback on each surface",
      """For each surface, send the run's permitted callback URL and record
callbacks with their source IPs. Callback arrival is the SSRF surface proof —
the source IP tells whether the server or an edge fetched.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test scheme handling on fetch parameters",
      """On each surface, test scheme shapes (file://, gopher://, dict:// only
where the stack evidence suggests them) with safe targets, recording
accept/reject per scheme. Scheme acceptance narrows the exploit path.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test IP-literal bypasses against the allowlist",
      """Where host validation exists, test the documented shapes: decimal IP,
octal, IPv6-mapped, DNS-names-that-resolve-internal (only with operator
permission for internal-adjacent targets). Behavior differences are recorded
without touching real internal services.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test redirect-following as the bypass",
      """Where direct targets are blocked, test the redirect shape: callback
host that 302s to an internal-named address, recording whether the server
follows. Followed redirects are the finding — the callback log is the
evidence.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test DNS-rebinding susceptibility with the code's own checks",
      """Where validation is name-based without pinning (from the sink
verdicts), record the rebinding susceptibility with the code evidence — the
live rebinding test runs only with the operator's explicit permission.
Code-grounded susceptibility is the honest finding here.""",
      flags={"code": True, "webhook": True}),
    s("Test metadata endpoints only via the code's own evidence",
      """Where the target's cloud evidence exists, record which metadata
addresses the outbound code could reach — live metadata requests happen ONLY
with explicit operator permission, because they are the real credentials'
surface. The code-grounded record is the finding basis.""",
      flags={"cloud": True, "webhook": True}, refs="CWE-918"),
    s("Test blind SSRF via timing differentials",
      """Where callbacks cannot fire, test timing differentials (resolvable
names vs unresolvable, allowed vs blocked ports) with bounded counts and
record repeatable differences. Repeatable timing differences are the blind
SSRF evidence.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test SSRF via file-upload URL fields",
      """Where uploads accept remote URLs, test the callback shape per the
upload register's import surfaces. Callback arrival through upload-fetch is
the finding.""",
      flags={"upload": True, "webhook": True}, refs="CWE-918"),
    s("Test SSRF via webhook validation features",
      """Where webhook validators exist (the feature that 'checks' a URL),
test the callback shape and internal-named shapes with permission. The
validator itself fetching attacker URLs is the finding.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test SSRF via document/media importers",
      """Where importers fetch documents (RSS, CSV-by-URL, media), test
callback shapes and redirect shapes per surface. Per-surface verdicts
recorded.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test partial SSRF via response surfacing",
      """Where fetch results surface in responses (previews render content),
test internal-address shapes only with operator permission, and record the
surfaced content boundaries. Surfaced internal responses are the finding.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test fragment/query manipulation past validators",
      """Where validators parse and re-join URLs, test fragment/query tricks
(@ in host, # splits, ? splits) that change the actual resolved host while
passing validation. Resolved-host differences (from callback logs) are the
finding.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test port-scan behavior via fetch timing only with permission",
      """Where SSRF is proven on a surface, record whether port differences are
observable via timing (bounded, 2-3 ports, operator permission). Timing-
observable port states extend the finding's impact statement.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test SSRF through redirect chains of the target's own open redirects",
      """Where the header register found open-redirect candidates, chain them:
callback → target's own redirector → internal shape, recording whether the
chain lands. Chained landing via the target's own redirectors is the finding.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test request-smuggling-adjacent fetch manipulation",
      """Where the stack evidence suggests H2/H1 desync potential (from Phase
01's protocol notes), record the susceptibility with its evidence — live
smuggling probes run only with explicit permission since they touch the
edge's integrity.""",
      flags={"cache": True}, refs="CWE-444"),
    s("Test PDF/image generator URL fetching",
      """Where converters fetch URLs (PDF from URL, og-image generators), test
callback shapes per the surface. Callback arrival through converters is the
finding.""",
      flags={"webhook": True}, refs="CWE-918"),
    s("Test webhook egress restrictions honestly",
      """Record which destinations the webhook feature allows/rejects (public
IPs, internal ranges, localhost shapes) with bounded tests. The restriction
matrix is the record — unrestricted egress is the finding.""",
      flags={"webhook": True}),
    s("Test callback data exfil boundaries",
      """Where callbacks fire, record what the request carries (headers, body
secrets like signed URLs). Leaked internal data in callbacks is the finding —
the callback log is the evidence.""",
      flags={"webhook": True}),
    s("Record the SSRF verdict matrix with channel evidence",
      """Record the SSRF register: surfaces, probes, callback evidence, timing
evidence, code-grounded susceptibilities, and the permission boundaries that
were respected. The matrix feeds the chaining phase's exploit designs.""",
      flags={"webhook": True}),
]

s = Seq(5, "CSRF")

CSRF = [
    s("Test CSRF token enforcement on state-changing endpoints",
      """For each state-changing endpoint, send the request without the CSRF
token (and with an invalid token) and record acceptance. Acceptance without a
token is the finding — the exact request is the evidence.""",
      flags={"forms": True, "accounts": True}, accounts=True, account_kind="web",
      refs="CWE-352"),
    s("Test CSRF token binding to the session",
      """Where tokens exist, test whether a token from session A works in
session B (two provided accounts). Session-independent tokens are the
finding.""",
      flags={"forms": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test Referer/Origin-based enforcement only",
      """Where enforcement is Referer/Origin checks, test missing headers,
foreign origins, and origin-shaped lookalikes. Accepted foreign-origin
requests are the finding.""",
      flags={"forms": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test CSRF on JSON endpoints",
      """Test whether JSON state-changing endpoints require tokens or CORS
enforcement (cross-site form posts with text/plain shapes). Accepted text/plain
JSON posts are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test CSRF on logout and preference flips",
      """For low-sensitivity state changes (logout, theme), test cross-site
shapes and record acceptance. Low-severity CSRF is recorded honestly at low
severity.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test SameSite cookie coverage for cross-site posts",
      """From the cookie attribute record, compute which state-changing
endpoints a cross-site POST reaches (cookies attached per SameSite). Reached
endpoints without token enforcement are the CSRF findings.""",
      flags={"cookies": True}, refs="CWE-352"),
    s("Test login-CSRF and session-pinning shapes",
      """Test cross-site login posts (from the auth flow map) and record
whether the session pins to the attacker's credentials. Pinned victims are
the finding.""",
      flags={"auth": True}, refs="CWE-352"),
    s("Record the CSRF verdict matrix",
      """Record the CSRF register: endpoints, enforcement model, bypasses,
honest passes. Every finding names the enforcement gap it used.""",
      flags={"forms": True}),
]

s = Seq(5, "MASS")

MASS = [
    s("Compare UI-sent fields against API-accepted fields",
      """For each update/create endpoint, record the fields the UI sends versus
the fields the serializer accepts (from docs/code). Extra-accepted fields are
the mass-assignment candidate list.""",
      flags={"api": True, "code": True}),
    s("Test extra-field acceptance on registration",
      """Register (test account) with extra fields (role, is_admin, verified,
plan) and record whether the server applies them. Applied elevation fields
are the finding — the account's subsequent state is the evidence.""",
      flags={"auth": True}, accounts=True, account_kind="web", refs="CWE-915"),
    s("Test extra-field acceptance on profile/settings updates",
      """As the test account, PATCH profile/settings with extra fields and
record application. Applied fields are the finding per field.""",
      flags={"accounts": True}, accounts=True, account_kind="web", refs="CWE-915"),
    s("Test extra-field acceptance on object creation",
      """For object creation endpoints, test extra fields (owner_id, org_id,
status) and record application. Applied ownership fields are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api",
      refs="CWE-915"),
    s("Test nested-object injection in accepted bodies",
      """Where serializers accept nested objects, test nested owner/permission
shapes and record application. Applied nested elevations are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test field acceptance through different content types",
      """Repeat the extra-field probes across accepted content types (form vs
JSON) — serializers differ per parser. Applied fields via the alternate
parser are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test batch/bulk payloads for field merging",
      """Where bulk endpoints accept arrays, test per-item extra fields and
record application. Applied per-item fields are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Record the mass-assignment verdicts",
      """Record the mass-assignment register: endpoints, applied fields,
evidence. The register feeds the chaining phase — applied elevation fields
are chain material.""",
      flags={"api": True}),
]

s = Seq(5, "WORKFLOW")

WORKFLOW = [
    s("Map the state machines the code declares",
      """From the code map, record each workflow's declared states and
transitions (order flows, KYC, approvals, subscriptions). The declared model
is what the probes below test against.""",
      flags={"code": True}),
    s("Test skipped-step acceptance on each workflow",
      """For each workflow, attempt the final state call without intermediate
steps. Accepted skips are the finding with the state trace.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test reversed-step acceptance",
      """Attempt transitions in the wrong order (consume before pay, approve
before submit). Accepted reversals are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test state conflicts between parallel sessions",
      """From two sessions of the same account, drive opposing states and
record the final state and any data corruption visible. Corrupting finals are
the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test workflow ownership across users",
      """Test whether another account can drive a workflow's transitions on
objects it does not own (the IDOR matrix's write rows apply here). Applied
foreign transitions are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test retry/replay of completed transitions",
      """Replay completed transitions (idempotency check) and record
double-effects. Double-applied effects are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test cancellation semantics across dependencies",
      """Cancel a parent resource and test whether children remain accessible
(orphaned access). Accessible orphans are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test cross-feature state assumptions",
      """Where features assume other features' states (exports assuming paid
plan, integrations assuming verified email), test the assumption directly.
Broken assumptions with real effects are the finding.""",
      flags={"accounts": True}, accounts=True, account_kind="web"),
    s("Test time-based state manipulation",
      """Where states depend on time (trial expiry, token windows), test
server-trust boundaries honestly (no clock manipulation of the operator's
production data) — recorded as code-grounded susceptibilities where the code
map shows the trust.""",
      flags={"code": True}),
    s("Record the workflow verdicts against the declared model",
      """Record the workflow register: workflow, declared transition, probe,
verdict. The declared-model citations make these findings real to triagers.""",
      flags={"code": True}),
]

STEPS = IDOR + LOGIC + RACE + SSRF + CSRF + MASS + WORKFLOW

PHASE_DEF = PHASE(
    5, "Logic and State",
    "IDOR, business rules, races, SSRF, CSRF, mass assignment, and workflow "
    "state machines — the server's own rules tested against the code map's "
    "declared model.",
    STEPS)
