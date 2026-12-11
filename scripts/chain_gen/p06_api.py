"""Phase 06 — APIs, GraphQL, WebSockets, gRPC, OAuth, and the mobile surface.

The API registers from earlier phases (docs, versions, parameters, operations,
message shapes) aim every probe here. Same rules as everywhere else in the
chain: bounded requests, real evidence, honest passes — and the account gate
asks the operator when a probe needs a role it does not have.
"""
from base import PHASE, Seq

s = Seq(6, "REST")

REST = [
    s("Parse the OpenAPI contract as the probe map",
      """Where OpenAPI/Swagger exists, record every operation with its
authentication requirement, parameter types, and response models. The contract
is the probe map — endpoints missing from the UI but present in the contract
are the first targets.""",
      flags={"api_docs": True}, sets=["api"]),
    s("Test verb tampering on authenticated endpoints",
      """For protected endpoints, test alternate verbs (GET on POST-only routes,
POST on GET-only) and record which verbs bypass method-level auth checks.
Bypassing verbs that return data are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test content-type confusion on API endpoints",
      """Send identical operations as JSON, form, and XML where accepted;
record parser differences (missing validation in one parser). Parser-skipping
validation is the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test API version skew for dropped protections",
      """For every live version, repeat one representative auth and one IDOR
probe; record per-version results. Older versions missing newer checks are
the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test undocumented endpoints from JS and archives",
      """For endpoints in bundles/archives but absent from docs, probe their
auth behavior. Undocumented-live endpoints without auth are the finding.""",
      flags={"api": True, "endpoints": True}),
    s("Test mass pagination and bulk extraction limits",
      """On list endpoints, test extraction bounds (page size caps, cursor
skipping) with the provided account and record enforced limits. Absent caps
are the finding (bulk-extraction potential) with the observed behavior.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test API-key scope enforcement per operation",
      """Where API keys carry scopes, test each operation with a minimal-scope
key and record enforcement. Operations honoring no scopes are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test token exchange and refresh logic",
      """Where refresh tokens exist, test refresh-token rotation and replay
(old refresh after new). Accepted replayed refresh tokens are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test endpoint authorization against the contract",
      """For every contract operation, test anonymous access where the contract
says auth is required. Anonymous-successful operations are the finding.""",
      flags={"api_docs": True}),
    s("Test API error shapes for stack and internals leakage",
      """Trigger errors on representative operations and record leaked
internals (stack traces, query shapes, internal hosts). Leaked internals are
the finding per shape.""",
      flags={"api": True}, refs="CWE-209"),
    s("Test rate-limit bypasses via headers and identity switching",
      """Where per-IP limits exist, test header-shape variations (X-Forwarded-For
spoofing) and identity switches with bounded counts, recording what the limiter
actually keys on. Spoofable limiter keys are the finding.""",
      flags={"api": True, "rate_limit": True}, sets=["rate_limit"]),
    s("Test field-level filtering versus entitlement",
      """On object endpoints, compare response fields for entitled versus
unentitled accounts — server-side field trimming absence is the finding
(sensitive fields reaching under-privileged accounts).""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test API audit trails for sensitive data in responses",
      """Where audit/log endpoints exist on the API, record whether tokens,
secrets, or PII appear in logged entries' responses. Sensitive data in audit
responses is the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test HTTP method override headers on the API",
      """Test X-HTTP-Method-Override acceptance on protected operations and
record whether overrides bypass method checks. Bypassing overrides are the
finding.""",
      flags={"api": True}),
    s("Test long-poll and streaming endpoints for auth enforcement",
      """Where streaming endpoints exist (SSE, long-poll), record whether the
stream enforces auth after connection open. Post-open data without auth is
the finding.""",
      flags={"api": True}),
    s("Test API gateway behaviors (header stripping, internal headers)",
      """Record what headers the gateway strips vs forwards (from responses
echoing request shapes). Forwarded internal headers are the finding.""",
      flags={"api": True}),
    s("Test JSON parse quirks (duplicate keys, deep nesting)",
      """Send duplicate-key JSON and deeply-nested (bounded) bodies; record
parser behavior (which key wins, depth limits). Key-confusion acceptance is
the finding; absent depth limits are recorded as DoS-adjacent context.""",
      flags={"api": True}),
    s("Test ID-format inconsistency in API responses",
      """Record where the API exposes both internal and external ids (string
vs numeric, two names for the same object). Inconsistent id exposure widens
IDOR probe space — recorded for the IDOR matrix.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test the API's own documentation endpoints for auth",
      """Where doc endpoints exist, record whether live docs leak beyond
intended audiences (internal-only docs anonymously reachable). Leaked docs
are the finding.""",
      flags={"api_docs": True}),
    s("Test webhook signature verification on inbound receivers",
      """Where the app receives webhooks, test signature enforcement (missing,
invalid, replayed signatures). Accepted unsigned calls are the finding.""",
      flags={"webhook": True}),
    s("Test file-serving endpoints on the API surface",
      """Repeat the file-reference probes (traversal, cross-account) on the
API's file endpoints. Per-surface verdicts recorded.""",
      flags={"api": True, "upload": True}, accounts=True, account_kind="api"),
    s("Test API-level user enumeration via response shapes",
      """Compare responses for existing versus nonexistent users/resources
across API operations and record distinguishable shapes. Distinguishable
shapes are the finding.""",
      flags={"api": True}, refs="CWE-204"),
    s("Test batch operation authorization per item",
      """Where batch operations exist, test mixed-ownership items in one
batch; per-item foreign effects are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test API pagination cursors for data leakage",
      """Record whether cursors encode data (user ids, timestamps in base64)
and whether cursors from another account work. Foreign-accepted cursors are
the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Record the REST verdict register",
      """Record the REST register: operations, auth verdicts, parser quirks,
version skews, honest passes. The register feeds the chaining phase.""",
      flags={"api": True}),
]

s = Seq(6, "GQL")

GQL = [
    s("Confirm the GraphQL endpoint and its transport",
      """Record the endpoint path(s), accepted content types (graphql, GET
queries), and whether batching is enabled (array bodies). Transport facts
first — probes depend on them.""",
      flags={"graphql": True}),
    s("Test introspection and its partial-disabled variants",
      """Run a bounded introspection query; record whether full, partial, or
none is available. Where disabled, test field-suggestion probes (a wrong
field name that returns 'Did you mean') — suggestions leak the schema piecemeal.""",
      flags={"graphql": True}),
    s("Recover the schema from suggestions and bundles",
      """Where introspection is disabled, use field suggestions and the bundle-
extracted operation list to record the recoverable schema. The recovered
schema is honest reconstruction, labeled as such.""",
      flags={"graphql": True, "js_files": True}),
    s("Test operation-level authorization on queries",
      """For each sensitive query type (users, orgs, admin nodes), test
anonymous access and low-role access. Query types returning data beyond the
caller's entitlement are the finding.""",
      flags={"graphql": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test resolver-level IDOR on object types",
      """For object types keyed by id, query foreign ids from the low account;
returned foreign nodes are the finding — per type.""",
      flags={"graphql": True, "accounts": True}, accounts=True, account_kind="web",
      refs="CWE-639"),
    s("Test mutation-level authorization and mass assignment",
      """For mutations, test anonymous access, low-role access, and extra
input fields (role/owner fields in create inputs). Applied elevations are the
finding.""",
      flags={"graphql": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test query depth and complexity limits",
      """Send a bounded deep query (depth 10-20, aliased multiplication ×10)
and record whether limits reject. Absent limits are recorded as
DoS-adjacent context, not executed at scale.""",
      flags={"graphql": True}),
    s("Test query batching for brute-force amplification",
      """Where batching is enabled, test multiple operations per request
(bounded: 3-5 ops) including mixed auth requirements. Batched requests that
skip per-operation checks are the finding.""",
      flags={"graphql": True}),
    s("Test GraphQL CSRF via GET-transported queries",
      """Where GET transport works, test whether state-changing mutations run
over GET (cross-site shapes). GET-executed mutations are the finding.""",
      flags={"graphql": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test subscriptions for auth enforcement",
      """Where subscriptions exist, test whether the low account can subscribe
to foreign entities' events. Foreign-event streams are the finding.""",
      flags={"graphql": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test error shapes for internals leakage",
      """Trigger GraphQL errors (bad types, wrong fields) and record stack
traces/internal paths in error payloads. Leaking errors are the finding.""",
      flags={"graphql": True}, refs="CWE-209"),
    s("Test file-upload mutations for the upload family's checks",
      """Where GraphQL uploads exist, repeat the upload validation probes via
the mutation shape. Per-check verdicts recorded.""",
      flags={"graphql": True, "upload": True}, accounts=True, account_kind="web"),
    s("Test persisted-query handling for auth bypass",
      """Where persisted queries (hashes) are used, test unknown-hash behavior
and whether arbitrary queries still run alongside. Arbitrary-query acceptance
is the finding.""",
      flags={"graphql": True}),
    s("Test schema-leaking via deprecated and hidden fields",
      """Where the schema shows deprecated/hidden fields, record them as the
forgotten-surface list and probe one representative for auth. Live forgotten
fields without auth are the finding.""",
      flags={"graphql": True}),
    s("Test alias-based mass extraction behavior",
      """Test aliased duplicate-field requests (bounded ×5) and record whether
the engine's per-request limits apply. Absent alias limits are recorded as
extraction-amplification context.""",
      flags={"graphql": True}),
    s("Record the GraphQL verdict register",
      """Record the GraphQL register: endpoint, transport, schema coverage,
per-query/mutation verdicts, honest passes. The register joins the digest.""",
      flags={"graphql": True}),
]

s = Seq(6, "WS")

WS = [
    s("Record the WebSocket negotiation requirements",
      """For each WS endpoint, record the handshake requirements (origin checks,
auth in query vs cookie vs first message) from real handshakes. The
negotiation model decides every probe below.""",
      flags={"websocket": True}),
    s("Test origin enforcement on the handshake",
      """Handshake with a foreign origin and record acceptance. Accepted
foreign origins are the finding (cross-site WebSocket hijacking surface).""",
      flags={"websocket": True}, refs="CWE-346"),
    s("Test auth enforcement on subscription messages",
      """Connect with valid auth (per negotiation), then subscribe to foreign
entities' topics; foreign-event data is the finding.""",
      flags={"websocket": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test pre-auth message acceptance",
      """Connect without auth and record which message types the server
processes before authentication. Pre-auth processed messages are the finding.""",
      flags={"websocket": True}),
    s("Test message injection into server-side handlers",
      """Send malformed message shapes (wrong types, huge strings, injection
tokens in handled fields) and record error leakage/behavior. Leaked internals
are the finding.""",
      flags={"websocket": True}),
    s("Test cross-connection data leakage",
      """From two accounts' connections, record whether connection A receives
connection B's events (topic scoping absence). Foreign events are the finding.""",
      flags={"websocket": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test WebSocket token-in-query handling",
      """Where auth tokens ride in the query string, record the token's
exposure (logs, referrers — from the code map) as CWE-598 candidates.""",
      flags={"websocket": True}, refs="CWE-598"),
    s("Test reconnection/auth-bypass on session change",
      """After logout (from the session register), test whether the old WS
connection or reconnect token still works. Surviving WS auth is the finding.""",
      flags={"websocket": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test message-rate limits on the WS surface",
      """Send a bounded message burst and record the limiter's behavior.
Absent limits are recorded as DoS-adjacent context with the observed
behavior.""",
      flags={"websocket": True}),
    s("Test room/channel enumeration shapes",
      """Record whether channel ids are enumerable and whether foreign-channel
joins are enforced. Joined foreign channels are the finding.""",
      flags={"websocket": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the downgrade path (HTTP polling fallback)",
      """Where polling fallbacks exist (socket.io long-polling), repeat the
auth probes on the fallback transport. Fallback-transport auth gaps are the
finding.""",
      flags={"websocket": True}),
    s("Record the WebSocket verdict register",
      """Record the WS register: endpoints, negotiation models, per-probe
verdicts, honest passes.""",
      flags={"websocket": True}),
]

s = Seq(6, "GRPC")

GRPC = [
    s("Detect gRPC reflection and service listing",
      """Where gRPC endpoints exist, test reflection (list services) and
record whether it is open. Open reflection that lists internal services is
the finding.""",
      flags={"grpc": True}),
    s("Test unauthenticated method calls on listed services",
      """For listed services, record which methods answer without auth (from
the run's own calls only). Unauthenticated data-returning methods are the
finding.""",
      flags={"grpc": True}),
    s("Test gRPC-web transport auth parity",
      """Where gRPC-web exists, record whether the browser transport enforces
the same auth as native. Transport-auth gaps are the finding.""",
      flags={"grpc": True}),
    s("Test proto leakage from error shapes and bundles",
      """Record what the error messages and bundles reveal about message
shapes (field names, enums). Recovered shapes are labeled reconstruction.""",
      flags={"grpc": True}),
    s("Test JSON-transcoding endpoints for auth parity",
      """Where JSON transcoding exists (HTTP/JSON to gRPC), test the same
methods' auth over JSON. Transcoding-auth gaps are the finding.""",
      flags={"grpc": True, "api": True}),
    s("Record the gRPC verdict register",
      """Record the gRPC register: services, reflection state, per-method
auth verdicts, honest passes.""",
      flags={"grpc": True}),
]

s = Seq(6, "OAUTH")

OAUTH = [
    s("Record the OAuth flow's exact parameters",
      """From the Phase 03 round-trip record, write the flow's parameter table
(client_id, redirect_uri, scope, state, response_type, PKCE presence). The
table is the probe map.""",
      flags={"auth_oauth": True}),
    s("Test redirect_uri validation strictness",
      """Test redirect_uri variants (path additions, query additions, case,
subdomain) with the run's controlled callback registered only where the
operator permits client registration. Validation looseness recorded per
variant — accepted foreign redirects need the operator's test client.""",
      flags={"auth_oauth": True}, refs="CWE-601"),
    s("Test state parameter enforcement",
      """Test the authorization request without state and record whether the
flow completes. Completing without state is the CSRF finding on the flow.""",
      flags={"auth_oauth": True}, refs="CWE-352"),
    s("Test PKCE enforcement where the flow type demands it",
      """Where public clients are used, record PKCE presence and whether the
flow completes without it. Completing without PKCE is the finding.""",
      flags={"auth_oauth": True}),
    s("Test authorization-code reuse and replay",
      """Where the run legitimately receives a code (operator's test client),
record whether the code accepts replay after exchange. Replayed codes are the
finding.""",
      flags={"auth_oauth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test token audience and issuer validation",
      """Where ID/JWT tokens arrive, record whether the app validates issuer
and audience (from the code map or behavior with a foreign-issuer token the
run signs). Unvalidated issuer/audience is the finding.""",
      flags={"auth_oauth": True, "auth_jwt": True}, refs="CWE-347"),
    s("Test account-linking flows for pre-auth takeover",
      """Where OAuth links accounts, record whether linking requires the local
password/verification. Linking without local proof is the takeover-adjacent
finding.""",
      flags={"auth_oauth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test scope escalation via the flow's own parameters",
      """Test authorization requests with elevated scopes (from docs/code)
against the operator's test client and record grant behavior. Granted
unrequested scopes are the finding.""",
      flags={"auth_oauth": True}),
    s("Test the implicit-flow remnants",
      """Where response_type=token still works, record the flow's availability
and its token-in-fragment exposure. Live implicit flows are the finding.""",
      flags={"auth_oauth": True}),
    s("Test SAML flows where present (signature and audience)",
      """Where SAML exists, record signature validation points and audience
checks from the code map, and the response-tampering behavior with an
unsigned test assertion only if the operator provides one. Unvalidated
assertions are the finding.""",
      flags={"auth_saml": True}),
    s("Test the SSO landing behavior for session confusion",
      """Record whether SSO-landed sessions reuse existing identities
correctly (two accounts, one provider — identity confusion). Confused
identities are the finding.""",
      flags={"sso": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test the OAuth client's client-secret exposure",
      """Record whether the client secret appears in bundles or public repos
(from the JS register). Exposed client secrets are the finding.""",
      flags={"auth_oauth": True, "js_files": True}, refs="CWE-798"),
    s("Test the provider-discovery endpoints for open redirects",
      """Where the app runs its own OIDC discovery/well-known endpoints, test
redirect shapes there. Open redirects on identity endpoints are the finding.""",
      flags={"auth_oauth": True}, refs="CWE-601"),
    s("Test token-revocation completeness on the OAuth path",
      """After revoking a provider connection (as the test account), record
whether issued tokens still work. Surviving revoked tokens are the finding.""",
      flags={"auth_oauth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Record the OAuth/SSO verdict register",
      """Record the OAuth register: flows, parameter tables, per-probe
verdicts, honest passes.""",
      flags={"auth_oauth": True}),
]

s = Seq(6, "MOBILE")

MOBILE = [
    s("Record the mobile API's distinct surface",
      """From headers, response shapes, and the app-association files, record
which endpoints the mobile clients actually use and how their auth differs
(device tokens, app keys). The distinct surface is the probe map.""",
      flags={"mobile_api": True}),
    s("Test embedded API keys and secrets in the documented app surface",
      """Where the program provides app artifacts, record keys found in the
provided artifacts' string tables — provided artifacts only; decompilation
beyond the program's terms is recorded as skipped.""",
      flags={"mobile_api": True}, refs="CWE-798"),
    s("Test mobile-only endpoints for auth enforcement",
      """For mobile-only endpoints, test anonymous and web-token access.
Accepted web tokens or anonymous access on mobile-only routes are the
finding.""",
      flags={"mobile_api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test device-binding enforcement",
      """Where device tokens exist, record whether tokens are bound (reuse
from another context). Unbound device tokens are the finding.""",
      flags={"mobile_api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test mobile push-token registration for cross-user writes",
      """Where push registration exists, test registering another account's
token shape (operator-provided) to the test account — misrouted push is the
finding.""",
      flags={"mobile_api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test app-version enforcement honestly",
      """Record whether old app versions' API shapes still work (from the
version-skew register). Live old-version shapes with dropped checks are the
finding.""",
      flags={"mobile_api": True}),
    s("Test certificate-pinning bypass claims only with evidence",
      """Record pinning claims only from the program's own artifacts or
documentation — no traffic-interception claims without the operator-provided
setup. The honest 'cannot verify' row is normal.""",
      flags={"mobile_api": True}),
    s("Test deep-link parameter handling",
      """From the app-association files, test the web endpoints deep links
target, with their parameter shapes. Deep-link endpoints skipping web auth
checks are the finding.""",
      flags={"mobile_api": True, "webapp": True}),
    s("Test mobile rate-limit independence",
      """Record whether the mobile surface shares the web's limiters (bounded
bursts, observed responses). Independent absent limiters are the finding.""",
      flags={"mobile_api": True, "rate_limit": True}),
    s("Record the mobile verdict register",
      """Record the mobile register: surface, auth model, per-probe verdicts,
honest passes.""",
      flags={"mobile_api": True}),
]

STEPS = REST + GQL + WS + GRPC + OAUTH + MOBILE

PHASE_DEF = PHASE(
    6, "APIs, GraphQL, WebSockets, and Federated Identity",
    "The programmatic surfaces: REST contracts, GraphQL resolvers, WebSocket "
    "topics, gRPC services, OAuth/OIDC/SAML flows, and the mobile API.",
    STEPS)
