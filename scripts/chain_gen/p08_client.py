"""Phase 08 — Client-side, headers, crypto, and the cache between them.

CORS, CSP, crypto truth, DOM-level attacks, and the cache and protocol
quirks that poison what strangers' browsers receive. Where a probe would
touch the edge's integrity (smuggling), the step records code- and behavior-
grounded susceptibility and asks the operator instead of acting.
"""
from base import PHASE, Seq

s = Seq(8, "CORS")

CORS = [
    s("Record the CORS policy matrix per origin shape",
      """For representative endpoints, send preflights with: foreign origin,
target-subdomain origin, null origin, and reflected-origin variants; record
the policy per shape. Reflected arbitrary origins with credentials are the
finding.""",
      flags={"webapp": True}, refs="CWE-942"),
    s("Test credentialed CORS on state-changing endpoints",
      """Where CORS allows origins, test whether credentialed cross-origin
writes are permitted (with the operator's test origin). Credentialed
foreign-origin writes are the finding.""",
      flags={"api": True, "accounts": True}, accounts=True, account_kind="api"),
    s("Test origin validation logic weaknesses",
      """Where origins are validated, test the validator's shapes (suffix
matches, prefix matches, case) with harmless origins. Loosely-matching
accepted origins are the finding.""",
      flags={"api": True}, refs="CWE-942"),
    s("Test null-origin acceptance",
      """Send a null-origin request (sandboxed-frame shape) and record
acceptance with credential reflection. Accepted null origins on sensitive
endpoints are the finding.""",
      flags={"api": True}),
    s("Test CORS on the mobile surface",
      """Repeat the origin matrix on the mobile-API surface (native clients
often skip CORS — parity matters). Parity gaps recorded.""",
      flags={"mobile_api": True}),
    s("Test CORS on storage buckets",
      """From the cloud register, record each bucket's CORS policy per
origin shape. Wildcard-credentialed storage CORS is the finding.""",
      flags={"cloud": True}),
    s("Test CORS interaction with the WebSocket surface",
      """Record whether WS handshakes enforce origins (the WS register has
the handshake facts). Unenforced origins plus sensitive topics is the
cross-site WS finding.""",
      flags={"websocket": True}),
    s("Record the CORS verdict matrix",
      """Record the CORS register: endpoints, origin shapes, verdicts, honest
passes.""",
      flags={"webapp": True}),
]

s = Seq(8, "CSP")

CSP = [
    s("Record the CSP policy per response type",
      """From the header baseline, record the CSP per response type (HTML,
error pages, uploads) and note each directive's value. The policy record is
the baseline for every client-side finding's severity.""",
      flags={"webapp": True}),
    s("Analyze CSP allowlisted hosts for injection potential",
      """Where CSP allowlists hosts, record which allowlisted hosts permit
user content or open JSONP shapes (from the register's third-party scripts).
Allowlisted-content-hosts are the CSP bypass candidates.""",
      flags={"webapp": True}),
    s("Test CSP nonce/strict-dynamic correctness",
      """Where nonces exist, record whether nonces are per-request, reused,
or static (from repeated responses). Static/reused nonces are the finding.""",
      flags={"webapp": True}),
    s("Test frame-ancestors coverage on state-changing pages",
      """From the clickjacking record, verify frame-ancestors coverage per
state-changing page; uncovered pages are the finding.""",
      flags={"webapp": True}),
    s("Test the CSP's script-src against the app's own injection paths",
      """Where XSS findings exist, record the CSP's actual restriction on
each finding's context (inline? eval? allowlisted CDN?). The CSP analysis
qualifies each XSS finding's severity honestly.""",
      flags={"webapp": True}),
    s("Test CSP report-only remnants",
      """Record whether CSP ships in report-only mode (headers), which means
no enforcement. Report-only CSPs are the finding.""",
      flags={"webapp": True}),
    s("Test Trusted-Types presence where the stack supports it",
      """Record whether trusted-types directives exist where the stack
supports them (modern Chrome-facing apps). Absent where DOM sinks exist is
recorded as context.""",
      flags={"spa": True}),
    s("Record the CSP verdict summary",
      """Record the CSP register: policies, gaps, qualification of prior
findings' severity, honest passes.""",
      flags={"webapp": True}),
]

s = Seq(8, "CRYPTO")

CRYPTO = [
    s("Record every security-relevant hash usage",
      """From the crypto inventory, record each hash use with its algorithm,
input construction, and comparison method. The record is the finding basis —
MD5/SHA1 in security contexts are the candidates.""",
      flags={"code": True}, refs="CWE-327"),
    s("Test reset-token entropy honestly",
      """From the reset-flow record and randomness inventory, record the
token generation's truth (code evidence or observed shape). Code-grounded
weak randomness is the finding; observed-shape suspicion is recorded as
suspicion with what would confirm it.""",
      flags={"code": True, "mail_feature": True}, refs="CWE-330"),
    s("Test timing-safe comparison on secret comparisons",
      """From the code inventory, record non-constant-time comparisons of
secrets/tokens, with the code line as evidence. Timing probes live only with
the operator's permission; the code-grounded record is the finding here.""",
      flags={"code": True}, refs="CWE-208"),
    s("Record cipher-mode and IV usage",
      """From the crypto inventory, record ECB modes, static IVs, and key
reuse, with code evidence. Recorded weak modes are the finding.""",
      flags={"code": True}, refs="CWE-327"),
    s("Test password hashing strength from code truth",
      """From the auth code, record the password hashing scheme (bcrypt/
argon2/scrypt vs md5/sha1/sha256-unsalted). Weak schemes are the finding.""",
      flags={"code": True, "auth": True}, refs="CWE-916"),
    s("Test session-id entropy from the sample record",
      """From the session entropy record, decide (with samples and code
evidence) whether generation is weak. Weak generation with evidence is the
finding.""",
      flags={"code": True, "cookies": True}, refs="CWE-330"),
    s("Test the app's use of Math.random or time-derived values",
      """From the code inventory, record Math.random/time-derived security
values. Code-grounded uses are the finding.""",
      flags={"code": True}, refs="CWE-330"),
    s("Test certificate validation on outbound calls",
      """From the code inventory, record disabled-verification TLS clients
(InsecureSkipVerify, verify=False). Code-grounded disabled validation is the
finding.""",
      flags={"code": True}, refs="CWE-295"),
    s("Test the app's signature verification paths",
      """From the code inventory, record signature checks that verify length
but not crypto (prefix matches, string equality on hashes vs HMAC). Broken
verification shapes are the finding.""",
      flags={"code": True}, refs="CWE-347"),
    s("Test encryption of sensitive-at-rest data honestly",
      """From the data model, record whether sensitive fields are stored
encrypted (schema evidence). Plaintext sensitive-at-rest fields are the
finding.""",
      flags={"code": True}, refs="CWE-312"),
    s("Test JWT algorithm agility enforcement",
      """From the JWT record, record whether the validator pins algorithms.
Unpinned validators are the finding with the code line.""",
      flags={"code": True, "auth_jwt": True}, refs="CWE-327"),
    s("Test secret material in code-adjacent artifacts",
      """From the deps/secrets scans, record secret material in test
fixtures, example files, and documentation. Real-looking secrets in shipped
artifacts are the finding.""",
      flags={"code": True}),
    s("Test the random API-key generation truth",
      """From the API-key record, record key generation truth (code
evidence). Code-grounded weak generation is the finding.""",
      flags={"code": True, "api": True}, refs="CWE-330"),
    s("Record the crypto verdict register",
      """Record the crypto register: uses, evidence, verdicts, honest
passes. Code-grounded findings cite lines; behavior-grounded suspicions name
what would confirm them.""",
      flags={"code": True}),
]

s = Seq(8, "CLIENT")

CLIENT = [
    s("Test postMessage handler origin enforcement",
      """For each handler (from the bundle analysis), send foreign-origin
messages with the handler's expected shapes (harmless values) and record
actions taken. Acting handlers without origin checks are the finding.""",
      flags={"spa": True}, refs="CWE-346"),
    s("Test DOM clobbering on the app's global namespace",
      """From the bundle analysis, record window-named globals the app reads
for behavior; test clobbering shapes with harmless values in a controlled
browser context. Behavior-changing clobbers are the finding.""",
      flags={"spa": True}),
    s("Test prototype pollution sinks client-side",
      """From the bundle analysis, test client-side merge/query-parse sinks
(__proto__ in query shapes) with harmless values in the controlled context;
observable pollution is the finding.""",
      flags={"spa": True}, refs="CWE-1321"),
    s("Test prototype pollution sinks server-side",
      """From the API register, test server-side parse/merge sinks with
__proto__ shapes and record observable changes in defaults. Landed server
pollution is the finding.""",
      flags={"api": True}, refs="CWE-1321"),
    s("Test service-worker scope and update honesty",
      """Where service workers exist, record their scope and whether foreign-
controlled paths can register (from the register's paths). Foreign-scoped SW
registration is the finding.""",
      flags={"spa": True}),
    s("Test web cache deception on authenticated paths",
      """Request an authenticated path with cache-busting extensions (.css,
.js shapes) and record whether the cache stores the authenticated response
for the anonymous key. Stored authenticated responses are the finding — the
re-fetch as anonymous is the proof.""",
      flags={"cache": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Test web cache poisoning via reflected headers",
      """From the cache register's header-key candidates, send the reflected
header with a harmless marker and re-fetch as a fresh anonymous client.
Marker-carrying responses served to others are the finding.""",
      flags={"cache": True}),
    s("Test cache unkeyed-query behavior",
      """Test whether query strings are unkeyed (same response for different
queries on cacheable paths) and record the behavior. Unkeyed queries on
sensitive paths are the finding.""",
      flags={"cache": True}),
    s("Test browser-side open-redirect sinks",
      """From the redirect register, record client-side redirect sinks
(location assignments from parameters) and their reachability. Reachable
client-side redirects are the finding.""",
      flags={"spa": True}, refs="CWE-601"),
    s("Test tabnabbing-relevant link policies",
      """Record target=_blank usage without rel=noopener on user-generated
links (from rendered content). Missing noopener on user links is the low-
severity finding.""",
      flags={"webapp": True}),
    s("Test client-side session storage exposure",
      """From the bundle analysis, record tokens stored in localStorage/
sessionStorage and their XSS-reachability (given the CSP record). Token-in-
localStorage with weak CSP is the finding.""",
      flags={"spa": True}),
    s("Test iframe embedding of authenticated surfaces",
      """Record which authenticated pages embed iframes of other surfaces
and whether the framed surfaces enforce origin (from the frame record).
Unenforced cross-surface framing is the finding.""",
      flags={"webapp": True}),
    s("Test the app's PDF/print rendering of user content",
      """Where print/PDF views render user content, test marker rendering
there (from the XSS register's contexts). Executing markers in print views
are the finding.""",
      flags={"webapp": True}),
    s("Test client-side rate-limit circumvention surfaces",
      """Record client-side limiters (countdowns, disabled buttons) whose
server endpoints lack server-side limits (from the limit register).
Client-only limits are the finding.""",
      flags={"webapp": True}),
    s("Test DOM-based credential handling in forms",
      """Record whether login forms populate credentials from URL parameters
(prefill shapes). Prefilled credentials from URLs are the finding.""",
      flags={"auth": True}, refs="CWE-598"),
    s("Record the client-side verdict register",
      """Record the client register: sinks, handlers, cache behaviors,
verdicts, honest passes.""",
      flags={"webapp": True}),
]

s = Seq(8, "PROTOCOL")

PROTOCOL = [
    s("Record HTTP/2 and HTTP/1.1 coexistence facts",
      """From the protocol notes, record which layers speak H2 vs H1.1 and
where front-end/back-end disagreement is plausible (proxy chains). The
coexistence map grounds the smuggling susceptibility record.""",
      flags={"cache": True}),
    s("Record desync susceptibility from observable behavior",
      """Where proxy chains disagree on headers (Content-Length vs Transfer-
Encoding handling differences visible in edge behavior), record the
observable evidence — live smuggling probes require explicit operator
permission because they destabilize the edge. Behavior-grounded
susceptibility is the honest record here.""",
      flags={"cache": True}, refs="CWE-444"),
    s("Test request-header size limits and behaviors",
      """Record the edge's header-size limits and overflow behavior (from
bounded probes). Behavior facts recorded for the poisoning probes' context.""",
      flags={"cache": True}),
    s("Test chunked-transfer handling on the API surface",
      """Send chunked bodies to representative API endpoints and record
parser behavior (bounded). Parser facts recorded.""",
      flags={"api": True}),
    s("Test the edge's handling of malformed requests",
      """Send a small set of malformed requests (bad versions, bad framing)
and record the edge's responses. Response shapes recorded as behavior
context.""",
      flags={"cache": True}),
    s("Test timeout and keep-alive behaviors",
      """Record connection reuse behaviors relevant to the race probes
(connection coalescing). Behavior facts recorded.""",
      flags={"cache": True}),
    s("Test H2-specific settings on the edge",
      """Record H2 settings the edge advertises (bounded probes). Facts
recorded for the susceptibility context.""",
      flags={"cache": True}),
    s("Record the protocol register with permission boundaries",
      """Record the protocol register: facts, susceptibilities with their
evidence, and the probes that require operator permission named explicitly.""",
      flags={"cache": True}),
]

STEPS = CORS + CSP + CRYPTO + CLIENT + PROTOCOL

PHASE_DEF = PHASE(
    8, "Client-Side, Crypto, and Protocol",
    "What strangers' browsers execute and receive: CORS, CSP, crypto truth, "
    "DOM attacks, cache poisoning, and the protocol quirks beneath them.",
    STEPS)
