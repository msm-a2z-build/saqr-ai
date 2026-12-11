"""Phase 00 — Intake and code analysis: authorize, then understand before testing.

The person said it plainly: the moment the chain touches a target it reads the
code first and understands it, and only then does it test. This phase holds the
authorization checks (no step of any later phase runs without them), the
baseline of what the target actually serves, and — when a repository is
available — a full read of the code: structure, routes, auth flows, sinks,
dependencies, and the synthesis every later phase's prompts carry.
"""
from base import PHASE, Seq

s = Seq(0, "AUTHZ")

AUTHZ = [
    s("Confirm written authorization exists",
      """Before anything touches {target}, state where this target's authorization comes
from: a bounty program page, a signed contract, a private program invite, or the
operator's own infrastructure. Quote the exact scope text if a program page named it.
If no authorization source can be named, the chain stops here — say so explicitly in
the summary and set no flags.""",
      refs="Principle: never test without authorization"),
    s("Parse the authorized scope boundary",
      """From the authorization source, list precisely what is in scope: root domains,
wildcards, explicit hosts, IP ranges, API paths, mobile apps. Mark everything the
operator said is OUT of scope (third-party logins, mail servers, support portals...).
Record this as the scope register the whole chain will be held to. Do not assume a
wildcard covers everything — quote it.""",
      sets=["webapp"]),
    s("Register the out-of-scope and forbidden-actions list",
      """List the actions this authorization forbids: destructive payloads, automated
 scanners at volume, social engineering, physical attempts, DoS, spam, anything the
program text names. Every later phase reads this list. If the program text is silent,
write the safe defaults this chain uses: no DoS, no bulk scanning, rate limits honored."""),
    s("Note the reporting and disclosure rules",
      """Record how findings must be reported: program platform, severity tiers, bounty
table if public, embargo rules, and whether PII encountered during testing must be
immediately deleted. Later phases' report steps will follow exactly this, not a
generic template."""),
    s("Note rate limits and testing windows the program imposes",
      """If the program or the operator named rate limits, testing windows, or
maintenance calendars, record them as hard constraints. If nothing was named, set the
chain default: human-speed requests, backoff on 429, no concurrent hammering. State
which constraint set is in effect and why."""),
    s("Define the chain's stop conditions for this target",
      """Write the conditions that end this chain immediately: a critical finding proven
in production, any sign the target is not the authorized one (redirect to an
unrelated owner), a legal-looking takedown notice, or the operator's cancel. Later
phases consult this list before continuing after a big find."""),
    s("Record the evidence-handling rules",
      """State how evidence will be kept: every finding needs a reproducible request
with its response, secrets encountered are redacted in reports but hashed in the
record, and anything user-generated (uploads, emails) is not exfiltrated beyond the
minimum needed to prove the issue. This is the chain's own integrity rule."""),
    s("Sign the intake record",
      """Close intake with a one-paragraph record: target, authorization source, scope
register reference, constraint set, and the stop conditions. This paragraph is what
every later phase's prompt carries as 'what the operator authorized and how'. If you
cannot honestly write it because authorization is unclear, say so — the chain stops.""",
      sets=[]),
]

s = Seq(0, "INTAKE")

INTAKE = [
    s("Baseline probe: what actually answers on {target}",
      """Send one polite request to {target} (HTTPS, then HTTP if HTTPS refuses). Record
status, server header, redirects (follow manually, hop by hop), and the final landing
page's title. State whether a web application is actually here or whether the domain
is parked/mail-only/an API host. Set flags only from what you saw.""",
      sets=["webapp"]),
    s("TLS posture: certificate and protocol baseline",
      """Inspect {target}'s TLS: certificate subject and SANs (they often reveal
in-scope hosts), issuer, expiry, and whether the certificate covers the exact host
you got redirected to. Note weak protocol support only if a direct handshake proves
it. Certificate SANs go into the scope register as in-scope candidate hosts.""",
      sets=[]),
    s("Response header baseline on the landing page",
      """Record the security-relevant headers the baseline response actually sends
(CSP, HSTS, X-Frame-Options, CORS headers, cookies with their attributes) and the
server/framework headers it leaks. This is the baseline later header steps diff
against — do not score it yet, just record it.""",
      sets=["cookies"]),
    s("Fingerprint the server stack from evidence, not guessing",
      """Name the server, framework, and language only from evidence: response headers,
error page shapes, asset paths (/static/, /wp-content/, /_next/), favicon hash,
generator meta tags. For every claim, cite the response that proved it. If the
evidence is ambiguous, write the two most likely stacks and what would disambiguate
them. Set flags from what is proven.""",
      sets=["framework"]),
    s("Front-end shape: server-rendered, SPA, or hybrid",
      """From the landing page HTML and its script tags, decide whether the front end
is server-rendered, a JS SPA (React/Vue/Angular/Svelte markers in bundles), or a
hybrid. Record the router framework if visible — SPA route definitions in bundles
become the endpoint list in a later phase. Set flags from evidence.""",
      sets=["spa", "js_files"]),
    s("robots.txt, sitemap and security.txt harvest",
      """Fetch /robots.txt, /sitemap.xml, /.well-known/security.txt on {target}.
Record disallowed paths (they are a discovery list, not a 'do not touch' sign unless
the program says so), sitemap URLs (they join the endpoint list), and the security
contact (the report destination). Note anything the security.txt says about scope —
it is program evidence.""",
      sets=["docs"]),
    s("WHOIS, ASN and hosting reality check",
      """Resolve {target}'s addresses and check the owner's ASN/hosting. Confirm the
resolved IP actually belongs to the authorized organization — shared hosts and
third-party CDNs are normal, but a resolution to an unrelated owner is a stop
condition from intake. Record IP, ASN, hosting provider, and any cloud markers."""),
    s("Write the intake summary the chain walks with",
      """One paragraph: what {target} is, the stack as proven, the front-end shape, and
the discovery lists so far (SANs, sitemap URLs, robots paths). This summary joins the
digest that every later step reads. Nothing speculative survives the cut.""",
      sets=[]),
]

s = Seq(0, "CODEMAP")

CODEMAP = [
    s("Locate and map the repository layout",
      """Given the target's source, map the top-level layout: application code, tests,
config, infrastructure, docs. State the languages in use and each directory's role in
one line. The map is what every later code step navigates with — keep it honest about
what exists versus what the standard layout pattern suggests should exist.""",
      flags={"code": True}),
    s("Identify frameworks and major libraries",
      """Name the web framework, ORM, template engine, and the five most significant
libraries from imports/manifests — with the file that proves each. Framework choice
changes later injection steps (template engines, ORM quirks, serializer behavior), so
this list is load-bearing. Set flags from what is proven.""",
      flags={"code": True}, sets=["framework"]),
    s("Build the route table",
      """List every HTTP route the code registers: method, path pattern, handler, and
auth middleware attached. Note dynamic segments (:id, {slug}) — they become IDOR
probes. Keep parametric routes with their parameter names; the endpoint-discovery
phase reconciles this table against what the live host actually exposes.""",
      flags={"code": True}, sets=["api", "endpoints"]),
    s("Trace the middleware/request pipeline",
      """Trace what runs on every request before a handler: middleware order, CORS
configuration, body parsers, rate limiters, static file serving. Record anything
order-sensitive — CORS middleware after auth, body parsing before content-type
checks — because pipeline order bugs are real findings, not theory.""",
      flags={"code": True}),
    s("Inventory configuration files and environments",
      """List every config file, environment template, and default setting: debug
flags, permissive CORS origins, disabled CSRF, dev credentials. Record the config
keys that differ between environments and which value production would take. A debug
flag left true in the shipped config is a finding candidate, not a note.""",
      flags={"code": True}),
    s("Map the build and deployment path",
      """From the build files and CI configs, record how source becomes a running
service: build commands, artifact steps, image builds, deploy targets. Note where
secrets enter the pipeline (env injection, secret stores) — the CI/CD phase checks
those exact points. Set flags if CI/CD infrastructure is confirmed in code.""",
      flags={"code": True}, sets=["ci_cd"]),
    s("Identify the template engine and its escaping defaults",
      """Name the template engine(s) and whether autoescaping is on by default for
every file extension served. Find template files that render user-controlled values
and record them with file:line — they are the SSTI/XSS candidates Phase 04 probes.
If autoescaping is off anywhere, mark that file as a finding candidate.""",
      flags={"code": True}),
    s("Map the data model and schema",
      """From models/migrations/schema files, record the entities, their relationships,
and ownership fields (user_id, org_id, tenant_id). Ownership fields are what IDOR
probes enumerate later; keep the list concrete. Note any entity with no ownership
column but user-visible data — a classic multi-tenant leak.""",
      flags={"code": True}),
    s("Record how queries are actually built",
      """Find where SQL/queries are constructed from user input: raw query strings,
string-formatted SQL, ORM raw() calls, dynamic ORDER BY/LIMIT. Record each site with
file:line and the parameter that reaches it. Parameterized sites get noted too — the
injection phase must not waste probes on them, and honesty about safe code matters
as much as finding unsafe code.""",
      flags={"code": True}),
    s("Locate the authorization enforcement points",
      """Find where the code decides who may do what: decorators, middleware, explicit
role checks, object ownership filters. Record which routes carry checks and which do
not — a route with data and no ownership filter is a Phase 05 candidate with a line
number already attached.""",
      flags={"code": True}),
    s("Trace the authentication mechanism in code",
      """From the auth code, record the exact mechanism: session cookies or tokens,
their issuance, storage, and expiry logic, and where identity is attached to the
request. Note anything non-standard — custom crypto, hand-rolled JWT validation,
in-memory sessions — each is a Phase 03 probe target. Set flags from evidence.""",
      flags={"code": True}, sets=["auth", "cookies"]),
    s("Inventory file upload and download handling",
      """Find every place the code accepts file uploads and serves files: accepted
types, validation logic, storage location, download path construction. Path joins
with user input and type checks based on name/extension are the candidates. Set the
upload flag if uploads exist in code.""",
      flags={"code": True}, sets=["upload"]),
    s("Inventory outbound request code (the SSRF surface)",
      """Find every place the server makes a request based on data it received:
webhooks, URL previews, importers, integrations, redirectors. Record each with the
parameter that carries the URL and any allowlist logic present. This is the exact
SSRF surface Phase 05 tests — name it precisely now.""",
      flags={"code": True}, sets=["webhook"]),
    s("Inventory deserialization and complex parsers",
      """Find deserialization sites: pickle/yaml.load/eval/JSON.parse into objects,
XML parsers, image processors, archive extractors. Record the format, the library,
and whether the input's origin is user-controlled. Note safe usages too (safe_load,
defusedxml) — the record must be honest in both directions.""",
      flags={"code": True}),
    s("Inventory background jobs and their inputs",
      """List background/queue jobs: what enqueues them, what payloads they take,
whether user data reaches job parameters, and whether job handlers re-check
authorization. A job that trusts its payload is an escalation path from any low-
privilege write. Record with file:line.""",
      flags={"code": True}),
]

s = Seq(0, "CODEAUTH")

CODEAUTH = [
    s("Map the complete login flow in code",
      """Trace login end to end: endpoint(s), credential check, session/token issuance,
remember-me logic, failure messages. Note anything comparing secrets with non-constant
time functions or logging credential material. The live auth tests in Phase 03 target
exactly what this step named.""",
      flags={"code": True, "auth": True}, accounts=True, account_kind="web",
      refs="WSTG-ATHN-02"),
    s("Map registration and its trust assumptions",
      """Trace registration: fields accepted (extra fields become mass-assignment
probes), email verification flow, whether the first user or email domain gets special
roles, and whether admin assignment is possible at register time. Record each trust
decision with file:line.""",
      flags={"code": True, "auth": True}, accounts=True, account_kind="web"),
    s("Map the password reset flow in code",
      """Trace reset: token generation (source of randomness), token storage and
expiry, the reset URL construction (host used — poisoning candidate), and whether the
token is single-use. Note anything comparing tokens with == or seeding randomness
predictably. This step names the exact weaknesses Phase 03 and Phase 08 verify.""",
      flags={"code": True, "mail_feature": True}),
    s("Map session lifecycle: creation, rotation, destruction",
      """Record when session identifiers are created, whether they rotate at
privilege changes (login, password change), how logout destroys them server-side or
not, and their expiry. Missing rotation and client-only destruction are the two
classic defects — record which the code actually has.""",
      flags={"code": True, "cookies": True}),
    s("Identify token formats and their validation",
      """If tokens are JWT-like, record: signing algorithm allowed by the validation
code, key source, claim checks actually performed (exp, iss, aud), and any decode
without verify. If opaque tokens, record entropy source and lookup method. Each gap
here is a named Phase 03 probe.""",
      flags={"code": True, "auth_jwt": True}, refs="CWE-347"),
    s("Map OAuth/OIDC usage in code",
      """Record the provider, flow type, redirect_uri validation logic, state
handling, and what the code trusts from the ID token. A redirect_uri compared with
startswith() or an unvalidated id_token issuer are named candidates for Phase 06.""",
      flags={"code": True, "auth_oauth": True}, refs="CWE-601"),
    s("Map SAML if present",
      """Record the SAML flow: signature validation points, audience/recipient checks,
XSLT or XPath usage in processing, and assertion replay handling. SAML bugs are
high-impact; name exactly what the code validates and what it skips.""",
      flags={"code": True, "auth_saml": True}),
    s("Map MFA/OTP logic if present",
      """Record how codes are generated (length, entropy, expiry), attempt limits,
and what a correct code grants. Note flows where the 'authenticated' session exists
before OTP completes — that session state is the bypass surface Phase 03 probes.""",
      flags={"code": True, "mfa": True}),
    s("Map the authorization model: roles, permissions, inheritance",
      """Record the role hierarchy and where inheritance or default-allow shows up.
Note any 'admin' check that tests only one capability, and endpoints the code exposes
to all roles by omission. This map drives the forced-browsing and role-confusion
probes later.""",
      flags={"code": True}),
    s("List what the code says this chain needs accounts for",
      """From the flow maps above, list the functionality that cannot be tested
without credentials: authenticated endpoints, per-user data, role-specific panels.
For each, name the role that matters most (admin? plain user? two users?). This list
is what the chain asks the operator for, verbatim — keep it exact.""",
      flags={"code": True}, accounts=False),
]

s = Seq(0, "SINKS")

SINKS = [
    s("Build the sink inventory sheet",
      """Open the inventory this phase maintains: one row per candidate sink from the
code map — file:line, sink class (SQL/command/template/path/deserialize/SSRF/redirect/
DOM/header/XML), the parameter reaching it, and any sanitizer in the path. Every later
phase tests against this sheet, and every verified or refuted row gets its verdict
recorded. Start it now from the code-map rows.""",
      flags={"code": True}),
    s("Verify sanitizers on the SQL rows",
      """For each SQL sink row, read the sanitizer in its path: parameterization,
escaping, allowlist, or nothing. Record what actually runs — a quoting function that
misses one context (LIKE clauses, ORDER BY) is not full protection. Update each row's
verdict: 'parameterized', 'partial — context X unescaped', or 'raw user input'.""",
      flags={"code": True}),
    s("Verify output encoding on template rows",
      """For each template-render row, determine whether user values pass through the
engine's autoescape, a safe/raw filter, or direct JS string assembly. Record the
encoding context (HTML body, attribute, JS string, URL) — the XSS phase probes the
exact context, and an autoescaped body context is a different test than an attribute
one.""",
      flags={"code": True}),
    s("Trace path construction for traversal candidates",
      """For each file-path row, record the join construction: is user input a whole
path, a filename, or an ID looked up? Any '..' filtering, basename stripping, or
realpath containment — read the actual code, not intentions. Rows with containment
get marked safe; rows without become Phase 04 traversal probes with the exact
parameter named.""",
      flags={"code": True, "upload": True}),
    s("Trace the deserialization rows for reachability",
      """For each deserialization row, trace whether user input reaches the dangerous
call unauthenticated, authenticated-only, or via an admin path. Record the
precondition — an admin-only pickle sink is a different chain than an anonymous one.
Update verdicts; unauthenticated reachable rows are top-priority Phase 04 probes.""",
      flags={"code": True}),
    s("Trace the SSRF rows for allowlist completeness",
      """For each outbound-request row, read the validation: DNS pinning present? IP
range blocks? scheme allowlist? redirect following? Record exactly what the code
checks and what it trusts (DNS rebinding wins over name checks without pinning).
These verdicts are what Phase 05's SSRF probes are built on.""",
      flags={"code": True, "webhook": True}),
    s("Trace DOM sinks into the front-end bundles",
      """In the front-end code, locate the DOM sinks: innerHTML, document.write,
eval, Function, href/src assignments from user data, postMessage handlers without
origin checks. Record sink, source (location, postMessage, referrer), and any
sanitizer between. These rows feed Phase 08's client-side probes.""",
      flags={"code": True, "spa": True}),
    s("Trace redirect sinks",
      """For each redirect row, record how the destination is validated: allowlist,
regex, prefix check, or nothing. Note whether open-redirect-by-prefix is possible
(https://evil.target.com matches a target.com prefix check). These rows feed the
redirect probes and the OAuth bypass candidates.""",
      flags={"code": True}),
    s("Trace XML parsing rows",
      """For each XML row, record the parser configuration: external entities
allowed, DTD processing, XSLT usage. libxml2 defaults, lxml defaults, Java defaults
differ — name the library and its actual configuration. XXE probes in Phase 04 test
what this step proved.""",
      flags={"code": True}),
    s("Trace crypto rows for weak primitives",
      """Record every crypto use: hash algorithm, cipher mode, key source, IV
generation, comparison method. MD5/SHA1 for security purposes, ECB mode, static IVs,
and == on digests are the named candidates. Note legitimate uses too — the report
must not pad itself with false positives.""",
      flags={"code": True}),
    s("Trace randomness rows for predictable tokens",
      """Record every security-relevant random value: reset tokens, session ids,
API keys, OTPs. Name the generator (system random vs seeded PRNG vs time-based) and
its seed. A predictable generator is a finding on its own; the verification phase
proves predictability with generated sequences, not assertion.""",
      flags={"code": True}),
    s("Trace the access-control rows to their data paths",
      """For the routes without ownership filters (from the code map), record what
data each returns and whether any indirect protection exists (GUID keys, rate
limits). These rows are Phase 05's IDOR candidates; GUID-only protection gets marked
'weak, enumerable via leaks' rather than 'safe'.""",
      flags={"code": True}),
    s("Trace header-writing rows for injection",
      """Record every place user data lands in response headers (Location, Set-Cookie,
custom X- headers, Content-Disposition filenames). CRLF filtering present or not.
These rows are Phase 04's header-injection probes and Phase 08's cache-poisoning
candidates.""",
      flags={"code": True}),
    s("Trace regex rows for catastrophic backtracking",
      """Record regexes applied to user input with quantifier nesting ((a+)+, .*
alternations). Mark the genuinely dangerous shapes. ReDoS probes in Phase 05 use
these exact patterns with bounded inputs — the code's own patterns are the payload
spec.""",
      flags={"code": True}),
    s("Trace secret-handling rows: what gets logged or returned",
      """Record places secrets (tokens, passwords, keys, PII) flow into logs, error
responses, or API responses. A stack trace with a connection string or an endpoint
that echoes the session token are the named candidates for the exposure probes.""",
      flags={"code": True}),
]

s = Seq(0, "DEPS")

DEPS = [
    s("Inventory the dependency manifests",
      """List every dependency manifest and lockfile with its ecosystem (npm, pip,
maven, gem, cargo, go.mod) and whether the lockfile is committed. Record the
dependency count per ecosystem — this is the basis for the known-vulnerable checks
that follow.""",
      flags={"code": True}),
    s("Check declared versions against the knowledge base",
      """For the most security-relevant dependencies (web frameworks, parsers, auth
libraries, anything deserializing or rendering), check the declared version ranges
against the CVE knowledge base available to the run. Record matches as CANDIDATES
with the CVE id — the chain never claims exploitability without a probe that proves
the vulnerable behavior.""",
      flags={"code": True}, tools=["kb"]),
    s("Identify abandoned and unmaintained critical dependencies",
      """For the load-bearing dependencies, record the last release date and whether
the project is archived or replaced. Abandoned dependencies are risk context for the
report — recorded as such, not as findings on their own.""",
      flags={"code": True}),
    s("Scan tracked files for embedded secrets",
      """Search the tracked source for the secret shapes: key literals, connection
strings, API keys, JWT secrets, private key blocks. Record every match with file:line
and the secret's type — redacted. A live key in tracked source is a critical
candidate pending verification that it works.""",
      flags={"code": True}),
    s("Check committed environment and config artifacts",
      """Look for committed .env files, config backups, dump files, and editor
artifacts. Record what each contains. Committed configuration with real credentials
is a candidate the verification phase confirms against the live target only if the
program allows.""",
      flags={"code": True}),
    s("Inspect recent git history for leaked secrets",
      """Search the recent commit history's diffs for added-then-removed secrets.
Record matches with commit and file. History is real exposure on public repos and a
candidate on any repo the run can read.""",
      flags={"code": True}),
    s("Check container and deployment pinning",
      """From Dockerfiles and manifests, record base image tags (latest vs pinned),
image sources, and any build-time secrets. An unpinned base with a known-broken tag
is a supply-chain candidate — recorded with its reasoning.""",
      flags={"code": True, "ci_cd": True}),
    s("List dependency-confusion candidates",
      """For internal-looking package names in the manifests, record which are not
present in the public registries. These names are candidates for the supply-chain
phase — listed, not acted on, since registering packages crosses the authorization
line without explicit permission.""",
      flags={"code": True}),
]

s = Seq(0, "SYNTH")

SYNTH = [
    s("Write the architecture understanding paragraph",
      """Write the one-paragraph architecture summary: what the application is, its
major components, data stores, and external integrations — every claim traceable to
a file or response seen so far. This paragraph becomes part of the digest every
later phase reads. Keep it under 200 words and keep it true.""",
      flags={"code": True}),
    s("Write the trust-boundary map",
      """Record the trust boundaries as the code defines them: anonymous→authenticated,
user→org, user→admin, and any internal service boundaries. For each boundary, name
the enforcement point (middleware, decorator, gateway) and its file. Phase 03 and
Phase 05 test exactly these boundaries.""",
      flags={"code": True}),
    s("Rank the code-derived attack surface",
      """Rank the top ten candidate issues the code map and sink inventory produced,
each with its evidence (file:line), the phase that will test it, and the impact if
true. This ranking is the chain's priority order — later phases read it, and the
chain tests what the code actually suggests rather than a fixed fantasy.""",
      flags={"code": True}),
    s("Record the business-logic inventory from code",
      """From the code, list the business rules worth testing: pricing, quotas,
refunds, invites, transfers, votes, anything with a limit or a value. Record each
rule's enforcement location. Phase 05's logic probes attack the exact rules this
step listed — no rule, no probe.""",
      flags={"code": True}),
    s("Record the API contract as the code declares it",
      """From routes and serializers, record the API surface: authentication per
endpoint, accepted content types, response shapes, versioning. Flag endpoints whose
serializer accepts more fields than the UI sends — the mass-assignment probe list.
Set the api flag from this evidence.""",
      flags={"code": True}, sets=["api"]),
    s("List the account needs derived from code",
      """From everything the code map showed, write the exact account list the chain
needs: how many roles, which roles, and what each unlocks. This is the operator ask,
phrased so a person can act on it in one pass. If credentials were already provided,
state which needs they satisfy and which remain.""",
      flags={"code": True}, accounts=False),
    s("Mark what the code proves SAFE — and keep it",
      """Record the areas the code demonstrably protects: parameterized query paths,
consistent output encoding, strict allowlists. The chain will not waste probes there,
and the final report credits them. Honesty about safe code is part of the method —
a report that finds nothing where the code is sound is a correct report.""",
      flags={"code": True}),
    s("Close Phase 00: the understanding digest",
      """Write the closing digest: architecture paragraph, trust boundaries, ranked
candidates, safe areas, and account needs. This is the object every subsequent
phase's steps read. State plainly what is proven versus suspected — the chain walks
on the difference.""",
      flags={"code": True}),
]

STEPS = AUTHZ + INTAKE + CODEMAP + CODEAUTH + SINKS + DEPS + SYNTH

PHASE_DEF = PHASE(
    0, "Intake and Code Analysis",
    "Authorize the target, baseline what answers, and — when source is available — "
    "read and understand the code before any test runs.",
    STEPS)
