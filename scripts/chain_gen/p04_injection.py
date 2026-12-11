"""Phase 04 — The injection families.

Every family walks the same honest loop: the register names where input enters,
the step sends the bounded probe, the response decides, and the verdict records
what was proven — not what the payload hoped for. The sink inventory from Phase
00 (when code exists) aims these probes; when no code exists, the register from
Phase 02 aims them. A probe that the edge blocks is recorded as blocked, never
as "not vulnerable".
"""
from base import PHASE, Seq

s = Seq(4, "SQLI")

SQLI = [
    s("Baseline the database error shapes",
      """On every parameter in the register, send one type-mismatch probe (a quote
in a numeric context, a letter in a numeric context) and record every response
that mentions SQL shapes (syntax errors, driver names, ORA-/MySQLite/Postgres
markers). These shapes are the family's oracle for every later probe. Set the
database_error flag from what actually appeared.""",
      flags={"params": True}, sets=["database_error"], refs="CWE-89"),
    s("Test boolean-based detection on high-value parameters",
      """For each parameter in a filtering context (search, list, id), send the
same request with `AND 1=1` and `AND 1=2` equivalents fitted to its syntax, and
compare responses. A consistent content-length or content difference that flips
with the condition is the boolean oracle — record both responses as evidence.""",
      flags={"params": True}, refs="CWE-89"),
    s("Test time-based detection where booleans are silent",
      """For parameters without boolean differences, send a syntax-fitted delay
expression (SLEEP/pg_sleep/db2 wait variants) and measure response timing
against the baseline median. Only a repeatable delay counts — run it twice and
record both timings plus the baseline.""",
      flags={"params": True}, refs="CWE-89"),
    s("Test error-based extraction where errors leak",
      """Where the error shapes from the baseline leak expressions, send
syntax-fitted error-forcing extraction (CAST/convert of a known version function)
and record the value that surfaces. The surfaced value is the evidence; no
extraction, no claim.""",
      flags={"database_error": True}, refs="CWE-89"),
    s("Test UNION-based extraction on filtered lists",
      """For list endpoints with visible column-shaped output, determine the
column count by ORDER BY increments (bounded, <=20), then test UNION SELECT with
matching types, placing the marker string in a visible column. Record the
extracted marker — a working UNION is the finding with its full request.""",
      flags={"params": True}, refs="CWE-89"),
    s("Test out-of-band detection where the program permits callbacks",
      """Only where the program allows external callbacks, send the OOB payload
with a DNS callback domain the run controls, and record whether a lookup arrives.
Without callback permission this step records 'skipped — no callback channel',
which is the honest line.""",
      flags={"params": True}, refs="CWE-89"),
    s("Test injection in JSON and structured bodies",
      """Repeat boolean and time probes for body parameters in JSON (and XML where
accepted), fitting syntax to the parser (nested JSON path values, type juggling
for NoSQL-adjacent engines). Record per-parameter verdicts — body contexts are
where the edge filters usually stop looking.""",
      flags={"params": True, "api": True}, refs="CWE-89"),
    s("Test injection in header-fed queries",
      """Where the register shows headers reaching queries (X-Forwarded-For in
logging filters, User-Agent in stats, Referer in analytics), send fitted probes
per header. Record which header actually reached SQL — header-fed injection
usually bypasses the application's own input handling entirely.""",
      flags={"params": True}, refs="CWE-89"),
    s("Test injection in cookie-fed queries",
      """Where cookies reach queries (preferences, filters stored per session),
send fitted probes in the cookie value. Record verdicts per cookie.""",
      flags={"params": True, "cookies": True}, refs="CWE-89"),
    s("Test ORDER BY and LIMIT injection",
      """For list endpoints with user-controlled sort/limit parameters, test
syntax-fitted ORDER BY manipulation (CASE WHEN flips, boolean order changes) —
these contexts reject UNION but accept conditional ordering. A condition-driven
order change is the oracle; record the two sorted responses.""",
      flags={"params": True}, refs="CWE-89"),
    s("Test LIKE-clause escaping gaps",
      """For search parameters, test LIKE metacharacters (% and _) unescaped, then
the quote handling inside LIKE contexts. Working LIKE metacharacters that change
result sets are the finding with before/after result counts.""",
      flags={"search": True}, refs="CWE-89"),
    s("Test second-order injection from stored values",
      """Where stored values later reach queries (profile fields rendered into
admin views, saved filters), plant syntax-fitted marker values in the stored
field, then trigger the consuming path (admin list, export) and record the
surfaced error or marker. Second-order injection is proven by the consuming
response, not the planting one.""",
      flags={"code": True, "accounts": True}, accounts=True, account_kind="web",
      refs="CWE-89"),
    s("Test stacked-query acceptance where the driver allows",
      """Where the driver allows stacked queries (recorded from the code map or
error shapes), test a harmless stacked statement (SELECT 1 marker in error path)
— never destructive statements, ever. Stack acceptance is the finding; record the
driver evidence that made it plausible first.""",
      flags={"code": True}, refs="CWE-89"),
    s("Test injection inside ORM raw fragments",
      """Where the code map showed ORM raw()/extra() fragments with interpolation,
send fitted probes at exactly those parameters. The sink inventory's file:line is
the probe's justification — record both the code line and the live confirmation.""",
      flags={"code": True, "params": True}, refs="CWE-89"),
    s("Test wide-byte and encoding edge handling where relevant",
      """Only where the stack's charset handling suggests it (GBK-adjacent
setups), test the wide-byte escape breaker with one probe. Record the
framework/driver evidence that made this plausible; otherwise record 'not
applicable — charset evidence absent'.""",
      flags={"params": True}),
    s("Classify the SQL injection verdicts per parameter",
      """Record the SQLi register: every tested parameter with its oracle result
(boolean, time, error, UNION, OOB), the evidence requests, and the honest 'not
vulnerable within tested syntax' rows. Every claim a finding cites lives here.""",
      flags={"params": True}),
]

s = Seq(4, "NOSQL")

NOSQL = [
    s("Detect the NoSQL engine from behavior",
      """From error shapes, JSON handling, and the code map, name the document
store candidates (MongoDB, Couch, Dynamo-adjacent). Record the evidence. The
engine determines the operator syntax every probe uses.""",
      flags={"params": True}),
    s("Test operator injection in JSON bodies",
      """On JSON-accepting auth/search endpoints, send operator-shaped objects
($ne, $regex, $gt with harmless values) and record behavioral differences (auth
success with a wrong password is the canonical evidence). One probe per operator,
each recorded.""",
      flags={"api": True}, refs="CWE-943"),
    s("Test operator injection in URL parameters",
      """Where query parameters reach document queries, test operator shapes in
the URL (nested bracket syntax the framework parses). Record which parameters
accept operator syntax — the register names them for the extraction probes.""",
      flags={"params": True}, refs="CWE-943"),
    s("Test regex-operator data extraction",
      """Where operators are accepted, use $regex probes to extract boolean
answers field by field (one character class per request, honest counts). Record
the extracted truth only where the operator actually worked.""",
      flags={"params": True}, refs="CWE-943"),
    s("Test NoSQL where-clause injection in string contexts",
      """Where the code map showed string-built where clauses ($where, JS
expressions), send syntax-fitted probes with bounded execution (no loops, no
heavy expressions — resource safety is a hard rule). Record the verdict.""",
      flags={"code": True}, refs="CWE-943"),
    s("Test document key injection for auth bypass",
      """On login endpoints, test type-juggling bodies (arrays where strings are
expected, objects in place of scalars). Acceptance that changes the auth
decision is the finding with the exact body.""",
      flags={"auth": True}, refs="CWE-943"),
    s("Test aggregation pipeline injection where exposed",
      """Where aggregation stages are user-shaped (search facets, reports), test
stage injection with harmless read-only stages. Record which stages accept
injected syntax.""",
      flags={"params": True}, refs="CWE-943"),
    s("Classify the NoSQL verdicts",
      """Record the NoSQL register: per endpoint, operator acceptance, extraction
results, and honest passes. The evidence standard is the same as SQLi — a
behavioral change is the finding, silence is recorded as silence.""",
      flags={"params": True}),
]

s = Seq(4, "XSS")

XSS = [
    s("Map reflection points for every parameter",
      """For every parameter that reflects in responses, record the exact
reflection context: HTML body, attribute, JS string, URL/href, CSS, comment.
The context decides the payload family — one row per reflection point with the
raw response snippet as evidence.""",
      flags={"params": True}),
    s("Test the HTML-body context with marker probes",
      """For body contexts, send a harmless unique marker tag pair and record
whether the reflection preserves the tags, strips them, or encodes them.
Preserved tags are the candidate; the encoding behavior is recorded per
parameter for the exploit probes.""",
      flags={"params": True}, refs="CWE-79"),
    s("Test the attribute context with quote-breaking probes",
      """For attribute contexts, test quote handling (does the reflection sit
inside quotes? does a quote escape?) with harmless attribute payloads
(onmouseover-shaped markers, no auto-exec payloads). Record whether attribute
injection is live.""",
      flags={"params": True}, refs="CWE-79"),
    s("Test the JS-string context with breaker probes",
      """For JS string contexts, test quote/backslash handling with a harmless
marker assignment. Record whether script-context injection is live — the sink
inventory's DOM rows tell which sinks consume these strings.""",
      flags={"params": True}, refs="CWE-79"),
    s("Test stored XSS on every profile/content field",
      """Where accounts exist, plant marker tags in every stored field the UI
renders (profile, comments, uploads' names), then visit every consuming surface
(self view, other-user view, admin view if the operator permits) and record where
the markers execute. Execution context and who sees it are the impact statement.""",
      flags={"accounts": True}, accounts=True, account_kind="web", refs="CWE-79"),
    s("Test stored XSS in file names and metadata",
      """Where uploads exist, plant markers in file names and harmless metadata
fields, then record where names render (lists, download pages, admin panels).
Rendered markers in other users' views are the finding.""",
      flags={"upload": True, "accounts": True}, accounts=True, account_kind="web",
      refs="CWE-79"),
    s("Test DOM-based sinks from the inventory",
      """For each DOM sink row (innerHTML, document.write, eval, location
assignments), craft the source→sink path (hash, query, postMessage, referrer)
and test in a real browser context the run controls. Record whether the sink
executes with the trace from source to sink.""",
      flags={"spa": True}, refs="CWE-79"),
    s("Test postMessage handlers without origin checks",
      """Where postMessage handlers accept without origin validation (code map or
bundle analysis), send a crafted message from a foreign context the run controls
and record the handler's behavior. A handler acting on foreign messages is the
finding with the message and observed action.""",
      flags={"spa": True}, refs="CWE-79"),
    s("Test XSS filter evasion only against observed filters",
      """Where reflection is filtered, test the exact filter's gaps (case
sensitivity, tag allowlists, event encoding) with harmless markers — not a
payload dictionary dump. Record which shapes survive; surviving shape + sink =
the finding.""",
      flags={"params": True}, refs="CWE-79"),
    s("Test XSS in error and status messages",
      """Where user input flows into error/status messages (invalid name, bad
search), plant markers there and record the reflection contexts. Error-path
reflections are the ones teams forget to encode.""",
      flags={"params": True}, refs="CWE-79"),
    s("Test XSS via file content preview",
      """Where the app previews or embeds user files (SVG preview, CSV render,
markdown), upload harmless marker files and record whether the preview executes
embedded script. SVG with embedded markers is the canonical probe.""",
      flags={"upload": True}, refs="CWE-79"),
    s("Test universal-markup entry points (RSS/importers)",
      """Where the app imports external content (RSS, imports, integrations),
record whether imported titles/descriptions render as HTML. A marker in an
imported field executing on render is the finding with the import path.""",
      flags={"webapp": True}, refs="CWE-79"),
    s("Test cookie/username-shaped injections in admin surfaces",
      """Where admin panels render user-supplied rows (registrations, orders),
plant markers in the test account's own fields and check the admin rendering
surface (with the operator's permission). Self-XSS that crosses into admin is
the high-impact chain — record the rendering surface.""",
      flags={"accounts": True, "admin_panel": True}, accounts=True, account_kind="web",
      refs="CWE-79"),
    s("Test mutation XSS on rich-text fields",
      """Where rich text is accepted (editors, markdown), test mXSS shapes only
against the sanitizer the code map named (DOMPurify version-specific gaps need
version evidence first). Record the sanitizer version and the tested shapes'
results honestly.""",
      flags={"webapp": True}, refs="CWE-79"),
    s("Test XSS payload persistence across encoding layers",
      """Where markers survive one layer (server encoding) but the client
double-decodes, test the double-decode shapes (entity-in-entity, base64
attributes). Record each layer's behavior — double-decoding paths are the
subtle findings.""",
      flags={"params": True}, refs="CWE-79"),
    s("Test script-src-relevant inline event handling",
      """Where CSP exists (from the header baseline), record whether inline
handlers would execute given the policy (unsafe-inline, nonce presence). CSP
evidence qualifies the XSS findings' severity — no CSP, higher impact; strict
nonce, lower. Record the policy analysis per finding.""",
      flags={"params": True}),
    s("Classify the XSS verdicts per reflection point",
      """Record the XSS register: per reflection point, context, filter behavior,
execution status, and impact statement (who executes what where). Every
executed proof carries the exact payload and the consuming URL.""",
      flags={"params": True}),
]

s = Seq(4, "CMDI")

CMDI = [
    s("Identify command-execution surfaces from the register",
      """From the sink inventory and feature map (export to PDF, image processing,
DNS tools, ping tests, importers), name the features that plausibly shell out.
Record each with its input parameter. No code means the features list comes from
behavior only — recorded honestly as candidates.""",
      flags={"params": True}, refs="CWE-78"),
    s("Test argument injection on tool-shaped features",
      """For features that wrap tools (PDF/image converters, archivers), send
argument-shaped inputs (--option values, leading dashes) that change tool
behavior harmlessly, and record the output differences. Argument injection is
often reachable where metacharacters are filtered.""",
      flags={"params": True}, refs="CWE-88"),
    s("Test metacharacter handling with timing oracles",
      """For the named surfaces, test metacharacter handling with a harmless
time-delimiting command shape (sleep fractions, bounded) and measure timing.
Only repeatable delays count — two runs, both recorded, against baseline.""",
      flags={"params": True}, refs="CWE-78"),
    s("Test output-bearing command injection",
      """Where command output influences responses (tool results, conversions),
test a harmless echo-shaped command substitution and record whether the output
surfaces. Surfaced output is the finding with the full request.""",
      flags={"params": True}, refs="CWE-78"),
    s("Test injection via file names in processing pipelines",
      """Where user-named files flow into processing (convert, archive, preview),
plant command-shaped tokens in file names and record the processing behavior.
Names reaching shells are the classic path — the upload register names the
pipelines.""",
      flags={"upload": True}, refs="CWE-78"),
    s("Test DNS-touching features for injection",
      """Where features resolve names (link previews, MX checks, webhook
validation), test metacharacters in the name field with the run's callback
domain (if permitted) and record callbacks. Callback arrival is the finding.""",
      flags={"webhook": True}, refs="CWE-78"),
    s("Test command injection through environment-derived values",
      """Where headers reach processing tools (User-Agent into image tools, file
paths into utilities), plant command shapes in those values. Record which
derived values actually reach execution.""",
      flags={"code": True}, refs="CWE-78"),
    s("Classify the command-execution verdicts",
      """Record the CMDI register: surfaces, probes, evidence, and honest passes.
Command injection claims require surfaced output or repeatable timing — both
recorded.""",
      flags={"params": True}),
]

s = Seq(4, "SSTI")

SSTI = [
    s("Identify the template engine from artifacts",
      """From the code map, error pages, and rendering artifacts, name the
template engine(s) and whether user input reaches template strings (email
templates, PDF templates, custom pages). Record the engine list with evidence.""",
      flags={"code": True}, refs="CWE-1336"),
    s("Test template-expression reflection on rendering features",
      """On features that render user templates (custom pages, email previews,
report builders), send the safe arithmetic marker {{7*7}} / ${7*7} / <%=%> shapes
per engine and record whether the evaluation (49) surfaces. Surfaced evaluation
is the SSTI proof.""",
      flags={"params": True}, refs="CWE-1336"),
    s("Test engine-specific expression syntaxes against the named engine",
      """For the named engine, test its specific expression syntax with harmless
expressions (config access, object enumeration — read-only). Record what
evaluates. Full sandbox-escape payloads wait for proof that expressions
evaluate at all.""",
      flags={"params": True}, refs="CWE-1336"),
    s("Test template injection in email subject/body fields",
      """Where emails render user values, plant the marker in subject/body inputs
and observe (via the operator's mail access or bounce behavior). Surfaced
evaluation in email context is the finding with the rendered artifact.""",
      flags={"mail_feature": True}, refs="CWE-1336"),
    s("Test template injection via file names and paths",
      """Where template paths are user-shaped (theme selection, custom template
upload), test path manipulation and inline expression shapes. Record which
surface accepts expressions vs which accepts paths.""",
      flags={"upload": True}, refs="CWE-1336"),
    s("Test blind SSTI with boolean rendering differences",
      """Where evaluation does not surface, test conditional rendering (if
expressions that change output truthiness) and record the response differences.
A condition-driven rendering flip is the blind oracle.""",
      flags={"params": True}, refs="CWE-1336"),
    s("Test SSTI in second-order rendering",
      """Plant marker expressions in stored fields consumed by template rendering
(invoices, admin views), then trigger rendering and record evaluation. Second-
order SSTI proof follows the stored-value consuming surface.""",
      flags={"accounts": True}, accounts=True, account_kind="web", refs="CWE-1336"),
    s("Test the template sandbox boundaries where they exist",
      """Where the engine runs sandboxed (Jinja SandboxedEnvironment, similar),
test the sandbox's documented escape surface only with the version evidence at
hand. Record the engine version and the tested shapes honestly.""",
      flags={"code": True}, refs="CWE-1336"),
    s("Classify the SSTI verdicts",
      """Record the SSTI register: engines, surfaces, evaluation proofs, blind
oracles, and honest passes. Every proof carries the marker response.""",
      flags={"params": True}),
]

s = Seq(4, "LDAPXPATH")

LDAPXPATH = [
    s("Test LDAP filter injection on directory-fed auth/search",
      """Where LDAP is in the stack (code map or error shapes), test filter-
shaped inputs (*)(... constructs) on auth/search endpoints and record behavioral
differences. Authentication bypass shapes are the finding with the exact
filter.""",
      flags={"code": True}, refs="CWE-90"),
    s("Test LDAP blind extraction via boolean filters",
      """Where filters are accepted, extract attribute truth with boolean filter
pairs and record the extracted answers. Bounded counts only — the extraction is
honest or it is recorded as not proven.""",
      flags={"code": True}, refs="CWE-90"),
    s("Test XPath injection on XML-fed queries",
      """Where XPath queries consume user input (XML storage, auth against XML),
send xpath-shaped probes (' or '1'='1, |//node shapes) and record behavior
changes. Record which node-sets leak.""",
      flags={"code": True}, refs="CWE-643"),
    s("Test XPath blind extraction",
      """Where XPath is accepted, use count()/string-length() boolean probes for
bounded extraction and record results honestly.""",
      flags={"code": True}, refs="CWE-643"),
    s("Test XSLT processing of user-controlled stylesheets",
      """Where user-supplied XSLT is processed (import features, transformations),
test document() access to harmless internal resources and the extension-function
surface. External document access is the finding with the fetched resource as
evidence.""",
      flags={"code": True}, refs="CWE-611"),
    s("Classify the directory/XML query verdicts",
      """Record the LDAP/XPath/XSLT register: surfaces, probes, evidence, passes.
These families are rare — the honest 'not present in this stack' row is normal.""",
      flags={"code": True}),
]

s = Seq(4, "DESER")

DESER = [
    s("Detect deserialization surfaces from the stack",
      """From the code map and framework signatures, name the deserialization
surfaces: session stores, view states, signed request blobs, import features,
queue payloads. Record each with its format (Java serial, PHP serial, Python
pickle, .NET ViewState, JSON-hybrid).""",
      flags={"code": True}, refs="CWE-502"),
    s("Test ViewState handling where ASP.NET signatures appear",
      """Where ViewState exists, record whether MAC validation is enforced (error
behavior on tampered states) and the machineKey exposure from code. Tamper-
accepted states are the finding with the accepted state as evidence.""",
      flags={"webapp": True}, refs="CWE-502"),
    s("Test signed-blob tampering on session/state blobs",
      """For signed opaque blobs (base64 payloads with separators), tamper the
payload and record whether the signature check rejects or accepts. Accepted
tampering is the finding; rejected tampering with error shapes is the pass.""",
      flags={"params": True}, refs="CWE-502"),
    s("Test import features for gadget-reachable formats",
      """Where imports accept serialized formats (Java-native imports, Python
pickles in uploads), send the format's harmless canary object shape (a
timestamp/uuid gadget that surfaces its execution) — never destructive gadgets.
Canary execution is the finding.""",
      flags={"upload": True}, refs="CWE-502"),
    s("Test queue/job payload tampering where readable",
      """Where the run can observe its own queue payloads (via features that echo
job state), tamper the payload shape and record acceptance. Payload-trusting
jobs are the finding per the code map's job inventory.""",
      flags={"code": True}, refs="CWE-502"),
    s("Test YAML deserialization surfaces",
      """Where user YAML is parsed (configs, imports), send the harmless
canary-shape tags (&anchor bombs are refused — resource safety) and record
whether object-tag parsing is on. Tag execution is the finding.""",
      flags={"code": True}, refs="CWE-502"),
    s("Test PHP session/cookie serialization surfaces",
      """Where PHP serialization signatures appear (O:N shapes), test object
injection with a harmless marked class only where the code map names reachable
classes. Pop-gadget chains need code evidence first — record the code
grounding.""",
      flags={"code": True}, refs="CWE-502"),
    s("Test prototype-pollution-adjacent deep merges",
      """Where JSON deep-merges into objects (config updates, PATCH handlers),
test __proto__/constructor shapes with harmless values and record whether
pollution lands (observable via a default that changes). Landed pollution is
the finding.""",
      flags={"api": True}, refs="CWE-1321"),
    s("Test client-side deserialization sinks",
      """Where client code deserializes (JSON.parse into trusted actions,
postMessage payloads into internal APIs), test tampered messages with harmless
shapes and record the handler's behavior. Handler trust of foreign messages is
the finding.""",
      flags={"spa": True}, refs="CWE-502"),
    s("Classify the deserialization verdicts",
      """Record the deserialization register: surfaces, formats, canary proofs,
code grounding, passes. Every gadget claim names its code evidence — no
evidence, no claim.""",
      flags={"code": True}),
]

s = Seq(4, "UPLOAD")

UPLOAD = [
    s("Map the upload validation model from observed behavior",
      """For each upload entry point, send a harmless test file and record the
validation observed: extension checks, MIME checks, magic-byte checks, size
limits, re-encoding behavior. The validation model per endpoint is the family's
map.""",
      flags={"upload": True}, refs="CWE-434"),
    s("Test extension-based validation gaps",
      """Where extensions are checked, test double extensions, case variations,
and server-side-relevant extensions (.php5, .pht, .ashx, .jspf — per stack).
Record which names survive validation and where they land (served path or
storage).""",
      flags={"upload": True}, refs="CWE-434"),
    s("Test MIME-spoofing acceptance",
      """Where MIME headers are trusted, send harmless content with a spoofed
MIME type and record acceptance. Acceptance is the candidate; execution depends
on where the file is served from — record both.""",
      flags={"upload": True}, refs="CWE-434"),
    s("Test content-type confusion with polyglot files",
      """Where files are processed (image libraries, PDF processors), send
harmless polyglot files (valid image + inert trailing structure) and record
processing behavior. Library crashes or parse errors on benign polyglots are
the processing-surface candidates.""",
      flags={"upload": True}),
    s("Test path traversal in upload file names",
      """Send uploads with traversal-shaped names (..%2f, ..\\, absolute paths)
and record where the file actually lands (from the response URL or a follow-up
fetch). A file landing outside the upload directory is the finding.""",
      flags={"upload": True}, refs="CWE-22"),
    s("Test ZIP-slip on archive extraction features",
      """Where archives are extracted, upload an archive with traversal-named
entries (harmless content) and record whether extraction lands outside the
target directory (observable via the traversal fetch). Landed file is the
finding.""",
      flags={"upload": True}, refs="CWE-22"),
    s("Test user-controlled file serving paths",
      """Where downloads serve by user-supplied path/id, test traversal and
absolute-path shapes against the app's own known files (its static assets) and
record whether content outside the intended root returns. Served foreign file
is the finding.""",
      flags={"upload": True}, refs="CWE-22"),
    s("Test upload serving context for XSS",
      """Record where uploads are served from (same origin? separate bucket?) and
whether content types are enforced on serving (X-Content-Type-Options, forced
Content-Type). Same-origin serving with sniffable types is the stored-XSS
candidate — recorded for the XSS register.""",
      flags={"upload": True}, refs="CWE-434"),
    s("Test metadata-based injection in processed files",
      """Where files' metadata is read and rendered (EXIF, PDF properties), plant
markers in metadata fields and record where they render. Rendered metadata is
the stored-XSS candidate with the field named.""",
      flags={"upload": True}, refs="CWE-79"),
    s("Test upload size and count limits honestly",
      """Record the actual enforced limits with bounded tests (no disk-filling —
one file at the limit). Missing limits are recorded as facts for the report's
abuse-potential context, not as a DoS demonstration.""",
      flags={"upload": True}),
    s("Test avatar/image processing pipelines for SSRF",
      """Where uploads trigger fetches (URL-based import, remote avatar), test
the URL field against the run's controlled external host and record callbacks.
Callback arrival is the SSRF surface proof for Phase 05's targeted probes.""",
      flags={"upload": True, "webhook": True}),
    s("Classify the upload verdicts per entry point",
      """Record the upload register: per endpoint, validation model, surviving
shapes, landing paths, serving context, and verdicts. The serving context line
decides most of the family's real severity.""",
      flags={"upload": True}),
]

s = Seq(4, "LFI")

LFI = [
    s("Test path traversal in file-reference parameters",
      """For parameters that reference files (templates, includes, languages,
themes), test traversal sequences with the app's own known files as targets
(its static assets, its license file) and record whether foreign-path content
returns. Served foreign file is the finding.""",
      flags={"params": True}, refs="CWE-22"),
    s("Test encoding-bypass shapes only where filters block",
      """Where traversal is filtered, test the exact filter's gaps (double
encoding, overlong UTF-8, backslash variants per stack) with one probe each.
Record which shapes pass the filter — filter evidence first, shape second.""",
      flags={"params": True}, refs="CWE-22"),
    s("Test file-wrapper schemes where the stack allows",
      """Where PHP-adjacent wrappers are plausible (php://, zip://, data://), test
the wrapper shapes against file-reference parameters with harmless payloads
(filter chains only with stack evidence). Wrapper behavior is the finding.""",
      flags={"params": True}, refs="CWE-98"),
    s("Test remote file inclusion only where the program permits callbacks",
      """Where include-parameters exist and the program allows external callbacks,
test the remote shape with the run's controlled host and record callbacks.
Without callback permission, record 'skipped — no callback channel'.""",
      flags={"params": True}, refs="CWE-98"),
    s("Test log-poisoning-adjacent chains only with code evidence",
      """Where the code map shows user input reaching logs AND an include of those
logs is plausible, test the chain with the harmless marker. The chain needs both
links evidenced — record which links exist.""",
      flags={"code": True}, refs="CWE-98"),
    s("Test second-order file inclusion via stored paths",
      """Where stored values feed file references (saved themes, imported
configs), plant traversal-shaped stored values and trigger the consuming render.
Record whether the foreign path serves.""",
      flags={"accounts": True}, accounts=True, account_kind="web", refs="CWE-22"),
    s("Test archive/backup retrieval paths",
      """Where the app exposes retrieval of generated files (exports, reports),
test path manipulation on the retrieval parameter. Foreign-file return is the
finding with the served content hash.""",
      flags={"params": True}, refs="CWE-22"),
    s("Test client-side asset path manipulation",
      """Where the SPA loads assets by parameter (lang, theme), test traversal
shapes in the asset path and record server responses. Served foreign files via
asset paths are the finding.""",
      flags={"spa": True}, refs="CWE-22"),
    s("Test filename-based information disclosure on error paths",
      """Where include errors echo paths, record the absolute paths leaked —
internal structure disclosure is context for every other file-family probe.""",
      flags={"params": True}),
    s("Classify the file-inclusion verdicts",
      """Record the LFI register: parameters, shapes tested, served-file proofs,
honest passes. A traversal that the filter blocks is recorded as blocked, with
the filter's behavior noted.""",
      flags={"params": True}),
]

s = Seq(4, "HEADERI")

HEADERI = [
    s("Test CRLF injection in reflected headers",
      """For every user-controlled value that lands in a response header (from the
header baseline and register), test CRLF shapes (%0d%0a) and record whether the
header splits (observable via Set-Cookie injection into the response). Split
headers are the finding.""",
      flags={"params": True}, refs="CWE-113"),
    s("Test response header injection via the redirector",
      """On redirect endpoints, test the destination's header context (Location
value shapes) and record whether extra headers land. Set-Cookie via redirect
headers is the classic proof.""",
      flags={"params": True}, refs="CWE-113"),
    s("Test Content-Disposition filename injection",
      """Where downloads carry user-named files, test header-shape tokens in the
filename and record whether the header breaks. Broken disposition headers are
the finding.""",
      flags={"upload": True}, refs="CWE-113"),
    s("Test host-header influenced link generation",
      """Where emails/pages build links from the Host header, send a foreign Host
and record the generated links (via the operator's mail access for reset emails).
Foreign-host links are the poisoning candidate — the reset-poisoning probe uses
exactly this.""",
      flags={"mail_feature": True}, refs="CWE-639"),
    s("Test password-reset host-header poisoning",
      """Where reset emails take the host from headers, send a reset with a
foreign Host header and record the link's host from the mail evidence the
operator provides. Poisoned links are the finding — the mail content is the
evidence.""",
      flags={"mail_feature": True, "accounts": True}, accounts=True, account_kind="web",
      refs="CWE-640"),
    s("Test X-Forwarded-Host and derived-URL handling",
      """Test X-Forwarded-Host/X-Forwarded-Proto influence on generated URLs and
record which headers the app trusts for URL building. Trusted forwarding headers
without edge sanitization are the finding.""",
      flags={"webapp": True}, refs="CWE-639"),
    s("Test cache-key poisoning via header variations",
      """Where a cache layer exists, send the same URL with varying headers and
record whether responses differ per header (header in key but reflected). A
reflected header in a cached response is the poisoning candidate for Phase 08's
targeted probes.""",
      flags={"cache": True}, refs="CWE-444"),
    s("Test header injection into downstream services",
      """Where the app forwards headers downstream (proxies, internal calls), test
hop-by-hop header injection and internal-header spoofing (X-Internal-*, X-User-*).
Accepted internal headers are the finding with the response evidence.""",
      flags={"code": True}, refs="CWE-113"),
    s("Test SMTP header injection in mail features",
      """Where user values reach email headers (names, subjects), test header-
shape tokens in those values and record whether the mail structure breaks
(from the operator's mail evidence). Broken mail structure is the finding.""",
      flags={"mail_feature": True}, refs="CWE-93"),
    s("Classify the header-injection verdicts",
      """Record the header register: every tested header context, split/poisoning
proofs, and passes. The reset-poisoning and cache candidates carry their mail/
cache evidence forward to the chaining phase.""",
      flags={"params": True}),
]

s = Seq(4, "XXE")

XXE = [
    s("Enumerate XML-accepting endpoints",
      """From content-type probes and the register, record every endpoint that
accepts XML and its parser behavior on malformed input (error shapes reveal the
parser). The parser identity is the probe set's basis.""",
      flags={"api": True}),
    s("Test external entity resolution with a harmless canary",
      """Where XML is accepted, send an external-entity canary pointing at the
run's controlled callback host (where permitted) and record callbacks. Callback
arrival is the XXE proof; no callback channel means the in-band file canary
(the app's own license/robots content) decides.""",
      flags={"api": True}, refs="CWE-611"),
    s("Test in-band XXE with the app's own files as canaries",
      """Where callbacks are not permitted, test entities referencing the app's
own public files (robots.txt, known assets) and record whether content surfaces
in responses or errors. Surfaced foreign content is the finding.""",
      flags={"api": True}, refs="CWE-611"),
    s("Test parameter-entity and OOB variants where canaries fire",
      """Where basic entities resolve, test parameter entities and the OOB
shapes with the controlled host, per the parser's version evidence. Record the
exact shapes that landed.""",
      flags={"api": True}, refs="CWE-611"),
    s("Test XInclude and SOAP-adjacent parsers where present",
      """Where XInclude-capable parsers or SOAP endpoints appear, test the
respective include shapes with the app's own files as canaries. Record per
surface.""",
      flags={"api": True}, refs="CWE-611"),
    s("Classify the XXE verdicts",
      """Record the XXE register: endpoints, parsers, canary results, honest
passes. XXE claims carry the canary evidence — surfaced content or callback
log — nothing else.""",
      flags={"api": True}),
]

s = Seq(4, "EXPR")

EXPR = [
    s("Detect expression-language surfaces from the stack",
      """From the framework evidence (Spring, Struts, JSF-adjacent), name the
expression languages plausibly in play and where user input reaches expression
contexts (search sort expressions, report builders, view params). Record the
surface list.""",
      flags={"code": True}, refs="CWE-917"),
    s("Test expression evaluation with safe arithmetic markers",
      """On the named surfaces, send the language's arithmetic marker (7*7
shapes) and record whether evaluation surfaces. Surfaced evaluation is the EL
injection proof — the full RCE shapes wait for this proof.""",
      flags={"params": True}, refs="CWE-917"),
    s("Test property-navigation reads where evaluation lands",
      """Where evaluation is proven, test read-only property navigation (class
names, environment property shapes) and record what surfaces. Read access is
the finding; destructive shapes are never sent.""",
      flags={"params": True}, refs="CWE-917"),
    s("Test OGNL/Spring-specific shapes against version evidence",
      """Where the framework version evidence names known-vulnerable ranges, test
the version-appropriate shapes with safe markers only. Record the version and
the marker result — CVE references come from the knowledge base, not memory.""",
      flags={"code": True}, tools=["kb"], refs="CWE-917"),
    s("Classify the expression-language verdicts",
      """Record the EL register: surfaces, markers, proofs, version evidence,
passes. The chain never sends destructive expression payloads — the read
proofs carry the finding.""",
      flags={"params": True}),
]

STEPS = SQLI + NOSQL + XSS + CMDI + SSTI + LDAPXPATH + DESER + UPLOAD + LFI + HEADERI + XXE + EXPR

PHASE_DEF = PHASE(
    4, "Injection Families",
    "SQL, NoSQL, XSS, command, template, LDAP/XPath/XSLT, deserialization, upload, "
    "file inclusion, header, XXE, and expression-language injection — each probe "
    "aimed by the registers, each verdict decided by a response.",
    STEPS)
