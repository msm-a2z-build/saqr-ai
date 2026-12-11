"""Phase 02 — Content and endpoint discovery: everything the app serves but does not
advertise, and everything its JavaScript quietly says.

The registers from Phase 01 (hosts, subdomains, tech stack) bound this phase's
requests. Volume discipline: curated wordlists at human pace, one probe per
candidate, backoff on 429 — the chain maps an application, it does not hammer it.
"""
from base import PHASE, Seq

s = Seq(2, "DISC")

DISC = [
    s("Enumerate common files at the web root",
      """Probe the root of each live host for the common files: favicon.ico,
crossdomain.xml, clientaccesspolicy.xml, ads.txt, app-ads.txt, humans.txt, CHANGELOG,
README, composer.json/package.json served raw. Record what answers with its exact
body shape — a served package.json leaks the dependency list.""",
      flags={"webapp": True}),
    s("Enumerate backup and editor artifacts",
      """Probe for backup shapes at known entry points: .bak, .old, .orig, .swp, ~,
.tar.gz of the docroot, .DS_Store, .idea/, .vscode/. Record what answers. A backup of
source code or a config dump is a finding candidate with its exact URL as evidence.""",
      flags={"webapp": True}, refs="CWE-538"),
    s("Enumerate the .well-known directory",
      """Probe /.well-known/ for the standard files: security.txt (if missed in Phase
00), assetlinks.json, apple-app-site-association, openid-configuration, matrix,
 nostr, change-password. Record contents — the app-association files reveal deep
links and app-intent surfaces.""",
      flags={"webapp": True}),
    s("Enumerate admin-shaped paths beyond Phase 01",
      """On each host, probe the wider admin path set: /administrator, /cpanel,
/phpmyadmin, /jmx-console, /actuator, /manage, /saas, /internal, /staff. Record which
answer and what they require. Default-credential attempts are NOT this step's work;
exposure itself is the record.""",
      flags={"webapp": True}, sets=["admin_panel"]),
    s("Enumerate API version paths",
      """On API hosts, probe /api/v1, /api/v2, /v3, /api/beta, /api/internal, /api/test.
Old versions that still answer are the finding surface (version-skew bugs). Record
each version's authentication behavior as observed: which return 401, which leak data
anonymously.""",
      flags={"api": True}, sets=["api"]),
    s("Enumerate directory listing exposure",
      """Probe static-asset directories (/static/, /assets/, /uploads/, /files/) for
indexable listings. Record whether listings render. A listing of uploads shows user
content to everyone — the exact objects become evidence for the exposure finding.""",
      flags={"webapp": True}),
    s("Enumerate common doc and dump paths",
      """Probe /docs, /documentation, /manual, /help, /backup, /dump, /db.sql,
/database.yml, /config.json at each host root. Record what answers with content
shape. Database dumps and config files are candidates pending verification.""",
      flags={"webapp": True}),
    s("Enumerate server status and debug endpoints",
      """Probe /server-status, /server-info, /nginx_status, /debug/vars,
/debug/pprof/, /_profiler, /trace, /metrics. Record what answers — debug endpoints
exposing internals are findings; metrics endpoints leaking counts are context.""",
      flags={"webapp": True}),
    s("Probe staging and test environment markers",
      """On every live host, check for staging markers: 'staging', 'test', 'dev' in
content, X-Environment headers, debug banners, looser auth. Environments that answer
in-scope with debug truth enabled are the highest-value surface — record precisely
what each environment exposes.""",
      flags={"webapp": True}),
    s("Enumerate FIDO/asset-related paths",
      """Probe /.well-known/assetlinks.json and apple-app-site-association contents
for deep links; then probe the revealed app routes on the web host. App-to-web deep
links sometimes bypass web auth checks — each revealed route joins the endpoint
register with its source.""",
      flags={"webapp": True}, sets=["mobile_api"]),
    s("Enumerate error-behavior differences by path",
      """Compare 404 behavior: a custom 404 vs framework default vs blank response
across paths. Where responses differ, note which paths are 'real' (framework handled
them differently) — the differences are soft endpoint signals that guide the next
discovery steps.""",
      flags={"webapp": True}),
    s("Enumerate the login-adjacent surface",
      """Around each login page, probe the siblings: /register, /forgot-password,
/reset, /2fa, /mfa, /verify, /activate, /invite. Record which exist and their
parameter shapes. The auth phase tests flows on exactly these endpoints.""",
      flags={"auth": True}, sets=["auth"]),
    s("Enumerate search and filter endpoints",
      """From the UI and endpoint register, record every search/filter/autocomplete
endpoint. Sets the search flag. Search endpoints are the injection phase's richest
input surface and the IDOR phase's data source.""",
      flags={"webapp": True}, sets=["search"]),
    s("Enumerate upload entry points",
      """From UI hints and endpoint register, record every upload entry point (avatar,
import, attachment, media). Sets the upload flag. The upload phase needs the complete
entry list with their claimed accept-types.""",
      flags={"webapp": True}, sets=["upload"]),
    s("Enumerate export and report features",
      """From UI navigation, record export/report/download features (CSV export, PDF
report, invoice download). Export endpoints with user-controlled parameters are IDOR
and injection candidates; record each with its parameter shape.""",
      flags={"auth": True}),
    s("Enumerate pagination and list endpoints",
      """Record every list endpoint's pagination shape (page/limit, offset, cursor).
Unbounded list parameters are the bulk-extraction surface for IDOR — the register
notes which endpoints take limit/size parameters.""",
      flags={"api": True}),
    s("Check the target's own sitemap extensions",
      """Probe sitemap variants: sitemap.xml, sitemap_index.xml, sitemap-news.xml,
sitemap-video.xml, .gz variants, and the robots-declared alternates. Record every URL
family the sitemaps reveal; each family joins the endpoint register with its source.""",
      flags={"webapp": True}, sets=["endpoints"]),
    s("Reconcile the endpoint register with live reality",
      """For each endpoint from the register (robots, sitemaps, archives, docs), send
one real request and record the live status: 200, redirect, 401, 404. Dead paths get
marked dead. This is the register's honesty pass — the later phases probe only what
answered.""",
      flags={"endpoints": True}, sets=["endpoints"]),
]

s = Seq(2, "JS")

JS = [
    s("Collect the JavaScript bundle inventory",
      """Download the main bundles from each live host (script tags plus lazy chunks
discovered in the router definitions). Record each bundle's URL and size. The
inventory is what the extraction steps parse — static HTML gives few endpoints, the
bundles give the real map.""",
      flags={"js_files": True}),
    s("Extract endpoints from the bundles",
      """Parse the bundles for URL shapes: string literals matching path patterns,
fetch/axios calls, API base URLs, route definitions. Record every unique path with
its bundle and context. This is usually the single richest endpoint source in modern
apps — expect the register to grow substantially.""",
      flags={"js_files": True}, sets=["endpoints"]),
    s("Extract API keys and identifiers from the bundles",
      """Parse bundles for key-shaped literals: AIza..., sk_live_, AKIA, ghp_,
Bearer defaults, client ids. Record each with its bundle and context. Public client
keys (maps, analytics) are normal; live payment keys or admin client secrets are
finding candidates pending a careful read-only verification.""",
      flags={"js_files": True}, refs="CWE-798"),
    s("Extract internal hostnames and debug flags from the bundles",
      """Parse for internal hostnames (staging., .internal, .local), feature flags,
debug toggles, and admin route guards. Record each. Internal hostnames in bundles
extend the subdomain candidate list; admin route guards reveal panel paths the UI
never shows.""",
      flags={"js_files": True}),
    s("Check for exposed source maps",
      """Probe .map siblings for each bundle (app.js.map, chunk.js.map). Record which
exist. Source maps expose original source, comments, and sometimes stripped secrets —
exposure on production is a finding with the map URL as evidence.""",
      flags={"js_files": True}, refs="CWE-540"),
    s("Analyze the source maps if present",
      """If maps exist, extract from the original sources: additional endpoints, TODO
comments with credentials, test fixtures with real data. Record findings with the
file:line from the original source — that precision makes the report actionable.""",
      flags={"js_files": True}),
    s("Extract the GraphQL operation list from bundles",
      """Parse bundles for GraphQL query/mutation strings and their operation names.
Record the full operation list — it defines the GraphQL phase's probe set even if
introspection is disabled.""",
      flags={"js_files": True, "graphql": True}),
    s("Extract WebSocket message shapes from bundles",
      """Parse for WebSocket URLs, subscription topics, and message handlers. Record
the message vocabulary — the WS phase tests authorization on the exact topics real
clients use.""",
      flags={"js_files": True, "websocket": True}),
    s("Extract feature-flag and entitlement logic from bundles",
      """Parse for entitlement checks (isAdmin, hasPlan, betaEnabled) and the fields
they read. Record which client-side entitlement fields exist — client checks are UI
politeness, but the fields they read name the server fields the logic phase tests.""",
      flags={"spa": True}),
    s("Record the JS-derived additions to the registers",
      """Close the JS work: append the new endpoints, hosts, keys, and operations to
their registers with sources. Summarize in the digest what the bundles added that
static content alone would never have shown.""",
      flags={"js_files": True}),
]

s = Seq(2, "PARAMS")

PARAMS = [
    s("Collect the parameter inventory per endpoint",
      """For the top live endpoints, record parameters from: HTML forms (names and
types), JS call sites, docs (OpenAPI), and error messages that echo parameter
expectations. The inventory is the injection phase's input list — one row per
endpoint with its parameter names and types.""",
      flags={"endpoints": True}, sets=["params"]),
    s("Probe for hidden parameters on key endpoints",
      """On the top endpoints, test a curated set of hidden-parameter names (debug,
admin, test, render, preview, verbose, id, user_id, admin=true) one at a time,
observing response differences. A parameter that changes behavior server-side is a
surface fact — record the exact difference it makes.""",
      flags={"params": True}),
    s("Probe for hidden HTTP headers the app honors",
      """On key endpoints, test headers apps commonly honor: X-Forwarded-For,
X-Original-URL, X-Rewrite-URL, X-Forwarded-Host, X-HTTP-Method-Override. Record
which change behavior (different content, bypassed paths, reflected URL building).
Each honored header is a named candidate for the host-header and access-control
probes.""",
      flags={"webapp": True}),
    s("Probe content-type confusion on API endpoints",
      """Send the same payload as form, JSON, and XML where the API accepts multiple
types. Record which parsers run and how each treats the same data — XML acceptance
implies XXE candidates; differing JSON parsers imply duplicate-key and type-juggling
candidates.""",
      flags={"api": True}),
    s("Probe for parameter pollution handling",
      """Send duplicated parameters (id=1&id=2) and record which occurrence the server
takes (first, last, concatenated). The answer matters for HPP findings and for
building correct injection payloads later — record per framework.""",
      flags={"params": True}),
    s("Probe for internal parameter name leaks",
      """Trigger validation errors on key endpoints and record the error bodies:
they often reveal internal parameter names, type expectations, and stack details.
Error shapes go into the register — they are the map the injection payloads
reference.""",
      flags={"params": True}),
    s("Probe boolean-state parameters for access hints",
      """On profile/settings endpoints, test state-flipping parameter names (is_admin,
verified, active, role) in POST bodies with harmless values, observing whether the
server echoes, accepts, or rejects them. Acceptance without error is the mass-
assignment candidate — the logic phase tests it with real values in the operator's
own account only.""",
      flags={"auth": True, "accounts": True}, accounts=True, account_kind="web"),
    s("Record the parameter register",
      """Consolidate: per endpoint, its parameters (visible, hidden, headers honored),
content types accepted, and error shapes. This register is the injection phase's
input map — completeness here saves dozens of wasted probes later.""",
      flags={"endpoints": True}, sets=["params"]),
]

s = Seq(2, "CMS")

CMS = [
    s("Fingerprint the CMS version from artifacts only",
      """For the detected CMS, record the version from its own artifacts (readme
tests, generator tags, asset hashes per release) — each claim carries its artifact.
Version evidence drives the knowledge-store CVE checks that follow.""",
      flags={"cms_wordpress": True}, tools=["kb"]),
    s("Enumerate the CMS plugin and theme inventory",
      """From asset paths and feed markup, record the active plugins/themes and
their version hints. The plugin list is the CVE probe map — abandoned plugins are
the highest-value candidates.""",
      flags={"cms_wordpress": True}, tools=["kb"]),
    s("Check known-vulnerable plugin versions against the knowledge base",
      """For each named plugin with version evidence, check the knowledge store for
known vulnerabilities and record matches as candidates with their CVE ids — never
exploited without a probe that proves the vulnerable behavior live.""",
      flags={"cms_wordpress": True}, tools=["kb"], refs="CWE-1104"),
    s("Probe the CMS's user-enumeration surfaces",
      """Test the CMS's classic enumeration shapes (author archives, REST user
routes, feed bylines) with one request each and record what leaks. Leaking author
lists are the finding.""",
      flags={"cms_wordpress": True}, refs="CWE-204"),
    s("Probe the CMS's XML-RPC surface",
      """Check whether the CMS's XML-RPC endpoint answers and which methods it
allows (system.listMethods, one call). Open XML-RPC with pingback/auth methods is
the finding.""",
      flags={"cms_wordpress": True}),
    s("Probe the CMS's REST user routes",
      """For CMS REST surfaces, test the user-list routes with anonymous access
and record what returns. Anonymous user lists with role fields are the finding.""",
      flags={"cms_wordpress": True}, refs="CWE-200"),
    s("Check the CMS's login protection behavior",
      """Record whether the CMS login has lockout/CAPTCHA behavior (from bounded
observations). Absent protection on an internet CMS login is the finding.""",
      flags={"cms_wordpress": True}),
    s("Probe the CMS's file-editor and installer surfaces",
      """Check whether the CMS's code-editor/installer surfaces answer
(wp-admin theme editor shapes, install.php states). Live installer states are the
finding.""",
      flags={"cms_wordpress": True}),
    s("Fingerprint the generic CMS's version and modules",
      """For non-WordPress CMSs, record version and module evidence from their own
artifacts (CHANGELOG, manifest shapes). Version evidence feeds the CVE checks.""",
      flags={"cms_generic": True}, tools=["kb"]),
    s("Check the generic CMS's known-vulnerable module versions",
      """For named modules with versions, check the knowledge store and record
candidate matches with CVE ids. Candidates wait for live probes before severity.""",
      flags={"cms_generic": True}, tools=["kb"], refs="CWE-1104"),
    s("Probe the generic CMS's admin routes",
      """Test the CMS's admin routes (from its documented paths) and record
exposure and auth walls. Live unauthenticated admin routes are the finding.""",
      flags={"cms_generic": True}, sets=["admin_panel"]),
    s("Check the CMS's content-injection surfaces",
      """For CMS comment/form surfaces, test marker injection and record where
it renders (the XSS register's contexts). Rendered markers are the finding.""",
      flags={"cms_wordpress": True, "forms": True}, refs="CWE-79"),
    s("Check the CMS's upload-media pipeline",
      """Test the media-upload pipeline's validation shapes (from the upload
family's rules) and record surviving shapes. Surviving executable names are the
finding.""",
      flags={"cms_wordpress": True, "upload": True}, refs="CWE-434"),
    s("Record the CMS verdict register",
      """Record the CMS register: version evidence, plugin inventory, CVE
candidates, probe verdicts, honest passes. The register joins the digest for
Phase 04's targeted work.""",
      flags={}),
]

s = Seq(2, "UNLINKED")

UNLINKED = [
    s("Probe for user-content patterns that leak endpoints",
      """From public content (archives, search engine caches of the target), record
URL patterns user content creates: /u/<name>, /p/<id>, /file/<hash>. The ID
shapes matter: sequential integers vs GUIDs vs slugs — the IDOR phase designs probes
from these shapes.""",
      flags={"webapp": True}),
    s("Probe the target's own search for indexable content",
      """If the app has public search or tag pages, use them to enumerate content
shapes and ID ranges visible anonymously. Record the ranges — they bound the IDOR
probe space later, keeping it small and honest.""",
      flags={"search": True}),
    s("Probe for forgotten API consumers",
      """From bundles and docs, record API endpoints referenced but deprecated in the
current UI (v1 clients, old mobile builds). Probe each: still answering? same auth?
Version skew is recorded per endpoint.""",
      flags={"api": True}),
    s("Probe for contractor and third-party integrations",
      """From JS and docs, record third-party integrations the app calls out to
(analytics, support widgets, payment). Third-party scripts in the target's pages are
client-side risk context — recorded with their exact script sources for the CSP
analysis.""",
      flags={"webapp": True}),
    s("Check for multi-tenant host patterns",
      """From vhost behavior and signup hints, record whether the app is multi-tenant
by host (org.target.com) or by path. Tenant structure defines the access-control
phase's cross-tenant probe design — record the model observed.""",
      flags={"auth": True}),
    s("Close discovery with the updated registers",
      """Finalize: endpoint register (host, path, method, params, auth, live status),
parameter register, and content-shape notes. State what was discovered versus what
was probed and dead. This is the map every offensive phase reads first.""",
      flags={"endpoints": True}),
]

STEPS = DISC + JS + PARAMS + CMS + UNLINKED

PHASE_DEF = PHASE(
    2, "Content and Endpoint Discovery",
    "Everything the app serves but does not advertise: files, panels, versions, "
    "bundle-extracted endpoints, parameters, and unlinked surfaces.",
    STEPS)
