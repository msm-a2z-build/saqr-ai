"""Phase 01 — Recon and attack surface: learn everything the public record allows.

Passive and low-volume work only: DNS, certificates, subdomains, hosting, and
open-source intelligence. Every step's products — hosts, endpoints, tech stack
facts, discovery lists — land in the chain context as flags and facts that the
applicability of every later phase reads. Volume discipline comes from intake's
constraint set: no bulk scanning, human-speed probes, backoff on 429.
"""
from base import PHASE, Seq

s = Seq(1, "PASSIVE")

PASSIVE = [
    s("Enumerate DNS records for {target}",
      """Collect A, AAAA, MX, NS, TXT, CNAME, SOA records for {target}. Record each with
its value and what it suggests: MX names mail infrastructure, TXT records often carry
verification tokens and service markers, NS names the DNS provider. This record set is
the backbone of the host register.""",
      sets=[]),
    s("Harvest historical DNS from public records",
      """Query public historical-DNS sources for {target}'s past resolutions. Record old
A/CNAME pairs: hosts that moved, records that pointed at cloud storage, and any IP
that may still serve the origin. Historical values are candidates for the origin-
discovery step, never conclusions on their own."""),
    s("Collect certificate transparency log entries",
      """Pull CT-log entries for {target} and its wildcard coverage. Every subdomain in
a certificate is an in-scope candidate host — record them with issuance dates. SANs
from the live certificate and CT entries together form the subdomain candidate list.""",
      refs="crt.sh; ct logs"),
    s("Enumerate MX and mail posture",
      """From MX records, name the mail provider and check SPF and DMARC TXT records.
Record the policy values: a missing or permissive DMARC means spoofing of the
domain's mail is a reportable finding candidate; the provider names the phishing/
account-recovery surface. Mail facts are recorded whether or not mail is in scope.""",
      sets=["mail"]),
    s("Check DKIM selector records",
      """Probe common DKIM selectors (default, google, selector1, k1, mail) for {target}.
Record found selectors and their key sizes. A missing DKIM policy on a sending domain
complements the DMARC finding; an exposed selector record itself is low-severity
context."""),
    s("Enumerate NS records and DNS provider",
      """Record the authoritative nameservers and the DNS hosting provider. Note
zone-transfer attempts against the authoritative servers — one AXFR request per
server is polite and conclusive: a successful AXFR dumps the whole zone and is a
finding; a refused one is the normal case and gets recorded as such."""),
    s("Query public DNS datasets for known subdomains",
      """Pull {target}'s known subdomains from public passive-DNS datasets. Merge with
CT-log entries into one candidate list, deduplicated, with the source of each. This
list feeds the subdomain-enumeration steps; nothing here resolves or contacts the
hosts yet."""),
    s("Identify the CDN and edge layer",
      """From response headers, IP ranges, and CNAME shapes, name the CDN/edge provider
in front of {target}. Record which hosts sit behind it. The CDN identity drives the
origin-discovery and cache-poisoning steps — its cache behaviors are different per
provider and the probes need the provider's name.""",
      sets=["cache"]),
    s("Fingerprint open ports with a bounded scan",
      """With the program's scanner permission confirmed, run a bounded top-ports check
against the in-scope host(s) only. Record every open port with its service banner.
Out-of-scope IPs are not scanned, period — if the resolved IP fails the scope
register, this step records that refusal instead."""),
    s("Capture service banners and versions",
      """For each open port, record the service banner and version string. Banner
versions are candidates for the knowledge-base CVE check, recorded as candidates with
their source — banners lie sometimes, so verification steps confirm before severity
is claimed."""),
    s("Check for exposed administrative services",
      """From the port/service record, name admin-shaped services (SSH, RDP, database
ports, management consoles). Record their exposure status. Exposure of a management
plane to the internet is a finding candidate on its own; the chain does not brute
anything — exposure plus weak-default knowledge is what gets reported."""),
    s("Detect the WAF and rate-limiting layer",
      """Send a small set of benign probe requests (a known 404 path, a mild test
string) and observe: block pages, 429 responses, challenge pages. Record the WAF
vendor if identifiable from response signatures. The WAF's presence changes later
injection strategy — every payload family gets a note about how the edge behaves.""",
      sets=["waf"]),
    s("Observe rate-limit behavior honestly",
      """Probe the rate limiter's shape with a handful of sequential requests: what
triggers it, what headers it returns (Retry-After, X-RateLimit-*), whether it is per
IP or per session. Record the observed limits — later steps respect them, and a
finder that reports 'rate limiting is absent' must have actually tested it.""",
      sets=["rate_limit"]),
    s("Check IPv6 exposure",
      """Resolve AAAA records and compare the IPv6 surface with IPv4: services reachable
over v6 but not v4 are often forgotten and unmonitored. Record v6-only findings as
surface facts; the same scope rules apply."""),
    s("Enumerate hostname variants and typos in scope",
      """List common hostname variants of the primary host (www, app, api, dev, staging,
test, mail, vpn) and check which resolve in-scope. Resolved variants join the host
register. Note that typo-squatted domains OUTSIDE the scope register are out of
bounds — record their existence only if the program claims them."""),
    s("Map the hosting providers actually in use",
      """From resolved IPs, name the hosting providers per host. Multi-cloud setups
show where the origin lives versus the edge. Cloud provider identity per host feeds
the cloud phase's metadata and storage probes.""",
      sets=["cloud"]),
    s("Check for exposed origin hosts",
      """From historical DNS and header leaks (Cloudflare-style origin hints, SPF
includes, MX hosts on the same provider), list candidate origin IPs behind the CDN.
Verification is one direct request per candidate checking for the target's
distinguishing content — a hit is a 'bypasses the edge' surface fact for later
steps, not a finding by itself."""),
    s("Enumerate the ASN's other assets",
      """If the program's authorization covers an ASN or IP range, list other assets
on it. Anything outside the scope register is recorded as out-of-bounds and not
touched. If only domains are authorized, this step records that fact and does
nothing else."""),
    s("Check HTTP/2 and HTTP/3 support",
      """Probe {target}'s supported HTTP versions. Record ALPN results. Protocol-level
quirks (H2 desync candidates) get noted for the request-smuggling probes in Phase 08
— the note records support, not a claim of vulnerability."""),
    s("Record the technology stack summary",
      """Consolidate every fingerprinting fact so far into one stack summary: edge,
server, framework, front-end, mail, cloud. Each entry carries its evidence. This
summary joins the digest; later phases reference it instead of re-fingerprinting.""",
      sets=["framework"]),
    s("List what recon could NOT learn",
      """State the gaps: hosts that did not resolve, ports not scanned (and why —
permission absent), datasets that had no record. Honest gaps prevent later phases
from assuming facts that were never established and tell the operator what a wider
permission would unlock."""),
    s("Close recon with the host register",
      """Write the host register: every in-scope host, its role (edge, origin, mail,
app), its stack, and its candidate status. This register is the asset list every
later phase works from — anything not in it is out of bounds for probes.""",
      sets=[]),
]

s = Seq(1, "SUBS")

SUBS = [
    s("Run the subdomain candidate list against DNS",
      """Resolve every candidate from CT logs and passive DNS against live DNS. Record
which resolve, their IPs, and whether the IPs are in-scope or third-party. Resolved
in-scope hosts join the host register; unresolved names stay recorded — they resolve
sometimes, and takeover candidates hide among them.""",
      flags={"subdomains": False}, sets=["subdomains"]),
    s("Generate and test permutation subdomains",
      """From known subdomain words, generate permutations (dev-, -test, stage., api2,
old, new, backup, uat) and resolve them. Record new resolutions with IPs. Keep the
request rate human-speed; permutations of a few hundred names are enough for honest
coverage without volume.""",
      sets=["subdomains"]),
    s("Check each resolved host for same-app consistency",
      """For each resolved in-scope host, fetch its root and compare with the main
app: same application or different service? Record per host: same app, different app,
parked, error page. Different apps on sibling subdomains are often less hardened —
they stay in scope if the register says so.""",
      sets=[]),
    s("Identify CNAMEs pointing to third-party services",
      """For every resolved host with a CNAME, record the target service (S3, Heroku,
Azure, GitHub Pages, Zendesk, Fastly...). The dangling-CNAME takeover check follows
for the ones pointing at claimable services; this step just records the map."""),
    s("Verify dangling CNAME takeover candidates",
      """For CNAMEs pointing at claimable services, request the host and record the
exact error page. A 'NoSuchBucket' or 'There isn't a GitHub Pages site here' body
against an unclaimed service is a takeover candidate: report the evidence chain
(CNAME + provider error + service availability). Do NOT claim the resource — that
crosses the line; the evidence is the finding.""",
      refs="CWE-350; subdomain takeover"),
    s("Check takeover candidates' edge behavior",
      """For each takeover candidate, check whether the CDN/edge caches the error or
serves the host. If the edge would serve attacker content under the target's domain,
severity is higher — record the observed edge behavior for the report's impact
statement."""),
    s("Enumerate the target's other TLDs only if claimed",
      """Check whether the program's scope register claims other TLDs
(target.com vs target.io). In-scope ones get the same DNS/CT treatment; out-of-scope
ones are recorded as seen-but-not-authorized. Scope discipline is explicit, not
implied."""),
    s("Record the subdomain register with roles",
      """Write the subdomain register: host, IP, role (app, api, admin, mail, docs,
cdn), status (live, parked, dangling), and takeover candidates. This register joins
the digest and bounds every later phase's host choices.""",
      sets=["subdomains"]),
]

s = Seq(1, "SURFACE")

SURFACE = [
    s("Baseline every live host's HTTP behavior",
      """For each live in-scope host, capture: status of /, redirect behavior, default
error page, and the technologies visible in one request. Differences between hosts
(same stack, different framework versions) are surface facts the later phases use.""",
      sets=["webapp"]),
    s("Enumerate virtual hosts that answer",
      """Send requests with different Host headers to the main host for the known
subdomain names and record which produce different content. Alternate vhost routing
reveals internal apps reachable only by name — each one that answers gets a register
row and stays in scope per the register."""),
    s("Probe for admin and dashboard panels",
      """Check the common panel paths (/admin, /dashboard, /manager, /console,
/wp-admin, /login) on each live host with single GET requests. Record which exist and
what they require. Existence and auth requirement are the facts; credential guessing
is NOT this step's business.""",
      sets=["admin_panel"]),
    s("Detect API hosts and gateways",
      """From subdomains, paths, and headers (X-API-* shapes, /api/ paths, JSON error
bodies), name the API hosts and gateways. Record gateway technology (Kong, APIGW,
nginx-ingress) where evidence shows it. Sets the api flag from evidence.""",
      sets=["api"]),
    s("Check for documentation portals",
      """Probe /docs, /swagger, /api-docs, /openapi.json, /redoc on live hosts. Record
what answers. A public OpenAPI spec is a gift: it becomes the endpoint register for
the API phase with parameter names and models. Download and record it verbatim.""",
      sets=["api_docs", "docs"]),
    s("Identify mobile API endpoints",
      """From API host response shapes (mobile client markers, app-version headers) and
the program's app list, record which endpoints serve mobile clients. Mobile APIs
often skip the web's protections — the flag drives Phase 06's mobile-API probes.""",
      sets=["mobile_api"]),
    s("Probe for WebSocket endpoints",
      """Check the standard upgrade paths (/ws, /socket.io, /websocket) for upgrade
responses. Record what negotiates. WebSocket origin checks and auth are Phase 06
material; this step only establishes what exists.""",
      sets=["websocket"]),
    s("Probe for gRPC services",
      """Check for gRPC-web endpoints and content-types (application/grpc). Record
where it answers. Reflection probes come in Phase 06; here only presence is
established.""",
      sets=["grpc"]),
    s("Map authentication entries across hosts",
      """Record every login/register entry point found across hosts (web panels, API
auth routes, SSO redirects). Sets the auth flag from evidence. The auth phase needs
the complete entry list — missed entries mean missed flows.""",
      sets=["auth"]),
    s("Detect single sign-on providers",
      """From redirects and login pages, name the SSO providers in use (Okta, Auth0,
Azure AD, Keycloak, custom). Sets the sso flag. The SSO flows themselves are Phase 06
probes; here the providers and their entry points are the record.""",
      sets=["sso"]),
    s("Detect email-sending features",
      """From registration/password-reset behavior in docs or UI hints, record which
features send mail. Sets mail_feature. Reset-flow probes in Phase 03 depend on
knowing which endpoints trigger email.""",
      sets=["mail_feature"]),
    s("Detect payment and billing surfaces",
      """From paths, links, and page content, record the billing/payment surface
(checkout paths, stripe/webhook references, invoice endpoints). Sets payment. Phase
05's logic probes target exactly these flows.""",
      sets=["payment"]),
    s("Check cloud storage exposure at the edge",
      """From asset URLs and CNAMEs, record which cloud storage buckets/containers the
app references. Public bucket checks happen in Phase 07; here the references are the
map. Sets the cloud flag from evidence.""",
      sets=["cloud"]),
    s("Record the endpoint register v1",
      """Consolidate every endpoint found so far (paths from robots, sitemaps, panels,
docs) into the endpoint register with host, path, method, and auth requirement as
observed. This register grows through Phase 02 — starting it keeps discovery
cumulative instead of scattered.""",
      sets=["endpoints"]),
    s("Detect CMS platforms from artifact evidence",
      """From asset paths (/wp-content/, /sites/default/, /administrator/), generator
meta tags, and feed links, name the CMS and version where evidence shows it. Set the
CMS flags only from proven artifacts — WordPress, Drupal, Joomla, and the rest each
have their own probe families that depend on this fact.""",
      sets=["cms_wordpress", "cms_generic"]),
    s("Check for archived copies of the target",
      """Query public web archives for {target}'s historical pages. Record archived
paths that no longer exist but appeared before — old endpoints are often still live
server-side. Archived copies go into the endpoint register marked 'archived, unverified'."""),
    s("Check for exposed version-control artifacts",
      """Probe /.git/HEAD, /.svn/entries, /.hg/store on live hosts with single GETs. A
responding .git directory is a finding candidate: record the exact response that
proves it. The chain does not clone and dump — the exposure itself plus what the
HEAD response shows is the evidence.""",
      refs="CWE-538"),
    s("Record the attack-surface summary",
      """Summarize the surface: hosts, roles, panels, APIs, auth entries, special
features (upload, payment, mail, SSO). Everything the later phases will reference is
in this summary, and every claim in it has a source from the steps above.""",
      sets=[]),
]

s = Seq(1, "OSINT")

OSINT = [
    s("Harvest the organization's public code repositories",
      """List the org's public repos on major forges. Record which exist, their
languages, and which match the target stack. Secrets scanning happens in Phase 07
against this list; here the inventory is the product."""),
    s("Search public code for {target} references",
      """Search public code for {target}'s domain, API keys shapes referencing it, and
internal hostnames. Record matches with their sources — a leaked staging URL or an
API key in a public gist is a candidate the verification phase confirms carefully
(one read-only request, no abuse)."""),
    s("Collect the org's public job postings for stack hints",
      """From recent job posts, record the technologies the org claims: frameworks,
clouds, security tooling. Stack hints from hiring are context for what to look for —
recorded as context, never as findings."""),
    s("Collect public presentations and blog posts",
      """Record engineering blog posts and conference talks about the target's
architecture. Real architecture details in public talks are the highest-quality
recon: note the exact claims and their sources for the attack-surface summary."""),
    s("Check past breach and credential exposure databases",
      """Record (from public breach-notification sources) whether the org's domains
appear in known breaches — context for password-policy and account-recovery probes.
Never purchase or use leaked credentials: the chain asks the operator for test
accounts instead. This line is a hard rule."""),
    s("Collect social/public docs exposure",
      """Search for public docs, wikis, and PDFs on the org's domain. Record URLs that
reveal internal structure, usernames, or process details. Document metadata (author
names, internal paths) is context for the auth phase's username enumeration."""),
    s("Record email address formats and patterns",
      """From public sources, record the org's email format (first.last@, f.last@).
The format matters for user-enumeration probes and reset-flow tests — it is public
information used for structure, not a personal attack surface."""),
    s("Check for public bug bounty history",
      """From the program's public history (disclosed reports), record previously
accepted vulnerability classes and anything marked as duplicate-prone. Past reports
keep the chain from wasting probes on already-known issues — and show which classes
the org's team fixes slowly."""),
    s("Collect technology visibility from public profiles",
      """From public professional profiles, note ONLY technical-stack facts the org's
engineers share publicly (technologies used). People are out of bounds as targets —
this step records stack facts and nothing else. Any step that suggests contacting or
profiling individuals is refused here."""),
    s("Write the OSINT summary",
      """Summarize: repo inventory, code-search hits, stack context, breach context,
email format, and the program's known-issue list. Each fact carries its source. This
summary joins the digest; Phase 02's discovery and Phase 07's secrets work start
from it."""),
]

STEPS = PASSIVE + SUBS + SURFACE + OSINT

PHASE_DEF = PHASE(
    1, "Recon and Attack Surface",
    "Learn the public record: DNS, certificates, subdomains, hosting, panels, APIs, "
    "and open-source intelligence — everything with a source, nothing by assumption.",
    STEPS)
