"""Phase 07 — Cloud, misconfiguration, secrets, CI/CD, and supply chain.

Everything here is bounded and honest: bucket listing is a read, metadata is
touched only with explicit operator permission, secrets are verified with
read-only calls at most, and anything that would require abusing a found
secret is recorded as a finding with the operator's next action named instead.
"""
from base import PHASE, Seq

s = Seq(7, "MISCONF")

MISCONF = [
    s("Test default and guessable credentials only where permitted",
      """Where the program explicitly allows credential testing on found panels,
test the documented default sets (tomcat, jenkins, admin shapes) with the
documented defaults ONLY, one attempt per candidate. Program silence means
this step records 'skipped — credential testing not permitted'.""",
      flags={"admin_panel": True}),
    s("Probe framework debug endpoints",
      """For the identified framework, probe its debug endpoints (Django
DEBUG pages, Rails /rails/info, Flask /console, Actuator endpoints, Laravel
/_ignition). Answering debug endpoints are the finding with their content
shape.""",
      flags={"framework": True}),
    s("Probe Actuator-style exposure on Java stacks",
      """Where Spring-adjacent stacks appear, probe /actuator/{health,env,heapdump,
mappings,beans} and record what answers. env/heapdump answers are the finding —
their sensitive content is redacted in the record.""",
      flags={"framework": True}),
    s("Probe phpinfo and PHP-adjacent exposure",
      """Where PHP evidence exists, probe phpinfo-shaped paths and record
exposure (paths, env values redacted). Answering phpinfo is the finding.""",
      flags={"framework": True}),
    s("Probe directory listing and static-tree exposure",
      """Probe static directories for indexable listings (from Phase 02's
record, widened per host). Listings revealing internal file trees are the
finding.""",
      flags={"webapp": True}),
    s("Probe container-adjacent ports on the live hosts",
      """Where the port register shows container-shaped services (2375, 10250,
9090), record their exposure — no interaction beyond the banner. Exposed
container planes are the finding.""",
      flags={"cloud": True}),
    s("Probe kubernetes-adjacent endpoints where evidence exists",
      """Where k8s evidence exists (from code/infra maps), probe the anonymous
API path (one GET) and record anonymous access. Anonymous API access is the
finding.""",
      flags={"ci_cd": True}, refs="CWE-306"),
    s("Probe message-queue admin interfaces",
      """Where queue admin UIs appear (RabbitMQ, Redis-adjacent), record
exposure and auth requirements. Exposed queue planes are the finding.""",
      flags={"cloud": True}),
    s("Probe database administration interfaces",
      """Where DB admin UIs appear (phpMyAdmin, pgAdmin), record exposure and
auth requirements. Exposed DB planes are the finding.""",
      flags={"database_error": True}),
    s("Probe the target's own error pages for framework paths",
      """Trigger the framework's error pages and record internal paths, module
names, and versions leaked. Leaked internals are the finding per shape.""",
      flags={"webapp": True}, refs="CWE-209"),
    s("Probe for missing security headers on the whole surface",
      """From the header baseline, record the missing security headers per
host (CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).
Missing headers are low-severity findings recorded honestly at low severity.""",
      flags={"webapp": True}),
    s("Probe clickjacking protection truth",
      """Test framing behavior on state-changing pages (from the register):
does X-Frame-Options/CSP frame-ancestors actually cover them? Unframed
state-changing pages are the finding.""",
      flags={"webapp": True}),
    s("Probe the target's mail-related exposure",
      """Where mail infrastructure evidence exists, record whether the
program's scope includes it before any probe; out-of-scope mail servers are
recorded and left untouched. In-scope mail surface probes follow the same
bounded rules.""",
      flags={"mail": True}),
    s("Probe version-control exposure beyond .git/HEAD",
      """Where .git exposure was found, record what the HEAD response and
directory listing reveal (config shapes, packed refs). The exposure's content
shape is the finding's evidence.""",
      flags={"webapp": True}, refs="CWE-538"),
    s("Probe environment-file exposure",
      """Probe /.env, /.env.local, /.env.production, /config.php.bak shapes and
record what answers. Answering env files are the finding — content redacted,
keys hashed.""",
      flags={"webapp": True}, refs="CWE-538"),
    s("Probe cloud-config exposure shapes",
      """Probe /.aws/, /credentials, /.ssh/, /id_rsa shapes and record what
answers. Answering credential shapes are the finding.""",
      flags={"webapp": True}, refs="CWE-538"),
    s("Probe CI-adjacent exposed artifacts",
      """Probe /.gitlab-ci.yml, /.github/, /jenkins paths per host and record
what answers public auth. Answering CI artifacts are the finding.""",
      flags={"ci_cd": True}),
    s("Probe the application's installer/migration surfaces",
      """Where frameworks have installers, probe /install, /setup, /migrate
paths and record live installers. Live installers are the finding.""",
      flags={"webapp": True}),
    s("Probe the app's health/status endpoints for internal leakage",
      """From the API register, record whether health/status endpoints leak
dependency versions, internal hosts, or counts. Leaking health endpoints are
the finding.""",
      flags={"api": True}),
    s("Probe the app's robots/exposed-path consistency for forgotten apps",
      """From the register's admin/panel rows, identify paths serving apps
whose names suggest forgotten services (old-dash, legacy-api) and record
their exposure state. Live forgotten apps are the finding.""",
      flags={"endpoints": True}),
    s("Probe HTTP methods on the edge (OPTIONS/TRACE)",
      """Send OPTIONS and TRACE to representative paths and record what the
edge allows. Permissive TRACE is the finding.""",
      flags={"webapp": True}),
    s("Probe the target's subdomain register for forgotten records",
      """From the subdomain register, record which hosts serve nothing but
still resolve (dangling-adjacent) and which serve stale apps. Stale serving
hosts join the finding list.""",
      flags={"subdomains": True}),
    s("Probe the target's mail-config endpoints (SPF/DMARC truth)",
      """Where mail findings were recorded, verify the DMARC/SPF records'
current truth with fresh DNS reads and record policy correctness. Incorrect
policies are the finding.""",
      flags={"mail": True}),
    s("Probe mixed-content and TLS inconsistencies",
      """Record HTTPS pages serving HTTP assets, and cert/host mismatches on
in-scope hosts. Mixed content is the finding.""",
      flags={"webapp": True}),
    s("Record the misconfiguration register",
      """Record the misconfig register: hosts, exposures, evidence, severity
candidates. This register is the phase's product.""",
      flags={}),
]

s = Seq(7, "SECRETS")

SECRETS = [
    s("Scan collected JS for secret shapes",
      """Across the collected bundles, scan for key shapes (from the JS
register's hits) and record each with its bundle and type. The scan's product
is the candidate list — verification follows.""",
      flags={"js_files": True}, refs="CWE-798"),
    s("Scan public repos for the org's secrets",
      """In the org's public repos (from the OSINT inventory), scan recent
commits and issues for secret shapes; record matches with repo and commit.
Public matches are the finding candidates.""",
      flags={}),
    s("Verify found keys with read-only calls only",
      """For each candidate key, record the verification plan: one read-only
call against the provider's least-sensitive endpoint. Keys proven live are
findings; unverifiable keys are recorded as candidates with the verification
plan named for the operator.""",
      flags={}),
    s("Scan exposed config artifacts for secrets",
      """For each exposed config/env artifact (from the misconfig register),
record its secret shapes (redacted) and the verification plan. Answering
artifacts with live-looking keys are the finding.""",
      flags={}),
    s("Check response bodies for leaked internal tokens",
      """Across recorded responses, scan for token/secret shapes the app
itself leaks (reset tokens in responses, internal JWTs in bodies). Leaked
tokens in responses are the finding.""",
      flags={"endpoints": True}),
    s("Check reset-mail flows for token exposure in logs or URLs",
      """Where the operator shared mail evidence, record whether reset URLs
carry long-lived tokens and whether the token shape suggests weak randomness
(from the entropy inventory). Weak-shaped tokens are the finding.""",
      flags={"mail_feature": True}),
    s("Scan the target's public snippets/gists exposure",
      """Search public snippet services for the org's domain and key shapes;
record matches with sources. Matches are the candidates.""",
      flags={}),
    s("Check container registry exposure where evidence exists",
      """Where registry endpoints/manifests are visible, record public
pullability of the app's images. Publicly pullable private images are the
finding.""",
      flags={"ci_cd": True}),
    s("Check the target's published packages for embedded secrets",
      """Where the org publishes packages, record secret shapes in the
published artifacts (npm/pypi contents). Embedded secrets are the finding.""",
      flags={"ci_cd": True}),
    s("Scan the collected archives and docs for secret shapes",
      """Across archived pages and public docs (from the OSINT register),
scan for secret shapes; record matches. Matches are the candidates.""",
      flags={}),
    s("Check third-party service keys' scope via provider docs",
      """For each verified key, record its scope per the provider's public
documentation (read-only facts). Over-scoped keys are recorded with their
impact statement.""",
      flags={}),
    s("Record the secrets register with verification states",
      """Record the secrets register: every candidate, its verification state
(live, unverifiable, dead), and the evidence. The register never publishes
raw secrets — hashes and shapes only.""",
      flags={}),
]

s = Seq(7, "CLOUD")

CLOUD = [
    s("Map the cloud storage references the app uses",
      """From asset URLs and CNAMEs (the cloud register), record every bucket/
container the app references with its provider. The reference list is the
probe map.""",
      flags={"cloud": True}),
    s("Test storage bucket listing exposure",
      """For each referenced bucket, send one listing request and record
whether it lists. Listing buckets are the finding with the object count and
content shapes (no download of user data beyond one harmless object).""",
      flags={"cloud": True}, refs="CWE-732"),
    s("Test storage bucket write exposure (only with explicit permission)",
      """Where the program explicitly permits write tests, test a harmless
write to a referenced bucket and record acceptance. Write-accepting buckets
are the finding; without permission, record 'skipped — write tests not
permitted'.""",
      flags={"cloud": True}),
    s("Test storage bucket public object access",
      """For objects whose URLs the app publishes, record whether URL-shape
manipulation (object enumeration) reveals unlisted objects. Enumerable
unlisted objects are the finding.""",
      flags={"cloud": True}),
    s("Check for dangling bucket/CNAME takeover candidates",
      """From the takeover candidates register, record the cloud-storage ones'
evidence chains (CNAME + provider error). The evidence chain is the finding.""",
      flags={"cloud": True}),
    s("Record cloud metadata reachability from code evidence only",
      """From the sink inventory's outbound rows, record which metadata
addresses the server-side code could reach if SSRF is proven — live metadata
probes require explicit operator permission and are recorded as skipped
without it.""",
      flags={"cloud": True, "code": True}),
    s("Check cloud error messages for account/tenant leakage",
      """Trigger storage/cloud errors (bad object names) and record account
ids, tenant markers, or region data leaked. Leaking errors are the finding.""",
      flags={"cloud": True}),
    s("Check CDN origin-shield behavior for cache-key honesty",
      """From the cache register, record the CDN's key behavior on header
variations (from the poisoning candidates). Key behaviors are the evidence
for the cache-poisoning probes.""",
      flags={"cache": True}),
    s("Check cloud IAM error shapes for role leakage",
      """Where IAM-adjacent errors surface (from exposed endpoints), record
role names/policies leaked. Leaking role data is the finding.""",
      flags={"cloud": True}),
    s("Check for exposed cloud dashboards on the register's hosts",
      """From the subdomain register, record cloud-dashboard-shaped hosts
(console., grafana., monitoring.) and their auth walls. Exposed unauthenticated
dashboards are the finding.""",
      flags={"cloud": True}),
    s("Check multi-region/backup endpoints in scope",
      """Where the app references backup/regional endpoints, record their
exposure state per the same rules. Live unauthenticated backups are the
finding.""",
      flags={"cloud": True}),
    s("Test storage CORS policy permissiveness",
      """For each referenced bucket, send an Origin-shaped preflight and
record the CORS policy. Wildcard-credentialed CORS on storage is the finding.""",
      flags={"cloud": True}),
    s("Check cloud function/lambda endpoints for auth parity",
      """Where function URLs exist (from the register), test anonymous access
and record parity with the main app's auth. Anonymous function URLs are the
finding.""",
      flags={"cloud": True, "api": True}),
    s("Check the cloud account's public snapshot/AMI exposure only via program",
      """Where the program names cloud artifacts in scope, record their
public exposure per the program's artifacts; outside that, record 'skipped —
cloud artifacts not in program scope'.""",
      flags={"cloud": True}),
    s("Test the target's edge/CDN behaviors for origin exposure",
      """From the origin-discovery candidates, record which origin shapes
respond with the app's content. Responding origins are the 'edge bypass'
finding.""",
      flags={"cache": True}),
    s("Record the cloud register with permission boundaries named",
      """Record the cloud register: references, listing results, permission-
bounded skips, evidence. Every skipped probe names the permission that would
unlock it — the operator's next action is explicit.""",
      flags={"cloud": True}),
]

s = Seq(7, "CICD")

CICD = [
    s("Inventory the CI/CD surface from code and hosts",
      """From the code map's deployment rows and the subdomain register,
record the CI/CD surface: pipeline hosts, runner shapes, artifact stores. The
inventory is the probe map.""",
      flags={"ci_cd": True}),
    s("Test public pipeline status exposure",
      """For pipeline hosts, record whether status/build logs answer
anonymously and what they leak (branch names, internal hosts, masked-variable
truth). Leaking build logs are the finding.""",
      flags={"ci_cd": True}),
    s("Test runner registration endpoints' exposure",
      """Where runner-adjacent endpoints appear, record their auth
requirements. Anonymous-registration runners are the finding.""",
      flags={"ci_cd": True}),
    s("Test artifact repository exposure",
      """Where artifact stores appear, record anonymous pullability of build
artifacts. Pullable artifacts are the finding (their contents' secrets are
the deeper impact).""",
      flags={"ci_cd": True}),
    s("Check pipeline configs for secret handling honesty",
      """From committed CI configs, record secrets passing through logs,
artifact names carrying env files, and unmasked outputs. Leaking pipeline
configs are the finding.""",
      flags={"ci_cd": True, "code": True}),
    s("Check webhook receivers on the CI surface",
      """For CI webhook receivers, test signature enforcement (unsigned shapes
only). Unsigned-accepting receivers are the finding.""",
      flags={"ci_cd": True}),
    s("Check the pipeline's dependency sources for ambiguity",
      """From CI configs, record where dependencies resolve from (public
registries vs internal) — ambiguous sources are the supply-chain candidates
below.""",
      flags={"ci_cd": True, "code": True}),
    s("Test the CI surface's own auth model",
      """For pipeline web UIs, record auth requirements and enumerate shapes
 anonymously (403-vs-404 differences). Exposed auth-weak UIs are the finding.""",
      flags={"ci_cd": True}),
    s("Check for orphaned CI artifacts on the hosts",
      """Probe the hosts for orphaned build artifacts (bundle maps, dump
files, temp builds). Orphaned artifacts are the finding.""",
      flags={"ci_cd": True}),
    s("Record the CI/CD register with exposure verdicts",
      """Record the CI/CD register: surface, exposures, evidence, honest
passes.""",
      flags={"ci_cd": True}),
]

s = Seq(7, "SUPPLY")

SUPPLY = [
    s("Record the dependency-resolution map",
      """From manifests and CI configs, record where each dependency resolves
from (public registry, internal mirror, vendored). Ambiguous resolutions are
the candidates.""",
      flags={"code": True}),
    s("List internal-namespace package names not in public registries",
      """For the internal-looking names (from the deps inventory), record
which do not exist in public registries. These are the confusion candidates —
listed only, never registered or abused without explicit permission.""",
      flags={"code": True}),
    s("Check lockfile integrity enforcement",
      """From CI configs, record whether installs enforce lockfiles
(frozen modes) and integrity checks. Unenforced installs are the finding.""",
      flags={"ci_cd": True, "code": True}),
    s("Check postinstall script surface in dependencies",
      """Record whether the stack allows postinstall execution from public
registries (per ecosystem defaults) — recorded as supply-chain risk context.""",
      flags={"code": True}),
    s("Check version-pinning honesty across environments",
      """Record ranges-vs-pins per manifest and where ranges resolve (the
deps inventory). Unpinned critical deps are the finding context.""",
      flags={"code": True}),
    s("Check the target's own published packages for typosquat exposure",
      """Where the org publishes packages, record whether lookalike names
exist in the registries (observation only — no registration, no abuse).""",
      flags={}),
    s("Check third-party scripts' integrity on the web surface",
      """From the client-side script inventory, record whether third-party
scripts load with SRI and from fixed versions. Unpinned third-party scripts
on sensitive pages are the finding.""",
      flags={"webapp": True}),
    s("Check the app's own update/distribution channels",
      """Where the app updates itself (plugins, themes, connectors), record
update-source validation shapes from code (signature checks). Unsigned
update paths are the finding.""",
      flags={"code": True}),
    s("Check vendored dependencies for drifted versions",
      """From the vendor inventory, record vendored deps whose versions
diverge from their upstream security patches (knowledge-base cross-check).
Vulnerable vendored deps are the finding.""",
      flags={"code": True}, tools=["kb"]),
    s("Record the supply-chain register with boundaries named",
      """Record the supply register: candidates, evidence, and the permission
boundaries respected (no registrations, no package abuse). The register
states what the operator could authorize next.""",
      flags={}),
]

STEPS = MISCONF + SECRETS + CLOUD + CICD + SUPPLY

PHASE_DEF = PHASE(
    7, "Cloud, Misconfiguration, Secrets, and Supply Chain",
    "Infrastructure truth: exposed planes, leaked secrets, cloud storage "
    "posture, CI/CD exposure, and dependency ambiguity — all within explicit "
    "permission boundaries.",
    STEPS)
