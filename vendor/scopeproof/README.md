# SAQR AI

An offensive security research platform for bug bounty hunters and red teams. It takes an
authorized target, maps the surface, drives a real browser, hunts for the vulnerability
classes hunters get paid for, and keeps every finding bound to the request and response that
proved it.

ScopeProof is the engine inside SAQR AI. The product is SAQR AI; ScopeProof is the part that
does the work.

Nothing here is a demo. Every capability line below names the commit that proves it, and the
ones that are not built say so.

## What works today

### Scope gate, stop switch, passive default
Every outbound request, including every request a browser page makes, is checked against the
signed scope before it leaves the machine. A request outside the scope is refused and
recorded as refused. The default method set is passive; an engagement has to be created in
agent mode to allow anything else. `scopeproof stop` writes a `STOP` file next to the evidence
database, and every request path reads it first: no scope entry, approval or agent decision
can override it.
Proof: `scopeproof/scope.py`, `scopeproof/killswitch.py`, `tests/test_killswitch.py`,
`tests/test_scope.py`. Commit `1acad4b` (gate on the browser path), `3c9ffa1` (stop switch).

### Recon and surface mapping through a real browser
`scopeproof recon` walks a site inside the scope and writes a surface map: hosts, status,
title, technology fingerprint (server, framework, CDN, cookies, generator meta), endpoints,
form actions with field names, query parameters, JavaScript files, and secrets in JavaScript
(AWS, Google, Stripe, GitHub, Slack, JWT, private keys, Firebase, Mapbox), each hit redacted
and tied to the exchange that revealed it. Passive sources such as crt.sh run only when the
engagement lists them, and the query is audited.
Recorded live run against the owner's own host, demos.tolvix.xyz: 25 pages, 25 endpoints,
9 JavaScript files, 0 secrets, 4 requests refused by the gate (external font hosts).
Proof: `scopeproof/recon.py`, `scopeproof/browser.py`, `tests/test_recon.py`, `tests/test_browser.py`.
Commit `1acad4b`.

### What the site says it runs, and where its front doors are
Recon now records products and versions, not just a technology word: the server header, the
x-powered-by header, the generator meta tag, cookie names, JavaScript library versions, and CMS
and framework markers in the page. Each product is placed on a shelf (web server, framework, cms,
cdn, api gateway) and kept with the source that named it.
Each product is then bound to the advisories that mention it, with the version the target gave and
a plain note that the version was not checked against the affected ranges. On the recorded
engagement that produced Cloudflare as a cdn from two independent headers, with CVE-2026-142200 and
CVE-2026-129468 attached as leads.
A page is reported as a way in when it has a password field, a login or admin path, or an admin
title, with the reasons kept and the panel recorded as an asset. The same run reported no panels,
which is the right answer for a site with no form on it.
Proof: `scopeproof/fingerprint.py`, `tests/test_fingerprint.py`. Commit 9eea61d.

### Ports, only the ones the engagement named, inside its budget
`scopeproof ports` is a TCP connect scan and nothing more. It exists because the engagement says
which ports: there is no default range in the code, and an engagement with an empty `scan_ports`
gets the refusal "this engagement names no scan_ports, so no scan is attempted". Every host and
port is checked against the scope gate before a socket opens, a refusal is recorded instead of a
connection, the engagement's own `min_interval_ms` is waited between connections, and the whole
run stops at `max_port_attempts` with the remainder recorded as "not scanned, budget spent" so a
truncated scan never reads like a clean one.
The two port lists are cross-checked and the narrower one wins, never the union: a port in
`scan_ports` that the scope entry does not name is refused with its reason and recorded in the
coverage record, a scope entry that names ports with an empty `scan_ports` scans nothing, and a
scope entry that names no ports refuses everything rather than reading silence as permission. A
refused port never opens a socket, which is proven by a test that counts connections reaching a
real listener.
Each connection is its own audit event, not an HTTP exchange. A service is named only from the
bytes the service sent: the port number is never used to guess what is listening, and nothing is
sent to an open port. No UDP, and no SYN scan, which needs root this box does not have.
Proof: `scopeproof/ports.py`, `tests/test_ports.py`. Commit d8287c4.

### Asset inventory, with the source and the date behind every row
`scopeproof assets` turns a recorded surface into one row per asset: hosts, endpoints, JavaScript
files, forms, disallowed paths and sitemap pages. Each row carries the source that revealed it, the
evidence id of the response, and when it was first and last seen. The row id is a hash of kind and
value, so the same asset found twice is one row with two sources, and the same asset found on a
later run is the same row again.
`--fetch` also asks each host for robots.txt, sitemap.xml and security.txt through the scope gate.
A path that answers 200 with the site's own page is marked as that and not parsed: on the recorded
engagement all four paths answered with the same 29,193-byte page, and reading them as files would
have invented three files and a set of disallowed paths that do not exist.
`--previous old.json` reports what appeared, what went away and what is unchanged. `--graph`
writes the same rows as nodes and edges with a named relation on each edge, and `--score` gives
every asset a hunting priority from 0 to 100 with the reasons kept beside it, so the number can be
argued with: a leaked secret scores 40, a way in 30, a robots-disallowed path 25, a product with
advisory leads 10 to 20. It ranks what to look at first and is not a severity.
Measured on the recorded engagement: 35 assets (25 endpoints, 1 host, 9 JavaScript files), and a
second run compared at 0 added, 0 removed, 35 unchanged.
Proof: `scopeproof/inventory.py`, `tests/test_inventory.py`. Commit 4afe657.

### Endpoint inventory: one row per endpoint, with its parameters and its own date
`scopeproof assets --endpoints` writes the endpoint inventory. An endpoint's identity is
method, host and path, so `/item` and `/item?id=7` are one row that carries both parameter
names instead of two rows that hide the link, with the raw URLs kept as variants and every
source listed on the row. A form's inputs become parameters of the endpoint it posts to, and
an endpoint that came from a dispatched tool keeps the tool's name as its source. Trailing
slashes and default ports are normalised away. Live on the recorded engagement this took the
inventory from 35 rows to 34 by merging one such pair, and reported 24 endpoints with 0
carrying parameters, which is the honest answer for a static single-page app with no forms.
The seen time is the time of the recorded response itself when the evidence store knows that
id, and `seen_source` says `exchange` or `run` so the difference is visible rather than
assumed: live, 34 of 34 assets carried their exchange time.
The inventory is also kept per engagement in the database, so a re-scan has something to
compare against without an operator keeping files: `assets --store` keeps this run,
`assets --history` lists every stored run, and `assets --previous latest` compares against
the newest one. Two stored live runs compared at 0 added, 0 removed, 34 unchanged.
Proof: `scopeproof/inventory.py`, `scopeproof/evidence.py`, `tests/test_inventory_endpoints.py`
(10 tests). Commit `e6c1ee5`.

### Subdomain discovery from three passive sources, only the ones the engagement names
`scopeproof recon --subdomains` asks each passive source the engagement lists for names under
the domain: crt.sh certificate transparency, certspotter issuances, and AlienVault OTX passive
DNS. Each source has its own parser, each query is audited with its status and how many names it
returned, the names are merged without duplicates, and every one is checked against the scope
gate before it is called in-scope.
A source that fails is recorded as failing, not as "no names exist": a live run today had crt.sh
answer 502 and the surface said exactly that, with 0 names. The other two sources are proven by
their parsers and not yet by a live query, because the recorded engagement names only crt.sh and
extending that list is the engagement owner's decision, not mine.
Proof: `scopeproof/recon.py`, `tests/test_subdomains.py`. Commit 50f2674.

### Program policy: read once, then held to
A program's published policy is the rule the whole hunt runs under, so `scopeproof program`
reads it as data and keeps the receipt. `program import` turns a policy into a profile: in and
out-of-scope assets typed as domain, wildcard, url, api, mobile or source; rate, account, data
and testing-window constraints; accepted and excluded vulnerability classes; the reward table
with its amounts. Every extracted fact carries the verbatim line and the section it came from,
and anything the text does not state is listed as not stated rather than defaulted: on the real
HackerOne policy the rate limit is not stated, and the profile says so.
`program validate` answers whether a task is inside those terms, asset by asset, and
`conflicts()` names each disagreement with the policy line that decides it: a target the program
never named, automation where the policy prohibits it, a rate above the limit, a class the
program says it will not pay for. `program engagement` builds an engagement from the in-scope
assets and refuses to write one without a written authorization reference. `program import
--store` keeps every import and records what a re-import changed, so a policy that quietly
narrowed or widened its scope shows up as a named, material change.
Proven on the real policy at https://hackerone.com/security, read 2026-12-10 and recorded in
`docs/evidence/hackerone-security-policy.txt`: 11 in-scope assets with their reward rows, 38
excluded finding classes, automation prohibited, rate limit not stated, `docs.hackerone.com`
and `hackerone.zendesk.com` refused as not named, and a re-import reporting "policy text
unchanged".
Proof: `scopeproof/program.py`, `tests/test_program.py` (28 tests). Commit `d8a3617`.

### Research planning from what was actually found
`scopeproof program coverage` compares the program's in-scope assets with what has been
recorded: an inventory row on the host, a finding, or a plan. It reports per asset type how
many are covered, lists every asset with nothing against it, and says what counted as
coverage, so "uncovered" is a checkable statement rather than a feeling.
`program paths` maps a discovered function to the research paths it opens, with the asset row
that produced it: a login endpoint opens session and account flows, an API endpoint opens
object authorisation, an upload opens file handling, a checkout opens business logic, and so
on through twelve rules. `program priority` ranks those paths from facts: the program's own
reward ceiling for the host, whether the asset carries parameters, whether it is a form or a
panel, and whether anything has been recorded there yet. `program plan` writes the ordered
plan with the policy's constraints and excluded classes attached to every task.
A path whose host the program does not cover is never suggested. `paths()` drops it and
`outside_scope()` reports what was dropped. Run against the real HackerOne profile with a
recorded inventory of a different site, the plan comes back with 0 tasks, 11 uncovered assets
and every discovered asset listed as outside the scope, which is the right answer.
Proof: `scopeproof/research.py`, `tests/test_research.py` (14 tests). Commit `f6d768a`.

### Two-session BOLA / IDOR detection
Two isolated browser contexts, two logins, then every GET the first account made with a 200 is
replayed from the second account's cookies. An anonymous baseline is fetched first: if an
unauthenticated caller gets the same body, the page is public and is dropped instead of being
reported. A replay that returns 200 with the first account's marker becomes a stored finding
with a literal quote and both exchanges cited.
Recorded run against a two-user fixture app: 3 requests checked, 1 finding (a real IDOR),
2 public pages dropped, finding stored as `fnd-ffb541cab1` on evidence `[4, 10]`; the same
app's ownership-checked route was not flagged.
Proof: `scopeproof/browser.py`, `tests/fixture_app.py`, `tests/test_browser.py`. Commit `54c987c`.

### Independent verification of every finding
`scopeproof verify` re-checks a finding without trusting the agent that produced it. It
re-reads the evidence from the store, looks for the claim's quote in the record again, puts
the asset back through the scope gate, optionally re-sends the request and compares the live
response byte for byte, and asks whether something ordinary explains what was seen (the
single-page-app shell answering an unknown path, an authentication gate, a redirect to
sign-in). A finding is then one of five classes: Confirmed, Strong Evidence, Needs Manual
Verification, Informational, False Positive.
One agent may not approve its own discovery: the verifier refuses when the claim's producer
and the verifier are the same identity. Agents agreeing with each other raises nothing;
confidence comes from checks that were actually run. A finding whose own quote is not in the
record is a False Positive, and a report is refused while any finding in it is not in a
reportable class.
Live on the local two-user fixture: the anonymous replay confirmed the server-version finding
and refused to confirm the cross-account object read, naming the authentication gate as the
reason; replaying with the recorded session header confirmed that one too.
Proof: `scopeproof/verify.py`, `tests/test_verify.py` (19 tests). Commit `2080f22`.

### Evidence store with a tamper-evident audit chain
Every request and response is stored with its bytes, and a finding cannot be saved without a
literal quote that appears verbatim in a cited exchange. The audit log is an append-only hash
chain with a verifiable head.
Proof: `scopeproof/evidence.py`, `scopeproof/audit.py`, `tests/test_evidence.py`
(the audit chain is exercised there), `scopeproof/__main__.py` (`cmd_audit`). Live head on the Tolvix run: `124e03589a7a8da76fe3450fa2685285`.
Commit `b321fdd`.

### CVE index: a recent window, not the archive
`scopeproof intel` pulls CISA KEV, the NVD 2.0 API and GitHub Advisories into one SQLite
database with full-text search, records the fetch time, and answers "which advisories mention
this technology or package", exploited-in-the-wild entries first.
Measured on this machine at the time of this writing: 59917 rows, 48.4 MB, of which 1821 are
KEV. Sources and their exact contribution: nvd 57996, kev 1821, ghsa 100. Published dates run
from 1988-10-01 to 2026-12-09. The full NVD 2.0 archive pull is still running and this line is a snapshot, not
the final count.
What that is not: the whole archive yet. The pull walks NVD's 2.0 API at 2,000 records a page from
one end, and it had not finished when this was written. Exploit-DB, Metasploit module metadata and
nuclei templates come after it and are not in the index at all yet; KEV is the only
exploitation-grade source present so far.
The index is read in two places. `scopeproof intel query` asks it a question directly, and the
planner asks it about the technology a recorded page advertises when it proposes tests: what it
finds travels with the proposal as a lead, marked as a lead, and never becomes a finding. The
scanner, the agent loop and the report writer do not consult it.
Proof: `scopeproof/intel.py`, `tests/test_intel.py`. Commit `1acad4b`.

### Weakness catalogue: CWE and CAPEC, kept apart from the CVEs
`scopeproof intel catalogue --cwe <file> --capec <file>` loads MITRE's two catalogues into the
same database, in their own tables with their own source key and fetch date, so a weakness is
never read back as a vulnerability.
Measured on this machine: 984 CWE weaknesses with 1474 parent/child relationships kept, 615 CAPEC
patterns with 1212 links to the weaknesses they target and 308 links to ATT&CK techniques.
Nothing is flattened to a name list: each weakness keeps its description, its consequences, its
mitigations, its parents and children, and each pattern keeps the weaknesses it goes at.
The mapping runs both ways. A finding is labelled with its weakness and the patterns worth trying
against it (`scopeproof/report.py` puts CWE and CAPEC on the finding; the JSON report carries the
same object), and a weakness answers which patterns target it: `scopeproof intel weakness --cwe-id
89` prints CWE-89, its parent CWE-74, its consequence, its mitigations and CAPEC-7, 66, 108, 109,
110 and 470.
On the recorded engagement the report now labels four of its five findings, for example the
clickjacking finding as CWE-1021 with CAPEC 103, 181 and 222, and the missing HSTS finding as
CWE-319. A finding the catalogue cannot place gets no label rather than a guessed one.
Proof: `scopeproof/catalogue.py`, `tests/test_catalogue.py`. Commit 7a0ff88.

### Report writer with Arabic and English PDF export
`scopeproof export` writes HTML, JSON and PDF per language plus a manifest with the SHA-256 of
every file and the audit head. Findings are deduplicated, quotes are checked against the
record, and the Arabic report is Arabic in the body with evidence quotes left untranslated.
Recorded export: 10 pages per language, audit head `124e03589a7a8da7`.
Proof: `scopeproof/report.py`, `scopeproof/i18n.py`, `tests/test_report.py`. Commit `b321fdd`.

### Numbers read from the database
`scopeproof stats` prints exchanges, findings by severity, plans by status, audit row count and
audit head straight from the evidence database, so a dashboard cannot drift from the record.
Live on the Tolvix run: 6 exchanges, 4 findings (3 medium, 1 low), 1 plan rejected, 26 audit
rows, head `124e0358…`.
Proof: `scopeproof/__main__.py` (`cmd_stats`). Commit `3c9ffa1`.

### Tool registry: what exists here, what it may do, one result shape
`scopeproof tools list` prints every tool the platform knows how to drive, with its category,
whether it sends traffic, its permission and its parser. `discover` separates what is really
on this machine from what is not, `health` runs each binary's own version command, and `parse`
turns saved tool output into records. Permissions are allow, ask or deny per tool, and
anything unlisted is denied. `ask` needs a named approval, and a refusal stops the run before
anything executes. A tool that sends traffic is put through the scope gate first. Every run,
including a refused one, lands in the `tool_runs` table and the audit log with the command,
exit code, elapsed time and an output digest. Output is capped in bytes and records, and a
timed-out tool is killed with its whole process group.
The registry is honest about presence: on this machine it reports 4 present and 19 absent, and
it does not count `/usr/local/bin/httpx` as projectdiscovery httpx, because that binary is the
python http client with the same name. Parsers exist for nmap XML, nuclei jsonl, httpx jsonl,
subfinder lines, semgrep json, trivy json, and the platform's own recon and browser maps, each
tested on recorded output. A parser is not an integration: none of those external binaries is
installed here, so none of them has ever been run by this platform.
Proof: `scopeproof/tools.py`, `tests/test_tools.py` (32 tests). Commit `3eb34fd`.

### Recon that reaches the tools, and says so when it cannot
`scopeproof recon --tools` puts the planned tools in front of the surface. `recon.tool_pass()`
walks subfinder, amass, httpx and nmap, asks the registry whether each one is present and
permitted, runs the ones that are, and folds their normalized records into the surface through
`merge_tool_records()`. Every planned tool gets a line in the coverage record either as `ran`
with a record count or as `not run` with the reason, and that record is written into the surface
JSON as `tool_coverage` and printed, so a recon report cannot look complete while a tool was
quietly skipped. Nothing is allowed unless the run names it: `--tool-allow subfinder` allows
that one tool for that one run, and the engagement's own permissions still decide the rest.
Measured here: `recon --tools` on demos.tolvix.xyz reported subfinder, httpx and nmap not run,
httpx refused because the binary on PATH is a different program with the same name.
Proof: `scopeproof/recon.py`, `tests/test_recon_tools.py` (5 tests). Commit `6ae4df9`.
The ran path is proven with a stub binary on PATH, not with the real tool, because none of the
four is installed here.

### Capabilities a control plane can register, and a call pinned to one worker
`scopeproof tools discover --json` prints a capability manifest rather than a paragraph: the schema,
the machine (os, release, arch, root, cores, memory, display, free disk), and one row per tool with
present, version, path, reason, permission, category and whether it sends traffic. Every value comes
from the probe. A tool is present only when its own version command succeeded, and a version string
is only reported then: the python httpx on this machine answers to the name and is recorded as
absent with its output quoted as the reason, never as projectdiscovery's httpx.
A run can be pinned to a worker: `Runner.run(..., worker_id="w1")` refuses a tool that worker did
not declare, refuses a worker that declared nothing here rather than treating the call as unpinned,
and records the refusal in `tool_runs` with the worker id, so a later coverage record can say the
test was skipped because no worker could run it.
Measured here: 4 present, 19 absent, 1 vCPU, 1,993 MB, no root, no display.
Proof: `scopeproof/tools.py`, `tests/test_workers.py`. Commit aa4daf6.

### Console that reads the database
`scopeproof serve` opens a local console. Its numbers panel is generated from the evidence
database on every refresh: exchanges recorded, findings, findings verified, findings without a
verdict, reportable verdicts, plans, tool runs ok and failed or refused, audit rows, stop switch
state, verdict counts by class and plan counts by status. Two tables sit under it: the
verification verdicts with the reason each verdict was given, and the tool runs with their
result and record count. Nothing on that panel is typed in by hand, so the screen cannot drift
from the record.
Proof: `scopeproof/server.py` (`Session.numbers`), `scopeproof/ui/index.html`,
`tests/test_console.py`. Commit `a65cc0e`.

### MCP client, and a Burp provider that is not yet proven
`scopeproof/mcp.py` is a Model Context Protocol client speaking JSON-RPC 2.0 over Streamable
HTTP (`/mcp`), legacy SSE, and stdio, with tool discovery, argument validation against each
tool's schema, timeouts, and per-tool permissions (`allow`, `ask`, `deny`) where an unlisted
tool is denied.
Driven against the official reference server `@modelcontextprotocol/server-everything`
v1.0.0: 13 tools discovered, `echo` round trip over stdio and over Streamable HTTP, protocol
2025-06-18.
`scopeproof/burp.py` maps the Burp MCP Server extension's own tool names onto that registry
and routes every request Burp would send through the scope gate and the stop switch first,
recording it as an exchange with the tool name and the server version.
**Not verified: this machine has no Burp installation, so the Burp provider has never been
driven against the real extension.** Its gating is tested with a fake transport
(`tests/test_mcp.py`), nothing more. `docs/BURP.md` says plainly what a person would have to
install and do to verify it, what that costs (a Professional subscription, which the vendor's
own quote page showed at $499 per user per year for one year when read on 2026-12-10, and a
machine with a display and a few GB of RAM), and the three recorded artifacts that would turn
the claim into a proven one.
Proof: `scopeproof/mcp.py`, `scopeproof/burp.py`, `tests/test_mcp.py`. Commit `0c01699`.

### Bug bounty report gate for HackerOne and Bugcrowd
`scopeproof bounty --platform hackerone|bugcrowd` turns a stored finding into the field set
that program asks for and refuses it until it would survive triage. The CVSS v3.1 base score
is computed from the vector rather than taken on trust, and a claimed severity that
contradicts the score blocks the report. A missing impact, remediation, evidence or second
reproduction step blocks it. An asset outside the engagement scope blocks it. Duplicates among
the engagement's own findings block it. Cookies, authorization headers, bearer tokens, JWTs,
api keys, private keys, AWS keys, passwords, email addresses and Luhn-valid card numbers block
it until `--redact` masks them, which is the difference between a report a program accepts and
one that leaks a customer's data.
Live on the local fixture: the recorded report was blocked over a customer email in its own
evidence, and `--redact --markdown` produced a paste-ready HackerOne report with the email
masked and the score at 6.5 (medium) from the vector.
Proof: `scopeproof/bounty.py`, `tests/test_bounty.py` (29 tests). Commit `29bf107`.

## What is specified but not built

`docs/SPEC_OFFENSIVE.md` holds the 29-section capability specification verbatim.
`docs/SPEC_STATUS.md` holds one row per numbered requirement, with the commit that proves a
done row.

At the time of writing: **0 done end to end, 8 partial, 515 not started**, out of 523 rows.
Those numbers are the honest state, not a projection. The largest gaps are the independent
verification engine with five verdict classes, the tool registry with per-tool permissions and
normalized output, the bug bounty report quality gate, the multi-agent research team, and the
dashboard UI.

## Tool integration, stated plainly

Integrated and run here: Playwright with the system Chrome, tree-sitter, Python's own HTTP
client behind the scope gate, and an MCP client proven against the reference MCP server.

Not integrated, and never run here: **Burp Suite, Ghidra, CodeQL, MobSF, ZAP and AFL++**.
No feature in this repository calls them, and nothing in the product claims they work.

About Burp specifically: PortSwigger ships an official MCP Server extension
(`github.com/PortSwigger/mcp-server`, GPL-3.0, version 1.4.0). It listens on
`http://127.0.0.1:9876`, serves Streamable HTTP at `/mcp` and legacy SSE at `/`, and ships a
stdio proxy jar for stdio-only clients. Its tools cover sending HTTP/1.1 and HTTP/2 requests,
reading and filtering proxy history (HTTP and WebSocket) with a regex, creating Repeater tabs,
sending to Intruder, controlling proxy intercept, exporting and modifying project and user
options, encoding utilities, and Organizer entries. **Collaborator payloads and scanner issues
require Burp Professional**; Burp Community is free but does not serve those tools. The
extension asks for approval in Burp before sending requests or reading history, by default.
That approval is a second gate, never a replacement for our scope gate.

## How to run it

Python 3.10+ and, for browser work, a Chrome binary.

```bash
git clone https://github.com/msm-a2z-build/scopeproof.git
cd scopeproof
python3 -m unittest discover -s tests     # 114 tests
```

The commands:

```bash
python3 -m scopeproof recon   --engagement engagement.json --seed https://target/ --out recon.json --subdomains
python3 -m scopeproof hunt    --engagement engagement.json --seed https://target/ --cross-session \
                              --object-url https://target/account/1 --marker owner@example.test --out hunt.json
python3 -m scopeproof scan    --engagement engagement.json --url https://target/
python3 -m scopeproof intel   update --db intel/cve.db --source kev --source nvd --source ghsa
python3 -m scopeproof intel   match  --db intel/cve.db --tech wordpress
python3 -m scopeproof export  --engagement engagement.json --out export --lang both
python3 -m scopeproof stats   --engagement engagement.json
python3 -m scopeproof serve   --port 8787
python3 -m scopeproof stop    --data-dir data/eng-… --reason "operator stop"
python3 -m scopeproof resume  --data-dir data/eng-…
```

Two-session accounts come from the environment, never from a file or a message:

```bash
export SP_ACCOUNT_A_USER='alice@example.test'   # the vault fills these at run time
export SP_ACCOUNT_A_PASS='…'
export SP_ACCOUNT_B_USER='bob@example.test'
export SP_ACCOUNT_B_PASS='…'
```

The evidence database lives at `data/<engagement-id>/evidence.db` next to
`data/<engagement-id>/audit.log`, or wherever `--data-dir` points. The stop switch is the file
`STOP` in that same directory.

An engagement cannot be created without a written authorization reference, and the scope gate
denies by default, so a real run needs an `engagement.json` describing the authorized hosts,
schemes, ports, paths and methods.

## Hardware reality

Measured on the box this was developed on: 1 vCPU, 1,993 MB RAM, 493 GB disk, gcc, make, go,
python3, node 22, Java 11, no docker.

Fits and runs: the scope gate, the evidence store, the CVE index, recon, the Playwright
browser loop with the system Chrome, the report export, and the MCP client.

Does not fit, and is therefore not integrated: Ghidra (needs JDK 17+ and a 2 GB+ heap), CodeQL
(4 GB+ plus a licence), MobSF (Android SDK, several GB), ZAP 2.15 (wants Java 17+, and its heap
will not sit next to Chrome in 2 GB), AFL++ (it builds with the gcc and make that are here, but
a real campaign needs cores this box does not have), nmap SYN scans (root), Burp Suite
(commercial GUI, a licence for the useful half, and a JRE this box does not ship).
