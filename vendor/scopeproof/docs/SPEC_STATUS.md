# SAQR AI offensive specification: requirement status

Generated from `docs/SPEC_OFFENSIVE.md`. One row per numbered requirement inside each of the 29 sections. A row may only be marked done when a test or a recorded live run proves it; the proof column names the commit. Everything not proven is `not started`, including requirements that are half built.

## This machine, measured

| Fact | Value |
| --- | --- |
| CPU | 1 vCPU |
| RAM | 1,993 MB total, 1,739 MB available |
| Disk | 504 GB, 493 GB free |
| Toolchains present | gcc, make, go, python3, node 22, java 11 (no clang, no maven, no gradle, no docker) |
| Browser | Chrome present, driven by Playwright |

## Which tools actually run here

| Tool | State on this machine | Honest note |
| --- | --- | --- |
| Playwright 1.65.3 + system Chrome | installed and run here | yes, no root needed |
| tree-sitter (pip) | installed | yes |
| semgrep | not installed | yes via pip, but rule packs are large; not yet integrated |
| ZAP | not installed | Java 11 is here but ZAP 2.15 wants 17+; ~1 GB heap will not fit next to Chrome in 2 GB |
| Burp Suite | not installed | commercial, GUI, needs a licence; never claimed |
| CodeQL | not installed | needs 4 GB+ and a licence for private repos; will not fit in 2 GB / 1 CPU |
| Ghidra | not installed | needs JDK 17+ and 2 GB+ heap; will not fit on this machine |
| MobSF | not installed | Python + Android SDK, several GB; will not fit |
| AFL++ | not installed | gcc and make are here, so it can be built, but a real fuzzing campaign needs cores this box does not have |
| nmap | not installed | needs root for SYN scans; connect scans possible with the Python socket path instead |
| nuclei | not installed | single Go binary, would install without root; not yet integrated |
| sqlmap | not installed | pip install works; active by nature, so it needs the signed scope and approval |

No claim is made anywhere in this file that Burp, Ghidra, CodeQL, MobSF, ZAP or AFL++ is integrated: none of them is installed, none has been run, and none appears in the product.

## Wave 1, the six items asked for first

| Item | State | Proof | What is missing |
| --- | --- | --- | --- |
| Scope registry with kill switch and passive-by-default | partial | scope gate denies by default and every request passes it, browser included (1acad4b, 54c987c); stop switch read on every request and proven to refuse before egress (tests/test_killswitch.py) | no registry UI, no signed scope expiry enforced inside the browser path |
| Recon engine with a real tool registry | partial | recon runs live: 25 pages, 25 endpoints, 9 JS, 4 refused by scope (1acad4b), and now dispatches to the external tools with a per-tool permission and a coverage record that names every tool that did not run and why (6ae4df9) | no external binary has actually executed here, so the dispatch is proven against a stub only |
| Evidence database with provenance and tamper-evident audit | partial | exchanges, findings and a hash-chained audit log; quotes verified against stored bytes (b321fdd) | no independent tamper check beyond the chain head, no knowledge graph |
| Independent verification engine with five verdict classes | not started |  | nothing built; the current check only proves a quote exists |
| Independent verification with five verdict classes | partial | `scopeproof verify` re-reads the evidence, re-checks the scope and the quote, optionally re-sends the request and compares it, names an alternative explanation, and refuses to let one agent approve its own finding; live on the fixture it confirmed the server-version finding and flagged the cross-account read as needing the recorded session (2080f22) | not wired into `export` yet, and only GET is replayed |
| Tool registry with permissions and normalized output | partial | one entry per tool with discovery, a real version probe, allow/ask/deny with deny by default, argument validation, a scope gate in front of anything that sends traffic, parsers for six tool output formats tested on recorded output, byte and record caps, a timeout that kills the process group, and a tool_runs history; on this machine 4 present, 19 absent, and the registry names the python httpx as a different program rather than counting it (tests/test_tools.py, 32 tests) | no parser for Burp, ZAP, Amass, the mobile tools or the binary tools; no memory or CPU cap on a child process |
| Bug bounty report gate for HackerOne and Bugcrowd shape | partial | `scopeproof bounty` builds each program's field set, computes the CVSS v3.1 base score from the vector instead of trusting a number, blocks a claimed severity that contradicts it, blocks a missing impact, remediation, evidence or reproduction steps, blocks an out-of-scope asset, finds duplicates among the engagement's own findings, and blocks on cookies, tokens, api keys, private keys, email addresses and Luhn-valid card numbers until `--redact` masks them; live on the fixture it blocked the recorded report over a customer email and produced a paste-ready HackerOne report once redacted (tests/test_bounty.py, 29 tests) | one finding at a time, no bulk submission, no HTML or PDF for the bounty shape, no cross-engagement dedup |
| Bug bounty report writer with dedup and a quality gate | partial | en/ar report with dedup, quotes and PDF (b321fdd) | no HackerOne/Bugcrowd field shape, no severity/impact quality gate |
| Dashboard whose numbers come from the database | partial | `scopeproof stats` reads exchanges, findings by severity, plans by status and the audit head straight from the evidence database (live: 6 exchanges, 4 findings, 1 plan, audit head 124e0358…) | numbers are on the command line, not yet in the console UI |
| Console panels for verdicts and tool runs | partial | the console now shows a numbers panel (exchanges, findings, findings verified, findings without a verdict, reportable verdicts, plans, tool runs ok and failed, audit rows, stop switch state, verdict counts by class, plan counts by status), a verification verdicts table with the reason each verdict was given, and a tool runs table, all read from the evidence database on every refresh; checked by screenshot on a live server (tests/test_console.py) | numbers are not clickable through to the underlying rows, and there is no per-asset view |

## Status by section

### 1. Intelligent Reconnaissance Engine

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | اكتشاف النطاقات والنطاقات الفرعية المرتبطة بالأصول المصرح بها. | partial | three passive sources with their own parsers (crt.sh, certspotter, AlienVault OTX), each queried only when the engagement names it, each audited with the query, the status and the number of names, and merged with duplicates removed and every in-scope name separated from the out-of-scope ones; a source that fails is recorded as failing rather than as "no names exist"; live run: crt.sh answered 502 and the surface recorded exactly that with 0 names (tests/test_subdomains.py, 50f2674) | the recorded engagement names only crt.sh, so the other two sources are proven by their parsers and not yet by a live query on a client domain; no wordlist or permutation discovery |
| 2 | اكتشاف عناوين IP والخدمات والمنافذ ضمن حدود النطاق. | partial | `scopeproof ports` runs a TCP connect scan of exactly the ports the engagement lists in `scan_ports` (no default range exists in the code), checks every host and port against the scope gate first and records a refusal instead of connecting, waits the engagement's own `min_interval_ms` between connections, caps the whole run at the engagement's `max_port_attempts` and records the rest as "not scanned, budget spent" rather than stopping silently, and records each connection as its own audit event rather than an HTTP exchange; a service is named only from the bytes the service sent, never from the port number; live on the recorded engagement, which names no ports, the command refused with "this engagement names no scan_ports, so no scan is attempted" (tests/test_ports.py, d8287c4) | no UDP, no SYN scan (needs root, and this box is unprivileged), no payload of any kind is sent to an open port, and the narrower of the two port lists always wins: `ports.allowed_ports` refuses a scan port the scope entry does not name, refuses everything when the scope entry names no ports rather than reading silence as permission, and a refused port never opens a socket (tests/test_ports.py, PORTSCOMMIT) |
| 3 | اكتشاف التقنيات المستخدمة في التطبيقات. | partial | recon now records a product list per surface: server header, x-powered-by, generator meta, cookie names, jQuery/Angular/React versions, and CMS and framework markers in the page; live on the recorded engagement it named Cloudflare from two independent sources (tests/test_fingerprint.py, 9eea61d) | no JavaScript-framework detection from bundle content, and no version from a header the server omits |
| 4 | تحديد Web Servers وFrameworks وCMS وCDN وAPI Gateways. | partial | every product is placed on a shelf (web server, framework, cms, cdn, api gateway) and the inventory records it as an asset; each product is then bound to the advisories that mention it as a lead, with the version it saw and a note that the version was not checked against affected ranges; live: Cloudflare as cdn, leads CVE-2026-142200 and CVE-2026-129468 (tests/test_fingerprint.py, 9eea61d) | no WAF detection beyond known edge headers, and no version-range check against the advisories |
| 5 | اكتشاف صفحات تسجيل الدخول ولوحات الإدارة والواجهات العامة. | partial | a page is reported as a way in when it has a password field, a login or admin path, or an admin title, with the reasons kept; the panel enters the inventory as an asset; on the recorded engagement it reported none, which is the honest answer for a site with no form (tests/test_fingerprint.py, 9eea61d) | no brute-force or credential check, by design, and no admin panel enumeration beyond the paths the crawl reaches |
| 6 | اكتشاف ملفات JavaScript والـ API endpoints الموثقة أو المكشوفة. | partial | 1acad4b | links, forms and XHR from rendered pages only |
| 7 | تحليل ملفات robots.txt وsitemap.xml وsecurity.txt. | partial | `scopeproof assets --fetch` asks each host for robots.txt, sitemap.xml and both security.txt locations through the scope gate, parses disallowed paths, sitemap locations (index files followed one level) and the contact, policy and expiry fields, and refuses to read a path that answered 200 with the site's own page; live on the recorded engagement all four paths answered with the same 29,193-byte page and every one was marked as that rather than parsed (tests/test_inventory.py, 4afe657) | no wayback or archive source, the security.txt expiry is recorded but not raised anywhere |
| 8 | اكتشاف الأصول القديمة أو المنسية التي لا تزال ضمن النطاق. | partial | `scopeproof assets --orphans` lists assets that nothing the crawl reached links to, because they came from a sitemap or a robots.txt line instead; live on the recorded engagement it reported 0, which is the honest answer for a site whose sitemap is a soft 200 (tests/test_inventory.py, 613e91f) | no archive or wayback source, so an asset that was removed from the site but still answers cannot be found yet |
| 9 | ربط الأصول ببعضها وإنشاء Asset Relationship Graph. | partial | `scopeproof assets --graph` writes nodes and edges with a named relation per edge (serves, loads, carries, runs, exposes, disallows, leaks, publishes, lists); live on the recorded engagement: 14 nodes, 13 edges (tests/test_inventory.py, 0d9c4dd) | the graph is host-centred: it does not yet link an endpoint to the JavaScript that calls it, or a product to the endpoints it serves |
| 10 | اكتشاف التغيرات الجديدة في سطح الهجوم ومقارنتها بالنتائج السابقة. | partial | `scopeproof assets --previous old.json` names what appeared and what went away between two inventories; two live runs compared at 0 added, 0 removed, 35 unchanged (tests/test_inventory.py, 0d9c4dd) | it compares asset rows only: a page whose technology or status changed is not reported as a change |
| 11 | إعطاء كل أصل درجة أولوية بحث بناءً على أهميته والمخاطر المحتملة. | partial | `scopeproof assets --score` scores every asset 0-100 with the reasons kept (a leaked secret 40, a way in 30, a robots-disallowed path 25, a product with advisory leads 10-20, parameters 15, a privileged-looking path 20, client code 5); live on the recorded engagement 7 of 14 assets scored above zero, top being Cloudflare at 10 for two advisory leads (tests/test_inventory.py, 0d9c4dd) | the weights are hand-picked and not calibrated against anything; it ranks what to look at, it is not a severity |
| 12 | Asset Inventory. | partial | `scopeproof assets` turns a recorded surface into one row per host, endpoint, JavaScript file, form, disallowed path and sitemap page, each with the source that revealed it, the evidence id of the response and the date it was seen; live on the recorded engagement: 35 assets, 25 endpoints, 1 host, 9 JavaScript files, written to inventory.json (tests/test_inventory.py, 4afe657) | no ownership, technology or port data per asset, and no per-asset history beyond first and last seen |
| 13 | Subdomain Inventory. | partial | passive discovery from crt.sh, certspotter and OTX with per-source counts kept in the surface, merged without duplicates, and every name checked against the scope gate before it is called in-scope (tests/test_subdomains.py, 50f2674) | no amass or subfinder binary here, and no wordlist or permutation discovery; nothing stores the subdomain inventory across runs yet |
| 14 | Technology Fingerprint. | partial | headers, cookies, generator meta, page markers and JavaScript library versions, with the source kept for each product, and a binding to the index that lists what mentions the product as a lead (tests/test_fingerprint.py, 9eea61d) | no version-range check: the index says which advisories mention nginx, not whether 1.18.0 is affected |
| 15 | Endpoint Inventory. | partial | one row per endpoint, keyed by method, host and path, carrying its parameters (query names plus the inputs of any form that posts to it), the sources that revealed it (crawl, form, sitemap.xml, or the name of a dispatched tool), the evidence ids behind it, the raw URLs as variants and first and last seen; `scopeproof assets --endpoints` writes the endpoint inventory into the file and prints the method, path, parameters and sources per endpoint; live on the recorded engagement: 24 endpoints, 0 carrying parameters, because the site is a static single-page app with no query strings and no forms (tests/test_inventory_endpoints.py, 10 tests, e6c1ee5) | parameters come from URLs and form inputs only, never from a recorded request body; the method is the one the crawl or the form used, not one observed on the wire |
| 16 | Attack Surface Graph. | partial | the graph above is the attack surface graph in its first form: every recorded asset as a node with its relation to the host that serves it (tests/test_inventory.py, 0d9c4dd) | no cross-host edges, no flow from a page to the parameters it accepts, and nothing rendered as a picture |
| 17 | Newly Discovered Assets. | partial | the compare between two inventories names every asset that appeared since the previous run, with its kind, its value and the source that found it (tests/test_inventory.py, 613e91f) | the comparison is between two files an operator keeps; nothing stores a history per engagement yet |
| 18 | Recon Evidence. | partial | `scopeproof assets --evidence-check` checks every asset's evidence id against the exchanges the evidence store actually holds and reports three numbers: backed, unbacked with the missing ids listed, and rows that carry no evidence id at all; live on the recorded engagement 35 of 35 backed, 0 unbacked (tests/test_inventory.py, 613e91f) | an unbacked row is reported, not blocked, so a caller can still write an inventory that fails the check |
| 19 | دعم تكامل أدوات مثل Amass وSubfinder وhttpx وNmap. | partial | all four are registry entries with a category, an install hint, a permission (deny by default) and a tested parser for their own output: nmap XML, httpx jsonl, subfinder line output, and nuclei jsonl for the scanner beside them; every run goes through the scope gate, the stop switch, a timeout that kills the process group and a tool_runs row; `scopeproof tools discover --json` reports all four absent on this machine with the reason; the recon pass now dispatches to them: `recon.tool_pass()` asks the registry whether each tool is present and permitted, runs the ones that are, folds the normalized records into the surface, and puts every planned tool in a coverage record as either `ran` with a record count or `not run` with the reason, written into the surface JSON and printed; `scopeproof recon --tools --tool-allow NAME` allows one tool for one run and nothing otherwise; live run on demos.tolvix.xyz reported subfinder, httpx and nmap not run, with httpx refused as a different program with the same name (tests/test_tools.py 32 tests, tests/test_recon_tools.py 5 tests, 6ae4df9) | **none of the four binaries is installed here, so none of them has ever been executed against a target**; the ran path is proven with a stub binary on PATH, not with the real tool, and the parsers are proven on recorded output only |
| 20 | توحيد نتائج الأدوات داخل Schema موحد. | partial | every parser returns records of one closed kind set (host, port, endpoint, parameter, technology, secret, vulnerability, finding, file, text) and a record with any other kind is refused, with six parsers covered by tests on recorded output; the recon surface now consumes those records through `merge_tool_records()`: host records become surface hosts with the tool kept as their source, and port, endpoint and technology records are kept under `tool_hosts`, `tool_ports`, `tool_endpoints` and `tool_tech` with the tool name on each (tests/test_tools.py, tests/test_recon_tools.py, 6ae4df9) | the asset inventory still builds its own shape rather than consuming the normalized records, and the scanner path does not read them yet, so the schema is the tool and recon layer's contract and not yet the whole pipeline's |
| 21 | إزالة النتائج المكررة. | partial | an endpoint's identity is method, host, path with the query set aside, so `/a` and `/a?x=1` are one row that carries both parameter names instead of two rows that hide the link; trailing slashes and default ports are normalised away, the raw URLs are kept as variants and every source is listed on the row; live on the recorded engagement this took the inventory from 35 rows to 34 by merging one such pair (tests/test_inventory_endpoints.py, e6c1ee5) | dedupe is exact on the canonical form: a path that differs by case, or a parameterised path such as /item/7 against /item/8, is still two rows |
| 22 | تسجيل مصدر كل نتيجة وتاريخ اكتشافها. | partial | every inventory row carries its source, the evidence id behind it, and a seen time that is the time of the recorded response itself when the evidence store knows that id, with `seen_source` saying `exchange` or `run` so the difference is visible rather than assumed; live on the recorded engagement 34 of 34 assets carried the exchange time of the response that revealed them, not the time the inventory ran (tests/test_inventory_endpoints.py, e6c1ee5) | an asset that came from a tool record with no stored exchange, such as a host name from a subdomain source, still carries the run time and is labelled `run` |
| 23 | دعم إعادة الفحص ومقارنة النتائج تاريخيًا. | partial | the inventory is kept per engagement in the database (`inventory_snapshots`), so the tool itself holds the history: `assets --store` keeps this run, `assets --history` lists every stored run with its time and total, and `assets --previous latest` compares against the newest stored run without an operator keeping files by hand; two stored live runs on the recorded engagement compared at 0 added, 0 removed, 34 unchanged (tests/test_inventory_endpoints.py, e6c1ee5) | nothing schedules the re-scan; the comparison is on asset identity, so a page whose status or technology changed without changing its URL is not reported as a change |

### 2. Bug Bounty Intelligence Center

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | استيراد تفاصيل البرامج من مصادرها المصرح بها. | partial | `scopeproof program import --policy FILE --handle NAME --platform X --source URL` imports a program's own policy text, records where it came from and a digest of the exact bytes, and stores the profile per handle; proven on the real HackerOne program policy fetched from hackerone.com/security on 2026-12-10 and recorded in `docs/evidence/` (tests/test_program.py, d8a3617) | no platform API client: a policy is imported from text the operator supplies, nothing is pulled from HackerOne or Bugcrowd by itself; no importer for a platform's JSON export yet |
| 2 | تحليل Program Policy بالكامل. | partial | the policy is split into its headings, each line is read in the section it sits under, and the profile reports every fact it extracted with the line that said it, plus a `not_stated` list for what the text never says: on the real HackerOne policy that list came back as rate limit and out-of-scope assets, which is the honest answer (tests/test_program.py, d8a3617) | "fully" is not something a line reader can claim: a policy sentence that states a rule in prose this module does not recognise is left in `sections` and not turned into a fact |
| 3 | استخراج In-Scope Assets وOut-of-Scope Assets. | partial | in-scope assets come from the scope section and from the reward table, typed as domain, wildcard, url, api, mobile or source, and out-of-scope assets from the exclusion section and from any explicit "do not test" line; a scope line that says "and every subdomain" makes the domain a wildcard that covers itself, while a literal `*.example.com` covers children only; live on the real HackerOne policy: 11 in-scope assets with their reward rows (tests/test_program.py, d8a3617) | an asset named only inside a screenshot or an image on the policy page cannot be read; the real policy names 26 assets in its own sidebar and 11 in the text this parser received, and the difference is not resolved by this module |
| 4 | فهم أنواع الاختبارات المسموحة والممنوعة. | partial | the profile keeps an allowed and a prohibited list read from the rules and the Do-Not lists, with `automation_prohibited` set from a prohibition line; on the real HackerOne policy that flag is true and the line it came from is "Automated tools, scripts, bots, and high-volume attacks are prohibited" (tests/test_program.py, d8a3617) | there is no closed vocabulary of test types: a test type the policy names in wording this module does not recognise stays a quoted line rather than becoming a permission |
| 5 | استخراج القيود المتعلقة بمعدل الطلبات والحسابات والبيانات. | partial | rate, account, data and testing-window constraints are each kept with their line, and a numeric rate becomes `rate_limit_per_minute` (10 requests per second reads as 600); a policy with no rate says so instead of inheriting one, which is what the real HackerOne policy did (tests/test_program.py, d8a3617) | only an explicit "N requests per unit" is turned into a number; a limit stated as "be reasonable" stays a quoted line |
| 6 | تحليل أنواع الثغرات المقبولة والمستبعدة. | partial | accepted and excluded vulnerability classes are read from the eligible and exclusion sections, with a short abbreviation matched as a whole word so `rce` does not fire on "source" and `xss` does not fire on "self-xss"; live on the real HackerOne policy: 2 accepted and 38 excluded class lines (tests/test_program.py, d8a3617) | no mapping to CWE: the classes are the program's own words, deliberately not normalised into a taxonomy this module does not own |
| 7 | تحديد الأصول الأعلى قيمة للبحث. | partial | every in-scope asset carries the reward amounts the policy lists for it (low to high per severity), which is the program's own statement of what it values; live on the real HackerOne policy hackerone.com and api.hackerone.com carry $100-$200 low through $15,000 critical while hackerone.live carries $200 (tests/test_program.py, d8a3617) | value is the reward table only: no weighting by asset type, technology or past report density yet |
| 8 | ربط كل مهمة بحث بشروط البرنامج. | partial | `program validate --target ... [--automation] [--uses-accounts] [--method ...]` binds a task to the profile and returns the scope validation report: each target marked in or out with the line that decided it, plus the constraints the task would break (tests/test_program.py, d8a3617) | the binding is at the task level: the scanner and the planner do not yet read a program profile themselves, so the check is a gate an operator or a caller runs |
| 9 | منع تنفيذ أي اختبار خارج النطاق. | partial | a target the program does not name is refused, and one it names as out of scope is refused with that line quoted; `program engagement` builds an engagement whose scope entries come from the in-scope assets with anything excluded dropped, and it refuses to write one at all without a written authorization reference; live: docs.hackerone.com and hackerone.zendesk.com both refused as not named (tests/test_program.py, d8a3617) | prevention holds for anything routed through a program-built engagement; a task run against a hand-written engagement does not consult a program profile |
| 10 | تنبيه المستخدم عند وجود تعارض بين المهمة وسياسة البرنامج. | partial | `conflicts()` returns one row per disagreement with a resolution: an out-of-scope target, automation when the policy prohibits it, a rate above the policy limit, a method the tool cannot send, and a vulnerability class the program says it will not pay for; each row quotes the policy line (tests/test_program.py, d8a3617) | the alert is raised to the caller that runs the validation, not pushed to the console as a notification |
| 11 | حفظ سجل تاريخي لتغييرات السياسات والنطاقات. | partial | every import is stored per handle with its digest, and each import after the first is compared with the previous one; a material change is written to `program_changes` with a summary naming the assets added and removed; live: re-importing the same real policy reported "policy text unchanged", and a narrowed copy of it reported 1 asset removed and material true (tests/test_program.py, d8a3617) | nothing polls a program page on a schedule, so a change is recorded when an operator imports again |
| 12 | تحليل طبيعة البرنامج وتحديد المجالات التي لم تُغطَّ بحثيًا بشكل كافٍ. | partial | `scopeproof program coverage` compares the program's in-scope assets with what has actually been recorded: an inventory row on the host, a finding, or a plan; it reports per asset type how many are covered and lists every asset with nothing against it, and it says what counted as coverage so the claim is checkable (tests/test_research.py, 14 tests, f6d768a) | coverage is "something recorded", not "tested well": an asset with one crawled endpoint counts as covered, and the module says so rather than implying a depth it cannot see |
| 13 | اقتراح مسارات بحث مبنية على التقنيات والوظائف المكتشفة. | partial | `scopeproof program paths` maps a discovered function or technology to the research paths it opens, with the reason: a login endpoint opens session and account flows, an API endpoint opens object authorisation, an upload opens file handling, a checkout opens business logic, and so on through twelve rules; each suggestion names the asset row that produced it (tests/test_research.py, f6d768a) | the rules are a hand-written table, not learned from the program's disclosed reports; a function none of the rules recognises produces no suggestion rather than a guessed one |
| 14 | تحليل التقارير المنشورة والمعلومات المتاحة قانونيًا لتحديد الأنماط العامة. | not started |  |  |
| 15 | إنشاء Research Plan خاص بكل برنامج. | partial | `scopeproof program plan --inventory inventory.json --out plan.json` writes an ordered research plan for the program: each task names the path, the assets, the reason, the policy constraints it must respect (manual testing when the program prohibits automation, the rate limit, the testing window, the account and data rules) and the excluded classes to stay away from (tests/test_research.py, f6d768a) | the plan is a suggestion list with reasons, not a schedule: nothing assigns tasks to people or tracks their progress yet |
| 16 | Program Intelligence Profile. | partial | the profile is the module's output: handle, platform, source, digest, in and out-of-scope assets with their lines, constraints, accepted and excluded classes, reward rows, the section list and the not-stated list; `program import --out` writes it as JSON and `program show` prints it (tests/test_program.py, d8a3617) | the profile is a document and a dict; no schema version is stamped on it yet |
| 17 | Scope Validation Report. | partial | `program validate --out report.json` writes one row per target with its verdict, the matching scope entry, the refusing line and the constraint hits, plus a count of what was checked and refused; it exits non-zero when anything was refused, so a caller cannot read a refusal as success (tests/test_program.py, d8a3617) | the report covers targets and constraints; it does not yet attach the evidence of the run that followed |
| 18 | Policy Constraints. | partial | the constraints block is the Policy Constraints deliverable: rate, accounts, data, testing window and automation, each as the line the policy wrote, printed by `program show` and included in the profile (tests/test_program.py, d8a3617) | only the five categories above are separated; a constraint that fits none of them stays in the quoted lines |
| 19 | Research Priority List. | partial | `scopeproof program priority` scores every suggested path from facts rather than taste: the program's own reward ceiling for the host, whether the asset carries parameters, whether the asset is a form or a panel, and whether anything has been recorded there yet, with each reason kept on the row (tests/test_research.py, f6d768a) | the weights are hand-picked and not calibrated; it orders what to look at, it is not a severity |
| 20 | Suggested Research Plan. | partial | the plan output is the Suggested Research Plan: tasks in priority order, each with the paths it exercises, the assets, the reasons and the constraints; `--out` writes it as JSON for the console or a report (tests/test_research.py, f6d768a) | one plan per program per inventory: nothing merges two programs' plans or carries a plan across an engagement yet |

### 3. Advanced Web Application Security Research

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | Cross-Site Scripting (XSS). | not started |  |  |
| 2 | SQL Injection. | not started |  |  |
| 3 | NoSQL Injection. | not started |  |  |
| 4 | Server-Side Request Forgery (SSRF). | not started |  |  |
| 5 | Server-Side Template Injection (SSTI). | not started |  |  |
| 6 | XML External Entity (XXE). | not started |  |  |
| 7 | Local File Inclusion (LFI). | not started |  |  |
| 8 | Remote File Inclusion (RFI). | not started |  |  |
| 9 | Path Traversal. | not started |  |  |
| 10 | Insecure Deserialization. | not started |  |  |
| 11 | Open Redirect. | not started |  |  |
| 12 | HTTP Request Smuggling. | not started |  |  |
| 13 | Cache Poisoning. | not started |  |  |
| 14 | Cache Deception. | not started |  |  |
| 15 | CORS Misconfiguration. | not started |  |  |
| 16 | Security Misconfiguration. | not started |  |  |
| 17 | File Upload Vulnerabilities. | not started |  |  |
| 18 | Server-Side Information Disclosure. | not started |  |  |
| 19 | Race Conditions. | not started |  |  |
| 20 | Client-Side Security Vulnerabilities. | not started |  |  |
| 21 | تحليل الطلبات والاستجابات HTTP. | not started |  |  |
| 22 | فهم العلاقة بين المدخلات والمخرجات. | not started |  |  |
| 23 | تحديد نقاط الإدخال Input Sources. | not started |  |  |
| 24 | تتبع تدفق البيانات Data Flow. | not started |  |  |
| 25 | تحديد نقاط المعالجة الحساسة. | not started |  |  |
| 26 | تحليل سلوك التطبيق عند اختلاف المدخلات. | not started |  |  |
| 27 | مقارنة الاستجابات الطبيعية والاستجابات غير المتوقعة. | not started |  |  |
| 28 | ربط السلوك المكتشف بفئة ثغرة محتملة. | not started |  |  |
| 29 | التمييز بين المؤشرات الأولية والثغرات المؤكدة. | not started |  |  |
| 30 | إنشاء Evidence لكل نتيجة. | not started |  |  |
| 31 | Context-Aware Vulnerability Analysis. | not started |  |  |
| 32 | Request/Response Differential Analysis. | not started |  |  |
| 33 | Input-to-Sink Tracking. | not started |  |  |
| 34 | Framework-Aware Security Analysis. | not started |  |  |
| 35 | Vulnerability Pattern Recognition. | not started |  |  |
| 36 | Root Cause Analysis. | not started |  |  |

### 4. API Security Research Engine

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | اكتشاف API Endpoints ضمن النطاق. | not started |  |  |
| 2 | تحليل OpenAPI وSwagger Specifications. | not started |  |  |
| 3 | تحليل GraphQL Schemas المسموح بالوصول إليها. | not started |  |  |
| 4 | تحديد HTTP Methods لكل Endpoint. | not started |  |  |
| 5 | اكتشاف آليات Authentication وAuthorization. | not started |  |  |
| 6 | تحليل API Parameters وHeaders وRequest Bodies. | not started |  |  |
| 7 | اكتشاف الاختلافات بين صلاحيات المستخدمين. | not started |  |  |
| 8 | تحليل عمليات إنشاء وتعديل وحذف البيانات. | not started |  |  |
| 9 | فحص الاتساق بين صلاحيات الواجهة وصلاحيات الخادم. | not started |  |  |
| 10 | تحليل Rate Limiting وInput Validation. | not started |  |  |
| 11 | اكتشاف أخطاء التعامل مع البيانات الحساسة. | not started |  |  |
| 12 | تحليل Versioning وDeprecated Endpoints. | not started |  |  |
| 13 | BOLA / IDOR. | not started |  |  |
| 14 | BFLA. | not started |  |  |
| 15 | Broken Authentication. | not started |  |  |
| 16 | Broken Function Level Authorization. | not started |  |  |
| 17 | Excessive Data Exposure. | not started |  |  |
| 18 | Mass Assignment. | not started |  |  |
| 19 | Improper Input Validation. | not started |  |  |
| 20 | API Misconfiguration. | not started |  |  |
| 21 | Business Logic Flaws. | not started |  |  |
| 22 | GraphQL Authorization Weaknesses. | not started |  |  |

### 5. Authentication & Session Research Agent

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل Login وLogout Workflows. | not started |  |  |
| 2 | تحليل Password Reset. | not started |  |  |
| 3 | تحليل Email Verification. | not started |  |  |
| 4 | تحليل Multi-Factor Authentication. | not started |  |  |
| 5 | تحليل Session Management. | not started |  |  |
| 6 | تحليل Token Lifecycle. | not started |  |  |
| 7 | تحليل JWT Configuration. | not started |  |  |
| 8 | تحليل OAuth 2.0 وOpenID Connect. | not started |  |  |
| 9 | تحليل Account Recovery. | not started |  |  |
| 10 | تحليل Remember Me. | not started |  |  |
| 11 | تحليل Session Invalidation. | not started |  |  |
| 12 | تحليل اختلاف سلوك المصادقة بين المستخدمين والأدوار. | not started |  |  |
| 13 | Authentication Logic Flaws. | not started |  |  |
| 14 | Session Fixation. | not started |  |  |
| 15 | Improper Session Invalidation. | not started |  |  |
| 16 | Token Validation Weaknesses. | not started |  |  |
| 17 | Account Recovery Weaknesses. | not started |  |  |
| 18 | Authorization Confusion. | not started |  |  |
| 19 | Insecure Authentication State Transitions. | not started |  |  |
| 20 | Authentication Flow Diagram. | not started |  |  |
| 21 | Session Lifecycle Diagram. | not started |  |  |
| 22 | Identified Weaknesses. | not started |  |  |
| 23 | Supporting Evidence. | not started |  |  |
| 24 | Risk Assessment. | not started |  |  |

### 6. Business Logic Vulnerability Research

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل User Journeys. | not started |  |  |
| 2 | تحليل Business Workflows. | not started |  |  |
| 3 | تحديد العمليات الحساسة. | not started |  |  |
| 4 | فهم الحالات المختلفة للعمليات. | not started |  |  |
| 5 | تحليل انتقال البيانات بين مراحل العملية. | not started |  |  |
| 6 | اكتشاف التناقض بين سلوك الواجهة وسلوك الخادم. | not started |  |  |
| 7 | تحليل القيود المفروضة على العمليات. | not started |  |  |
| 8 | اكتشاف غياب التحقق من شروط الأعمال. | not started |  |  |
| 9 | مقارنة سلوك الأدوار المختلفة. | not started |  |  |
| 10 | تحليل العمليات المتزامنة باستخدام سيناريوهات اختبار آمنة. | not started |  |  |
| 11 | اكتشاف إمكانية تكرار العمليات أو تنفيذها بترتيب غير متوقع. | not started |  |  |
| 12 | Payment Logic. | not started |  |  |
| 13 | Coupon and Discount Logic. | not started |  |  |
| 14 | Subscription Management. | not started |  |  |
| 15 | Order Processing. | not started |  |  |
| 16 | Refund Workflows. | not started |  |  |
| 17 | Account Ownership. | not started |  |  |
| 18 | Invitation Systems. | not started |  |  |
| 19 | Referral Systems. | not started |  |  |
| 20 | Booking Systems. | not started |  |  |
| 21 | Approval Workflows. | not started |  |  |
| 22 | Multi-Step Transactions. | not started |  |  |

### 7. Access Control & IDOR Research Engine

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل المستخدمين والأدوار والصلاحيات. | not started |  |  |
| 2 | بناء Permission Matrix. | not started |  |  |
| 3 | تحليل الوصول إلى الموارد. | not started |  |  |
| 4 | مقارنة الصلاحيات بين الحسابات التجريبية المصرح بها. | not started |  |  |
| 5 | اكتشاف التناقض بين صلاحيات الواجهة والخادم. | not started |  |  |
| 6 | تحديد الموارد التي تحتاج إلى ملكية أو صلاحية خاصة. | not started |  |  |
| 7 | تحليل عمليات القراءة والتعديل والحذف. | not started |  |  |
| 8 | اكتشاف أخطاء Tenant Isolation في بيئات الاختبار المصرح بها. | not started |  |  |
| 9 | اكتشاف احتمالات IDOR وBOLA وBFLA. | partial | 54c987c | two-session replay with anonymous baseline; no BFLA or access-control graph |
| 10 | إنشاء Access Control Graph. | not started |  |  |

### 8. Source Code Security Research Engine

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل مستودعات Git المصرح بمراجعتها. | not started |  |  |
| 2 | دعم لغات برمجة متعددة. | not started |  |  |
| 3 | تحليل Dependencies. | not started |  |  |
| 4 | اكتشاف الأنماط البرمجية غير الآمنة. | not started |  |  |
| 5 | تحليل Input Validation. | not started |  |  |
| 6 | تحليل Authentication وAuthorization Logic. | not started |  |  |
| 7 | تحليل عمليات التعامل مع الملفات. | not started |  |  |
| 8 | تحليل Database Queries. | not started |  |  |
| 9 | تحليل Secrets Exposure. | not started |  |  |
| 10 | تحليل Security Configurations. | not started |  |  |
| 11 | تحليل Data Flow. | not started |  |  |
| 12 | اكتشاف مصادر البيانات غير الموثوقة. | not started |  |  |
| 13 | تتبع انتقال البيانات إلى الوظائف الحساسة. | not started |  |  |
| 14 | ربط نتائج الكود بالوظائف الفعلية في التطبيق. | not started |  |  |
| 15 | Static Application Security Testing. | not started |  |  |
| 16 | Semantic Code Analysis. | not started |  |  |
| 17 | Taint Analysis. | not started |  |  |
| 18 | Interprocedural Data Flow. | not started |  |  |
| 19 | Dependency Vulnerability Analysis. | not started |  |  |
| 20 | Reachability Analysis. | not started |  |  |
| 21 | Root Cause Analysis. | not started |  |  |
| 22 | Code-Level Evidence. | not started |  |  |
| 23 | Semgrep. | not started |  |  |
| 24 | CodeQL. | not started |  |  |
| 25 | Git. | not started |  |  |
| 26 | Dependency-Check. | not started |  |  |
| 27 | OSV. | not started |  |  |

### 9. Vulnerability Research & Discovery Lab

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل CVEs. | partial | the planner asks the local index about the technology a recorded page advertises and attaches what it finds to each proposal as a lead, labelled as not a finding (tests/test_leads.py, 6eebb44) | the checks do not query it yet, and the index currently holds a recent window rather than the full archive |
| 2 | تحليل Advisories. | not started |  |  |
| 3 | تحليل Security Patches. | not started |  |  |
| 4 | مقارنة الإصدارات قبل وبعد الإصلاح. | not started |  |  |
| 5 | تحليل Root Cause. | not started |  |  |
| 6 | اكتشاف Vulnerability Patterns. | not started |  |  |
| 7 | البحث عن أنماط مشابهة في مشاريع أخرى مصرح بمراجعتها. | not started |  |  |
| 8 | إنشاء Vulnerability Knowledge Base. | not started |  |  |
| 9 | تصنيف الثغرات حسب السبب الجذري. | not started |  |  |
| 10 | ربط الثغرات بالتقنيات والإصدارات المتأثرة. | not started |  |  |
| 11 | تحليل مدى قابلية الوصول إلى الكود المتأثر. | not started |  |  |
| 12 | تحديد شروط التأثر وإمكانية إعادة الإنتاج في المختبر. | not started |  |  |

### 10. Fuzzing & Automated Testing Engine

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | دعم Coverage-Guided Fuzzing. | not started |  |  |
| 2 | دعم Structure-Aware Fuzzing. | not started |  |  |
| 3 | دعم Protocol Fuzzing. | not started |  |  |
| 4 | دعم API Fuzzing. | not started |  |  |
| 5 | دعم File Format Fuzzing. | not started |  |  |
| 6 | توليد Test Cases. | not started |  |  |
| 7 | اكتشاف Crashes. | not started |  |  |
| 8 | اكتشاف Unexpected Behavior. | not started |  |  |
| 9 | تقليل Test Cases باستخدام Test Case Minimization. | not started |  |  |
| 10 | إعادة إنتاج النتائج داخل Sandbox. | not started |  |  |
| 11 | حفظ Seeds والنتائج. | not started |  |  |
| 12 | تحليل أسباب الفشل. | not started |  |  |
| 13 | ربط النتائج بمصدر الكود عند توفره. | not started |  |  |
| 14 | AFL++. | not started |  |  |
| 15 | libFuzzer. | not started |  |  |
| 16 | Atheris. | not started |  |  |
| 17 | Hypothesis. | not started |  |  |
| 18 | أدوات Fuzzing متخصصة حسب اللغة والبروتوكول. | not started |  |  |
| 19 | Fuzzing Campaign Report. | not started |  |  |
| 20 | Crash Reproduction. | not started |  |  |
| 21 | Minimized Test Case. | not started |  |  |
| 22 | Coverage Metrics. | not started |  |  |
| 23 | Root Cause Candidates. | not started |  |  |

### 11. Mobile Application Security Research

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | Android. | not started |  |  |
| 2 | iOS عند توفر بيئة وأدوات مناسبة. | not started |  |  |
| 3 | تحليل APK وIPA المصرح بمراجعتهما. | not started |  |  |
| 4 | تحليل التطبيق والـ Manifest. | not started |  |  |
| 5 | تحليل Permissions. | not started |  |  |
| 6 | تحليل Deep Links. | not started |  |  |
| 7 | تحليل Network Communication. | not started |  |  |
| 8 | تحليل Local Storage. | not started |  |  |
| 9 | تحليل Authentication. | not started |  |  |
| 10 | تحليل Certificate Validation. | not started |  |  |
| 11 | تحليل Secrets Exposure. | not started |  |  |
| 12 | تحليل WebView. | not started |  |  |
| 13 | تحليل Exported Components. | not started |  |  |
| 14 | تحليل IPC. | not started |  |  |
| 15 | تحليل تطبيقات Flutter وReact Native. | not started |  |  |
| 16 | تحليل مكتبات الطرف الثالث. | not started |  |  |
| 17 | MobSF. | not started |  |  |
| 18 | JADX. | not started |  |  |
| 19 | APKTool. | not started |  |  |
| 20 | Frida في مختبرات الاختبار المصرح بها. | not started |  |  |
| 21 | أدوات تحليل iOS المناسبة. | not started |  |  |
| 22 | Mobile Security Assessment. | not started |  |  |
| 23 | Findings with Evidence. | not started |  |  |
| 24 | Component Analysis. | not started |  |  |
| 25 | Configuration Issues. | not started |  |  |
| 26 | Risk Prioritization. | not started |  |  |

### 12. Cloud & Infrastructure Offensive Research

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل Cloud Configurations. | not started |  |  |
| 2 | تحليل IAM Permissions. | not started |  |  |
| 3 | تحليل Public Exposure. | not started |  |  |
| 4 | تحليل Storage Permissions. | not started |  |  |
| 5 | تحليل Network Security Rules. | not started |  |  |
| 6 | تحليل Service Accounts. | not started |  |  |
| 7 | تحليل Secrets Management. | not started |  |  |
| 8 | تحليل Container Configurations. | not started |  |  |
| 9 | تحليل Kubernetes Configurations. | not started |  |  |
| 10 | اكتشاف أخطاء العزل والصلاحيات. | not started |  |  |
| 11 | تحليل Infrastructure as Code. | not started |  |  |
| 12 | تحليل صور Containers والاعتماديات. | not started |  |  |
| 13 | ربط الخدمات السحابية بالأصول والتطبيقات. | not started |  |  |
| 14 | Prowler. | not started |  |  |
| 15 | ScoutSuite. | not started |  |  |
| 16 | Trivy. | not started |  |  |
| 17 | Checkov. | not started |  |  |
| 18 | أدوات تحليل Kubernetes وIaC. | not started |  |  |

### 13. Network & Protocol Security Research

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل الخدمات والبروتوكولات ضمن النطاق. | not started |  |  |
| 2 | تحليل Network Exposure. | not started |  |  |
| 3 | تحليل TLS Configuration. | not started |  |  |
| 4 | تحليل DNS Configuration. | not started |  |  |
| 5 | تحليل HTTP Protocol Behavior. | not started |  |  |
| 6 | تحليل WebSocket. | not started |  |  |
| 7 | تحليل البروتوكولات المخصصة داخل المختبر. | not started |  |  |
| 8 | اكتشاف Misconfigurations. | not started |  |  |
| 9 | تحليل Network Traffic المصرح بجمعه. | not started |  |  |
| 10 | ربط الخدمات بالأصول والتقنيات. | not started |  |  |
| 11 | دعم PCAP Analysis. | not started |  |  |
| 12 | Nmap. | not started |  |  |
| 13 | Wireshark. | not started |  |  |
| 14 | Tshark. | not started |  |  |
| 15 | أدوات تحليل البروتوكولات المناسبة. | not started |  |  |

### 14. Binary & Reverse Engineering Research

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل الملفات التنفيذية المصرح بها. | not started |  |  |
| 2 | استخراج Metadata. | not started |  |  |
| 3 | تحليل المكتبات والاعتماديات. | not started |  |  |
| 4 | تحليل Strings وSymbols. | not started |  |  |
| 5 | تحليل Functions وControl Flow. | not started |  |  |
| 6 | اكتشاف أنماط برمجية غير آمنة. | not started |  |  |
| 7 | تحليل Memory Safety Issues. | not started |  |  |
| 8 | تحليل Input Parsing. | not started |  |  |
| 9 | ربط نتائج التحليل بمصادر الكود عند توفرها. | not started |  |  |
| 10 | دعم مقارنة نسخ الملفات. | not started |  |  |
| 11 | حفظ الملاحظات والنتائج البحثية. | not started |  |  |
| 12 | Ghidra. | not started |  |  |
| 13 | IDA Pro عند توفر ترخيص. | not started |  |  |
| 14 | Radare2. | not started |  |  |
| 15 | Binary Ninja عند توفر ترخيص. | not started |  |  |

### 15. Advanced Exploitability Assessment

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | تحليل Preconditions. | not started |  |  |
| 2 | تحليل Attack Preconditions. | not started |  |  |
| 3 | تحديد متطلبات المصادقة. | not started |  |  |
| 4 | تحديد مستوى الصلاحيات المطلوبة. | not started |  |  |
| 5 | تحليل تأثير الثغرة. | not started |  |  |
| 6 | تحديد مدى وصول المهاجم إلى نقطة الضعف. | not started |  |  |
| 7 | تحليل القيود البيئية. | not started |  |  |
| 8 | التمييز بين Theoretical Vulnerability وDemonstrated Impact. | not started |  |  |
| 9 | إنشاء Proof of Concept محدود وآمن داخل المختبر عند الحاجة. | not started |  |  |
| 10 | منع الانتقال من التحقق إلى إحداث ضرر فعلي. | not started |  |  |
| 11 | Exploitability Assessment. | not started |  |  |
| 12 | Preconditions. | not started |  |  |
| 13 | Impact Analysis. | not started |  |  |
| 14 | Reproduction Evidence. | not started |  |  |
| 15 | Confidence Level. | not started |  |  |

### 16. Autonomous Security Research Planner

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | فهم الهدف ونطاق الاختبار. | not started |  |  |
| 2 | تحليل المعلومات المتاحة. | not started |  |  |
| 3 | تحديد الأصول والوظائف المهمة. | not started |  |  |
| 4 | اختيار الوكيل المناسب. | not started |  |  |
| 5 | اختيار الأدوات المناسبة. | not started |  |  |
| 6 | تقسيم البحث إلى مهام صغيرة. | not started |  |  |
| 7 | ترتيب المهام حسب الأولوية. | not started |  |  |
| 8 | متابعة حالة كل مهمة. | not started |  |  |
| 9 | اكتشاف المهام المتوقفة. | not started |  |  |
| 10 | إعادة التخطيط عند ظهور معلومات جديدة. | not started |  |  |
| 11 | إيقاف المسارات غير المجدية. | not started |  |  |
| 12 | حفظ النتائج الجزئية. | not started |  |  |
| 13 | منع تكرار العمل دون داعٍ. | not started |  |  |

### 17. Multi-Agent Offensive Research Team

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | توزيع المهام تلقائيًا. | not started |  |  |
| 2 | إمكانية تشغيل مهام متوازية عند السماح بذلك. | not started |  |  |
| 3 | مشاركة المعرفة من خلال ذاكرة مشتركة مضبوطة. | not started |  |  |
| 4 | صلاحيات منفصلة لكل وكيل. | not started |  |  |
| 5 | منع تضارب المهام. | not started |  |  |
| 6 | توثيق جميع الإجراءات. | not started |  |  |
| 7 | السماح للوكيل بإرجاع المهمة إلى التخطيط عند نقص الأدلة. | not started |  |  |
| 8 | عدم السماح لوكيل واحد باعتماد اكتشافه بنفسه باعتباره نتيجة مؤكدة. | not started |  |  |

### 18. Attack Path & Relationship Intelligence

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | ربط الأصول والخدمات والتطبيقات والمستخدمين. | not started |  |  |
| 2 | تحليل العلاقات بين الثغرات المحتملة. | not started |  |  |
| 3 | اكتشاف سلاسل مخاطر مترابطة. | not started |  |  |
| 4 | بناء Attack Path Graph. | not started |  |  |
| 5 | تحديد نقاط الاعتماد المشتركة. | not started |  |  |
| 6 | تحليل أثر اختراق مكوّن على بقية النظام. | not started |  |  |
| 7 | ترتيب مسارات البحث حسب التأثير والاحتمالية. | not started |  |  |
| 8 | إظهار العلاقات المؤكدة منفصلة عن الفرضيات. | not started |  |  |

### 19. Evidence & Vulnerability Intelligence Database

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | Assets. | not started |  |  |
| 2 | Endpoints. | not started |  |  |
| 3 | Technologies. | not started |  |  |
| 4 | Requests. | not started |  |  |
| 5 | Responses. | not started |  |  |
| 6 | Findings. | not started |  |  |
| 7 | Vulnerability Hypotheses. | not started |  |  |
| 8 | Evidence. | partial | b321fdd | exchanges, findings and a hash-chained audit log; no knowledge graph |
| 9 | Screenshots. | not started |  |  |
| 10 | Logs. | not started |  |  |
| 11 | Test Cases. | not started |  |  |
| 12 | Reproduction Steps. | not started |  |  |
| 13 | Root Causes. | not started |  |  |
| 14 | Reports. | not started |  |  |
| 15 | Research Sessions. | not started |  |  |
| 16 | ربط كل نتيجة بدليلها. | not started |  |  |
| 17 | حفظ وقت ومصدر الاكتشاف. | not started |  |  |
| 18 | حفظ هوية الوكيل والأداة التي أنتجت النتيجة. | not started |  |  |
| 19 | تسجيل إصدار الأداة وإعداداتها. | not started |  |  |
| 20 | منع تكرار النتائج. | not started |  |  |
| 21 | Versioning للأدلة. | not started |  |  |
| 22 | دعم البحث الدلالي. | not started |  |  |
| 23 | دعم الربط بين النتائج القديمة والجديدة. | not started |  |  |
| 24 | سجل تدقيق غير قابل للتعديل من خلال واجهة المستخدم العادية. | not started |  |  |
| 25 | تصدير الأدلة والتقارير. | not started |  |  |

### 20. Independent Vulnerability Verification Engine

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | إعادة تقييم كل نتيجة بواسطة وكيل مستقل. | partial | `scopeproof verify` re-reads the store and re-checks each finding; a verifier whose identity matches the producer is refused (tests/test_verify.py, 2080f22) | the verifier is a separate identity in code, not yet a separately scheduled agent process |
| 2 | التحقق من صحة النطاق. | partial | every claim's asset goes back through the scope gate; an out-of-scope asset is not reportable (tests/test_verify.py, 2080f22) |  |
| 3 | التحقق من قابلية إعادة الإنتاج. | partial | `verify --live` re-sends the request through the gate and compares status and body hash; `--repro-header-env` replays with the recorded session; live on the fixture: Confirmed twice (2080f22) | only GET replays; a finding that needs a POST body is not replayed yet |
| 4 | مراجعة الأدلة. | partial | every linked evidence id must still resolve and the quote must be found in the stored bytes again (tests/test_verify.py, 2080f22) |  |
| 5 | مراجعة شروط الاستغلال. | partial | a claim lists its preconditions and an unverified one blocks confirmation (tests/test_verify.py, 2080f22) | preconditions are declared, not discovered |
| 6 | التمييز بين False Positive وTrue Positive. | partial | five classes, and a quote that is not in the record is a False Positive (tests/test_verify.py, 2080f22) |  |
| 7 | تحديد النتائج غير المؤكدة. | partial | Needs Manual Verification carries the reason and the check that failed; stored per finding (2080f22) |  |
| 8 | التحقق من عدم وجود تفسير بديل للسلوك. | partial | shell-page body match, 401/403 and a redirect to sign-in are each checked and named (tests/test_verify.py, 2080f22) | the list of alternatives is short |
| 9 | تقييم التأثير الفعلي. | partial | a high or critical severity with no stated impact cannot be confirmed (tests/test_verify.py, 2080f22) | impact is read from the claim, not measured |
| 10 | منع إصدار تقرير نهائي عند نقص الأدلة الأساسية. | partial | `assert_reportable` refuses a set that holds a non-reportable verdict (tests/test_verify.py, 2080f22) | not yet wired into `scopeproof export` |
| 11 | Confirmed. | partial | verdict produced when the live response matches the record and every check passes (tests/test_verify.py, 2080f22) |  |
| 12 | Strong Evidence. | partial | verdict produced when the record supports the claim and it was not re-run (tests/test_verify.py, 2080f22) |  |
| 13 | Needs Manual Verification. | partial | verdict produced for missing evidence, an out-of-scope asset, a changed response, an unverified precondition or a high severity with no impact (tests/test_verify.py, 2080f22) |  |
| 14 | Informational. | partial | verdict produced for a recorded fact with no stated security consequence (tests/test_verify.py, 2080f22) |  |
| 15 | False Positive. | partial | verdict produced when the quote is not in the record or the body is the app shell (tests/test_verify.py, 2080f22) |  |

### 21. Professional Bug Bounty Reporting Engine

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | كتابة تقارير متوافقة مع متطلبات برامج Bug Bounty. | partial | `scopeproof bounty --platform hackerone|bugcrowd` builds the field set each program asks for (tests/test_bounty.py, 29 tests) | one finding at a time; no bulk submission and no API upload |
| 2 | توليد Title واضح. | partial | a title under 6 characters blocks the report and one over 120 warns (tests/test_bounty.py) |  |
| 3 | كتابة Summary. | partial | the summary comes from the recorded fact, so it cannot drift from the evidence (tests/test_bounty.py) |  |
| 4 | كتابة Vulnerability Description. | partial | the description comes from the recorded inference (tests/test_bounty.py) |  |
| 5 | تحديد Affected Asset. | partial | the asset is the recorded url and it is re-checked against the engagement scope; an out-of-scope asset blocks (tests/test_bounty.py) |  |
| 6 | توضيح Preconditions. | partial | preconditions are listed with whether each was verified, and an unverified one blocks confirmation in the verifier (tests/test_bounty.py) |  |
| 7 | كتابة Reproduction Steps. | partial | fewer than two reproduction steps blocks the report (tests/test_bounty.py) |  |
| 8 | إرفاق Evidence. | partial | the evidence ids travel with the report and no evidence blocks it (tests/test_bounty.py) |  |
| 9 | شرح Security Impact. | partial | a missing impact blocks the report and a generic one warns (tests/test_bounty.py) |  |
| 10 | تحديد Severity مع تبريرها. | partial | the CVSS v3.1 base score is computed from the vector, and a claimed severity that contradicts the score blocks the report (tests/test_bounty.py) |  |
| 11 | إضافة Remediation Recommendations. | partial | a missing remediation blocks the report (tests/test_bounty.py) |  |
| 12 | إزالة المعلومات الحساسة غير الضرورية. | partial | cookies, authorization headers, bearer tokens, JWTs, api keys, private keys, AWS keys, passwords, email addresses and Luhn-valid card numbers are found and block the report until `--redact` masks them (tests/test_bounty.py) | the pattern list is not exhaustive; a name or address in prose is not detected |
| 13 | اكتشاف التقارير المكررة. | partial | the same check on the same asset, or the same title on the same asset, is reported as a duplicate and blocks (tests/test_bounty.py) | no cross-engagement duplicate check |
| 14 | مراجعة جودة التقرير قبل التصدير. | partial | the gate runs before anything is written, and `--markdown` only writes reports that passed (tests/test_bounty.py) |  |
| 15 | لا توجد ادعاءات غير مثبتة. | partial | a finding without a recorded fact or without evidence cannot pass the gate (tests/test_bounty.py) |  |
| 16 | خطوات إعادة الإنتاج واضحة. | partial | the steps are numbered and at least two are required (tests/test_bounty.py) |  |
| 17 | التأثير الأمني محدد. | partial | impact is required and generic wording is called out (tests/test_bounty.py) |  |
| 18 | الأدلة مرتبطة بكل ادعاء. | partial | every claim carries the evidence ids it came from (tests/test_bounty.py) |  |
| 19 | لا توجد بيانات شخصية أو أسرار غير ضرورية. | partial | `--redact` masks personal data and credentials, and the gate refuses the report until it does (tests/test_bounty.py) |  |
| 20 | لا توجد مبالغة في الخطورة. | partial | a severity that disagrees with the computed CVSS score blocks the report (tests/test_bounty.py) |  |
| 21 | Markdown. | partial | `--markdown` writes the paste-ready report (tests/test_bounty.py) |  |
| 22 | HTML. | partial | the client report export writes HTML per language (b321fdd); the bounty-shaped report is markdown only | no HTML for the bounty shape |
| 23 | PDF. | partial | the client report export writes PDF per language (b321fdd) | no PDF for the bounty shape |
| 24 | JSON. | partial | `--out` writes the reviews and payloads as json (tests/test_bounty.py) |  |

### 22. Research Memory & Knowledge Graph

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | حفظ نتائج كل جلسة بحث. | not started |  |  |
| 2 | حفظ الأصول التي تمت دراستها. | not started |  |  |
| 3 | حفظ التقنيات المكتشفة. | not started |  |  |
| 4 | حفظ الثغرات والأنماط السابقة. | not started |  |  |
| 5 | حفظ محاولات التحقق ونتائجها. | not started |  |  |
| 6 | تذكر المسارات التي لم تؤدِ إلى نتائج. | not started |  |  |
| 7 | ربط الثغرات المتشابهة. | not started |  |  |
| 8 | استرجاع المعرفة ذات الصلة بالمهمة الحالية. | not started |  |  |
| 9 | منع إعادة تنفيذ الاختبارات السابقة دون سبب. | not started |  |  |
| 10 | إنشاء Knowledge Graph للأصول والثغرات والأسباب الجذرية. | not started |  |  |

### 23. Security Tool Integration Hub

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | Amass. | not started |  |  |
| 2 | Subfinder. | not started |  | registry entry and a tested parser for its line output; the binary is not installed here, so it has never been run |
| 3 | httpx. | not started |  | registry entry and a tested parser for its jsonl output; the binary named httpx on this machine is the python http client, not projectdiscovery, and the registry says so |
| 4 | Burp Suite. | not started |  | an MCP provider that gates every send through the scope and the stop switch; never driven against a real Burp installation |
| 5 | OWASP ZAP. | not started |  |  |
| 6 | Nmap. | not started |  | registry entry and a tested parser for nmap XML; nmap is not installed here, so it has never been run |
| 7 | Wireshark. | not started |  |  |
| 8 | Semgrep. | not started |  | registry entry and a tested parser for its json output; not installed here |
| 9 | CodeQL. | not started |  |  |
| 10 | AFL++. | not started |  |  |
| 11 | libFuzzer. | not started |  |  |
| 12 | Atheris. | not started |  |  |
| 13 | MobSF. | not started |  |  |
| 14 | JADX. | not started |  |  |
| 15 | APKTool. | not started |  |  |
| 16 | Ghidra. | not started |  |  |
| 17 | Radare2. | not started |  |  |
| 18 | Prowler. | not started |  |  |
| 19 | ScoutSuite. | not started |  |  |
| 20 | Trivy. | not started |  | registry entry and a tested parser for its json output; not installed here |
| 21 | Tool Registry. | partial | `scopeproof/tools.py` holds one entry per tool with category, whether it sends traffic, permission, parser, arguments, install hint and timeout; `scopeproof tools list` prints it (tests/test_tools.py, 2080f22) |  |
| 22 | Tool Discovery. | partial | `scopeproof tools discover` reports 4 present and 19 absent on this machine by checking PATH, and a binary that is a different program with the same name is not counted (the python httpx case); `scopeproof tools discover --json` prints the same result as a capability manifest a control plane can register: schema, machine facts (os, arch, root, cores, memory, display, disk), and per tool the name, present, version, path, permission, category and whether it sends traffic, plus any worker declarations (tests/test_tools.py, tests/test_workers.py, aa4daf6) | no push to a control plane; the manifest is printed, and delivering it stays the platform's job |
| 23 | Version Detection. | partial | `scopeproof tools health` runs each binary's own version command; a version string is only reported when that command succeeded, and what an unhealthy binary printed is kept as raw output instead, which is how the python httpx here stays absent with its output quoted as the reason (tests/test_workers.py, aa4daf6) |  |
| 24 | Health Checks. | partial | the same probe reports healthy or the reason it is not usable, with the install hint (tests/test_tools.py) |  |
| 25 | Input Validation. | partial | required and unknown arguments are refused before anything runs (tests/test_tools.py) |  |
| 26 | Output Parsing. | partial | parsers for nmap XML, nuclei jsonl, httpx jsonl, subfinder lines, semgrep json and trivy json, each tested on recorded sample output (tests/test_tools.py) | no parser for Burp, ZAP, Amass or the mobile and binary tools |
| 27 | Normalized Results. | partial | every parser returns records of a closed kind set (host, port, endpoint, parameter, technology, secret, vulnerability, finding, file, text) and a record with any other kind is refused (tests/test_tools.py) |  |
| 28 | Execution Logs. | partial | every run, including a refused one, appends a row to the audit log and to the tool_runs table with the command, exit code, elapsed time and output digest (tests/test_tools.py) |  |
| 29 | Timeout Management. | partial | a run past its timeout is killed with its whole process group and recorded as a timeout (tests/test_tools.py) |  |
| 30 | Error Handling. | partial | a non-zero exit raises with the stderr tail and records the failure; unreadable output raises instead of crashing the run (tests/test_tools.py) |  |
| 31 | Resource Limits. | partial | output is capped in bytes and records are capped in count, and a timed-out tool leaves no orphan process (tests/test_tools.py) | no memory or CPU cap on the child yet |
| 32 | Tool Permissions. | partial | allow, ask and deny per tool with deny as the default for anything unlisted; ask needs a named approval and a refusal stops the run before anything executes (tests/test_tools.py) |  |
| 33 | Tool Execution History. | partial | `scopeproof tools history --engagement ...` reads the tool_runs table, which now also records which worker a call was pinned to and why a pinned call was refused (tests/test_tools.py, tests/test_workers.py, aa4daf6) | the history is per engagement, not per worker, so a worker's own record has to be filtered by hand |

### 24. Research Workspace & Advanced Dashboard

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | Active Research Sessions. | partial | the console keeps one engagement session with its scope, budget and stop switch state, all read from the database (tests/test_console.py) | no multi-session research workspace |
| 2 | Discovered Assets. | partial | the numbers panel counts exchanges recorded and the recon and browser maps write hosts and endpoints into them (tests/test_console.py) | no dedicated asset table yet |
| 3 | Analyzed Endpoints. | partial | endpoints appear through the exchange list and the recon map (tests/test_console.py) | no per-endpoint view |
| 4 | Potential Findings. | partial | findings without a verdict are counted as such in the panel (tests/test_console.py) |  |
| 5 | Confirmed Findings. | partial | the verdict counts read from the verifications table, one row per class (tests/test_console.py) |  |
| 6 | False Positives. | partial | False Positive is one of the counted classes (tests/test_console.py) |  |
| 7 | Pending Verification. | partial | Needs Manual Verification is counted and each verdict shows the reason it was given (tests/test_console.py) |  |
| 8 | Agent Activity. | partial | the audit row count and chain head are on the screen (tests/test_console.py) | no per-agent activity view |
| 9 | Tool Execution Status. | partial | the tool runs table shows tool, result, record count and time from the tool_runs table (tests/test_console.py) |  |
| 10 | Research Progress. | partial | exchanges, findings, verified findings and plans are counted on screen (tests/test_console.py) | no progress percentage, because there is no defined total to be a percentage of |
| 11 | Resource Consumption. | not started |  |  |

### 25. Safe Autonomous Execution & Scope Enforcement

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | Scope Registry لكل مشروع. | partial | 1acad4b | deny-by-default gate on every request, browser included; no kill switch |
| 2 | Allowlist للأصول المصرح بها. | not started |  |  |
| 3 | منع الوصول إلى الأصول غير المصرح بها. | not started |  |  |
| 4 | التحقق من النطاق قبل كل عملية تنفيذ. | not started |  |  |
| 5 | التحكم في معدل الطلبات. | not started |  |  |
| 6 | حدود للوقت والموارد. | not started |  |  |
| 7 | إيقاف العمليات عند تجاوز الحدود. | not started |  |  |
| 8 | Sandbox معزول للملفات والبرامج. | not started |  |  |
| 9 | فصل بيانات المشاريع والعملاء. | not started |  |  |
| 10 | تسجيل كل العمليات. | not started |  |  |
| 11 | منع تسريب الأسرار والبيانات الحساسة. | not started |  |  |
| 12 | موافقة بشرية قبل الاختبارات عالية التأثير. | not started |  |  |
| 13 | Kill Switch لإيقاف جميع المهام فورًا. | not started |  |  |
| 14 | وضع Passive Research افتراضيًا. | partial | 1acad4b | passive by default; active methods only in agent mode |
| 15 | وضع Active Testing لا يعمل إلا بعد تحديد التفويض والنطاق والقيود. | not started |  |  |

### 26. Research Evaluation & Performance Intelligence

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | قياس دقة اكتشاف الثغرات. | not started |  |  |
| 2 | قياس False Positive Rate. | not started |  |  |
| 3 | قياس نسبة النتائج القابلة لإعادة الإنتاج. | not started |  |  |
| 4 | قياس وقت اكتشاف النتائج. | not started |  |  |
| 5 | قياس جودة الأدلة. | not started |  |  |
| 6 | قياس جودة التقارير. | not started |  |  |
| 7 | قياس استهلاك Tokens وتكلفة الأدوات. | not started |  |  |
| 8 | مقارنة أداء الوكلاء. | not started |  |  |
| 9 | مقارنة استراتيجيات البحث. | not started |  |  |
| 10 | بناء Benchmark داخلي. | not started |  |  |
| 11 | اختبار النظام على تطبيقات ومختبرات ضعيفة عمدًا. | not started |  |  |
| 12 | حفظ نتائج الاختبارات عبر الإصدارات. | not started |  |  |
| 13 | Precision. | not started |  |  |
| 14 | Recall على مجموعات الاختبار المعروفة. | not started |  |  |
| 15 | Reproducibility Rate. | not started |  |  |
| 16 | Evidence Completeness. | not started |  |  |
| 17 | Report Quality. | not started |  |  |
| 18 | Average Research Time. | not started |  |  |
| 19 | Cost per Verified Finding. | not started |  |  |

### 27. Research Collaboration & Project Management

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | إنشاء مشاريع بحثية متعددة. | not started |  |  |
| 2 | إضافة أعضاء للفريق. | not started |  |  |
| 3 | تحديد صلاحيات كل عضو. | not started |  |  |
| 4 | توزيع المهام. | not started |  |  |
| 5 | تعيين المهام للوكلاء. | not started |  |  |
| 6 | متابعة التقدم. | not started |  |  |
| 7 | إضافة ملاحظات ومرفقات. | not started |  |  |
| 8 | مراجعة النتائج واعتمادها. | not started |  |  |
| 9 | إدارة حالات النتائج. | not started |  |  |
| 10 | تصدير تقارير المشروع. | not started |  |  |
| 11 | سجل كامل للتغييرات والإجراءات. | not started |  |  |

### 28. Advanced Model Intelligence & Routing

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | دعم أكثر من مزود ونموذج. | not started |  |  |
| 2 | اختيار النموذج وفق طبيعة المهمة. | not started |  |  |
| 3 | استخدام نماذج قوية للتحليل المعقد. | not started |  |  |
| 4 | استخدام نماذج أسرع للمهام البسيطة. | not started |  |  |
| 5 | دعم Local Models. | not started |  |  |
| 6 | Fallback عند فشل مزود. | not started |  |  |
| 7 | Retry Policies. | not started |  |  |
| 8 | Token Budget Management. | not started |  |  |
| 9 | Cost-Aware Routing. | not started |  |  |
| 10 | Context Management. | not started |  |  |
| 11 | Model Performance Tracking. | not started |  |  |

### 29. Final Product Requirement

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| 1 | افحص البنية الحالية للمشروع قبل إضافة أي ميزة. | not started |  |  |
| 2 | أعد استخدام المكونات الموجودة بدلًا من تكرارها أو هدمها. | not started |  |  |
| 3 | لا تنشئ واجهة شكلية لميزة غير موجودة فعليًا. | not started |  |  |
| 4 | كل ميزة يجب أن تتضمن Backend وDatabase وExecution Logic وUI عند الحاجة. | not started |  |  |
| 5 | كل تكامل يجب اختباره فعليًا. | not started |  |  |
| 6 | كل وكيل يجب أن يمتلك تعريفًا واضحًا ومهامًا وأدوات وصلاحيات. | not started |  |  |
| 7 | كل نتيجة يجب أن ترتبط بأدلة قابلة للفحص. | not started |  |  |
| 8 | كل عملية تنفيذ يجب أن تكون خاضعة للتحقق من النطاق. | not started |  |  |
| 9 | لا تعتبر أي ميزة مكتملة دون اختبارات ونتائج موثقة. | not started |  |  |
| 10 | نفّذ المميزات تدريجيًا مع الحفاظ على استقرار النظام. | not started |  |  |
| 11 | لا تدّعِ أن أدوات مثل Burp أو Ghidra أو CodeQL تعمل ما لم يتم التحقق من التكامل الفعلي معها. | not started |  |  |
| 12 | استخدم مختبرات محلية وبيئات اختبار مصرح بها للتحقق من قدرات الاكتشاف والتنفيذ. | not started |  |  |

## Totals

| Status | Rows |
| --- | --- |
| done | 0 |
| partial | 109 |
| not started | 414 |
| total | 523 |

Nothing in the 29 sections is done end to end. The partial rows are the pieces that exist in code and have a test or a live run behind them.

## Added after that first count

| Item | State | Proof | What is missing |
| --- | --- | --- | --- |
| MCP client (Streamable HTTP, legacy SSE, stdio) with tool discovery, schema validation and per-tool permissions | partial | driven against the reference MCP server v1.0.0: 13 tools discovered, `echo` round trip over stdio and Streamable HTTP, protocol 2025-06-18 (tests/test_mcp.py) | no MCP server beyond the reference one has been driven |
| Burp provider over MCP, with every send gated by scope and stop switch and recorded with tool and server version | partial | gating proven with a fake transport (tests/test_mcp.py); 27 tool names in the registry, 14 allowed reads, 8 ask, 2 gated sends, 3 Pro-only ask, everything else denied; `docs/BURP.md` records the install steps, the cost and the three artifacts that would prove it | **never driven against the real Burp extension**: no Burp on this machine, needs a GUI and a few GB of RAM, and a Professional subscription for the scanner and Collaborator tools |

The totals above do not include these two rows.

## Appendix: the weakness catalogue (CWE and CAPEC)

The specification itself has no row for this work. It was asked for directly, so it is tracked
here rather than left untracked, and this line is the note that no section of the spec went
missing. These rows are not counted in the totals above, the same way the two rows before them
are not.

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| A1 | Load MITRE CWE with the hierarchy kept, not flattened | done | `scopeproof intel catalogue --cwe <file>` loads 984 weaknesses with description, consequences, mitigations and 1,474 parent and child relationships into their own table with a `cwe` source key and fetch date; `scopeproof intel weakness --cwe-id 89` prints CWE-89, parent CWE-74, child CWE-564, consequence, mitigations and its patterns (tests/test_catalogue.py, 7a0ff88) | MITRE's file is loaded as shipped; there is no drift check against a later release |
| A2 | Load MITRE CAPEC with the weaknesses it targets and the techniques it belongs to | done | 615 patterns, 1,212 links to weaknesses, 308 links to ATT&CK techniques, own source key and fetch date; the reverse lookup answers which weaknesses a pattern goes at (tests/test_catalogue.py, 7a0ff88) | no execution-flow or prerequisite fields from CAPEC are stored |
| A3 | A finding carries its weakness and the patterns worth trying against it | done | the HTML and JSON reports label each finding with CWE and CAPEC; live on the recorded engagement four of five findings were labelled, clickjacking as CWE-1021 with CAPEC 103, 181, 222, missing HSTS as CWE-319, missing CSP as CWE-693, permissive CORS as CWE-942, and a finding the catalogue cannot place gets no label (tests/test_catalogue.py, 7a0ff88) | the wording-based mapping covers the checks that exist today; a check added later needs its own hint |
| A4 | The planner picks the next test from the weakness's patterns | not started |  | the report side is wired; the planner does not yet turn a weakness into a proposed test |

## Appendix: capability manifest and worker pinning

The specification has no row for this either. It was asked for so that work can be spread across
several machines, so it is tracked here and these rows are not counted in the totals above.

| # | Requirement | Status | Proof | What is missing |
| --- | --- | --- | --- | --- |
| B1 | A machine-readable capability manifest a control plane can register | done | `scopeproof tools discover --json` prints schema `scopeproof.capabilities/1` with the machine block (os, release, arch, root, cpu count, memory, display, free disk) and one row per tool carrying present, version, path, reason, permission, category and whether it sends traffic; nothing in it is inferred, every value comes from the probe (tests/test_workers.py, aa4daf6) | the manifest is printed and stored nowhere; pushing it to a control plane is the platform's job, not this package's |
| B2 | A tool call pinned to a named worker, refused when that worker did not declare the tool | done | `Runner.run(..., worker_id=...)` refuses with a reason, records the refusal in tool_runs with the worker id, and refuses an unknown worker rather than treating the call as unpinned; declarations load from a json file a control plane writes (tests/test_workers.py, aa4daf6) | the declaration is what the worker says it can run; nothing checks it against that machine's own probe yet |
| B3 | A coverage record that says a test was skipped because no worker could run it | not started |  | the refusal is recorded per call; nothing yet reads the refusals across workers to report coverage |
