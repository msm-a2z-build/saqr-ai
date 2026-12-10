# Vendored: ScopeProof

- Source: `msm-a2z-build/scopeproof`, tree at head `f483a28` (the archive `scopeproof-f483a28.zip`),
  358 tests from a fresh extract. It supersedes `7b4416d` (350 tests) and `d1c0f11` (324 tests).
- Supersedes the earlier vendored copies at `7b4416d`, `d1c0f11`, `d224ccd`, `52fe9dd` and `580b887` in one step. Each archive
  replaces this directory whole; it is never applied as a patch.
- Vendored: 10 December 2026.
- Method: the tracked tree copied whole. No history rewritten, no file dropped, the package directory
  keeps the name `scopeproof` and the test command is unchanged:
  `python3 -m unittest discover -s tests` (358 tests).

ScopeProof is the security module of Saqr AI. This repository is the only repository for it now; the old
`scopeproof` repository is not pushed to and is not a second product.

What this tree carries: the planner and approved-test runner; the independent verification engine (five
verdict classes, scope and quote re-checked, a live re-run compared byte for byte, alternative
explanations named, a verifier that may not approve its own finding, and a report set refused while any
finding is unreportable); a tool registry with deny-by-default permissions, a `tool_runs` row for every
run including refused ones, output caps and a process-group timeout; parsers for nmap XML, nuclei jsonl,
httpx jsonl, subfinder lines, semgrep json and trivy json; recon, CVE intel, a gated browser loop, an MCP
client and a Burp provider; and the bug bounty report gate for HackerOne and Bugcrowd shape, which
computes the CVSS v3.1 base score from the vector rather than trusting a supplied number, blocks a claimed
severity that contradicts the score, blocks a report missing impact, remediation, evidence or a second
reproduction step, blocks an out-of-scope asset, finds duplicates inside the engagement, and blocks
cookies, tokens, API keys, private keys, email addresses and Luhn-valid card numbers until redaction masks
them.

Its console reads the database instead of describing it: a numbers panel on every refresh (exchanges,
findings, findings verified, findings without a verdict, reportable verdicts, plans, tool runs ok, tool
runs failed or refused, audit rows, stop switch state, one line per verdict class and per plan status),
a table of verification verdicts with confidence and the reason each was given, and a table of tool runs
with result and record count. `scopeproof stats` prints the same counts plus the intel index size. Those
verdict rows are the shape a platform run reads: a run takes the verdict class and its reason from the
store rather than re-deriving one from the finding.

The local CVE index is wired into the planner: it is queried about the technology a recorded page
advertises, and what comes back travels with each proposal as a lead, marked as a lead and never entering
the findings list. The index file itself is not vendored (`*.db` is ignored), so with no index on a machine
the lead path returns nothing and a run behaves as before. A lead is not a finding and the two lists are
never merged.

CWE and CAPEC are in the local index and wired into findings: a finding carries its weakness id and the
attack patterns worth trying against it, and a finding that cannot be labelled stays unlabelled rather
than being guessed at.

The asset inventory (`scopeproof assets`) turns a recorded surface into one row per asset, keeping the
source that revealed it, the evidence id of the response, and first and last seen; a row id is a hash of
kind and value, so one asset seen twice is one row with two sources. `--fetch` asks each host for
robots.txt, sitemap.xml and both security.txt locations through the scope gate, and `--previous` reports
what appeared, what went away and what is unchanged. One behaviour the product must carry through if it
ever shows discovered files: when a request for one of those files is answered 200 with the site's own
single-page app, the module marks it "answered 200 with the site's own page, not with this file" instead
of parsing it, because parsing it would invent a robots.txt that does not exist.

Recon records products with the versions the target itself gave (server header, x-powered-by, generator
meta, cookie names, jQuery, Angular and React versions, CMS and framework markers), each with the source
that named it. A product is placed on a shelf (web server, framework, cms, cdn, api gateway) and bound to
the advisories that mention it as a lead, and that lead carries the version the target gave plus the
plain note that the version was never checked against the affected ranges. A product row is not a
finding, and a lead is not a vulnerability; both keep that note wherever they are shown. Recon also flags
ways in (a page with a password field, a login or admin path, or an admin title, with the reasons kept)
and tries no credentials.

The worker model lives in this tree in two halves: `scopeproof tools discover --json` prints schema
`scopeproof.capabilities/1` with a machine block (os, release, arch, root, cpu count, memory, display,
free disk) and one row per tool (name, present, healthy, version, path, reason, permission, category,
whether it sends traffic, and its parser), every value taken from the probe, and `--workers` lets a
control plane hand it the worker map in the same payload; `Runner.run(..., worker_id="w1")` refuses a
tool that worker did not declare, refuses a worker that declared nothing rather than treating the call as
unpinned, and records the refusal in tool_runs with the worker id and the reason. A version is reported
only when the version command succeeded, so `/usr/local/bin/httpx` (the python client) stays absent with
its own output quoted as the reason. The module states one gap itself: refusals are recorded per call and
nothing aggregates them into a coverage record saying a test was skipped because no worker could run it.
That aggregation belongs to the platform.

The Burp provider's documentation path pointed at a file that never existed; it now points at `docs/BURP.md`.
The provider has still never been driven against a real Burp, and the module states what would count as
proof: `describe()` returning the extension's real serverInfo name and version, one send recorded as an
exchange naming the tool and that version, and one refusal recorded with a scope reason and nothing sent.
Wherever the product shows Burp, it reads `verified_against_real_burp` and shows unverified, never
available.

Subdomain discovery reads three passive sources (crt.sh certificate transparency, certspotter and
AlienVault OTX passive DNS), each with its own parser. A source runs only when the engagement lists it,
every query is audited with source, query, status and name count, names are deduped, and every name passes
the scope gate before it counts as in scope; out-of-scope names are counted and not followed. A source
that fails is recorded as failing, never as "no names exist", so a product that shows a passive-discovery
result must show a failed source as failed and never as an empty, clean domain.

The asset graph (`assets --graph`) writes nodes and edges with a named relation on each edge (serves,
loads, carries, runs, exposes, disallows, leaks, publishes, lists). `--score` gives every asset a priority
from 0 to 100 with the reasons kept beside the number so the number can be argued with, and a priority
score is not a severity: where the product shows it, the reasons sit next to it and it must not look like a
CVSS number. Change detection (`--previous`) compares asset rows only, so a page whose technology changed
is not reported as a change; it must not be labelled full change detection.

Port scanning is TCP connect only, and it scans only the ports the engagement explicitly lists: there is no
default port list in the module, an engagement that names no ports or no attempt budget is refused with a
reason rather than treated as permission, every host and port passes the scope gate before a socket opens,
and a hard ceiling on total attempts records the remainder as "not scanned, budget spent" instead of
stopping silently. The rule for what gets scanned is the tighter of the scope entry's ports and
`scan_ports`, never their union: a port in `scan_ports` that the scope does not name is refused with its
reason and carried in `refused_ports`, a scope that names ports with no `scan_ports` scans nothing, and a
test proves an out-of-scope port never opens a socket. Each connection is its own audit event, not an HTTP
exchange. No UDP, no SYN scan, nothing ever written to an open port. A port number alone names no service;
only a real banner does.

A bug bounty program's published policy is read into a profile, and every fact in it keeps the verbatim
line and the section it came from. A fact the text never states goes on a `not_stated` list rather than
being defaulted, so a policy that names no rate limit has not granted one. It extracts in-scope assets
(domain, wildcard, url, api, mobile, source), out-of-scope assets, rate, account, data and testing-window
rules, an automation-prohibited flag, and accepted and excluded vulnerability classes. `program validate`
writes a Scope Validation Report with one row per target marked in or out and the line that decided it, and
exits non-zero when anything is refused; `conflicts()` names each disagreement with the policy and how it
resolves. Pointing the terminal at a program and a target before any traffic is the intended use.

Unverified, and stated by the module itself: none of the external binaries its parsers read is installed
on this machine, so no parser has met the real tool; discovery reports what is present and absent on PATH
and refuses to count `/usr/local/bin/httpx` as projectdiscovery httpx; the Burp provider has never been
driven against a real Burp installation and reports `verified_against_real_burp: false`.

Its tests run inside this repository's suite (`tests/test_vendored_scopeproof.py`), so a platform change
that breaks the security module fails the platform build. Two sample engagement files
(`engagement.json`, `engagement-recon.json`) are demo data, not credentials. The stop switch is the file
`STOP` in the run directory, and anything that sends traffic consults `scopeproof.killswitch` first.

`PUSH_NOTES.md` inside this tree is the security agent's to maintain and has been stale before; this file
is the record of what was vendored and when.

At `f483a28` the chain closes end to end on a fixture that serves `/.git/config` and `/.env`: both
findings verify as Confirmed at high and both reach the report set. The runner stores a response when it
arrives, stores a failure with its reason and its exchange id, and a replay that cannot re-send reports a
record read back (which does not raise confidence) or no reproduction, never a pass; a record compared
with itself is never Confirmed. The quote rule that `7b4416d` broke is fixed, so a finding's quote is a
verbatim body line again.

The client report in this tree redacts the response body: `report.redact_body` replaces a credential-shaped
value with its length and a sha256 prefix and marks url userinfo, in English and Arabic, so an exported
report does not carry a live password, token or git remote credential. Any platform export must go through
that function rather than formatting its own report.

At `7b4416d` the finding is what carries the evidence of impact. A finding at high or critical severity
with no observed impact now raises where it is built, instead of being refused later by verification, so a
check that cannot say what it saw cannot emit a severity it has not earned. All five active checks write
the impact they read from the response: exposed paths reports the config sections and the remote urls with
credentials redacted for `/.git/config`, the variable name count and which names look like credentials for
`/.env`, and a 200 that does not show the file is no longer called an exposure. A secret is recorded as
name, length and a short sha256, never its value, while the finding's quote stays a real line from the
record so the literal-quote check still passes. The exposed-path check re-runs live by default, because it
is one plain GET the approval already covered.

The shipped `README.md` states the NVD pull as 30 days stopping at 4,000 rows, which is what
`scopeproof/intel.py` asks for (`fetch_nvd(days=30)`, 10 pages of 2,000, stopping at the row cap).

## Local changes carried in this tree (not upstream)

This is the only repository for ScopeProof now, so the following are changes made here and
must not be lost if this directory is ever refreshed from an archive:

- `tools.py`: `Tool.machine_args` and `Tool.target_flag`. A tool that prints for a person cannot
  be parsed, and a tool given a bare URL as a bare argument (httpx, nuclei) reads it as an input
  list, scans nothing and exits 0, which looks like a clean scan. nmap is given `-sT -Pn -oX -`,
  httpx and nuclei `-u <url>`, subfinder `-d <domain>`.
- `tools.py`: a list-valued argument becomes several argv entries (`-p`, `80,443`), and the child
  process gets `/dev/null` as stdin so a tool that reads a target list from stdin cannot consume
  the run's own input or hang on a prompt.
- `tools.py`: `Runner.run(..., gate_target=)`, because the scope is asked about the URL the run
  was signed for while nmap is handed only the host.
- `scopeproof/payloads.py`: new module in this tree. A payload entry is data (technique, payload,
  signal, proof condition, selector) and `send()` asks the scope gate *before* it builds a URL, so a
  payload aimed outside the signed scope is refused here and written to the audit chain as
  `payload_refused`, not only refused later by the transport. A destructive entry does not load. A
  request that never reached the target is recorded as `payload_failed`, never as sent.
- `httpclient.py`: a redirect hop is persisted once. `fetch()` used to persist the hop record before
  asking the gate about the next hop and then persist the same record again with `redirect_blocked`
  set, so one request landed in the evidence store as two exchanges with the same url, status and
  body hash. The hop is now written after the decision, exactly once, and the refusal travels in the
  same record (`redirect_blocked`) instead of in a duplicate.
- `tools.py`: `Runner._record` returns the `tool_runs` row id and `Runner.run` carries it back as
  `tool_run_id`. It used to return nothing, so a caller holding the parsed records had no way to say
  which run produced them and read the newest row back instead. A read-back is a resolution that
  happens to work: a retry, or two runs of the same tool in one engagement, attaches the records to
  the wrong run, and a version in a report then resolves to a command that never printed it. The id
  is what makes the link a link, which is what the CVE lead guard needs before it may look anything
  up.
- `evidence.py`: `add_finding` accepts a finding sourced from a tool run (`source: tool_run:<id>`)
- `evidence.py`: new table `coverage` and `add_coverage` / `coverage` methods. One row per playbook
  entry per engagement: check id, title, state (`ran` / `not_applicable` / `not_run`) and the reason.
  Upstream has no coverage record at all, so a report could count requests but never say how many of
  its checks ran; the table is additive and touches no existing query.
  when that run is in the store, instead of refusing everything without an exchange link. The
  scanner's own traffic is the evidence, and the run row carries the command, the exit code and the
  hash of what the tool printed. Before this, every finding a nuclei or nmap step produced was
  refused, so a playbook printed findings the report could not show: a report that says nothing was
  found while the run found something. A cited run that is not in the store is refused with that
  reason, so the id cannot be a number typed into a row.
- `payloads.py`: a payload that proves its signal now hands back the text it matched, and an entry
  may carry its own severity. `signal_quote()` returns the verbatim span (the matched group for a
  regex signal, the literal word for a word signal) and `send()` carries it as `signal_quote` on the
  row; `PayloadEntry.severity` defaults to `info` and is read from the library. Before this, the
  only description of a match was a sentence ("found 'x'"), and the evidence store correctly refuses
  a finding whose quote is not in the record, so every payload that fired would have been refused at
  the store: a run printing "proved 1" with nothing in the store for the report to show.
- `playbook.py`: an entry may declare `superseded_by`, the check ids that report the same fact more
  specifically. Two checks reporting one fact at two severities make a reader choose which to
  believe, which is the ambiguity this product exists to remove, so the general entry does not
  report beside the specific one. The field is data only; the rule lives in the platform's runner.
- `evidence.py`: `Store(path, connection=None)` takes an optional connection, so the store can run
  on an engine other than SQLite without changing its schema or its guards. The schema text, the
  quote check, the evidence-link rules and every refusal are untouched; the platform passes a
  Postgres connection that speaks the sqlite3 connection surface (see
  `packages/core/nawa_core/db/postgres.py`), which translates `?` to `%s`, `AUTOINCREMENT` to
  `BIGSERIAL`, `INSERT OR REPLACE` to `ON CONFLICT ... DO UPDATE`, `PRAGMA table_info` to a read of
  `information_schema.columns`, and `lastrowid` to a `RETURNING` read. Proved against a live
  PostgreSQL 16 server: the store's own tests now run there, including the quote guard.
- `evidence.py`: a module-level `CONNECTION_FACTORY` lets the platform say where the store keeps its
  rows. When it is None the store opens SQLite on `path`, exactly as before; when it is a callable
  the store asks it for a connection instead, so one setting (`SAQR_DB_URL`) moves every store onto
  PostgreSQL together. The schema and the guards are untouched; only the connection's origin changes.
- `catalogue.py` and `intel.py`: each carries a module-level `CONNECT` hook, set by the platform when
  the reference indexes live in a configured database. With it unset both open their own SQLite file
  exactly as before. The index search is the one real capability difference: SQLite gives `intel` an
  fts5 table, Postgres has none, so there the search falls back to the LIKE query the module already
  carried rather than pretending the full-text index exists. `cpe_leads` asks the engine whether an
  index is there instead of asking the filesystem, which on a database would always answer no.
