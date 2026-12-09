# ScopeProof

Authorized, passive security assessment with evidence a client can check.

ScopeProof is built for the work a company pays for: a defined set of targets,
a record of exactly what was sent and received, findings tied to that record,
and a report the client can file. It does not exploit anything, and it has no
autonomous attack mode by design.

## What it does

1. **Scope gate, deny by default.** An engagement cannot be created without a
   written authorization reference. Every outbound request is checked against
   the scope entries (host, scheme, port, path prefix), against the permitted
   method list (GET/HEAD/OPTIONS only), and against the resolved address. A
   host that resolves to a private or metadata address is refused unless that
   scope entry opts in. The client connects to the IP the gate validated, so a
   DNS change between check and connect cannot move the request somewhere else.
   Redirects are followed one hop at a time, and a hop that leaves scope is
   refused instead of chased.
2. **Evidence-bound findings.** Each finding cites the exchange that produced
   it: request line, request headers, response status, response headers, body
   excerpt and body SHA-256. Auth headers and cookie values are redacted before
   anything is stored, while cookie attributes are kept so the cookie checks
   still work. The store refuses a finding with no evidence.
3. **Client-ready report.** One self-contained HTML file (no external assets,
   prints cleanly) plus the same data as JSON. It states the authorized scope,
   lists findings with their evidence, lists the requests the gate refused, and
   carries a digest over scope + findings + exchange hashes + audit head.
4. **Local model only.** The assistant that writes the summary and proposes
   manual follow-ups talks to Ollama or an OpenAI-compatible server on loopback.
   A remote model endpoint is refused in code unless it is explicitly allowed,
   because the promise is that target data stays on the machine. With no model
   configured it falls back to templates and still works.
5. **Hash-chained audit log.** Every gate decision and every request is
   appended with the hash of the entry before it. `audit` verifies the chain.
6. **Governed skill catalog.** Methodology notes with mandatory front matter,
   SHA-256 pins, trust tiers and a static review. A skill that changed after
   review, asks for shell access, or carries a non-commercial licence is
   quarantined; skills written by an agent never load at all. See
   `docs/SKILLS.md`.
7. **Evidence that holds up.** Fact is separated from inference, every finding
   carries a literal quote that is checked against the recorded response, every
   fact names its source and proof level, evidence has roles, and finding
   history is append-only with stale writes refused. The report refuses to
   render a finding it cannot defend. See `docs/EVIDENCE.md`.
8. **Planning layer.** For every recorded page the planner builds a model of
   its inputs (query parameters, forms and their fields, links, cookies,
   technology hints) and decides which tests that page justifies, with a written
   reason, the exact requests each one would send, the request count and the
   risk. It sends nothing. Work the gate will not carry (a POST form, an object
   id that needs two accounts) is handed to a person with the reason stated.
   See `docs/PLANNING.md`.
9. **Approved active tests.** Five fixed, read-only probes (reflected input,
   database error text, redirect destination, CORS origin, well-known paths) run
   only after a named person approves that specific proposal against a written
   reference. The request list is frozen at approval and re-checked before it
   runs; a test with no approval never leaves the machine, and an approved test
   still has to pass the same scope gate. Findings from an active test carry the
   approval that authorised them into the report.
10. **Arabic and English reports.** Both are first-class: `--lang ar` produces an
   RTL report with every check's fact, meaning and recommendation written in
   Arabic. Evidence quotes stay in the language the server answered in.

## Agent mode

An engagement can run in `agent` mode: one authorization for the engagement, then
the agent works inside it without asking again for each step.

- **Loop.** A brain picks one tool call, the tool runs, the result returns, the
  brain picks the next, until it finishes or the step budget ends. Every step is
  in the transcript, the evidence store and the audit chain.
- **Tools.** A full HTTP client (any method, headers, request body, cookie jar,
  TLS verification, redirect chain), a shell inside an isolated worker, and
  headless Chrome for pages that need JavaScript.
- **Boundary in the network path.** The worker runs in its own network namespace
  with loopback only: no route, no resolver. Its only exit is a socket to the
  egress proxy, which authorizes every connection by host, port, method and the
  address it resolved itself, and refuses anything outside the engagement with a
  403 and an audit entry. Chrome goes through the same proxy.
- **Brains.** `--brain model` drives the loop with a local model (Ollama or any
  OpenAI-compatible server on loopback). `--brain policy` is a result-driven
  policy for a machine with no model installed. Same tools, same boundary, same
  evidence.

```bash
python3 -m scopeproof agent --engagement engagement.json \
  --task "Assess the site for exposed files, unencoded input and missing headers" \
  --seed https://example.com/ --brain policy --max-steps 30
python3 -m scopeproof report --engagement engagement.json --lang ar --out report-ar.html
```

## Quickstart

Requires Python 3.9+. No third-party packages.

```bash
# full offline demo: starts a local fixture site, scans it, writes a report
python3 -m scopeproof demo --out out
open out/report.html

# tests
python3 -m unittest discover -s tests

# local console (loopback only)
python3 -m scopeproof serve --port 8787
```

Against a real engagement:

```bash
cp examples/engagement.example.json engagement.json
# edit client, authorization reference and scope
python3 -m scopeproof scan --engagement engagement.json --urls-file urls.txt
python3 -m scopeproof plan --engagement engagement.json        # proposes, sends nothing
python3 -m scopeproof approve --engagement engagement.json \
  --plan pln-1a2b3c4d5e --by "Dana Reyes (senior tester)" --ref "TICKET-4471"
python3 -m scopeproof run-plan --engagement engagement.json    # only what was approved
python3 -m scopeproof report --engagement engagement.json --out report.html
python3 -m scopeproof audit --engagement engagement.json

# the client deliverable: html, json and pdf in both languages, plus a manifest
python3 -m scopeproof export --engagement engagement.json --out delivery --lang both
```

A declined test carries the reason it was declined, in the language of the
report, so the client reads why something was not run rather than an empty
result: `--reason "لا تختبروا مسارات النسخ الاحتياطي الآن"`.

With a local model for the narrative:

```bash
python3 -m scopeproof report --engagement engagement.json \
  --model-backend ollama --model llama3.1
```

## What runs today

- `demo` end to end, offline, in about three seconds: fixture site, engagement,
  skill catalog load with pins verified, inventory import, scan, gate probes
  (out-of-scope host, cloud metadata address, path traversal, wrong port,
  embedded credentials), findings, proposals, English and Arabic HTML reports,
  JSON export, audit verification, evidence-link integrity.
- `plan` (propose tests for recorded pages, send nothing), `plans` (list them),
  `approve` / `reject` (one named person, one reference, one decision),
  `run-plan` (only the approved ones), plus `scan`, `report` (English or
  Arabic), `audit`, `serve`, `skills` against any engagement file.
- The demo runs a full cycle: 9 pages scanned, 8 tests proposed, 5 approved by a
  named reviewer, 1 declined, 2 left waiting, 8 requests sent, 5 findings from
  active tests including an environment file served to anyone and a reflected
  input, and the open-redirect probe's off-site hop refused by the gate.
- 78 unit tests covering the gate, the audit chain, the checks, the evidence
  rules, the skill catalog and governance, the planner, the active tests, the
  approval rules and both report languages.

## What it does not do

- No exploitation, fuzzing, brute force, authentication attack or rate-limit
  testing. Those need a human and a separate approval, and this product has no
  code path for them.
- No POST testing: the engagement permits GET, HEAD and OPTIONS, and an approved
  test is subject to the same rule. POST forms are proposed for a person.
- No autonomous mode. Nothing in the tool can approve its own proposal; an
  approval needs a person's name and a reference, and the plan cannot be edited
  after it.
- No multi-tenant server, SSO, or database other than local SQLite.
- Not a replacement for a manual penetration test. It covers what can be
  observed passively and records it properly.

## Layout

```
scopeproof/
  scope.py       the gate: host/scheme/port/path/method/address rules
  httpclient.py  the only way out: pinned connect, redirect re-check, redaction
  checks.py      passive checks over one recorded exchange
  egress.py      the only way out: scope-checked HTTP client and forward proxy
  worker.py      the isolated worker: namespace, shim, shell, headless browser
  agentloop.py   the loop, the tools, and the two brains that drive them
  planner.py     reads a recorded page, decides what is worth testing
  active.py      the five approved-test definitions: build, analyze, summarize
  plans.py       proposals, approval enforcement, execution of approved tests
  evidence.py    SQLite store: exchanges, findings, plans, proposals, inventory
  audit.py       append-only hash-chained log
  agent.py       local model adapter, narrative, manual-test proposals
  report.py      self-contained client report, English and Arabic
  i18n.py        report labels and Arabic text for every check
  skills.py      catalog loader: pins, tiers, quarantine
  skilllint.py   static review for skill files
  server.py      loopback console API + UI
  demo.py        offline fixture and end-to-end run
skills/          the governed catalog: four skills plus manifest.json
docs/            architecture, evidence model, planning, skill governance, roadmap
tests/           unit tests, no network
```

## License

Proprietary. All rights reserved. See LICENSE.
