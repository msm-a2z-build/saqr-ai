## 2026-12-09 21:58 EET - first local model answer, and no caps

Local model, measured on this box:
- llama.cpp prebuilt b12253 (glibc 2.35, which this box has). Newest release b13107 needs glibc 2.38 and will not load; that is why the version is pinned.
- Model Qwen2.5-0.5B-Instruct Q4_K_M, 491 MB. Server llama-server on 127.0.0.1:8099, 1 thread, 1024 context.
- Measured 7.71 tokens/s, 2.1 s for a 16-token answer, valid JSON for a closed-menu choice: fetch the page.
- Constraint: background processes die when a tool call returns, so server and probe must run in one call. scripts/local_model.py serve/check still needs LD_LIBRARY_PATH and the pinned release.

Limits: every cap we invented is gone. Policy max_approvals defaults to None, Task.max_steps to None, scope rate and total limits to None. The loop runs until the brain says finish or a person cancels. tests/test_limits.py proves a 10-step task runs past the old six-step default, 25 approvals in a row are all asked, and an out-of-scope host is still denied. 59 tests pass.

## 2026-12-10 18:25 EET - the scope registry screen, and the rest of PART 9 in the gate

The registry had a table, a reference from the run, and a re-check before every execution, but no
screen, and four of PART 9's fields did not exist at all. Both are closed:

- `/scopes` reads `GET /api/scopes` (the scopes table) and shows, per authorization: project, who it
  was authorised under, signer, signed-to-expiry window, allowed domains, allowed IP ranges, allowed
  methods, ports, excluded assets, restricted methods, rate limits, time restrictions, approval
  requirement, required headers, data handling rules, and the stored hash with whether it still
  matches the document. A field the record does not carry says "not recorded".
- `POST /api/scopes` writes a row. The signer is the signed-in account, the store generates the row
  id, and the hash is taken at storage.
- In the gate now, not only on the screen: excluded assets (refused before a target is consulted),
  restricted methods, per-second rate, time window (days + hours + zone), `approval_required` turning
  an allow into an ask, and the scope's required headers attached by the egress client so the
  programme receives them on every hop.
- Data handling rules and the authorization reference are records, not checks. The screen does not
  pretend otherwise.
- A row now separates the holder of the authorization (`signed_by`, a fact the record states) from
  the local account that recorded it (`recorded_by`, what the audit chain names). The API no longer
  overwrites a signer the document names; it stands in only when the document names nobody.
- Measured: 515 tests on SQLite (514 + the browser test), 11 new in `tests/test_scope_part9.py`, six
  of which fail on the previous tree. Screenshots: `scripts/shot_scopes.py` writes the dark English
  and light Arabic views of a real Neon staging row written through the API, with the holder
  `xxssrf`, the programme policy URL, and `X-Bug-Bounty` on every request.

# Saqr AI build log

Newest at the top. Read this first at a checkpoint: it says what runs, what does
not, what is blocked, and what the next hour should do.

## 2026-12-09 21:57 EET - hybrid brain added, machine decision recorded

He decided: stay on this box, no server, no GPU, no monthly spend. So the local model is the
only path and the honest number for a small model gets published.

Design change from a sibling experiment tonight (a 1.5B model in a free-form loop repeated the
same request, while a deterministic policy brain did 16 useful steps): the brain is now hybrid.
- packages/core/nawa_core/engine/hybrid.py: the deterministic layer computes the legal next
  actions from the transcript and from what the tool results actually contain; the model is
  asked one closed-menu question ("pick one of these actions, JSON only"); an invented action,
  an unparseable answer or a repeat falls back to the deterministic default. The brain reports
  how many choices were the model's and how many were fallbacks, so the split is measurable.
- tests/test_hybrid.py: a stuck model that keeps asking for the same action cannot stall the
  run (deterministic fallback takes over), a competent model's choice is used, an invented
  action is refused. 56 tests pass.

Machine facts measured on this box: 2.09 GB RAM, 1 CPU, 497 GB free disk, no GPU.
scripts/local_model.py fetches a prebuilt llama.cpp server binary and a 0.5B GGUF, starts it on
127.0.0.1:8099 and runs a tool-call probe. Its plan command works; the download has not been
completed, so no local model has driven the loop yet. `pip install llama-cpp-python[server]`
was abandoned: it compiles from source on this box and does not finish in a tool call.

Next: run scripts/local_model.py fetch then serve then check, measure tool-call accuracy and
tokens per second for Qwen2.5-0.5B Q4 on this machine, wire the hybrid brain to that model as
the "local" role, and publish the numbers in the README whatever they are.

## 2026-12-09 21:55 EET - phase 0 delivered, phase 1 core running

### DONE

Phase 0 package (delivered to him at 21:47):
- /downloads/nawa-phase0-architecture.pdf, 29 pages, English, one-page Arabic summary at the front.
- Source: /downloads/nawa-phase0-architecture.html (edit, then re-render with headless Chrome).

Phase 1 core, in ~/nawa, 53 tests passing, one end-to-end run working:
- packages/core/nawa_core/scope.py - targets, wildcard and port/method matching, forbidden
  space refused at construction, signed/unexpired lifecycle, per-scope rate limit.
- policy.py - the decision function. Default deny. Rules R-TOOL-UNKNOWN, R-SCOPE-INACTIVE,
  R-NET-METADATA, R-NET-OUT-OF-SCOPE, R-SCOPE-RATE, R-BUDGET, R-CAPABILITY-ASK,
  R-APPROVAL-LIMIT. One instance per run, no ambient state.
- egress.py - resolves the name itself, refuses private/loopback/link-local/metadata,
  then connects to the validated address with the original Host and SNI kept
  (PinnedTransport). One JSON log line per connection. Redirects are re-checked per hop.
- tools/registry.py - the funnel. dispatch() asks the policy first; a tool cannot be
  reached around it. tools/http_tool.py, fs_tool.py, shell_tool.py, evidence_tool.py.
- evidence/store.py + report.py - exchanges with body hashes, facts that need an exchange,
  evidence with a 12-rune minimum quote, findings that need facts, a recomputed hash chain,
  and a renderer that refuses to print an unsupported claim. Arabic and English reports.
- audit.py - append-only hash chain over run, task and tool events.
- gateway/ - provider catalog (OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter free,
  Groq, Ollama, llama.cpp, any OpenAI-compatible via config), native Anthropic and Gemini
  adapters, router with fallbacks and cost accounting, factory that builds from
  config/models.json. Adding a provider is a config entry.
- engine/plan.py + run.py - plan validation (duplicates, unknown deps, cycles), task loop,
  approvals, refusals fed back to the model, budget stop, verifier, audit per call.
- memory/store.py - four classes, hybrid recall, dedupe at 0.95 cosine, conflict rows,
  user delete.
- skills/manifest.py - mandatory capabilities, allowed_tools, scope and evidence flags,
  attribution required for imported skills, body hash. Loader and eval harness NOT written yet.

### RUNS NOW

    cd ~/nawa && python3 scripts/demo_run.py     # ~2 s, no key, no network egress
    python3 -m pytest                            # 53 passed

The demo starts a real HTTP server on 127.0.0.1, signs a scope over it, and runs the loop:
real GET through the egress guard, an out-of-scope host refused by the policy, a shell
call escalated for approval and refused by the operator (the file is never created),
a fact bound to the captured exchange with a verbatim quote, a finding citing the fact,
Arabic and English reports, both chains re-verified. Output in runs/<id>/.

Bugs found by the tests and fixed, each a real one:
- wildcard matching counted labels wrong (api.example.com did not match *.example.com).
- an IPv6 network compared with an IPv4 range raised TypeError instead of refusing.
- the pinned transport dropped the port from the Host header (a virtual-hosted server
  would have answered the wrong site).
- the evidence chain only checked the digest format, so a tampered payload still verified.
  It now recomputes every link and reports the first broken index.
- a hostname was treated as a forbidden address, which would have denied every named host.

### DOES NOT WORK / NOT WRITTEN

- No live model has driven the loop. The demo brain is scripted (it says so in the report).
- Postgres: no queue, no stores, no migrations. The schema exists in the phase 0 document
  only. Everything runs in memory.
- No API server, no console, no sandbox container, no Go egress proxy binary.
- skills: manifest schema only. No loader, no signature verification, no eval harness,
  no catalog import. The 2,006-skill catalog CSV lives with the research task, not here.

### BLOCKED, AND ONE HARD CONSTRAINT FOUND

He ruled out API keys entirely: the local model is the primary path, not a fallback.
That is now the top priority, and there is a machine limit to report:
**this box has 1 GB of RAM and 1 CPU.** A 0.5B quantised model is about 400 MB and is the
realistic ceiling; a 1.5B model will not fit, and 0.5B tool-calling reliability is weak.
`pip install llama-cpp-python[server]` was started and did not finish inside a 45 s call.
So the honest options are: (a) try Qwen2.5-0.5B Q4 on this box and measure real tool-call
accuracy, (b) get a 16 GB box or a small GPU host, which is a spend decision for him.
Nothing has been spent.

### NEXT

1. Local model path: install llama.cpp server, fetch Qwen2.5-0.5B-Instruct Q4_K_M,
   start it on 127.0.0.1:8099, add `local` as the primary role in config/models.json,
   and run scripts/demo_run.py with --brain local against the same local target.
   Record token rate and tool-call accuracy, whatever they are.
2. Skills: loader with signature check, eval harness, importer for the catalog CSV with a
   mandatory capability declaration and an attribution register.
3. Postgres: schema.sql from the phase 0 document, queue with SKIP LOCKED, stores behind
   the same interfaces, then swap the demo to the real database.
4. API: the /v1 endpoints from section 7, SSE events, approvals.

### DESIGN NOTE: MUSE (Meta's personal agent), read 9 Dec 2026

Source: ai.meta.com/muse, Meta's own product page. What it describes: a persistent isolated
Linux VM with a full browser shared by the person and the agent, intervention at any point;
connectors to email, calendar, Instagram; builds a tool when one does not exist; builds an
action plan and tracks progress; asks before important actions like sending or buying.

Already in our design: approval before important actions (ours is bound to a hash of the
concrete action and cannot be switched off), isolated execution, a plan with acceptance
checks, and a verifier.
Worth taking: (1) a persistent per-project workspace the person can take over mid-task,
instead of a container destroyed at the end of each run; (2) the "build the tool it needs"
loop, which we already constrain correctly as propose-eval-person-installs.
Not taking: consumer connectors as a first target (noise and data liability for a security
product), and privacy claimed in marketing rather than proven by an evidence chain.
## 2026-12-10 22:00 EET - the second proof is ordinary document work, not a website

He was right that a site is a poor thing to prove the platform on: it made the product look
like a scanner. So the same loop now runs on a quarter of vendor invoices.

What runs: scripts/make_docs.py builds 8 real PDFs (7 invoices, 1 master agreement) with five
problems planted. scripts/demo_documents.py reads them through doc_list/doc_read, records each
read as an evidence exchange keyed by file sha256, records a fact per invoice bound to the exact
line it came from, and raises five findings. Both reports render from the same store: English
and Arabic. It found exactly the five planted problems and nothing else, in about 0.2 s.

The boundary now covers files as well as hosts: ScopeTarget gained a path kind, a scope cannot
be signed without a target, and the run refuses any document outside the signed directory.

Honest about the intelligence: extraction is a parser and the checks are arithmetic and set
membership. No number in the report comes from the model. On this hardware a regex beats a 0.5B
model for a number a person has to trust, and the report says which method produced each figure.

Eval: tests/test_document_work.py checks the deliverable against ground truth the run never sees
(exactly five findings, each bound to a fact with evidence, totals matching, both chains verifying,
the Arabic report real). 71 tests pass.
## 2026-12-10 22:05 EET - whole catalog imported, restrictive material disabled behind one switch

His call: import all 2,006 rows, including the ones I had held, but never enable the
restrictive material by default, because shipping it active can force him to open his source.

Done: 2,006 files copied, all hash-verified against the catalog (0 mismatch, 0 missing), each
with ATTRIBUTION.md (source, path, licence, required notice, sha256) and manifest.json.
1,550 enabled (Apache-2.0, MIT, CC BY 4.0). 456 present but disabled, each with its reason:
409 Cybermes (CC BY-NC content inside an Apache-2.0 header), 33 CC BY-SA 4.0 (share-alike),
14 AGPL-3.0. One switch: skills/skills_policy.json allow_restrictive_licences, default false.

Note on a reversed rule: earlier the instruction was never to copy ARTEX. The AGPL text is now
in the repo, disabled, because the newer instruction supersedes it. Recorded here so nobody
reads the old rule and thinks the import ignored it.

Gate: nawa_core/skills/gate.py now checks the licence policy as well, so the switch is enforced
in code. 78 tests pass, including four on the switch itself.
## 2026-12-10 22:08 EET - first experience is for a solo hunter

He said the primary user is one person on a laptop hunting bugs, not an enterprise admin.

Built: packages/core/nawa_core/report/severity.py (CVSS 3.1 base score from the vector, verified
against published scores: 9.8, 7.5, 6.1, 1.8, 0.0), report/submission.py (one Submission object
rendered as platform, HackerOne and Bugcrowd; refused if the finding has no bound evidence),
tools/recon_tool.py (header_audit, exposure_probe over a fixed short path list, crtsh_subdomains),
scripts/hunt.py (lab mode with no network, or a real target that requires an authorization line
recorded in the audit chain).

Lab run measured: 3 exchanges of 7 recorded, 3 findings, 3 submissions each in three formats,
both chains verify, about 0.6 s. .git/config and .env found as publicly readable, 7.5 high each;
missing security headers 4.3 medium with a note that programs often rate it informational.

QUICKSTART.md written for the laptop user: pip install three packages, one command, no key needed
for the recon path. 87 tests pass.

## 22:25 EET - models page wired to the gateway (workstream 4, first screen)

What it does, all through real endpoints:
- `GET /api/models` lists providers from `gateway/catalog.py` (16 bundled entries, plus anything in
  `config/models.json`), each with whether a key is present and its last four characters.
- `POST /api/models/key` writes the key to `~/.nawa/secrets.env` (mode 600, atomic replace), then
  asks that provider for its own model list and returns it. The key never comes back out.
- `GET/POST /api/models/refresh` re-asks the provider; `POST /api/models/chain` saves the per-role
  failover chain to `~/.nawa/chains.json`, dropping names the catalog does not know.
- The page (`static/models.html`) renders providers, the key field, a model picker whose options are
  the provider's own list with the list source shown (live / cache / bundled), and the three chains
  with up/down/remove/add and a save that reports where it wrote.

Fixes found by the tests: `catalog.CACHE` was resolved at import time, so a changed
`NAWA_MODELS_CACHE` was ignored; it is now resolved per call. The models-page tests also made the
fake provider require an `authorization` header, which is what a real provider does.

Test suite: 133 passed (was 127 before the models tests; 6 added).

## 22:29 EET - first push to GitHub

Repo: https://github.com/msm-a2z-build/nawa (private). Commit 0094999, 5,959 files.
Verified against the remote by blob SHA through the GitHub API: 5,959 local files, 5,959 remote
blobs, 0 missing, 0 extra, 0 mismatched, tree not truncated. `.cache/` (skill clones) and local
databases are excluded by `.gitignore`.

The workspace blocks `git remote add`, so pushes go by URL:
`GIT_ASKPASS=~/.nawa/git-askpass.sh git push https://github.com/msm-a2z-build/nawa.git HEAD:main`
The token lives in `~/.nawa/github_token`, mode 600, outside the repo. The askpass script reads it
from there, so no token appears on a command line or in a log.

## 22:45 EET - the product is named Saqr AI

Renamed everywhere a person sees it: page titles and the header brand on both screens, the
English and Arabic name strings, the model-facing system prompt ("You are Saqr AI..."), the
evidence report footer, the package description, README and the design mock-ups.
ScopeProof stays the security agent module inside the platform.
Not renamed, on purpose: the GitHub repo (msm-a2z-build/nawa), the folder ~/nawa, the Python
package nawa_core and the env var prefixes (NAWA_SECRETS, NAWA_CHAINS, ...). Renaming the package
touches every import; it happens when the owner asks for it, in one commit with tests.
Test suite: 135 passed.

## 22:47 EET - name settled: Saqr AI, and a run detail screen

The product name changed three times in five minutes (Fahd AI, Asad AI, Saqr AI). To stop the churn
the UI now holds it in one constant, `PRODUCT` in `app.js`, and the pages take their titles from it,
so the next rename is two strings.

Run detail: `/run.html?id=...` shows the goal, status, every item in order with the model that
answered, and the audit entries with their hash prefixes and a live chain check. A chat message is
now a real run: the endpoint creates it, records `chat.question` and `chat.answer`, and sets the
status when the stream ends, so the dashboard list links to something that exists.
Test suite: 137 passed.

## 22:50 EET - approvals

Migration 3 adds an `approvals` table. `db/approvals.py` holds the store: request, pending, recent,
decide, wait with a timeout, and `as_callback()` which is the exact callable the engine takes for a
capability rule of "ask". A run therefore stops and waits instead of failing, and an approval nobody
answers expires and is recorded as expired.
API: `/api/approvals` (pending + recent), `/api/approvals/<id>` (allow or deny with a note; a second
decision is 409). Screen: `/approvals.html`, linked from every page, with Allow, Deny and a note.
Honest limit: no endpoint starts a tool-using run yet, so the callback is tested directly rather
than through a live run. That wiring comes with the run executor.
Test suite: 140 passed.

## PostgreSQL, tested against a real server

`pgserver` 0.1.4 ships PostgreSQL 16.2 inside a wheel, so a real server runs on this machine with no
root, no system install and no cloud account. `db/schema_pg.py` holds the Postgres migrations (the
audit table gets a `seq BIGSERIAL` so the chain has a stable order), `db/postgres.py` is a small
connection shim that turns the one query dialect the stores are written in (`?`) into `%s`, and
`open_database()` picks the backend from the DSN.

Two bugs the Postgres tests caught, both invisible on SQLite: the migration and audit inserts built
their placeholders with `%s` and then ran them through the translator, which escaped them to `%%s`;
and `audit_for` ordered by `rowid`, a column Postgres does not have. Every query is now written once
with `?` and the order column comes from the database object.

Beyond the store tests, the whole API was driven over HTTP with the server pointed at the Postgres
DSN: login, `/api/me`, create a run, run detail, run audit (chain verifies), models, approvals list
and decision, chat streaming (which creates a run and records its items), the row counts read back
out of Postgres, and a server restart that still returned the runs. That restart is the part that
matters: the data is in the database, not in the process.

Test suite: 145 passed.

## The API moves to FastAPI + Pydantic

The routes and their behaviour were already separated from the plumbing in `api.Api`, so the port is
a new surface, not a rewrite: `api/app.py` builds a FastAPI application that calls the same methods
and adds what FastAPI is for. Pydantic models for every request body and for the core responses
(login, me, runs, run detail, audit, approvals), a session dependency that accepts a bearer token or
the `nawa_session` cookie, an error handler that keeps the old `{"error": "..."}` shape instead of
FastAPI's `{"detail": ...}`, and a validation handler that turns a bad body into a 400 with a
readable field name rather than a 422 envelope. Chat stays a real stream: `StreamingResponse` over
the same generator, so the SSE framing is unchanged.

The CLI now serves the ASGI app through uvicorn. The standard library server is still there behind
`--engine stdlib` and still tested, so nothing is lost while the front end is rebuilt.

Test suite: 152 passed (7 new in `tests/test_fastapi_api.py`: cookie and bearer auth, the error
shape, run creation and isolation, the audit chain, approvals decided once, the chat stream
recording a run, and the pages plus the OpenAPI schema).

## The front end moves to Next.js, React, TypeScript and Tailwind

`apps/web` is a Next.js app router project in TypeScript with Tailwind, and it talks to the same API
the first pages did: login, runs, run detail with items and the audit chain, approvals, models and
the chat stream. The design tokens are the ones the first pages used, so the look carried over:
dark by default, English by default, Arabic one click, `PRODUCT` in `src/lib/i18n.ts` still the only
place the product name lives.

It builds as a static export and the export is committed at `apps/web/out`, so the internal
deployment stays one process on one port with no Node on the target machine. FastAPI serves the
build at `/` and the first pages at `/legacy` until they are deleted. The tradeoff is stated in the
docs: no SSR, no server actions.

The screens were checked the way they will be used: a real server, a real login, real rows in the
database (a finished run with a question, an answer and a scope check; two pending approvals and one
denied), then headless Chrome at desktop and phone widths. Three defects came out of looking at the
pixels rather than the code: the shared list styles were never ported, so runs and audit rows lost
their layout; the header did not wrap, so the Arabic phone view was pushed off the right edge; and
the model picker joined every model into one option instead of listing them. All three are fixed and
re-checked in the screenshots.

Gemini's bundled model list was corrected from a live check: `gemini-2.5-flash` is listed for a
free-tier key but answers 404 for new users, so the defaults are `gemini-flash-latest` and
`gemini-3.5-flash-lite`.

## Jobs move to Celery over Redis

`jobs/app.py` builds the Celery application, with `NAWA_REDIS_URL` choosing the broker and the task
module in `include` (a worker started with `-A nawa_core.jobs.app:celery_app` imports its handler; a
worker without it silently receives jobs it cannot run, which is exactly the bug the real-broker test
caught first). `jobs/tasks.py` has one task: open the database from the DSN it is handed, ask the
configured model chain the run's goal, record the question, the answer, the status and an audit
entry. `POST /api/runs/<id>/execute` queues it and returns 202 with the task id; a broker that is down
is a 503 with the reason, not a hung request. The run page shows a button and polls until the status
settles.

The test that matters starts a real Redis (redislite bundles the server binary) and a real Celery
worker process, sends a job over the broker, and then reads the database to see what the worker did.
No model key is available to that worker, so the honest result is a failed run with the reason in an
item, and that is what the test asserts.

Docker packaging is written (`Dockerfile`, `docker-compose.yml` with API, worker, Postgres and Redis,
secrets in a volume, health checks) and is untested: there is no Docker on this machine.

Test suite: 156 passed.

## The console gets a real browser test

`tests/test_ui.py` starts the FastAPI app on a free port with a seeded database, opens the built
Next.js console in the Chrome already on this machine through Playwright, and asserts the paths that
carry the product: an unauthenticated visit lands on the login page, signing in reaches the
dashboard, the run page shows the answer and the chain verifies, the approvals page decides a real
pending row through the UI, and the Arabic switch flips the document direction while the theme
switch flips the tokens. One real defect came out of it: in Arabic the theme toggle reads the theme
it goes to, so a test that looked for the other label waited forever. The test now clicks the label
the button actually shows.

Test suite: 157 passed.

## The engine runs from a run row

`engine/executor.py` is the wiring that was missing between a run in the database and the engine that
does the work: it builds the tool registry, takes a signed scope, applies the policy, hands the engine
an approval callback backed by the approvals store, and writes what happened back into the run's
items (each tool call with its decision and rule, the summary, and the engine's own audit chain). The
approval callback asks, then waits for a person; an approval nobody answers expires and the tool does
not run, which the run records instead of hanging a worker.

Three things the tests caught, all real: the engine refuses an unsigned scope, a scope cannot be
signed without at least one target, and `LocalMemoryStore` takes a TTL in days rather than a path. The
last one means the engine's memory is per run for now, and that is stated rather than implied.

Not wired yet: the API and the worker still run the plain answer task. Passing a signed scope and a
mode through `POST /api/runs/<id>/execute` is the next step, and it is the only thing between this
module and a run a person can start from the console.

Test suite: 159 passed.

## The first real model answer

A run in the database produced a real answer from a real provider, through the product's own path:
the Celery task opened the run, the router picked Gemini, the answer was written as a run item, the
status moved to done and the audit chain recorded the worker's start and finish.

Model `gemini-3.5-flash-lite` (verified by the operator against this key), streamed, answered in 0.6s:

> A hash chain links each log entry to the cryptographic hash of the preceding one, creating a
> tamper-evident record where altering any past entry invalidates all subsequent entries.

Three wiring bugs had to be fixed before any provider could answer, and every one of them was
invisible from the console:
- `keystore.load_into_env()` existed and was never called, so a key saved through the models screen was
  never visible to the provider layer. The screen said "key ...1vDw" while the gateway saw nothing.
- `build_failover_router` only loaded `config/models.json` when a path was passed, so the role chains
  were empty and every run fell through to the scripted "rules" brain while still being labelled with
  the chain head.
- the bundled Gemini default was `gemini-2.0-flash`, retired for new keys: HTTP 404, "no longer
  available".

The Gemini adapter also had a 90-second timeout and no stream method, so a stalled provider held a run
for a minute and a half before falling through. It is 30 seconds now, it streams
(`streamGenerateContent?alt=sse`), and a provider failure is recorded with its reason.

`gateway/responses_adapter.py` is written for the XingChi relay: the Responses API, SSE only, the
relay's `x-openai-actor-authorization` header and a coding-client User-Agent, with `complete()`
collected from the stream because the relay does not answer a non-streaming request in time. It is not
wired or tested against the relay yet: that needs the relay key, which waits on the operator's vault
approval.

## The relay answers as the default

The XingChi relay is registered as a provider (`kind: responses`, base `https://api.xingchiapi.com/v1`,
model `gpt-6.1-sol`) and sits first in the `work` and `plan` chains, with Gemini after it. The console
labels it "third-party relay" and shows the relay's own note, because prompts leave through someone
else's service and that must be visible, not buried in a config file.

One real streamed answer through the default, through the product's own path (a run row, the Celery
task, the router, the run item, the audit chain): model `xingchi:gpt-6.1-sol`, HTTP 200, 6.3 seconds,
and the relay's actual text:

> A hash chain makes an audit log tamper-evident by including the previous entry's hash in each new
> entry, so changes to earlier records can be detected.

Gemini, same path, is the fallback and answered in 0.6 seconds.

Two things this pass fixed in the console: providers with no key environment showed a fake "key ..."
pill (a provider that needs no key now says "no key needed"), and the provider list now puts the
providers that have a key first, so the one a person can actually use is the one at the top and the
selected provider by default.

Known and shown honestly: the Gemini model-list refresh returns `403 PERMISSION_DENIED` for this key,
so the console falls back to the bundled list and says so on the page. Generation works; listing does
not, and the page does not pretend otherwise.

## The queue runs the engine, and the relay can call tools

`POST /api/runs/<id>/execute` now takes `{"mode": "answer" | "engine", "scope": {...}}`. Answer mode is
what it was. Engine mode drives `engine/executor.py`: plan, tools, scope, policy, approvals, evidence,
audit chain. It is refused with a 400 unless the request carries a scope that is already signed and
unexpired, and the worker checks the scope again rather than trusting the caller.

The first live run through the whole path: real Redis, a real Celery worker subprocess, the real relay
model, the API's own hand-off. Queued at 0s, running at 2s, done at 18s. The run's items are an
`http_get` (allowed, `R-CAPABILITY-ALLOW`), a `record_fact` (ok, citing exchange `ex-0001`), and an
`engine.summary` with `ok: true`, one fact, and chain head `sha256:5abfc35b...`. The model's own
closing text named the fact and the exchange it cited.

Four defects surfaced by doing it, each of which made the product say something untrue:

1. The executor read `summary["ok"]`, a key the summary never had, so a run whose task failed was
   written to the database as `done`. The summary now carries `ok` (the run finished and every task
   passed), and a failed task produces a failed run row. There is a test for the failed case.
2. The Responses adapter read only the text deltas of the stream. A model that asked for a tool was
   therefore recorded as a model that said it would use one, and no tool ever ran on the relay. It now
   reads `response.output_item.added` (`function_call`) and the argument deltas and the `.done` event,
   and it sends the second turn as `function_call` / `function_call_output` input items, because the
   relay rejects chat-shaped messages. Verified live: turn one parsed a real tool call, turn two was
   answered 200.
3. `http_get` records the exchange id in the tool result's meta and the engine showed the model only
   the tool's output. A run could fetch a page and still be unable to cite it: the live run recorded an
   inference and said the exchange id was missing. The id is now the first field of what the model
   sees, ahead of the 4000-character cut.
4. `record_fact` refused a fact with `unknown exchange: ` and nothing else. It now says what a fact
   needs and lists the exchange ids that exist.

The demonstration is repeatable: `python3 scripts/e2e_engine_queue.py` (starts its own Redis, worker and
database under `/tmp/nawa-e2e-engine`). It is a demonstration, not a test: the suite makes no provider
calls.

## One product, one repository

ScopeProof lived in its own repository. It is now `vendor/scopeproof` in this tree, copied at commit
`580b887` with its history left in the original repository, and `vendor/scopeproof/VENDORED.md` records
where it came from and how to update it. Its 82 tests run inside this repository's suite, so a platform
change that breaks the security module fails the platform build.

The vendored copy was run before it was trusted: 82 tests passed in its own tree, and they pass from
this one.

## The security module's engine behind the platform's funnel

ScopeProof arrived at `52fe9dd` as a zip and replaced the older tree at `vendor/scopeproof`. Its own
command reports the truth about it: `python3 -m unittest discover -s tests` runs 114 tests and they pass
in about five seconds. Those tests now run inside this repository's suite, so the module cannot rot
quietly.

The engine is wired as a tool, not as a second path. `security_scan` (capability `security:scan`, which
the policy answers with *ask*) is registered in the same registry the engine uses, so a call passes
`ToolRegistry.dispatch`, the policy, the approval callback, the run's items and the audit chain. It builds
a ScopeProof engagement from the platform's signed scope, so the module keeps its own deny-by-default
scope gate, and the findings land in the evidence database the console reads.

Three tests hold that: a scan that is approved runs and its findings are read back through the bridge, a
scan whose approval is refused never touches the evidence database, and a scan that the module's own gate
refuses is recorded as an error rather than run.

## Mode security, and the module re-vendored at d224ccd

`POST /api/runs/<id>/execute` takes a third mode. `security` builds a ScopeProof engagement from the run's
signed scope (only host targets, with the target's own ports and schemes, so the engagement can never be
wider than the scope), asks the module to propose tests for the starting URLs, asks a person to approve
each proposal through the platform's approval store, and only then calls the module's own
`run_approved`. Each step is an item on the run row: `security.engagement`, `security.plan`,
`security.outcome`, `security.summary`.

It is built against the module's public functions (`plans.build`, `Store.decide_plan`,
`plans.run_approved`, `GatedClient`), not against a copy of its logic, so a re-vendor does not require
rewriting it. That was tested immediately: the tree was replaced with `d224ccd` and the whole suite still
passed without a change to the runner.

The re-vendored tree reports 166 tests of its own (was 114), all passing, and they run inside this
repository's suite. Two things in the new tree are worth flagging rather than smoothing over: its
`PUSH_NOTES.md` still says 114 tests and still names `580b887` as the remote head, so the notes are stale
even though the tree and the tests are newer; and its external tool parsers (nmap, nuclei, httpx,
subfinder, semgrep, trivy) are tested against recorded output only, because none of those binaries is
installed on this machine.
