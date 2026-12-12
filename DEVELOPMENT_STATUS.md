# Development status

The requirements are `SAQR_REQUIREMENTS.md`. Part 1 there is the owner's master development
prompt, verbatim; Part 2 is what he added after it, with the honest state of each item; Part 3 is
the older condensed record, kept but not the authority.

Governing specification: the master roadmap of 9 Dec 2026 (six phases, 41 workstreams).
This file is updated after every workstream, with numbers taken from a run, never estimated.

Last updated: 12 December 2026 (the exploit engine: a vulnerability is executed and confirmed, not inferred). Test suite: **724 passed, 4 skipped on SQLite** (`python3 -m pytest`; the skips are the live-broker tests without redislite running and the browser test without a Chrome binary on this machine) (`python3 -m pytest` / `bash scripts/test_engine.sh postgres`; the skips are the live-broker tests without redislite and the browser test without a Chrome binary on this machine).


## Session of 12 December 2026 — the exploit engine, end to end (every number measured)

The owner's ask: SAQR executes the exploit and confirms the bug on the wire — it does not deduce
it. Code analysis first, every CWE and CVE candidate discovered and answered for by exploitation,
and the final artifact a submission Bugcrowd and HackerOne take, with the PoC steps inside.

- **`nawa_core/exploit/`** (5 modules): `rules.py` — machine-checkable success rules per family at
  two grades (exploit: a union canary the database selected, 49 a template engine computed, uid=
  from a shell, root:x:0:0: from a walked path, a Location aimed off-scope; signal: driver error,
  canary reflection, encoded echo); `candidates.py` — every sink the code reading produced becomes
  a candidate with its CWE and file:line provenance, every CVE the knowledge base holds against the
  read stack becomes a candidate; `confirmer.py` — baseline, control, then the aimed battery (plain
  shapes once, the generator's evasion variants only when the wall blocks, then the mutation
  warps), every attempt an exchange, verdicts Confirmed / Strong Evidence / Needs Manual
  Verification / False Positive from the rules against those references; `verify_all.py` — the
  ledger, every candidate answered for; `poc.py` — the PoC from the attempt that landed (curl, raw
  HTTP, numbered steps, expected marker), nothing invented.
- **`report/pack.py`** — the submission pack: every confirmed finding rendered three ways
  (Bugcrowd VRT, HackerOne, platform) with the PoC inside; confirmations with no finding go in the
  skipped list with their reason and get no invented report text.
- **HTTP surface**: `POST /api/brain/confirm` (one candidate executed, verdict + PoC + pack), `POST
  /api/brain/verify-all` (ledger + pack). `_brain_scope_for` was rewritten: the previous version
  read a `.scope` attribute off a dict row and could never resolve; it now uses
  `ScopeStore.for_run`, restoring the run's own signed document and re-checking activity.
  `Scope.from_dict` honors `allow_private` in the signed document itself — the dual consent lives
  in the authorization.
- **Inside the run**: `exploit_confirm` is a registered tool (same egress gate, same evidence
  store, same findings); the brain loop and the orchestrator loop both stop on `exploit_confirmed`
  — a finding carrying the engine's signature backed by a fact — ahead of critical-with-fact.
- **One command**: `saqr confirm https://target --code-root ./src --allow-private` signs the
  scope, reads the code, pulls the KB's CVEs, executes every candidate, prints the ledger, and
  writes the pack (README.md, ledger.json, one directory per confirmed finding with bugcrowd.md /
  hackerone.md / report.md / poc.json). Without a code root the universal five go out unaimed,
  stated in every row.
- **Fixed on the way**: the payload generator's evasion cap now counts the battery's plain shapes —
  previously five boolean shapes and their variants consumed the entire `max_per_family` budget and
  the battery never reached its own union/time/error probes.
- Tests: 21 new (17 confirmer against a real local HTTP server, 5 API over HTTP, 3 pack, 6 tool +
  loop stops, 2 CLI end-to-end). Suite moved 656 → 724 passed, 0 failed.

## What landed in this session (every number measured, not estimated)

- **Phase 2 - security repairs**: the Gemini key rides in the `x-goog-api-key` header and never in a URL; a redaction module (`security/redact.py`) masks credential-shaped material at the API's single error door; private address space now needs dual consent (the runtime flag AND the signed scope's own declaration) in both the policy funnel and the egress boundary, logged when granted; a two-tier fixed-window rate limiter (600/min general, 30/min login, env-settable, 429 with retry-after) covers every `/api` route; the report route (`GET /api/runs/{id}/report?format=md|html|pdf`) builds the client document from the evidence at request time and refuses a store that fails verification (409 with the reason); the evidence chain seals content now — an edited statement or a deleted fact after a flush is found by `verify_content()`, not rendered.
- **Phase 3 - the orchestrator** (`packages/core/nawa_core/orchestrator/`): the mastermind loop, model-agnostic by construction — it plans through the gateway's router (whatever chain the operator configures), assigns each plan task to an agent profile with a deterministic, inspectable matcher over the registry's own words (planned agents are never auto-assigned; explicit unknown names are reported, not swapped), executes each task through the engine under that profile's real tool bounds, and stops with a stated reason. `Task.agent` runs from plan JSON to worker mode `orchestrator` to the API's ExecuteBody. 14 tests.
- **Phase 4 - the knowledge base** (`packages/core/nawa_core/knowledge/`): a real CVE/CWE store on SQLite+FTS5. The official MITRE CWE catalog is loaded (956 entries landed today from `cwe.mitre.org`). The NVD corpus (444,990 records on 11 Dec 2026) is fetched page by page with a sliding-window rate limiter honouring the tier's real limit, resumable through `meta.nvd_next_start`, committed page by page. Agent tools `cve_search`/`cve_lookup` read the store with its coverage date attached; absence in the store is never presented as absence in the world. API: `/api/kb/status`, `/api/kb/cve/{id}`, `/api/kb/cve/search`, `/api/kb/cwe/{id}`, `/api/skills`. 17 tests.
- **Phase 5 - the four missing screens**: Knowledge Base (search + CVE/CWE detail + coverage strip), Reports Center (md/html/pdf per run, refusal reasons shown verbatim), Skills Center (the runnable directory as it is, lint warnings included), Agent Command Center (status filter, limits stated). Built with the existing i18n/dark-theme patterns, EN and AR, static export rebuilt (`apps/web/out` committed).
- **Benchmark** (`scripts/benchmark_saqr.py`): the local lab's planted ground truth (/.git/config, /.env, missing security headers) scored against the real engine's run: precision 1.00, recall 1.00, 0 false positives, both chains verify, 0.89 s wall. External scorecards (Alf Code / Hermes / Artex AI) are accepted with `--compare` and printed as external, self-reported — never measured here.

Product defaults, decided by the owner: **English is the default language, Arabic is the option**
(Arabic stays for client-facing reports), **dark is the default theme, light is the alternate**,
and technical values (provider names, model ids, paths, hashes) stay left to right in both.

## Name

The product is **Saqr AI** (Arabic: صقر AI). ScopeProof stays the name of the security agent
module inside it, not the platform name. The GitHub repository (`msm-a2z-build/nawa`), the folder
`~/nawa` and the Python package `nawa_core` still carry the old working name; they get renamed
when the owner asks for it, because renaming the package touches every import.

## Phase 1 - System foundation

| # | Workstream | State | Evidence |
| --- | --- | --- | --- |
| 1 | Architecture and project setup | **Done** | `nawa-phase0-architecture.pdf` (29 pp), modular repo under `packages/core`, `pyproject.toml`, BUILDLOG |
| 2 | Database and user management | **Done on SQLite and PostgreSQL** | `db/schema.py`, `db/schema_pg.py`, `db/store.py`, `db/postgres.py`, `db/accounts.py`, `db/runs.py`; 18 tests in `tests/test_db_auth.py`, 5 against a live Postgres in `tests/test_postgres.py` |
| 3 | AI model gateway | **Done except streaming against a real provider** | 16 providers in the bundled catalog plus `config/models.json`, per-role chains, failover with recorded moves, a failed model kept out of the chain until its stay-out expires, cost accounting, live model listing, SSE `stream()` on the OpenAI-compatible adapter |
| 4 | Main dashboard and chat | **Partly done** | real HTTP API + login + runs + SSE chat + models page + run detail with the engine's items and the audit chain + approvals screen + security screen + accounts screen. Missing: agent screens (the eight named agents are phase 2 work) |

### Workstream 3, what is real
- Provider-agnostic: adding a provider is an entry in `config/models.json`, not code.
- Ordered chain per role (`work`, `plan`, `verify`) in `config/models.json -> chains`, user editable.
- A chain entry is a provider or a model: `gemini:gemini-2.5-pro` is its own step, so two models of
  one provider fail over to each other. The models screen lists each provider's models when adding
  an entry, and saving a chain keeps a model-level entry instead of dropping it.
- Failover triggers on exactly five cases: quota exhausted, rate limited, auth rejected, provider down, timeout.
- Every move is recorded: `model.failover` in the audit chain, and `TaskResult.models` shows, per step, which model failed and which answered.
- `rules` (no model at all) can sit at the end of a chain, so a run finishes with no key.
- A model that failed for one of those five reasons is out of the chain for a while, so the next
  step of a run and the next message of a conversation do not pay the same failing call again:
  quota 1 h, rate limit 60 s, rejected key 15 min, provider down 2 min, timeout 60 s. The stay-out
  expires on its own and is on the record: a step that passed a model over says so and names the
  reason. It only saves failing calls; it never claims the provider's quota is back.
- A chat answer is stored under the model that actually answered, not the head of the chain. The
  move is an SSE `model.failover` event for the reader and a `model.failover` row in the audit
  chain, on all three chat surfaces (threads, the stdlib server, the queued worker).
- Measured: `scripts/demo_failover.py`, four local servers answering with real HTTP 429/503/401, three moves per step, run status `done`, 6 moves recorded across 2 steps.
- Measured: `tests/test_failover_chain.py`, 10 tests. Eight of them fail on the tree before the
  change and pass after it. Two of the ten use a real HTTP server on the loopback speaking the
  OpenAI protocol through the real adapter, so a real 429 with a real quota body travels the real
  request path; the second step is proved not to call the failed provider again (its hit count
  stays 1).

### The scope registry (PART 9, PART 14), what is real
- `scopes` is a table: the signed authorization as a row, with the hash of the document that was
  signed, the signer, the window, and the project it belongs to through the run.
- A run stores a reference to the row, never a copy. The worker is handed the id, not the document.
- Before any execution the worker reloads the row and checks two things: the hash of the stored
  document against what was signed, and the expiry, against both the document and the row (a row can
  end a run early, it can never extend a window past what was signed). A failure blocks and says
  which of the two it was.
- The engine still re-checks the scope before every task, not only at start.
- A row carries two identities and the screen shows both: `signed_by` is the holder of the
  authorization, which is a fact the record states (for the Neon engagement, the HackerOne researcher
  account `xxssrf`), and `recorded_by` is the local account that typed the row in, which is what the
  audit chain names. When a document names nobody, the account stands in, and the row then says so.
- The registry screen is a real page (`/scopes`, `apps/web/src/app/scopes/page.tsx`) reading
  `GET /api/scopes`, which reads the table. It shows, per row: project, who it was authorised under,
  the signer, the signed-to-expiry window, allowed domains, allowed IP ranges, allowed methods, ports,
  excluded assets, restricted methods, rate limits, time restrictions, approval requirement, the
  headers every request must carry, the data handling rules, and the stored hash with whether it still
  matches the document stored beside it. A field the record does not carry says "not recorded" rather
  than showing a default that looks like a decision.
- The rest of PART 9's list is in the gate, not only on the screen: excluded assets are refused before
  a target is consulted, restricted methods are refused on an allowed host, the per-second rate is
  enforced beside the per-minute and total ones, a time restriction refuses outside its days and
  hours, a scope with `approval_required` turns an allow into an ask, and the scope's required headers
  are attached to every request by the egress client, so the programme receives them. Data handling
  rules and the authorization reference are records the report carries; nothing checks them, and the
  screen does not imply that it does.
- Measured: `tests/test_scope_part9.py`, 11 tests. Six of them fail on the tree before this change and
  pass after it (excluded asset, restricted method, per-second rate, out-of-window, approval required,
  and the header arriving at a real HTTP server on the loopback). The other four write a row through
  the API and read it back through the same call the screen makes.
- Measured: `tests/test_scope_registry.py`, 7 tests: the row and the reference, an edited document
  refused, an expired window refused, an unsigned scope refused as authority, the full resume with a
  real approval and a real worker run, a resume blocked because the window closed while the run
  waited, and the whole path again over a real Redis broker with a real Celery worker process and a
  real HTTP model endpoint: the run stops waiting, the person's yes resumes it, and it finishes
  `done` with the same scope row. The only scripted part in that last test is the model endpoint,
  which answers a fixed plan; it is a server that speaks the protocol, not a provider's intelligence.

### The brain loop, what is real
- `engine/brain.py`: a target in, a plan from the model, action on the engine, verification by the
  engine's own verifier, and a stated reason to stop. It stops on a critical finding that cites a
  fact, on a plan that needs an account the run does not have (stored as `waiting` and naming what
  it needs, not failed), on the round budget, on the spend budget, or on a planner that cannot
  answer. A critical title with no fact behind it is a claim and does not stop the loop.
- Every round is a `brain.round` item on the run and a row in the audit chain, with the decision,
  the reason, the spend and the critical findings.
- Reached through `mode: "brain"` on the run API, which needs a signed scope exactly like `engine`.
- Measured: `tests/test_brain_loop.py`, 7 tests on a real engine, real evidence store and real tool
  dispatch, one of them through the queued worker in `brain` mode end to end (plan, tool, critical
  finding, stop, items and audit rows). The planner and the model are scripted, and that is what
  they prove: the loop's decisions, not a model's plan.

### The brain loop, what is missing
- The planner has not been driven by a real provider here: no completion has been spent, so what a
  real model plans from a real goal is untested.
- The loop runs end to end through the queued worker (`mode: "brain"`) and the test does exactly
  that, but the API request that queues it has not been driven over HTTP by a test.
- Asking for an account writes a request to the approvals screen carrying the run id and leaves the
  run `waiting`. The person's yes on that request queues the run again by itself: the run reloads its
  own scope row, re-checks the document hash and the expiry, and continues with the granted account.
  An expired window or an edited document blocks the resume and says which (commit 340d495 and the
  scope registry below).

### Workstream 3, what is missing
- No real provider's quota has ever been hit here. The 429s are real HTTP from a local server that
  speaks the protocol; a provider's own 429 is the same shape over the same path, but it has not
  been spent on, so the classification of a real provider's quota body is untested.
- A provider that dies after the first token cannot be resumed elsewhere without repeating text
  already shown, so that case raises and the caller decides instead of silently duplicating.
- A chat answer has not been made through a real provider: the SSE path is implemented and tested
  against a local OpenAI-compatible server, and no completion has been spent on a real key.
- The provider *listing* path is now proved against two real services, 10 Dec 2026: through the
  product's own `POST /api/models/refresh`, `gemini` answered `source=live` with 50 models and
  `xingchi` (an OpenAI-compatible relay) answered `source=live` with the one model it publishes.
  Every other remote provider has no key on this machine and is proved only against a local stand-in.
- Availability monitoring over time (we classify a failure when it happens, we do not watch providers).
- Context-window management per model.
- Intelligent routing by cost/speed/quality: the chain is ordered by the user, not scored by us.

### Workstream 2, what is real
- The API is a FastAPI + Pydantic application (`api/app.py`); the standard library server is kept
  behind `--engine stdlib` as a fallback and is still tested.
- The front end is Next.js 15.5.29 + React 19 + TypeScript 5.6 + Tailwind 3.4 in `apps/web`, built as
  a static export (`npm run build`) and committed at `apps/web/out` so the product runs as one Python
  process on a machine with no Node. FastAPI serves it at `/`, and the first HTML pages stay at
  `/legacy` until they are deleted. Tradeoff, stated plainly: a static export has no SSR and no
  server actions, which this internal console does not need.
- Jobs run on Celery with Redis as the broker (`jobs/`). `POST /api/runs/<id>/execute` queues a run;
  the worker opens the same database from the DSN it is given, writes the question and the answer,
  moves the status and appends to the same audit chain. `NAWA_REDIS_URL` selects the broker.
- The console has a real browser test (`tests/test_ui.py`) using Playwright against the Chrome on this
  machine: login, dashboard, run detail with the audit chain, approving an approval, Arabic, theme.
- Docker packaging exists (`Dockerfile`, `docker-compose.yml` for API, worker, Postgres and Redis)
  and is NOT tested: there is no Docker on this machine.
- SQLite with hand-written migrations (versions 1 and 3), applied once, idempotent.
- PostgreSQL through the same store code: `db/schema_pg.py` holds the Postgres migrations and
  `db/postgres.py` is a thin connection shim that translates the one query dialect (`?`) into
  `%s`. `open_database(dsn)` picks the backend from the DSN. Verified end to end against a real
  server: `pgserver` 0.1.4 (bundled PostgreSQL 16.2, no root, no external service), migrations,
  users, sessions, RBAC, run isolation, the audit chain and approvals, then the HTTP API itself
  (login, runs, run detail, run audit, models, approvals, chat SSE) and a server restart that kept
  the data. Two real bugs came out of that run and are fixed: placeholders passed through the
  translator twice in the migration and audit inserts, and `ORDER BY rowid` in `audit_for`, which
  SQLite has and Postgres does not.
- Passwords: scrypt with a per-user salt; two users with the same password get different hashes.
- Sessions: the database stores a SHA-256 hash of the token, never the token; expiry, logout and
  disabling an account all revoke.
- RBAC matrix over owner/admin/member/viewer with explicit permissions (`read_any`, `run.start`,
  `user.manage`, ...); a member cannot promote anyone, an admin cannot touch an owner.
- Isolation: a user cannot read another user's run; `read_any` reads without taking ownership.
- Audit log is hash-chained and verifies.

### Design system (workstream 4)
- `static/theme.css`: one design, two themes. Light and dark are the same tokens under
  `[data-theme="dark"]`, so every screen switches together. Logical CSS properties, so RTL needs no
  separate stylesheet.
- `static/app.js`: English/Arabic strings for every label, `dir`/`lang` switched at the root,
  `.ltr` isolation for technical values, and the chosen theme and language remembered in
  `localStorage`. Defaults: `en` + `dark`.
- Applied to every screen (dashboard, models, run detail), not one page.
- The product name is one constant in `app.js` (`PRODUCT`), so a rename is two strings plus the docs.

### Workstream 4, what is real
- `packages/core/nawa_core/api/server.py`: stdlib HTTP server, HTTP/1.1, real chunked SSE.
- Endpoints: `/api/login`, `/api/me`, `/api/runs`, `/api/runs/<id>`, `/api/chat` (SSE),
  `/api/models`, `/api/models/key`, `/api/models/refresh`, `/api/models/chain`.
- `static/index.html`: login, run list, streaming chat with a working stop button.
- `static/models.html`: providers from the catalog (not hardcoded in the page), add a key, pick a
  model from the list the provider returned, refresh that list, edit the failover chain and save it.
- Keys go to `~/.nawa/secrets.env` with mode 600 (override `NAWA_SECRETS`). Never in the database,
  never in a response: the API returns only whether a key exists and its last four characters.

### Run detail (workstream 4)
- `/run.html?id=...` reads `/api/runs/<id>` and `/api/runs/<id>/audit`: the goal, status, the items
  in order (question, answer, with the model that answered), and the audit entries with their hash
  prefixes plus a live chain check.
- A chat message is now a run: the endpoint creates the run, records `chat.question` and
  `chat.answer`, and sets the status when the stream ends. The dashboard lists it and links to it.

### Approvals (workstream 4)
- `db/approvals.py` + migration 3: a row per request (tool, capability, target, reason, status),
  `pending`, `decide`, `wait` with a timeout, and `as_callback()` which is the callable the engine
  asks. A "ask" capability rule therefore pauses a run instead of failing it, and an unanswered
  request expires rather than hanging.
- `/api/approvals` lists pending and recent; `/api/approvals/<id>` takes allow or deny with a note.
  A second decision on the same approval returns 409. Every request and decision is audited.
- `/approvals.html`: pending cards with Allow and Deny and an optional note, then recent decisions.
  Linked from every screen.
- Not wired into a live engine run yet: no endpoint starts a tool-using run, so the callback is
  tested directly (a thread asks, the API answers, the thread gets True; a denial gives False; a
  timeout expires). Wiring it to the engine is the next step with the run executor.

### Workstream 4, what is real (accounts, 10 Dec 2026)
- `GET /api/users` and `PATCH /api/users/{id}`, gated on `user:manage`, with the rules on the store
  rather than in the endpoint: an account cannot disable itself, and the last enabled owner cannot be
  demoted or disabled, because a machine with no enabled owner can never be administered again.
  Disabling an account ends the sessions it already holds. Every change is a row in the audit chain.
- Measured: 6 tests in `tests/test_admin_users.py`, and the browser test drives the screen for real,
  changes a role, and reads the change back from the database.
- The screen is `/users`, dark and light, English and Arabic.

### Workstream 4, what is missing
- Agent screens: the eight named agents are phase 2 work, not a screen over what exists.
- Streaming through a real provider key (see above).
- Nothing is served over TLS; the server binds loopback only.

## Phases 2-6
Not started. No planning engine beyond the current `Plan`/`Task`, no memory database, no tool
registry permissions beyond capability rules, no sandbox container, no skills execution, no
agents beyond the two demo brains, no browser, no computer use, no approvals UI, no workflows,
no admin, no evaluation engine, no observability, no deployment.

## Known gaps that affect the sale
- Phase 1 is not done: workstream 4 is partial, and no real provider round trip has been made.
- The invoice run's judging phase is scripted in `scripts/demo_documents.py`, not driven by the engine.
- The model gateway is not the tool egress boundary: tool calls pass the scope and policy, model
  calls go to the provider the user configured. That is a deliberate split and it is documented.

## Next
1. Workstream 4 finish: run detail, approvals, agent screens, user administration.
2. Pass a signed scope and an engine mode through `POST /api/runs/<id>/execute` so a run started in
   the console goes to `engine/executor.py` instead of the plain answer task, with Playwright as the
   automation the engine drives.
3. pgvector when embeddings land.
3. A real provider round trip the first time the owner adds a key, including a streamed answer.

### Queue and engine

- `POST /api/runs/<id>/execute` runs a queued run in one of two modes. `engine` needs a signed,
  unexpired scope in the request; the API refuses it otherwise and the worker re-checks.
- Verified live: a queued engine run with a real Redis broker, a real Celery worker and the relay
  model fetched a page, recorded a verified fact citing the exchange, and finished `done` in 18
  seconds with the audit chain head recorded.
- Not yet exercised: a person answering an approval inside a worker run. The refusal path (nobody
  answers, the tool does not run) is tested; the allowed path is tested in process, not through a
  worker.
- Still untested: Docker packaging (no Docker on this machine), pgvector (no embeddings yet).

## The master prompt, section by section

The prompt the product is built against has 18 numbered sections. Sections 4 and 14 each enumerate
things that can be finished one at a time (eight agents, twelve phases), so they are tracked as their
own rows below. That gives 38 tracked items, and nothing in the prompt is left out.

Status is one of **done** (built and proved by a test or a recorded live run), **partial** (part of it
exists and runs, the rest does not), **not started**. "Proved by" names the commit; `ff857c1` is the
newest. This table is updated on every push, and a row does not move to done without a test or a live
run behind it.

### The 18 sections

| # | Section | Status | Proved by | What is missing |
|---|---------|--------|-----------|-----------------|
| 1 | Your role | n/a | - | An instruction to the builder, not a deliverable. |
| 2 | Main objective (12 capability areas) | partial | ff857c1, dd8ac80 | General agents, orchestration, multi-model routing, scoped web work and a skills catalog exist. Missing: multimodal, a coding agent, a browser agent, workflow scheduling, a learning loop. |
| 3 | Core intelligence engine | partial | 4c00e3e, ff857c1 | Plan, execute, verify and report are separate stages, with approvals, retries and an audit chain. Missing: task dependencies between tasks in a plan, and learning from past runs. |
| 4 | Multi-agent ecosystem (eight agents, below) | partial | 4c00e3e | One engine runs a plan of tasks; the eight named agents are not separate agents yet. |
| 5 | Advanced memory system | partial | 0094999 | Four memory kinds (episodic, semantic, procedural, preference), rows in SQLite or Postgres, importance and expiry. Missing: pgvector semantic retrieval, conflict resolution, user-facing deletion screen. |
| 6 | Multi-model intelligence | partial | 838f6eb, dd8ac80 | Seven providers wired behind one gateway with per-role chains, failover and a recorded reason for every move. Missing: routing by cost, latency or privacy. |
| 7 | Autonomous execution engine | partial | 4c00e3e, a04593f | Terminal, files, HTTP, jobs and long tasks with budgets, timeouts, audit and egress rules. Missing: container isolation, git tool, scheduler. |
| 8 | Computer use and browser automation | partial | e2fec13 | Playwright drives the real console in a test. Missing: a browser agent that fills forms, manages sessions, recovers from failures. |
| 9 | Self-improvement system | not started | - | No skill versioning, evaluation or rollback yet. |
| 10 | Advanced user interface | partial | 211e00d, 5cdd4a7 | Dashboard, run detail, models, approvals, login; dark and light, English and Arabic, streaming. Missing: agent management, memory screen, cost screen, files, workflow builder, security monitoring, settings, cancellation. |
| 11 | Recommended technology stack | partial | 83f9e31, a04593f, 211e00d | FastAPI, Pydantic, Next.js, React, TypeScript, Tailwind, PostgreSQL, Redis, Celery, Playwright, a custom gateway, Docker files. Missing: pgvector, OpenTelemetry, Prometheus, Grafana, S3. Kubernetes deliberately deferred until load justifies it; Temporal replaced by Celery, with the reason in the build log. |
| 12 | Security architecture | partial | 0094999, 1f43194 | scrypt passwords, sessions, four roles, encrypted key store, secrets outside the repo, audit chain, egress controls, tool permission rules, per-user data. Missing: backup and recovery, a tested prompt-injection filter, container sandboxing. |
| 13 | Performance and scalability | partial | a04593f | Queue, workers, retries and provider failover. Missing: horizontal scaling, load tests, monitoring. |
| 14 | Development roadmap (twelve phases, below) | partial | ff857c1 | Phases 1 to 4 are in progress or done; 5 to 10 are not. |
| 15 | Engineering rules (15 rules) | done | ff857c1 | Tests at every step, no hardcoded answers, secrets out of source, honest gaps in this file and TEST_REPORT. |
| 16 | How you must work | done | 0094999 | Research, architecture, roadmap, schemas, API contracts and MVP criteria are in the repo and were delivered before the build. |
| 17 | Final product vision | partial | ff857c1 | A working platform exists; it is not yet the operating system the vision describes. |
| 18 | Your first response (11 deliverables) | done | 0094999 | The phase 0 package: architecture, component breakdown, stack with justifications, repository structure, database and API design, threat model, roadmap, MVP criteria, costs. |

### Section 4: the eight agents

| Agent | Status | Proved by | What is missing |
|-------|--------|-----------|-----------------|
| A. Research | partial | ff857c1 | Scoped HTTP fetch and send, an evidence store and a report renderer. Missing: a dedicated research agent with source ranking. |
| B. Coding | not started | - | No code generation, repository reading or test running agent. |
| C. Cybersecurity | partial | 4c00e3e, 1f43194 | Scope, policy, approvals, evidence chain, CVSS scoring, submission formats and 1,923 catalogued skills. Missing: safe vulnerability validation, the OWASP test set as an executable suite. |
| D. Browser | partial | e2fec13 | Playwright drives the console in a test. No agent that browses. |
| E. Data | not started | - | No CSV, Excel or database analysis. |
| F. Creative | not started | - | No image, audio or video generation. |
| G. Automation | partial | a04593f | Queued jobs run on a worker. Missing: scheduling, event triggers, external app integrations. |
| H. Quality assurance | partial | ff857c1 | A verifier fails an empty answer or a missing fact. Missing: an independent QA agent that reviews another agent's work and can reject it. |

### Section 14: the twelve phases

| Phase | Status | Proved by | What is missing |
|-------|--------|-----------|-----------------|
| 1. Architecture and infrastructure | done | 0094999, 83f9e31 | - |
| 2. Core orchestration engine | partial | 4c00e3e, ff857c1 | Task dependencies, learning from past runs. |
| 3. Multi-model integration | done | 838f6eb, dd8ac80 | Cost, latency and privacy aware routing. |
| 4. Memory system | partial | 0094999 | pgvector and semantic retrieval. |
| 5. Multi-agent ecosystem | not started | - | The eight agents as separate agents. |
| 6. Browser and computer use | partial | e2fec13 | A browser agent. |
| 7. Coding agent | not started | - | - |
| 8. Cybersecurity agent | partial | 1f43194, 4c00e3e | Validation, the OWASP suite. |
| 9. Multimodal | not started | - | - |
| 10. Self-improvement | not started | - | - |
| 11. Advanced dashboard | partial | 211e00d | The screens listed under section 10. |
| 12. Testing, optimization, deployment | partial | ff857c1 | 515 tests pass on SQLite (measured 10 Dec 2026: 514 + the browser test); Docker is written but untested; no monitoring. |

### One product, one repository

ScopeProof was a separate repository (`msm-a2z-build/scopeproof`). It is now `vendor/scopeproof` in this
tree, copied at source commit `580b887` with its history left where it was and the source recorded in
`vendor/scopeproof/VENDORED.md`. Its 82 tests run inside this repository's suite.

| Item | Status | Proved by | What is missing |
|------|--------|-----------|-----------------|
| The security module is in this repository and its tests run here | done | the d224ccd vendor commit | - |
| The console reads the security evidence database | done | the commit after a945835 | - |
| A security scan inside a platform run, through the policy and the approval callback | done | the `security_scan` commit | The module's planner, recon, browser loop and MCP client are not reachable from a platform run. |
| Mode `security` on the execute endpoint, engagement built from the signed scope | done | the security-mode commit | The module proposes, the platform's approval store decides, the module runs only what was approved. |
| A screen that starts a security run | not started | - | A button and an engagement picker in the console; today it is an API call. |
| The module's verification engine and report gate, reachable from a platform run | not started | - | Vendored and tested (166 tests), not wired to a run. |
| Burp integration verified against a real Burp | not started | - | The provider exists and reports `verified_against_real_burp: false` about itself. |
| The repository is renamed to `saqr-ai` | done | - | The new URL is https://github.com/msm-a2z-build/saqr-ai; the old API URL answers 301 to the new one, and a push to the new URL succeeds. |


---

## Phase 1 - Foundations (the audit's priorities, implemented 11 December 2026)

The audit lives in `SAQR_AI_PROJECT_AUDIT.md`; the workstreams below answer its top priorities.
Every state here is proved by a test that runs in the suite, not by prose.

| # | Workstream | State | Evidence |
| --- | --- | --- | --- |
| 1 | **Kill switch + cancellation + scope revocation** | **Done, tested** | `nawa_core/killswitch.py` (`system_flags` table, migration 9); the checks run at the top of the policy funnel (`policy.py`, rules `R-KILL-SWITCH` / `R-RUN-CANCELED`) and at the top of the egress boundary (`egress.py`), and between tasks in `engine/run.py::_person_stop`. `ScopeStore.revoke()` writes a revocation the gate reads per call (`db/scopes.py::revocation_check`, rule `R-SCOPE-REVOKED`). API: `POST /api/system/kill`, `POST /api/system/kill/clear`, `GET /api/system/kill`, `POST /api/scopes/{id}/revoke`, `POST /api/runs/{id}/cancel`. 12 tests in `tests/test_kill_switch.py`. |
| 2 | **Agent registry (PART 6)** | **Done as profiles with real bounds; capabilities stated honestly** | `nawa_core/agents/registry.py`: 20 profiles (8 active, 10 partial, 2 planned after the Phase 7 promotions, each with a `limits` line that names what is not real yet). An agent's tool list bounds the run twice: the model sees only those tools (`engine/run.py::_tools_spec`) and the policy refuses the rest (`R-TOOL-NOT-ENABLED`). Wired through `execute_run` (`agent` field) to `run_engine(agent_id=...)`, recorded as an `agent.selected` run item and audit row. `GET /api/agents` lists the registry and validates it against the live tool registry. 13 tests in `tests/test_agents.py`. |
| 3 | **Evidence persistence** | **Done, tested** | `EvidenceStore.flush()` writes the chain, facts, bindings and findings atomically to `evidence/engine-evidence.json`; the engine flushes in a `finally`, so a failed or crashed run leaves its chain behind. `EvidenceStore.restore()` reloads and re-verifies; a tampered file fails `verify_chain` at its index. Tests in `tests/test_persistence.py`. |
| 4 | **Memory persistence** | **Done, tested** | `LocalMemoryStore(path=...)` persists contents, conflicts and provenance beside the run; embeddings are recomputed on load, never trusted from the file; the id counter continues after a restore. The false `PgMemoryStore` docstring claim is gone. Tests in `tests/test_persistence.py`. |
| 5 | **Missing runtime dependencies** | **Done** | `PyYAML`, `pypdf`, `python-docx` moved into `pyproject` `dependencies` (they were runtime imports missing from the list). Extras added: `docs` (reportlab), `ui` (playwright), `broker` (redislite). |
| 6 | **Dockerfile repaired** | **Done (written honestly; still not built on a machine with Docker)** | `vendor/` is copied (13 platform modules import scopeproof); deps install from `pyproject` via `pip install .` instead of a drifting hardcoded list; `SAQR_DB_URL`/`SAQR_RUNS_DB` set for api and worker in compose so nothing lands on a SQLite file inside the container. |
| 7 | **CI** | **Written, landing pending** | `.github/workflows/ci.yml` is written in the tree (ruff + the suite on SQLite, the suite on live PostgreSQL, frontend type-check + build with a staleness check). GitHub rejected the push that carried it: the owner's fine-grained token has no `workflows` permission, so the file waits for either that permission or a manual copy into the repo. |
| 8 | **Lint exists** | **Done** | ruff configured in `pyproject` (the project's own rule set; `vendor` excluded). Three genuinely dead locals removed in core, and the `chat()` helper that shadowed the `/api/chat` route handler renamed to `_chat_service()`. |
| 9 | **Browser test skips honestly without a browser** | **Done** | `tests/test_ui.py` tries chrome, /usr/bin/google-chrome, /usr/bin/chromium, then skips with the reason instead of failing the suite on a machine that has no browser binary. |

### What Phase 1 does not claim

- The agent registry bounds tools and instructions; it does not give the 5 `planned` agents engines
  that do not exist (code audit, variant analysis, cloud, binary, fuzzing), and it says so in the
  profile's own `limits` line and on the API.
- The Docker image has not been built here: this machine has no Docker. The logical faults the audit
  found are fixed in the file; the build itself remains untested, and compose still says so.
- The frontend gained no new screen; the 20 missing screens from the audit remain future work.

---

## Phase 8 - The methodology chain (11 December 2026)

The operator's ask, verbatim: hand the platform one authorized domain and it should carry a
chained methodology of roughly 800 prompts, each continuing from the one before it, covering
every vulnerability family that applies to that target; it reads and understands the code first,
and when a step needs an account it stops, names the need, and continues the moment the
operator answers. This is that system, with every claim below proved by a test in the suite.

| Part | State | Evidence |
| --- | --- | --- |
| **The catalog: 803 steps across 11 phases, 63 families** | **Done, validated at build and load** | `data/chains/phases/phase_00..10.yaml`, generated by `scripts/chain_gen/` (hand-authored methodology; the generator serializes it and refuses duplicates, unknown flags, and thin prompts). Phase 00 is intake and code analysis (authorization checks, repo map, routes, auth flows, sink inventory, dependencies, synthesis); then recon, content discovery, auth/session/access control, the injection families, logic and state (IDOR, business rules, races, SSRF, CSRF, mass assignment, workflows), APIs/GraphQL/WebSockets/OAuth/mobile, cloud/misconfig/secrets/CI-CD/supply chain, client-side/crypto/protocol, chaining and independent verification, and reporting/retest/monitoring/knowledge feedback. 155 steps declare an account need with its kind. |
| **The chain engine** | **Done, tested** | `nawa_core/chain/engine.py` walks the catalog in order; each step faces four gates with recorded reasons: applicability against the live evidence flags (`when.flags` / `when.unless` over a fixed 39-flag vocabulary), the scope guard (a refusal stops the walk — the chain never argues with the policy), the account gate (stops with `awaiting_credentials`, names the exact need, resumes once when the operator answers; a wrong-kind answer stops with `credential_ask_unanswered` instead of pretending), and the person's stops (cancel at any step boundary, budget after any step). Five consecutive model failures stop the walk and say so. Every transition is an event. |
| **The executor** | **Done, honest parsing** | `chain/executor.py::ModelStepExecutor` calls the run's own failover router per step, demands the strict-JSON record, and treats an unparseable answer as a summary with no flags and no findings — nothing enters the chain context that the model did not name in a parsed record. Unknown flags are dropped, findings deduplicate with their step cited. |
| **The HTTP surface** | **Done, tested** | `POST /api/chain/start` (requires a signed, active scope whose targets cover the target host — the chain refuses to walk outside the signed scope), `GET /api/chain/{id}`, `POST /api/chain/{id}/credentials` (passwords held in the run's memory only), `POST /api/chain/{id}/cancel`, `GET /api/chain/catalog`, and `GET /api/chain/{id}/stream` (SSE in the same shape the run stream speaks). |
| **Tests** | **45 new tests, all green** | `tests/test_chain_system.py` (38: catalog integrity, applicability, the walk, the gate, the cancel, the scope refusal, the executor's parsing, the prompt, the registry) and `tests/test_chain_http.py` (7: the full walk over HTTP with a scripted router — start, the ask, the answer, the resume, the stop, the stream). |
| **The suite's honest state** | **652 passed, 4 skipped, 0 failed** | Full suite, this machine, today. The 4 skips are the honest browser/UI skips. The celery/redis extras are installed; the evidence-ids type bug from the previous session's skill work (`'2'` vs `2`) is fixed in `skills/runnable.py`. |

### What Phase 8 does not claim

- The chain's steps are prompts for the model inside a run's bounds; the HTTP probes they describe
  go through the run engine's own policy, egress guard, and approval funnel as before. The chain
  does not open its own network door.
- The chain registry is an in-process control surface; the durable record is the run's evidence
  and audit chain. A process restart ends chain runs, and the record says so.
- The dashboard has no chain screen yet: the walk is API-first this round (start/status/stream/
  credentials/cancel), and the UI work is the next phase's first item.

## Phase 9 - The chain screen (11 December 2026)

Phase 8's stated next item, done: the walk leaves the API and reaches the operator's eyes. The
screen is `apps/web/src/app/chain/page.tsx`, in the side nav's work group, in both languages.

| Part | State | Evidence |
| --- | --- | --- |
| **Start the walk** | **Done** | Target, the active signed scope picked from the registry (only active scopes are offered; with none, the form says to record one first and links to the scope screen), the operator's verbatim ask, and the 39 applicability flags as checkboxes whose labels come from the catalog response — the vocabulary is served by `GET /api/chain/catalog` now (`flag_vocabulary`), so the screen never invents a flag name. |
| **The live walk** | **Done** | The walk's own SSE (`chain.status`, `chain.end`, `chain.gone`, `chain.timeout`) drives the state: progress bar over the plan, phase, target, done/skipped/failed counters, stopped-reason and error read verbatim. Each move re-reads the record once for the steps table (the stream's status payload carries no steps); a settled walk is read once more after `chain.end`. No EventSource (or a closed window) falls back to 2.5 s polling, and the transport in use is shown as SSE or poll — never claimed live when it polls. |
| **The ask** | **Done** | `awaiting_credentials` opens the ask panel: the walk's need verbatim, the asking step's id, and a credential form (kind/username/password/notes, add another). Submitting posts to `/api/chain/{id}/credentials`, the walk resumes at the step that stopped it, and the passwords stay in the run's memory. Cancel is offered while queued/running/waiting. |
| **The catalog** | **Done** | The right column shows the honest counts (steps/phases/families/steps declaring an account need), the eleven phases by name, and the family counts. |
| **Repairs found on the way** | **Done** | The knowledge screen referenced `kev_count` and a `kb.kev.count` string that existed on the server but in no client type or table — `tsc --noEmit` failed on the committed tree before this phase. The client type now carries the server's fields and both tables carry the string. |
| **Tests and build** | **Green, measured** | `npx tsc --noEmit`: clean. `npm run build` (static export): clean, `/chain` prerendered at 4.25 kB/128 kB First Load, `apps/web/out` rebuilt. Suite after the phase: **652 passed, 4 skipped** — the catalog HTTP test now also asserts the vocabulary rides with the catalog (`tests/test_chain_http.py`). |

### What Phase 9 does not claim

- The screen reads the in-process registry like the rest of the chain surface: a restart of the
  API process ends visible walks, and the open-by-id field answers 404 with the reason shown.
- The steps table renders what each step's record says (summary, why, findings count); the
  findings' full evidence stays on the run's evidence chain, not on this screen.

## Phase 10 - The skill shelf and the exploited-in-the-wild catalog (11 December 2026)

| Part | State | Evidence |
| --- | --- | --- |
| **Ten more runnable skills (24 → 34)** | **Done, linted and behavior-tested** | `skills/runnable/`: sql-error-signatures (the database's own error words, guarded by the clean baseline), ssti-arithmetic (the engine's own 49 and 64, refused when the number was already on the page), graphql-introspection (the schema's own words, GET-only, no mutation), spring-actuator (recognized by its JSON shapes, not the path name), path-traversal (the passwd line shape at four depths), xss-reflection (an inert element-shaped marker echoed verbatim - reflection named as reflection, not execution), admin-surface (the runner's 404-baseline status comparison), webdav-methods (the server's own declared method list), session-cookie-unauth (which session cookie an anonymous request receives, severity info on purpose), subdomain-perimeter (the passive enumeration's own host records). Every request rides the signed scope gate; every finding quotes its exchange; the honest outcomes raise nothing. |
| **KEV: the exploited-in-the-wild catalog, 1,825 entries** | **Done** | cisa.gov's CDN refuses this network with 403; `fetch_kev` now falls back to CISA's own GitHub mirror of the same catalog (`cisagov/kev-data`, catalog version 2026.12.10), with a test proving the fallback (`tests/test_knowledge.py::test_the_kev_catalog_falls_back_to_cisas_own_mirror`). The store carries 1,825 KEV rows; `known_exploited` now flags records in the local CVE mirror, and the knowledge screen's KEV stat reads a real number. |
| **The CVE mirror keeps growing** | **In progress, resumable by design** | `scripts/kb_refresh.py` resumed from page 51; the store passed 132,000 of NVD's 445,180 this session (2,000 records every ~90 s under the public window). The meta table's `nvd_next_start` is the resume point; the store is gitignored by design (164 MB), so the mirror's truth lives on the machine and the ledger says so. |
| **The benchmark ran on this machine** | **3 true positives, 0 false positives, 0 misses** | `scripts/benchmark_saqr.py` on the local lab: precision 1.00, recall 1.00, 7 exchanges recorded, 3 facts, evidence chain ok, audit chain ok, 0.89 s wall. The lab plants its issues; the engine's real tools found them; the chains verify at scoring time. External scorecards (Alf Code, Hermes, Artex AI) print beside these numbers only as self-reported - nothing was borrowed, and the script says so. |
| **The transient journal left the repo** | **Done** | `.gitignore`'s `*.sqlite-` never matched `kb.sqlite-journal`; the pattern is `*.sqlite-*` now and the journal is out of the index. The 164 MB store was never in it. |

### What Phase 10 does not claim

- The mirror's CVE count is a moving number; the store's status endpoint answers with whatever the
  mirror holds when it is asked, and this ledger's figure was read at 11 December, 14:58 UTC.
- The KEV fallback mirror is CISA's official GitHub publication of the same catalog; a reader who
  doubts a row checks the catalog version the meta table records, not this ledger.
