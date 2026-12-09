# Development status

Governing specification: the master roadmap of 9 Dec 2026 (six phases, 41 workstreams).
This file is updated after every workstream, with numbers taken from a run, never estimated.

Last updated: 9 December 2026, 22:50 EET. Test suite: **140 passed** (`python3 -m pytest`, 17.93 s).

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
| 3 | AI model gateway | **Done except streaming against a real provider** | 16 providers in the bundled catalog plus `config/models.json`, per-role chains, failover with recorded moves, cost accounting, live model listing, SSE `stream()` on the OpenAI-compatible adapter |
| 4 | Main dashboard and chat | **Partly done** | real HTTP API + login + runs + SSE chat + models page. Missing: approvals UI, agent screens, runs detail beyond a list |

### Workstream 3, what is real
- Provider-agnostic: adding a provider is an entry in `config/models.json`, not code.
- Ordered chain per role (`work`, `plan`, `verify`) in `config/models.json -> chains`, user editable.
- Failover triggers on exactly five cases: quota exhausted, rate limited, auth rejected, provider down, timeout.
- Every move is recorded: `model.failover` in the audit chain, and `TaskResult.models` shows, per step, which model failed and which answered.
- `rules` (no model at all) can sit at the end of a chain, so a run finishes with no key.
- Measured: `scripts/demo_failover.py`, four local servers answering with real HTTP 429/503/401, three moves per step, run status `done`, 6 moves recorded across 2 steps.

### Workstream 3, what is missing
- Streaming has not been exercised against a real provider: no key exists on this machine by the
  owner's decision. The SSE path is implemented and tested against a local OpenAI-compatible server.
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

### Workstream 4, what is missing
- Agent screens, user administration screens, a run executor that actually drives the engine over HTTP.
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
