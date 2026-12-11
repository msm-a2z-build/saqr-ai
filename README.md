# Saqr AI

Repository: https://github.com/msm-a2z-build/saqr-ai (private). One product, one repository: the
platform and its security module live here together.

Saqr AI (صقر AI) is an autonomous AI platform. Its first product is an offensive security research
engine for bug bounty hunters and red teams: a run takes a goal and a signed scope, fetches what it
needs through a guarded network path, records what it observed with the exact quote, and refuses
everything outside the scope. ScopeProof is the security module inside the platform.

Where the truth lives, and it is kept current:

- **DEVELOPMENT_STATUS.md** - the master prompt section by section, every item marked done, partial or
  not started, with the commit that proves each done row.
- **TEST_REPORT.md** - the test suite, what it covers, and what it does not.
- **BUILDLOG.md** - dated decisions, and the defects that were found and fixed.

## What runs today

`python3 -m pytest` runs 177 tests. The console is a Next.js app served by the same FastAPI process.
A run can be created in the console, queued on Celery over Redis, executed by the engine, and read
back with its tool calls, evidence and audit chain.

A recorded live run, not a fixture: a queued engine run with the relay model fetched example.com,
recorded verified fact `f-0002` citing exchange `ex-0001`, and finished `done` in 18 seconds with
chain head `sha256:5abfc35b...`. `scripts/e2e_engine_queue.py` repeats it, starting its own Redis,
worker and database.

## The stack

- **Backend**: Python 3.10+, FastAPI and Pydantic (`packages/core/nawa_core/api/app.py`). The earlier
  standard-library server is still there behind `--engine stdlib`.
- **Front end**: Next.js 15, React 19, TypeScript and Tailwind 3 in `apps/web`. The static export is
  committed at `apps/web/out` and served at `/`, so the product runs as one Python process on a machine
  with no Node installed.
- **Storage**: PostgreSQL through `db/postgres.py`, tested against a real PG 16.2 server (pgserver
  0.1.4), or SQLite for tests and a laptop.
- **Jobs**: Celery over Redis (`packages/core/nawa_core/jobs/`).
- **Browser**: Playwright drives the real console in `tests/test_ui.py`, using the Chrome on this
  machine.
- **Docker**: `Dockerfile` and `docker-compose.yml` are written and have never been run. There is no
  Docker daemon on the machine they were written on.
- **Security module**: ScopeProof is vendored at `vendor/scopeproof` (source commit `d224ccd`, recorded
  in `vendor/scopeproof/VENDORED.md`) and its 166 tests run inside this repository's suite. The console's
  Security area reads its evidence database read-only through `packages/core/nawa_core/security/bridge.py`
  and shows the findings, the quotes they cite, and whether every evidence link still resolves. A security
  scan is a tool call (`security_scan`, capability `security:scan`, which the policy answers with *ask*)
  inside the same engine, so it passes the policy, the approval callback, the run's items and the audit
  chain like any other call.

## The six screens

| Path | What it shows |
|------|---------------|
| `/login` | Sign in. |
| `/` | Dashboard and chat; a chat message is a recorded run. |
| `/run` | Run detail: items in order, each tool call with its policy rule, the engine summary, the audit entries. |
| `/models` | Providers, keys and chains. The third-party relay is labelled as one. |
| `/approvals` | Pending and decided approvals. |
| `/security` | The security module's engagements and findings, read from its own evidence database: severity, the quote each finding cites, and whether every evidence link still resolves. |

Dark theme by default with a light option. English by default, Arabic one click away. The product name
lives in one constant (`apps/web/src/lib/i18n.ts`).

## Models

One gateway in front of nine built-in providers (OpenAI, Anthropic, Gemini, DeepSeek, Groq,
OpenRouter, Ollama, llama.cpp, and the XingChi relay), plus any OpenAI-compatible endpoint added as a
config entry. Roles and chains are in `config/models.json`. The router moves to the next provider only
for failures another model can fix (quota, rate limit, auth, provider down, timeout), and records the
reason in the run.

The default chain is the XingChi relay first, Gemini after it. The relay is a third-party service:
prompts leave through `api.xingchiapi.com`, and the models screen says so. In the recorded runs Gemini
answered in 0.6s and the relay in 6.3s. A provider that needs no key says "no key needed"; nothing is
selected silently.

The product ships no key. Keys live in `~/.nawa/secrets.env` at mode 600, outside the repository, or in
the environment variable the provider names.

## The run path

```
console -> POST /api/runs -> POST /api/runs/<id>/execute {"mode": ..., "scope": ...}
        -> Celery task -> engine/executor.py -> RunEngine
        -> items and status on the run row -> console
```

- `{"mode": "answer"}` asks the model chain for a reply and records it.
- `{"mode": "engine"}` drives the engine: plan, tools, scope, policy, approvals, evidence, audit chain.
  It is refused with a 400 unless the request carries a scope that is already signed and unexpired, and
  the worker checks the scope again rather than trusting the caller.
- `{"mode": "security", "scope": {...}, "urls": [...]}` builds a ScopeProof engagement from the signed
  scope (only host targets become scope entries), asks the module to propose tests for those URLs, asks a
  person to approve each proposal through the platform's own approval store, and only then lets the
  module run the approved ones. Every request still passes the module's own scope gate. Each step lands
  on the run row as an item, and the findings land in the evidence database the Security area reads.

## The five rules the code enforces

1. **No run without a signed, unexpired scope.** `Scope.require_active()` is checked before the first
   model turn and again at the egress boundary.
2. **One funnel.** `ToolRegistry.dispatch()` asks `Policy.evaluate()` first. There is no second path to
   a tool, and no tool decides its own approval.
3. **Default deny.** A capability with no rule is denied (`R-CAPABILITY-UNDECLARED`), a host with no
   matching target is denied (`R-NET-OUT-OF-SCOPE`), and a policy exception denies rather than allows.
4. **The boundary is in the network path.** The egress guard resolves the name, refuses private,
   loopback, link-local and metadata space, then connects to the address it validated while keeping the
   original Host and SNI.
5. **No claim without evidence.** A fact needs an exchange, evidence needs a quote of 12 characters or
   more, a finding needs a fact, and the renderer refuses otherwise. The audit log is a hash chain, and
   every tool call, approval and status change appends to it.

## Layout

```
packages/core/nawa_core/
  scope.py            targets, matching, forbidden space, lifecycle
  policy.py           the decision function, default deny
  egress.py           resolver, pinned transport, per-connection log
  audit.py            append-only hash chain
  api/                FastAPI app, the routes behind it, the session dependency
  jobs/               Celery app, the run task, the worker entry point
  engine/             plan validation, the task loop, the executor that turns a run row into a run
  gateway/            provider catalog, adapters (Gemini, Responses, OpenAI-compatible), router, failover
  tools/              registry (the funnel), http, fs, shell, evidence, memory
  evidence/           exchanges, facts, bindings, findings, report renderer
  memory/             four memory kinds, dedupe, conflicts
  security/           the bridge to the vendored module's evidence, and the security_scan tool
  db/                 schema, SQLite and PostgreSQL, accounts, runs, approvals
apps/web/             the Next.js console and its committed static export
vendor/scopeproof/    the security module, vendored at 580b887 with its own tests
config/models.json    roles, chains, provider overrides
scripts/              hunt.py (no key needed), demo_run.py, e2e_engine_queue.py, local_model.py
tests/                177 tests
```

## Running it

```bash
python3 -m pytest                                   # 192 tests, no key, no network

PYTHONPATH=packages/core python3 -m nawa_core.api.server --create-owner you@example.com 'a password'
PYTHONPATH=packages/core python3 -m nawa_core.api.server --port 8000        # console at http://127.0.0.1:8000/

NAWA_REDIS_URL=redis://127.0.0.1:6379/0 PYTHONPATH=packages/core \
  python3 -m celery -A nawa_core.jobs.app:celery_app worker --concurrency=1 --pool=solo
```

A hunter with no key and no database can still get real output: `python3 scripts/hunt.py --lab` runs
recon against a local lab server and writes submission reports in three formats. See QUICKSTART.md.

## What is not built

The same list, as a table with commits, is in DEVELOPMENT_STATUS.md.

- **A security run started from the console.** Mode `security` exists on the API and runs the module's
  planner and approved tests behind the platform's approvals, but no screen starts one yet: there is no
  button and no engagement picker, so today it is an API call.
- **The module's newer parts are vendored and tested, not reachable from a platform run**: its
  verification engine and report gate, its tool registry, and its recon, browser loop, MCP client and CVE
  intel.
- **Its external tool parsers have never met the real tools.** Parsers for nmap, nuclei, httpx,
  subfinder, semgrep and trivy are tested against recorded output; none of those binaries is installed on
  this machine, so none has been run.
- **Burp.** The security module has a Burp provider that gates every send through the scope and the stop
  switch. It has never been driven against a real Burp installation, and it reports
  `verified_against_real_burp: false` about itself. Treat it as unverified.
- **The security module's own unverified parts**, from its `docs/SPEC_STATUS.md`: the browser loop needs
  Playwright and a Chrome binary (two of its tests skip without them), the MCP client was exercised against
  one reference server, and the CVE index needs outbound HTTPS to update.
- **The eight-agent orchestration.** One engine runs a plan of tasks. The eight agents in section 4 of
  the master prompt are not separate agents, and the QA agent is a verifier inside the engine rather
  than an agent that reviews another agent's work.
- **The evaluation engine.** Not started.
- **Admin and RBAC screens.** Roles and permissions exist in the backend (`owner`, `admin`, `member`,
  `viewer`); no screen uses them yet.
- **pgvector memory.** Memory has four kinds and rows in SQLite or PostgreSQL. There is no embedding
  search.
- **Docker never run.** Written, not executed anywhere.
- **No multimodal, no coding agent, no browser agent, no data agent, no creative agent, and no
  self-improvement loop.**
- **An approval allowed by a person inside a worker run** has not been exercised live. The refusal path
  (nobody answers, the tool does not run) is tested.
- **The relay's mid-stream failure handling** has not been seen to fail in practice. Timeouts and
  no-retry are in place.
- **The queue path** was verified with SQLite and a real Redis. It has not been run against PostgreSQL.

## Limits are configuration. The scope is not.

## The methodology chain: one authorized domain in, 803 chained steps out

Hand the platform a target inside a signed scope and `POST /api/chain/start` walks a
methodology of 803 chained prompts across 11 phases: intake and code analysis first (the
chain reads the code, maps the routes and auth flows, and inventories the sinks before any
test), then recon, content discovery, auth and access control, the injection families, logic
and state, the API surfaces, cloud and secrets, client-side and protocol, exploit chaining
with independent verification, and the report. Each step's prompt carries what every step
before it learned; steps that the evidence does not support are skipped with their reasons
recorded; and a step that needs an account stops the walk, names exactly what it needs, and
continues from that same step the moment the operator answers. `GET /api/chain/catalog`
shows the methodology's shape; the stream endpoint pushes the walk as it moves.
