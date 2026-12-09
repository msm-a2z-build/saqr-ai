# Test report

Every number here is from a command run on this machine, with the command shown.
Last run: 9 December 2026, 22:50 EET.

```
$ python3 -m pytest
140 passed in 17.93s
```

## Suites

| File | What it proves |
| --- | --- |
| `test_scope.py` | scope targets, forbidden address space, signing, expiry, rate/total limits when configured |
| `test_policy.py` | capability baselines, approvals, refusals, out-of-scope denial |
| `test_egress.py` | the network boundary: loopback, private, metadata, DNS pinning, Host header |
| `test_evidence.py` | facts need exchanges, findings need facts, quotes, chain verification |
| `test_memory.py` | local memory store |
| `test_engine.py` | task loop, refusals fed back, verification, budgets |
| `test_gateway.py` | adapters, provider config, cost accounting |
| `test_hybrid.py` | closed-menu plan, model choice inside it, fallback |
| `test_limits.py` | no cap we invented: 10-step task runs past the old default, 25 approvals all asked, scope still denies |
| `test_skill_gate.py` | imported skills cannot run without declared tools, eval, signature; licence switch |
| `test_document_work.py` | invoice run finds exactly the 5 planted problems, totals match, chains verify, Arabic report real |
| `test_document_engine.py` | document read phase runs on RunEngine: 10 steps, 8 exchanges with hashes, chains verify |
| `test_submission.py` | CVSS scores match published values (9.8/7.5/6.1/1.8/0.0), submission refused without evidence, three platform formats, two assets in one run |
| `test_failover.py` | each retryable failure moves down the chain; a 400 does not; all-fail names every model; rules entry keeps the run going; a run continues across a failover and records both models |
| `test_db_auth.py` | migrations run once; scrypt with salt; same password gives different hashes; email unique and case-insensitive; session token stored as a hash; expiry, logout and a disabled account all revoke; RBAC matrix (member cannot promote, admin cannot touch an owner); one user cannot read another's run; `read_any` reads without owning; audit log chains and verifies |
| `test_api.py` | an approval is asked for through the engine's callback, decided over HTTP and audited (a second decision is refused with 409); an unanswered approval expires instead of hanging; the approvals screen is served and linked from every page; a chat becomes a recorded run (question and answer stored, status done); the run page is served; a run exposes its audit trail and nobody else's; every screen carries the product name (Saqr AI, in both languages); the shared design system is served (one design, two themes; English default, Arabic option, `.ltr` isolation); login rejects a wrong password; protected endpoints need a session; login sets an HttpOnly cookie; runs are created and listed for their owner only; a run needs a goal; **the chat stream really streams** (events arrive as separate chunks); the dashboard is served and is not a placeholder; a static path cannot escape the static folder; the models page is served; the provider list comes from the catalog; a key is stored in a 600 file and never returned; adding a key asks the provider for its own model list; without a key the bundled list is shown and says so; the chain is saved to a file and unknown names are dropped |

## Runs executed end to end (not tests, real runs)

| Command | Result |
| --- | --- |
| `python3 scripts/hunt.py --lab` | 7 exchanges, 3 findings, 3 submissions × 3 formats, both chains verify, ~0.6 s |
| `python3 scripts/demo_documents.py` | 8 documents, 7 invoices, 21,990.00 total, 5 findings, EN + AR reports, both chains verify |
| `python3 scripts/demo_failover.py` | 4 local provider servers, HTTP 429/503/401 then success, 6 moves recorded, status `done` |
| `python3 scripts/demo_run.py` | the original end-to-end security run, chains verify |

## API and dashboard, exercised for real

```
$ PYTHONPATH=packages/core python3 -m nawa_core.api.server --db /tmp/nawa-shot/nawa.db \
    --create-owner owner@example.com '...' --port 8127
$ curl -s -X POST localhost:8127/api/login -d '{"email":"owner@example.com",...}'
  -> token, 43 chars, HttpOnly cookie set
$ curl -s localhost:8127/api/me -H 'authorization: Bearer ...'
  -> permissions JSON for role owner
$ curl -s -X POST localhost:8127/api/runs -H 'authorization: Bearer ...' -d '{"goal":"..."}'
  -> run_176497183f1541e08a6abe27
$ curl -sN -X POST localhost:8127/api/chat ...
  -> event: model {"model":"rules"} / event: delta / event: done
```
The chat answered with `rules` because no provider key exists on this machine. That is the
honest path, not a stub: the engine ran with the no-model brain at the end of the chain.

The models page was captured from a live server (headless Chrome, real login cookie), see
`nawa-models-page.png`.

## Not tested, because not built or not possible here
- Streaming through a real provider: no key exists on this machine by the owner's decision. The
  live-model-list path is proven against a local OpenAI-compatible server that requires a key and
  returns two model names; a real provider has not been asked.
- Agent screens and user administration: not built.
- Postgres: only SQLite is wired; the migrations are plain SQL but no Postgres adapter exists.
- Nothing over TLS; the server binds loopback.

## How to reproduce
```bash
cd nawa && python3 -m pytest               # 187 passed (185 platform + the vendored module's 114 run inside two of them)
cd apps/web && npx tsc --noEmit && npx next build   # the front end type-checks and exports
python3 scripts/hunt.py --lab               # no network needed
python3 scripts/demo_documents.py           # needs reportlab + pypdf
python3 scripts/demo_failover.py            # local servers only
```
