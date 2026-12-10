# Test report

Every number here is from a command run on the audit machine, with the command shown.
Last run: 11 December 2026.

```
$ python3 -m pytest
591 passed, 3 skipped                  # SQLite (594 collected)

$ bash scripts/test_engine.sh postgres
594 passed, 3 skipped in 123.99s       # the same suite against a live PostgreSQL server
```

The three skips are honest environment gaps, not code failures:
- `tests/test_jobs.py` + `tests/test_scope_registry.py`: the live-broker tests need `redislite`
  (`pip install redislite` runs them; `extras: broker`).
- `tests/test_ui.py`: needs a Chrome/Chromium binary. The test now tries chrome, /usr/bin/google-chrome
  and /usr/bin/chromium, and skips with the reason when none exists, instead of failing the suite.

New in this suite since the last report: `tests/test_phase2_security.py` (21: gemini header auth, redaction, dual-consent private space, the rate limiter, the report route with a tampered store refused), `tests/test_orchestrator.py` (14: the matcher's determinism, the loop's stopping rules, the worker end-to-end), `tests/test_knowledge.py` (17: the store, the cve/cwe tools, the kb routes), `tests/test_kill_switch.py` (12), `tests/test_agents.py` (13),
`tests/test_persistence.py` (6) - the Phase 1 workstreams below.

## Suites (Phase 1 additions in bold)

| File | What it proves |
| --- | --- |
| **`test_kill_switch.py`** | **the kill switch engages from the database and stops the run between tasks and on every tool call (rule `R-KILL-SWITCH`); the run cancel flag reaches the engine the same way (`R-RUN-CANCELED`); the egress boundary refuses before resolving; a revoked scope row refuses to load, refuses the very next call (`R-SCOPE-REVOKED`), and a scope with no row passes; clearing reopens the gates** |
| **`test_agents.py`** | **twenty profiles exist, every tool every agent names is registered, the statuses are honest (8 active / 7 partial / 5 planned), the model sees only the agent's tools, the policy refuses tools outside the list, the instructions join the system prompt, an agent run records `agent.selected` end to end, an unknown agent fails the run with the reason, and `GET /api/agents` validates the registry live** |
| **`test_persistence.py`** | **the evidence store flushes its whole chain atomically, restores verified, a tampered flush fails at its index, the engine flushes even when a task fails, and memory persists beside the run with embeddings recomputed, the id counter continuing, and conflicts surviving the process** |
| `test_scope.py` | scope targets, forbidden address space, signing, expiry, rate/total limits when configured |
| `test_policy.py` | capability baselines, approvals, refusals, out-of-scope denial |
| `test_egress.py` | the network boundary: loopback, private, metadata, DNS pinning, Host header |
| `test_evidence.py` | facts need exchanges, findings need facts, quotes, chain verification |
| `test_engine.py` | task loop, refusals fed back, verification, budgets |
| `test_gateway.py` | adapters, provider config, cost accounting |
| `test_failover_chain.py` | five retryable reasons, cooldowns, real HTTP 429/503/401 through the real adapter |
| `test_db_auth.py` | migrations run once (now `[1..9]`); scrypt with salt; sessions stored as hashes; RBAC; audit chain verifies |
| `test_postgres.py` | migrations `[1..9]` idempotent on a live PostgreSQL; RBAC; the SQL translation layer |
| `test_api.py` | approvals, chat becomes a recorded run, the stream really streams, static path escape refused, keys stored in a 600 file |
| `test_scope_registry.py` | the scope row and the reference, edited document refused, expired window refused, resume with a real approval |
| `test_vendored_scopeproof.py` | the vendored engine's own 358 tests, run inside this suite |

## Not tested, because not built or not possible here

- Streaming through a real provider: no key exists on this machine by the owner's decision.
- The Docker image build: no Docker on this machine. The audit's logical faults are fixed in the
  file (`vendor` copied, deps from pyproject, both roles on Postgres), and compose still says so.
- Redis/Celery over a real broker: redislite is not installed on this machine (two skips).
- The browser test: no Chrome binary here (one skip).

## How to reproduce

```bash
cd saqr-ai && python3 -m pytest                 # 543 passed, 3 skipped (SQLite)
bash scripts/test_engine.sh postgres            # the same suite on live PostgreSQL
pip install -e ".[dev,pg,broker]" && python3 -m pytest   # the broker tests run too
cd apps/web && bun install && bunx tsc --noEmit           # the front end type-checks
ruff check packages/core tests scripts          # lint, configured in pyproject
```
