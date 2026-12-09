# Fahd AI

An autonomous work platform. The product is **Fahd AI** (فهد AI); ScopeProof is the security agent
module inside it. This repository is the phase 1 core: the run engine,
the policy funnel, the egress boundary, the evidence store, the model gateway and
memory. It runs today against a local target with a scripted brain. It has not run
against a live model yet, because there is no model key on this machine.

Read BUILDLOG.md first: it is the dated record of what runs, what does not, and
what is blocked.

## What works right now

    python3 scripts/demo_run.py        # end to end run, ~2 seconds, no key needed
    python3 -m pytest                  # 53 tests

The demo starts a real HTTP server on this machine, signs a scope that covers it,
and runs an agent loop that:

1. fetches the page through the egress boundary (real HTTP, real TLS path);
2. tries a host outside the scope and is refused by the policy (`R-NET-OUT-OF-SCOPE`);
3. tries a shell command, which is escalated for approval, refused by the operator,
   and therefore never executes;
4. records a fact bound to the captured exchange with a verbatim quote;
5. records a finding that cites the fact;
6. renders an Arabic report and an English report from stored evidence only;
7. writes an audit chain and an evidence chain, both re-verified at the end.

Output lands in `runs/<run-id>/`: `report-ar.md`, `report-en.md`, `evidence.json`,
`audit.json`, `egress.jsonl`, `run.json`.

## The five rules the code enforces

1. **No run without a signed, unexpired scope.** `Scope.require_active()` is called
   before the first model turn and again at the egress boundary.
2. **One funnel.** `ToolRegistry.dispatch()` asks `Policy.evaluate()` first. There is
   no second path to a tool, and no tool decides its own approval.
3. **Default deny.** A capability with no rule is denied (`R-CAPABILITY-UNDECLARED`),
   a host with no matching target is denied (`R-NET-OUT-OF-SCOPE`), and a policy
   exception would deny, never allow.
4. **The boundary is in the network path.** The egress guard resolves the name,
   refuses private, loopback, link-local and metadata space, then connects to the
   address it validated while keeping the original Host and SNI.
5. **No claim without evidence.** A fact needs an exchange, evidence needs a quote of
   12 runes or more, a finding needs a fact, and the renderer refuses otherwise.

## Layout

    packages/core/nawa_core/
      scope.py          targets, matching, forbidden space, lifecycle
      policy.py         the decision function, default deny
      egress.py         resolver, pinned transport, per-connection log
      audit.py          append-only hash chain
      tools/            registry (the funnel), http, fs, shell, evidence, memory
      gateway/          provider catalog, adapters, router, cost
      engine/           plan validation, run state machine, task loop
      evidence/         exchanges, facts, bindings, findings, report renderer
      memory/           four classes, dedupe, conflicts, hybrid recall
    config/models.json  provider role mapping; adding a provider is an entry here
    scripts/demo_run.py the end to end demo
    tests/              53 tests, the load-bearing behaviour

## Models

Provider-agnostic from day one. `config/models.json` maps roles to providers and
can add any OpenAI-compatible endpoint. Built in: OpenAI, Anthropic, Gemini,
DeepSeek, OpenRouter (free tier), Groq, Ollama, llama.cpp, and a generic
`local` entry for a self-hosted endpoint. With no paid key the router picks a
free hosted model or a reachable local one, and says so.

## Honest status

- The brain in the demo is scripted. It is a test double, not a model.
- No provider adapter has been exercised against a live API (no key on this box).
- The Postgres implementation of the queue and the stores is not written yet; the
  in-memory implementations are what the tests cover.
- No API server, no console, no sandbox container, no egress proxy binary yet.
  Those are phases 1 to 5 in the architecture package.

## Limits are configuration. The scope is not.

There is no cap we impose on a run: no step ceiling, no token or cost ceiling, no rate limit invented by us. Those exist as configuration with a sensible default and can be turned off; the run continues until the agent finishes or the person stops it. `Policy(max_approvals=None)`, `Task(max_steps=None)` and a scope with no rate limit are the defaults, and `tests/test_limits.py` holds that line.

The scope boundary is a different thing and is not configurable away: a host outside the signed scope is refused at the policy and again at the egress boundary, no matter who asks or how long the run has been going. That is the reason a company buys this, and it is not a usage limit.

## The skill catalog: everything present, restrictive material off

All 2,006 rows of the public catalog are in this repository with their attribution, licence
metadata and file hash. 1,550 are enabled by default; 456 are present and disabled.

One switch decides: `skills/skills_policy.json` -> `allow_restrictive_licences`, default
false. Off, the gate refuses to enable AGPL, share-alike or non-commercial material, because
shipping it active in a product we sell can force the owner to open his own source. Each
disabled skill carries its reason in `manifest.json`, so the record shows what we knew and
when. Turning the switch on is the owner's decision, and it does not make a skill run: it
still needs declared tools, a passing eval and a signature.

Enabled does not mean runs. No skill in the catalog declares the tools it may call, so today
the permissive set is reference text a customer can read and cite. That is the honest state,
and `nawa_core/skills/gate.py` is what keeps it true.
