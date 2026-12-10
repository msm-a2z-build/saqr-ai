"""The orchestrator: the brain that directs the agents, on whatever model the gateway holds.

One idea carries this package: the orchestrator is model-agnostic by construction. It never
talks to a provider; it talks to the router, and the router is the model gateway with its
failover chains, its cooldowns and its cost accounting. Swap the chain — Gemini, OpenAI, a
local model, all of them — and the orchestrator's behaviour is identical, because its
decisions are made from the registry (data), the record (facts), and the plan (data), not
from a prompt baked into one vendor's model.

The pieces:

- `matcher` — which agent profile should run a task. Deterministic, inspectable scoring over
  the registry's own words; planned agents are never auto-assigned.
- `loop` — the round loop: plan (any model), assign (matcher), execute (the engine, per task,
  under the assigned profile), verify (the evidence record), and a stated reason to stop.

Nothing here invents an outcome. A round that ran one task says so; a stopped run names the
reason; an agent that could not be picked says why.
"""
from .loop import OrchestratorLoop, OrchestratorResult, OrchestratorRound
from .matcher import AgentMatcher, match_task

__all__ = ["OrchestratorLoop", "OrchestratorResult", "OrchestratorRound",
           "AgentMatcher", "match_task"]
