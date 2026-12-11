"""The prompt assembly: what a step's model call actually says.

Every step prompt is the catalog's own words plus three real things: the
target as the person gave it, the digest of everything the chain learned so
far, and the output contract. The contract is strict JSON because the chain
runs on parsed records, not on prose it hopes means something.
"""
from __future__ import annotations

from .models import ChainStep, ChainContext

SYSTEM_PROMPT = """You are SAQR's chain analyst: one step of a long, authorized security
methodology, run against a target the operator has explicitly authorized for testing.

Rules you cannot break:
- Stay on this step's task. Do not jump ahead to later steps' work and do not re-run
  earlier steps' work.
- Facts come from what you observed in this step's answer. If you did not observe it,
  you do not claim it. "Possible" stays possible; "confirmed" needs evidence you quote.
- Never invent endpoints, parameter names, versions, or findings to fill the format.
  An empty finding list is an honest answer.
- Respect scope: only the target the context names is in scope. Everything else is
  out of bounds, even if a step's technique would normally touch it.
- If this step needs an account to continue and none is available, say so in
  `needs_accounts` with the exact kind of credential and why. Do not guess credentials.
- Answer with the JSON contract only. No prose outside the JSON object.
"""

OUTPUT_CONTRACT = """Answer with exactly one JSON object:
{
  "summary": "2-4 sentences: what this step examined and what it established",
  "flags": {"flag_name": true, ...},         // only FLAG_VOCABULARY flags this step's
                                             // evidence actually establishes; empty if none
  "findings": [{"title": "...", "severity": "critical|high|medium|low|info",
                "evidence": "the observation that proves it, quoted or concrete",
                "confidence": "confirmed|strong|possible"}],
  "needs_accounts": null,                    // or {"kind": "web|api|db", "why": "exact need"}
  "next_hint": "one sentence for the next step's operator, or empty"
}
The JSON must parse. Every finding you list must cite its evidence. If the step found
nothing, say so in `summary` and return empty lists."""

STEP_ROLE = "work"      # the chain walks on the run's working-role budget


def render(step: ChainStep, context: ChainContext) -> str:
    """The user message for one step: target, digest, the step's own words, contract."""
    lines = [
        f"TARGET (authorized scope): {context.target}",
        f"STEP {step.id} — {step.title}",
    ]
    if step.refs:
        lines.append(f"References: {step.refs}")
    lines.append("")
    digest = context.digest()
    if digest:
        lines.append("WHAT THE CHAIN KNOWS SO FAR (from prior steps only):")
        lines.append(digest)
        lines.append("")
    if context.notes:
        lines.append("OPERATOR NOTES: " + context.notes[:500])
        lines.append("")
    lines.append("THIS STEP'S TASK:")
    lines.append(step.prompt.replace("{target}", context.target))
    lines.append("")
    lines.append(OUTPUT_CONTRACT)
    return "\n".join(lines)


def messages_for(step: ChainStep, context: ChainContext) -> list[dict]:
    """Gateway-shaped messages: one system, one user. The chain is stateless between
    steps by design — the digest is the memory, so any model can take over mid-chain."""
    return [{"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": render(step, context)}]
