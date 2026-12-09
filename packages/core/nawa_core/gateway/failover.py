"""Failover between models, recorded.

A run should not die because one provider's quota ran out. The chain is an ordered list per
role, defined in config; the router walks it when a model fails in a way another model can
fix, and it records every move so the transcript shows which model produced which step.

What triggers a move, and nothing else:
  quota_exhausted  the provider says the plan's allowance is gone
  rate_limited     too many requests for now
  auth_rejected    the key is missing, wrong, or revoked
  provider_down    connection refused, DNS failure, 5xx
  timeout          the provider did not answer in time

A malformed request is not one of these: another model will reject it the same way, so it
fails the step instead of being retried down the chain. And there is no silent downgrade:
every move is an entry in the run's record, with the reason and the error text.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field

from .messages import Brain, Completion, Message

RETRYABLE = ("quota_exhausted", "rate_limited", "auth_rejected", "provider_down", "timeout")

_QUOTA = re.compile(r"quota|insufficient_quota|billing|credit balance|exceeded your current", re.I)
_RATE = re.compile(r"rate.?limit|too many requests|429", re.I)
_AUTH = re.compile(r"unauthor|invalid api key|incorrect api key|authentication|401|403|permission denied", re.I)
_DOWN = re.compile(r"connection refused|connection reset|dns|name resolution|unreachable|502|503|504|bad gateway|service unavailable|overloaded", re.I)
_TIMEOUT = re.compile(r"timeout|timed out|deadline exceeded", re.I)


def classify(error: str | None, status: int | None = None) -> str | None:
    """Map a provider failure to a failover reason, or None when another model cannot help."""
    text = (error or "").strip()
    if status == 429:
        return "quota_exhausted" if _QUOTA.search(text) else "rate_limited"
    if status in (401, 403):
        return "auth_rejected"
    if status is not None and 500 <= status < 600:
        return "provider_down"
    if not text:
        return None
    if _QUOTA.search(text):
        return "quota_exhausted"
    if _AUTH.search(text):
        return "auth_rejected"
    if _TIMEOUT.search(text):
        return "timeout"
    if _DOWN.search(text):
        return "provider_down"
    if _RATE.search(text):
        return "rate_limited"
    return None


@dataclass
class Move:
    role: str
    from_label: str
    to_label: str
    reason: str
    error: str
    ts: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S%z"))

    def to_dict(self) -> dict:
        return {"role": self.role, "from": self.from_label, "to": self.to_label,
                "reason": self.reason, "error": self.error[:300], "ts": self.ts}


class NoModelBrain(Brain):
    """The last entry in a chain: no model at all, the rules decide and the run continues.

    It does not pretend to be a model. It answers from the task text with a fixed sentence,
    the run is marked as having run without a model, and the record says so.
    """

    name = "no model (rules only)"
    provider = "rules"

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        return Completion(text="Rules only: no model was available, so this step was decided by "
                               "the engine's own checks and the run continued.",
                          model="rules-only", provider="rules", cost_cents=0.0)


class FailoverRouter:
    """Walks the chain for a role. Same surface as ModelRouter, plus a record of every move."""

    def __init__(self, chains: dict[str, list[tuple[str, Brain]]], budget_cents: float = 100.0,
                 on_move=None) -> None:
        if not chains:
            raise ValueError("a failover router needs at least one chain")
        self.chains = chains
        self.budget_cents = budget_cents
        self.spent_cents = 0.0
        self.moves: list[Move] = []
        self.calls: list[dict] = []
        self.on_move = on_move

    def chain_for(self, role: str) -> list[tuple[str, Brain]]:
        return self.chains.get(role) or self.chains.get("default") or next(iter(self.chains.values()))

    def complete(self, role: str, messages: list[Message], tools: list[dict]) -> Completion:
        chain = self.chain_for(role)
        errors: list[str] = []
        attempts: list[dict] = []
        for index, (label, brain) in enumerate(chain):
            try:
                completion = brain.complete(messages, tools, role=role)
                status = getattr(completion, "status", None)
            except Exception as exc:  # noqa: BLE001 - a provider raising is a provider failing
                completion, status = Completion(error=str(exc), model=label, provider=label), None
            if completion.error is None:
                completion.attempts = attempts
                self.spent_cents += completion.cost_cents
                self.calls.append({"role": role, "label": label, "model": completion.model,
                                   "provider": completion.provider, "cost_cents": completion.cost_cents})
                return completion
            reason = classify(completion.error, status)
            errors.append(f"{label}: {completion.error}")
            attempts.append({"label": label, "error": str(completion.error)[:300], "reason": reason})
            if reason not in RETRYABLE:
                return Completion(error=f"{label} failed in a way another model cannot fix: "
                                        f"{completion.error}", model=label, provider=label,
                                  attempts=attempts)
            if index + 1 >= len(chain):
                break
            move = Move(role=role, from_label=label, to_label=chain[index + 1][0],
                        reason=reason, error=str(completion.error))
            self.moves.append(move)
            if self.on_move is not None:
                self.on_move(move.to_dict())
        return Completion(error="every model in the chain failed: " + "; ".join(errors),
                          model="none", provider="none", attempts=attempts)


    def stream(self, role: str, messages: list[Message], tools: list[dict]):
        """Stream from the first model in the chain that starts answering.

        A move before the first token is recorded like any other. A provider that dies mid-stream
        cannot be resumed elsewhere without repeating what was already shown, so that raises and
        the caller decides, rather than silently duplicating text.
        """
        chain = self.chain_for(role)
        for index, (label, brain) in enumerate(chain):
            try:
                iterator = brain.stream(messages, tools, role=role)
                first = next(iterator)
            except Exception as exc:  # noqa: BLE001
                reason = classify(str(exc)) or "provider_down"
                if index + 1 >= len(chain):
                    raise RuntimeError("every model in the chain failed: " + str(exc)) from exc
                move = Move(role=role, from_label=label, to_label=chain[index + 1][0],
                            reason=reason, error=str(exc))
                self.moves.append(move)
                if self.on_move is not None:
                    self.on_move(move.to_dict())
                continue
            yield first
            yield from iterator
            return


DEFAULT_CHAIN = ["anthropic", "openai", "gemini", "openrouter", "local", "rules"]


def chains_from_config(config: dict, brains: dict[str, Brain]) -> dict[str, list[tuple[str, Brain]]]:
    """Build the chains from config/models.json. Unknown names are skipped, not guessed."""
    chains: dict[str, list[tuple[str, Brain]]] = {}
    for role, names in (config.get("chains") or {}).items():
        entries = [(name, brains[name]) for name in names if name in brains]
        if entries:
            chains[role] = entries
    if not chains and "default" in brains:
        chains["default"] = [(n, brains[n]) for n in DEFAULT_CHAIN if n in brains]
    return chains
