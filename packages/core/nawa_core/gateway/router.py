"""Routing and budgets. The gateway owns cost accounting so a run cannot overspend silently."""
from __future__ import annotations

from .messages import Brain, Completion, Message


class ModelRouter:
    def __init__(self, brains: dict[str, Brain], fallbacks: dict[str, list[str]] | None = None,
                 budget_cents: float = 100.0) -> None:
        if "default" not in brains:
            raise ValueError("router needs a 'default' brain")
        self.brains = brains
        self.fallbacks = fallbacks or {}
        self.budget_cents = budget_cents
        self.spent_cents = 0.0
        self.calls: list[dict] = []

    def remaining(self) -> float:
        return max(0.0, self.budget_cents - self.spent_cents)

    def complete(self, role: str, messages: list[Message], tools: list[dict]) -> Completion:
        chain = [role, "default"] + self.fallbacks.get(role, [])
        errors = []
        for key in chain:
            brain = self.brains.get(key)
            if brain is None:
                continue
            completion = brain.complete(messages, tools, role=role)
            if completion.error is None:
                self.spent_cents += completion.cost_cents
                self.calls.append({"role": role, "model": completion.model, "provider": completion.provider,
                                   "cost_cents": completion.cost_cents, "prompt_tokens": completion.prompt_tokens,
                                   "completion_tokens": completion.completion_tokens})
                return completion
            errors.append(completion.provider + ": " + str(completion.error))
        return Completion(error="all providers failed: " + "; ".join(errors), model="none", provider="none")
