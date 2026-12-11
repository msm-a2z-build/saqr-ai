"""A scripted brain: a test double, never a claim of intelligence.

Every step it takes is written in advance by a person. It exists so the engine,
the policy and the evidence chain can be tested and demonstrated without a model
key. When it runs, it says so: `name = "scripted"`.
"""
from __future__ import annotations

from .messages import Brain, Completion, Message


class ScriptedBrain(Brain):
    name = "scripted (no model)"

    def __init__(self, script: list[dict], cost_cents_per_step: float = 0.4) -> None:
        self.script = list(script)
        self.index = 0
        self.cost_cents_per_step = cost_cents_per_step
        self.transcript: list[dict] = []

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        self.transcript.append({"role": role, "messages": [m.to_dict() for m in messages]})
        if self.index >= len(self.script):
            return Completion(
                text="The scripted brain has no further step written for this conversation, so it "
                     "cannot answer. It is a test double, not a model: connect a provider in Models "
                     "and ask again.",
                model=self.name, provider="scripted", cost_cents=self.cost_cents_per_step,
            )
        step = self.script[self.index]
        self.index += 1
        if "tool" in step:
            call = {"id": "call-" + str(self.index).zfill(2), "tool": step["tool"], "args": step.get("args", {})}
            return Completion(tool_calls=[call], model=self.name, provider="scripted",
                              prompt_tokens=len(str(messages)) // 4, completion_tokens=40,
                              cost_cents=self.cost_cents_per_step)
        return Completion(text=step.get("final", ""), model=self.name, provider="scripted",
                          prompt_tokens=len(str(messages)) // 4, completion_tokens=80,
                          cost_cents=self.cost_cents_per_step)
