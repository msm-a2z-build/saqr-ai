"""Hybrid brain: the deterministic layer owns structure, the model owns the choices.

On weak hardware a small model given a free-form loop stalls, repeats one request and
burns the step budget. A plan computed from what the tool results actually contain keeps
the run productive; the model is asked only questions it can answer well, from a closed
menu, and a bad answer falls back to the deterministic default instead of derailing.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Callable

from ..gateway.messages import Brain, Completion, Message

MENU_PROMPT = (
    "You choose the next action. Answer with JSON only, one of the allowed actions, like "
    '{"action": "<name>", "reason": "<short>"}. Do not invent actions. Do not repeat an action '
    "that is already done. If nothing useful is left, choose finish."
)


@dataclass
class Action:
    name: str
    args: dict
    why: str = ""


def _json_object(text: str) -> dict | None:
    match = re.search(r"\{.*\}", text, re.S)
    if not match:
        return None
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


class HybridBrain(Brain):
    """A menu of legal next actions computed from the transcript; the model picks one."""

    name = "hybrid (deterministic plan + model choice)"
    provider = "hybrid"

    def __init__(self, model: Brain | None, menu: Callable[[list[Message]], list[Action]],
                 default: Callable[[list[Message], list[Action]], Action],
                 max_model_calls: int = 40) -> None:
        self.model = model
        self.menu = menu
        self.default = default
        self.max_model_calls = max_model_calls
        self.model_calls = 0
        self.fallbacks = 0
        self.choices: list[dict] = []
        self.last_model_text = ""

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        actions = self.menu(messages)
        if not actions:
            return Completion(text="nothing left to do", model=self.name, provider=self.provider)
        chosen: Action | None = None
        source = "deterministic"
        if self.model is not None and self.model_calls < self.max_model_calls:
            prompt = (MENU_PROMPT + "\nAllowed actions: " + json.dumps(
                [{"action": a.name, "args": a.args, "why": a.why} for a in actions], ensure_ascii=False)
                + "\nRecent observations:\n"
                + "\n".join(m.content[:400] for m in messages[-4:] if m.role in ("tool", "user")))
            self.model_calls += 1
            completion = self.model.complete([Message(role="user", content=prompt)], [], role=role)
            self.last_model_text = completion.text or ""
            if completion.error is None:
                picked = (_json_object(completion.text) or {}).get("action")
                for action in actions:
                    if action.name == picked:
                        chosen, source = action, "model"
                        break
            if chosen is None:
                self.fallbacks += 1
        if chosen is None:
            chosen = self.default(messages, actions)
        self.choices.append({"action": chosen.name, "source": source, "args": chosen.args,
                             "model_said": self.last_model_text[:120]})
        if chosen.name == "finish":
            return Completion(text=str(chosen.args.get("summary", "done")), model=self.name,
                              provider=self.provider)
        return Completion(tool_calls=[{"id": "hybrid-" + str(len(self.choices)), "tool": chosen.name,
                                       "args": chosen.args}], model=self.name, provider=self.provider)

    def report(self) -> dict:
        return {"model_calls": self.model_calls, "fallbacks": self.fallbacks,
                "model_chosen": len([c for c in self.choices if c["source"] == "model"]),
                "deterministic_chosen": len([c for c in self.choices if c["source"] == "deterministic"]),
                "choices": self.choices}
