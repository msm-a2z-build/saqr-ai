"""Executors: how one chain step actually gets answered.

The production executor calls the run's model router — the same failover router
every engine task uses, so a chain inherits the run's provider bounds, spend
tracking, and failover behavior. It asks for strict JSON, parses it tolerantly
(fenced code blocks happen), and reports an honest outcome: a model answer that
is not parseable is a summary without flags or findings, never a guessed record.

The parsing rule the whole chain stands on: `data` only ever holds what the
model actually said in a parseable record. A prose answer becomes `raw` and a
summary — no flag flips, no finding appears, because neither was named in JSON.
"""
from __future__ import annotations

import json
import re
from typing import Protocol

from ..gateway.messages import Message
from .models import ChainContext, ChainStep, StepOutcome, FLAG_VOCABULARY
from .prompts import STEP_ROLE, messages_for

_FENCE = re.compile(r"```(?:json)?\s*(.*?)\s*```", re.DOTALL)
_JSON_OBJ = re.compile(r"\{.*\}", re.DOTALL)


class StepExecutor(Protocol):
    """Anything that can answer one step. Tests inject fakes; production uses the router."""

    def execute(self, step: ChainStep, context: ChainContext) -> StepOutcome:
        ...


def parse_record(text: str) -> dict | None:
    """Pull one JSON object out of a model answer. Fenced JSON first, then the
    outermost braces. Returns None when there is nothing parseable — that is the
    honest signal, and callers treat it as 'summary only'."""
    if not text:
        return None
    fenced = _FENCE.search(text)
    candidates = [fenced.group(1)] if fenced else []
    braces = _JSON_OBJ.search(text)
    if braces:
        candidates.append(braces.group(0))
    for candidate in candidates:
        try:
            record = json.loads(candidate)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(record, dict):
            return record
    return None


def sanitize_flags(flags: dict) -> dict:
    """Only vocabulary flags survive, and only as booleans. A model naming a flag
    outside the vocabulary does not get to extend it."""
    out = {}
    for key, value in (flags or {}).items():
        if key in FLAG_VOCABULARY:
            out[key] = bool(value)
    return out


def sanitize_findings(findings: list) -> list[dict]:
    out = []
    for finding in findings or []:
        if not isinstance(finding, dict):
            continue
        title = str(finding.get("title", "")).strip()
        if not title:
            continue
        severity = str(finding.get("severity", "info")).lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "info"
        out.append({"title": title[:300],
                    "severity": severity,
                    "evidence": str(finding.get("evidence", ""))[:2000],
                    "confidence": str(finding.get("confidence", "unknown")).lower()})
    return out


class ModelStepExecutor:
    """The production executor: one router call per step, JSON contract, honest parse."""

    def __init__(self, router, role: str = STEP_ROLE) -> None:
        self.router = router
        self.role = role

    def execute(self, step: ChainStep, context: ChainContext) -> StepOutcome:
        messages = [Message(role=m["role"], content=m["content"])
                    for m in messages_for(step, context)]
        completion = self.router.complete(self.role, messages, [])
        cost = float(getattr(completion, "cost_cents", 0.0) or 0.0)
        if getattr(completion, "error", None):
            return StepOutcome(ok=False, error=str(completion.error),
                               summary=f"model call failed: {completion.error}",
                               cost_cents=cost)
        text = str(getattr(completion, "text", "") or "")
        record = parse_record(text)
        if record is None:
            # the answer is kept as the summary, trimmed: nothing was parsed, so
            # nothing else is claimed
            return StepOutcome(ok=True, summary=text.strip()[:500], raw=text,
                               cost_cents=cost)
        needs = record.get("needs_accounts")
        data: dict = {"flags": sanitize_flags(record.get("flags")),
                      "findings": sanitize_findings(record.get("findings")),
                      "needs_accounts": needs if isinstance(needs, dict) else None,
                      "next_hint": str(record.get("next_hint", "") or "")[:300]}
        summary = str(record.get("summary", "") or "").strip()[:800]
        return StepOutcome(ok=True, summary=summary, data=data, raw=text, cost_cents=cost)


class ScriptedExecutor:
    """A test double: outcomes in a list, handed out in step order. A `None` slot
    answers with a parseable empty record, the common case."""

    def __init__(self, outcomes: list) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[str] = []

    def execute(self, step: ChainStep, context: ChainContext) -> StepOutcome:
        self.calls.append(step.id)
        if not self.outcomes:
            return StepOutcome(ok=True, summary=f"ran {step.id}")
        index = min(len(self.calls) - 1, len(self.outcomes) - 1)
        outcome = self.outcomes[index]
        if outcome is None:
            return StepOutcome(ok=True, summary=f"ran {step.id}")
        return outcome
