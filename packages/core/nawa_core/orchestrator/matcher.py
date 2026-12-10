"""Which agent runs which task: scored over the registry's own words, not vibes.

The matcher is deliberately boring. A task's words are scored against each profile's name,
description and instructions — words the registry already carries, written when the profile
was defined and readable on any screen that shows it. The score, the winner and the words
that matched are returned, so an assignment in the record can be checked by a person with
no access to the model at all.

Rules the scoring enforces:

- a `planned` agent is never auto-assigned. Its engine does not exist; picking it would turn
  the registry's honesty into decoration;
- a task that names an agent explicitly wins without scoring. The planner's word is recorded
  as the assignment's source;
- an unknown explicit name is reported, not silently swapped: the record says the name and
  that the generic worker ran instead;
- a task with no usable overlap runs on the default agent, and the record says "fallback".
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..agents.registry import AGENT_PROFILES, AgentProfile

#: words too common to mean anything in a task title
_STOPWORDS = frozenset({
    "a", "an", "the", "and", "or", "of", "for", "to", "in", "on", "with", "by", "from",
    "this", "that", "it", "is", "are", "be", "as", "at", "into", "out", "up", "down",
    "what", "which", "how", "when", "where", "why", "any", "all", "each", "every",
    "task", "step", "please", "should", "must", "can", "could", "would", "will",
})

_WORD = re.compile(r"[a-z][a-z\-]{2,}")


def _words(text: str) -> list[str]:
    return [w for w in _WORD.findall(text.lower()) if w not in _STOPWORDS]


@dataclass
class Assignment:
    """One assignment decision, recorded as it was made, with its reasoning."""

    agent_id: str
    source: str                 # task | matched | fallback
    score: float = 0.0
    matched_on: list[str] = field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict:
        return {"agent": self.agent_id, "source": self.source, "score": round(self.score, 3),
                "matched_on": self.matched_on, "note": self.note}


class AgentMatcher:
    """Scores the registry against a task. Same input, same answer, every time."""

    def __init__(self, default_agent: str = "recon") -> None:
        if default_agent not in AGENT_PROFILES:
            raise ValueError("the default agent must be a profile the registry holds")
        self.default_agent = default_agent

    def profile(self, agent_id: str) -> AgentProfile | None:
        return AGENT_PROFILES.get(agent_id)

    def match(self, title: str, acceptance: str = "", explicit: str = "") -> Assignment:
        """The assignment for one task. Deterministic over the registry as it is now."""
        if explicit:
            profile = AGENT_PROFILES.get(explicit.strip().lower())
            if profile is not None and profile.status != "planned":
                return Assignment(agent_id=profile.id, source="task",
                                  note="the plan named this agent")
            if profile is not None and profile.status == "planned":
                return Assignment(agent_id="", source="task", note=(
                    "the plan named " + profile.id + ", but that agent is planned, not built; "
                    "the generic worker runs this task and the record says so"))
            return Assignment(agent_id="", source="task", note=(
                "the plan named an agent the registry does not hold (" + explicit +
                "); the generic worker runs this task"))

        best_id, best_score, best_words = "", 0.0, []
        for profile in AGENT_PROFILES.values():
            if profile.status == "planned":
                continue
            haystack = _words(profile.name + " " + profile.description + " " + profile.instructions)
            task_words = set(_words(title + " " + acceptance))
            hits = sorted(task_words & set(haystack))
            score = len(hits)
            if score > best_score:
                best_id, best_score, best_words = profile.id, float(score), hits
        if best_id and best_score > 0:
            return Assignment(agent_id=best_id, source="matched", score=best_score,
                              matched_on=best_words)
        return Assignment(agent_id=self.default_agent, source="fallback",
                          note="no profile's own words overlapped the task")


def match_task(title: str, acceptance: str = "", explicit: str = "",
               default_agent: str = "recon") -> Assignment:
    """The one-call entry point. The loop uses the class; callers who want one answer use this."""
    return AgentMatcher(default_agent=default_agent).match(title, acceptance, explicit)
