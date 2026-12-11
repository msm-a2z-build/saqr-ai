"""Shared helpers for the chain catalog generator: the step builder and the id sequencer.

Every step is authored by hand here — the generator serializes real methodology,
it does not expand templates into filler. The Seq helper keeps ids stable and
unique inside a family; build.py refuses a duplicate id anywhere in the catalog.
"""
from __future__ import annotations


class Seq:
    """A per-family step factory: `s(title, prompt, ...)` -> numbered dict."""

    def __init__(self, phase: int, family: str) -> None:
        self.phase = phase
        self.family = family
        self.n = 0

    def __call__(self, title: str, prompt: str, *, flags: dict | None = None,
                 unless: dict | None = None, accounts: bool = False,
                 account_kind: str = "", tools: list | None = None,
                 refs: str = "", sets: list | None = None) -> dict:
        self.n += 1
        when: dict = {}
        if flags:
            when["flags"] = flags
        if unless:
            when["unless"] = unless
        return {"id": f"P{self.phase:02d}-{self.family}-{self.n:03d}",
                "phase": self.phase,
                "family": self.family.lower().replace("_", "-"),
                "title": title, "prompt": prompt.strip(),
                "when": when, "accounts": accounts, "account_kind": account_kind,
                "tools": tools or [], "refs": refs, "sets": sets or []}


def PHASE(number: int, name: str, goal: str, steps: list[dict]) -> dict:
    return {"phase": number, "name": name, "goal": goal, "steps": steps}
