"""The brain loop: a target in, a plan, action, verification, and a stated reason to stop.

A run that plans once and stops cannot answer "keep going until it is proven". This loop asks the
planner for a plan, runs it on the engine, reads what the evidence store now holds, and decides:
a critical finding backed by evidence stops it; a plan that needs an account the run does not have
stops it and names what it needs; an exhausted round budget or spend budget stops it; a planner
that cannot produce a usable plan stops it. Every round is a row in the audit chain with the
decision and the reason, so a reader can see why the run went on and why it stopped.

What counts as proven, in descending order of strength:

  * a finding the exploit engine confirmed by execution — its title carries
    "Confirmed by execution" and it cites the attempt that landed. This stops
    the loop first, because execution outranks every claim;
  * a finding at the critical level that cites at least one recorded fact. A
    critical title with no fact behind it is a claim, and the loop does not
    stop on a claim.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .plan import Plan, PlanError


CRITICAL = "critical"


@dataclass
class Round:
    index: int
    decision: str
    reason: str
    status: str = ""
    tasks: int = 0
    findings: int = 0
    critical: list[str] = field(default_factory=list)
    spend_cents: float = 0.0
    ts: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S%z"))

    def to_dict(self) -> dict:
        return {"round": self.index, "decision": self.decision, "reason": self.reason,
                "status": self.status, "tasks": self.tasks, "findings": self.findings,
                "critical": self.critical, "spend_cents": round(self.spend_cents, 4), "ts": self.ts}


@dataclass
class BrainResult:
    rounds: list[Round]
    stopped_because: str
    needs: str = ""
    results: list = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.stopped_because in ("exploit_confirmed", "critical_finding_proven",
                                        "rounds_exhausted")

    @property
    def critical(self) -> list[str]:
        seen: list[str] = []
        for round_ in self.rounds:
            seen.extend(round_.critical)
        return seen

    def summary(self) -> dict:
        return {"rounds": [r.to_dict() for r in self.rounds],
                "stopped_because": self.stopped_because,
                "needs": self.needs,
                "critical": self.critical,
                "ok": self.ok}


class BrainLoop:
    """Plan, act, verify, and go again while something is still unproven and there is room left."""

    def __init__(self, engine, planner, max_rounds: int = 3, budget_cents: float | None = None,
                 on_round=None, granted: list[str] | None = None) -> None:
        if max_rounds < 1:
            raise ValueError("a brain loop needs at least one round")
        self.engine = engine
        self.planner = planner
        self.max_rounds = max_rounds
        self.budget_cents = budget_cents
        self.on_round = on_round
        # accounts a person has since provided. A resumed run says so in the plan it asks for, so
        # the planner stops asking for what it now has instead of stopping the run again.
        self.granted = [g for g in (granted or []) if str(g).strip()]

    # ---- what the store holds ------------------------------------------
    def _proven_exploit(self) -> list[str]:
        """Findings the exploit engine confirmed by execution. The title is the
        engine's own signature — a string no other producer writes — and a
        fact must stand behind it, so a renamed claim cannot borrow the stop."""
        evidence = getattr(self.engine, "evidence", None)
        findings = getattr(evidence, "findings", {}) or {}
        return [f.title for f in findings.values()
                if "Confirmed by execution" in str(getattr(f, "title", ""))
                and getattr(f, "fact_ids", None)]

    def _proven_critical(self) -> list[str]:
        """Critical findings that cite a fact. A claim with no fact behind it is not proof."""
        evidence = getattr(self.engine, "evidence", None)
        findings = getattr(evidence, "findings", {}) or {}
        return [f.title for f in findings.values()
                if str(getattr(f, "severity", "")) == CRITICAL and getattr(f, "fact_ids", None)]

    def _seen(self) -> list[str]:
        evidence = getattr(self.engine, "evidence", None)
        findings = getattr(evidence, "findings", {}) or {}
        return [str(getattr(f, "title", "")) for f in findings.values()]

    def _goal_for_round(self, goal: str, index: int) -> str:
        if self.granted:
            goal = (goal + "\nThe following accounts are now available to this run, a person provided "
                            "them: " + "; ".join(self.granted) +
                            "\nDo not stop for them and do not ask for them again.")
        if index == 1:
            return goal
        seen = self._seen()
        already = ("Already found, do not look for it again: " + "; ".join(seen[:20])) if seen else \
            "Nothing has been proven yet."
        return (goal + "\nRound " + str(index) + ". " + already +
                "\nPlan the next steps that are still missing. Do not repeat a step that is already done.")

    def _tools(self) -> list[dict]:
        if hasattr(self.engine, "_tools_spec"):
            return self.engine._tools_spec()
        registry = getattr(self.engine, "registry", None)
        return registry.specs() if registry is not None else []

    # ---- the loop ------------------------------------------------------
    def run(self, run_id: str, goal: str, scope) -> BrainResult:
        rounds: list[Round] = []
        results: list = []
        stopped, needs = "", ""

        for index in range(1, self.max_rounds + 1):
            try:
                plan = self.planner.plan_for(self._goal_for_round(goal, index), self._tools())
            except PlanError as exc:
                round_ = Round(index=index, decision="stop", reason="planner failed: " + str(exc),
                               status="plan_failed")
                rounds.append(round_)
                self._record(run_id, round_)
                stopped = "planner_failed"
                break

            # an account the run does not have is a stop that names what it needs, never a guess
            wanted = [t for t in plan.tasks if str(getattr(t, "needs", "") or "") == "account"]
            if wanted:
                round_ = Round(index=index, decision="stop",
                               reason="needs an account: " + wanted[0].title,
                               status="waiting_for_account", tasks=len(plan.tasks))
                rounds.append(round_)
                self._record(run_id, round_)
                stopped, needs = "needs_account", wanted[0].title
                break

            result = self.engine.execute(f"{run_id}-r{index}", goal, plan, scope)
            results.append(result)
            exploits = self._proven_exploit()
            proven = self._proven_critical()
            spend = float(getattr(getattr(self.engine, "router", None), "spent_cents", 0.0) or 0.0)
            round_ = Round(index=index, decision="continue", reason="", status=getattr(result, "status", ""),
                           tasks=len(plan.tasks),
                           findings=len(getattr(getattr(self.engine, "evidence", None), "findings", {}) or {}),
                           critical=exploits + proven, spend_cents=spend)

            if exploits:
                round_.decision, round_.reason = "stop", ("the exploit engine confirmed a "
                                                          "vulnerability by execution")
                stopped = "exploit_confirmed"
            elif proven:
                round_.decision, round_.reason = "stop", "a critical finding is proven"
                stopped = "critical_finding_proven"
            elif self.budget_cents is not None and spend >= self.budget_cents:
                round_.decision, round_.reason = "stop", "spend budget reached"
                stopped = "budget_exhausted"
            elif index == self.max_rounds:
                round_.decision, round_.reason = "stop", "round budget reached"
                stopped = "rounds_exhausted"
            else:
                round_.reason = "nothing proven yet; planning the next round"

            rounds.append(round_)
            self._record(run_id, round_)
            if stopped:
                break

        if not stopped:                      # defensive: the loop always states a reason
            stopped = "rounds_exhausted"
        return BrainResult(rounds=rounds, stopped_because=stopped, needs=needs, results=results)

    def _record(self, run_id: str, round_: Round) -> None:
        audit = getattr(self.engine, "audit", None)
        if audit is not None:
            audit.append("brain.round", "run", run_id, round_.to_dict())
        if self.on_round is not None:
            self.on_round(round_.to_dict())
