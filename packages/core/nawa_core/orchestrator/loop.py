"""The orchestrator loop: plan, assign, execute per agent, verify, and state why it stopped.

Where the brain loop runs a plan as one engine execution, the orchestrator runs it as
agents: every task is assigned a profile (the plan's explicit name first, then the matcher),
and executed through the engine under that profile, so the agent's tool bounds and
instructions are real bounds, not labels.

The loop is model-agnostic by construction: the planner is whatever the router holds, the
assignment is made from registry data, and the verdicts come from the evidence record. No
provider call happens anywhere in this module.

Stopping rules, in order:

- a plan task that needs an account the run does not have stops the run and names it, like
  the brain loop does;
- an exploit the engine confirmed by execution stops it first — execution outranks every claim;
- a critical finding backed by facts stops it — proof, not a claim;
- the spend budget stops it;
- the round budget stops it;
- otherwise the loop goes again, and the record says why.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from ..agents.registry import AgentProfile, get_agent, UnknownAgent
from ..engine.plan import Plan, PlanError, Task
from .matcher import AgentMatcher, Assignment

CRITICAL = "critical"


@dataclass
class OrchestratorRound:
    """One round: the plan, who got what, what came back, and the decision."""

    index: int
    decision: str                  # continue | stop
    reason: str
    assignments: list[dict] = field(default_factory=list)
    tasks: int = 0
    skipped: list[dict] = field(default_factory=list)
    findings: int = 0
    critical: list[str] = field(default_factory=list)
    spend_cents: float = 0.0
    ts: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S%z"))

    def to_dict(self) -> dict:
        return {"round": self.index, "decision": self.decision, "reason": self.reason,
                "assignments": self.assignments, "tasks": self.tasks,
                "skipped": self.skipped,
                "findings": self.findings, "critical": self.critical,
                "spend_cents": round(self.spend_cents, 4), "ts": self.ts}


@dataclass
class OrchestratorResult:
    rounds: list[OrchestratorRound]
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
                "stopped_because": self.stopped_because, "needs": self.needs,
                "critical": self.critical, "ok": self.ok}


class OrchestratorLoop:
    """Plan with any model, direct the registry's agents, stop for a stated reason."""

    def __init__(self, engine, planner, matcher: AgentMatcher | None = None,
                 max_rounds: int = 3, budget_cents: float | None = None, on_round=None,
                 granted: list[str] | None = None) -> None:
        if max_rounds < 1:
            raise ValueError("an orchestrator loop needs at least one round")
        self.engine = engine
        self.planner = planner
        self.matcher = matcher or AgentMatcher()
        self.max_rounds = max_rounds
        self.budget_cents = budget_cents
        self.on_round = on_round
        self.granted = [g for g in (granted or []) if str(g).strip()]

    # ---- what the record holds -----------------------------------------
    def _proven_exploit(self) -> list[str]:
        """Findings the exploit engine confirmed by execution — the same stop
        the brain loop honors, because execution outranks every claim."""
        evidence = getattr(self.engine, "evidence", None)
        findings = getattr(evidence, "findings", {}) or {}
        return [f.title for f in findings.values()
                if "Confirmed by execution" in str(getattr(f, "title", ""))
                and getattr(f, "fact_ids", None)]

    def _proven_critical(self) -> list[str]:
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
            goal = (goal + "\nThe following accounts are now available to this run, a person "
                            "provided them: " + "; ".join(self.granted) +
                    "\nDo not stop for them and do not ask for them again.")
        if index == 1:
            return goal
        seen = self._seen()
        already = ("Already found, do not look for it again: " + "; ".join(seen[:20])) if seen \
            else "Nothing has been proven yet."
        return (goal + "\nRound " + str(index) + ". " + already +
                "\nPlan the next steps that are still missing. "
                "For each task name the agent that should run it in an \"agent\" field, "
                "choosing from the registry; leave it empty and the orchestrator picks.")

    def _tools(self) -> list[dict]:
        if hasattr(self.engine, "_tools_spec"):
            return self.engine._tools_spec()
        registry = getattr(self.engine, "registry", None)
        return registry.specs() if registry is not None else []

    # ---- the loop ------------------------------------------------------
    def run(self, run_id: str, goal: str, scope) -> OrchestratorResult:
        rounds: list[OrchestratorRound] = []
        results: list = []
        stopped, needs = "", ""

        for index in range(1, self.max_rounds + 1):
            try:
                plan = self.planner.plan_for(self._goal_for_round(goal, index), self._tools())
            except PlanError as exc:
                round_ = OrchestratorRound(index=index, decision="stop",
                                           reason="planner failed: " + str(exc))
                rounds.append(round_)
                self._record(run_id, round_)
                stopped = "planner_failed"
                break

            wanted = [t for t in plan.tasks if str(getattr(t, "needs", "") or "") == "account"]
            if wanted:
                round_ = OrchestratorRound(index=index, decision="stop",
                                           reason="needs an account: " + wanted[0].title,
                                           tasks=len(plan.tasks))
                rounds.append(round_)
                self._record(run_id, round_)
                stopped, needs = "needs_account", wanted[0].title
                break

            assignments = self._assign(plan)
            round_ = OrchestratorRound(index=index, decision="continue", reason="",
                                       assignments=[a.to_dict() for a in assignments],
                                       tasks=len(plan.tasks))
            result = self._execute(run_id, goal, plan, scope, assignments, index)
            round_.skipped = list(getattr(self, "_last_skips", []) or [])
            if result is not None:
                results.append(result)
            proven = self._proven_critical()
            exploits = self._proven_exploit()
            spend = float(getattr(getattr(self.engine, "router", None), "spent_cents", 0.0) or 0.0)
            round_.findings = len(getattr(getattr(self.engine, "evidence", None),
                                          "findings", {}) or {})
            round_.critical = exploits + proven
            round_.spend_cents = spend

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

        if not stopped:
            stopped = "rounds_exhausted"
        return OrchestratorResult(rounds=rounds, stopped_because=stopped, needs=needs,
                                  results=results)

    # ---- assignment and execution ---------------------------------------
    def _assign(self, plan: Plan) -> list[Assignment]:
        """One assignment per task, in plan order. Every decision carries its reasoning."""
        out = []
        for task in plan.order():
            assignment = self.matcher.match(task.title, task.acceptance,
                                            explicit=str(getattr(task, "agent", "") or ""))
            out.append(assignment)
        return out

    def _execute(self, run_id: str, goal: str, plan: Plan, scope,
                 assignments: list[Assignment], index: int):
        """The round's plan on the engine, task by task, each under its assigned profile.

        A dependency is a promise about execution, not a sorting hint: a task whose dependency
        failed or was skipped is itself skipped, with the reason on the round's record, so a
        dependent never runs on top of work that did not happen. A plan task that names an
        unknown or planned agent runs on the generic worker — the assignment already recorded
        why. An agent the engine refuses mid-round does not kill the round: the failure is in
        the record, and the remaining independent tasks still run.
        """
        ordered = plan.order()
        profiles: dict[str, AgentProfile | None] = {}
        for task, assignment in zip(ordered, assignments):
            if not assignment.agent_id:
                profiles[task.id] = None
                continue
            try:
                profiles[task.id] = get_agent(assignment.agent_id)
            except UnknownAgent:
                profiles[task.id] = None
        # one engine execution per task keeps each agent's bounds its own: the spec the model
        # sees is filtered to the profile's tools, and the policy refuses the rest
        results = []
        outcome: dict[str, str] = {}       # task id -> done | failed | skipped
        skips: list[dict] = []
        for task in ordered:
            blocked = [dep for dep in task.depends_on if outcome.get(dep) != "done"]
            if blocked:
                outcome[task.id] = "skipped"
                skips.append({"task": task.id, "title": task.title,
                              "why": "depends on " + ", ".join(blocked) +
                                     ", which did not complete",
                              "blocked_by": blocked})
                continue
            single = Plan(goal=goal, tasks=[Task(
                id=task.id, title=task.title, acceptance=task.acceptance,
                depends_on=[], role=task.role, max_steps=task.max_steps,
                needs=task.needs, agent=task.agent)])
            # the plan's own validation refuses a dependency that is not in the plan, so the
            # single-task plan carries none: the readiness gate above already decided whether
            # this task may run, and re-checking it here would refuse every dependent task
            self.engine.agent = profiles.get(task.id) or None
            try:
                result = self.engine.execute(f"{run_id}-r{index}-{task.id}", goal, single, scope)
                results.append(result)
                # the task's own verdict decides its dependents' fate: a task the verifier
                # did not pass is not "done", no matter that no exception escaped
                rows = getattr(result, "tasks", None) or []
                status = str(getattr(rows[-1], "status", "passed")) if rows else "passed"
                outcome[task.id] = "done" if status == "passed" else "failed"
            except Exception as exc:  # noqa: BLE001 - a failed task is the record's, not a crash
                outcome[task.id] = "failed"
                audit = getattr(self.engine, "audit", None)
                if audit is not None:
                    audit.append("orchestrator.task_error", "task", task.id,
                                 {"why": type(exc).__name__ + ": " + str(exc)[:200]})
                continue
        self.engine.agent = None
        self._last_skips = skips
        return results[0] if len(results) == 1 else results

    def _record(self, run_id: str, round_: OrchestratorRound) -> None:
        audit = getattr(self.engine, "audit", None)
        if audit is not None:
            audit.append("orchestrator.round", "run", run_id, round_.to_dict())
        if self.on_round is not None:
            self.on_round(round_.to_dict())
