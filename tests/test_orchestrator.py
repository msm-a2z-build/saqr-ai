"""The orchestrator: plan with any model, assign agents from registry data, act, verify, stop.

The loop's decisions are what is proven here, on a real engine with a real evidence store and
real tool dispatch. The planner is scripted and the tests say so: they prove the assignment
logic and the stopping rules, not the intelligence of a model. The matcher is deterministic,
so its answers are assertable exactly.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.agents.registry import AGENT_PROFILES  # noqa: E402
from nawa_core.audit import AuditChain  # noqa: E402
from nawa_core.engine.plan import Plan, PlanError, Task  # noqa: E402
from nawa_core.engine.run import RunEngine  # noqa: E402
from nawa_core.evidence.store import EvidenceStore  # noqa: E402
from nawa_core.gateway.fake import ScriptedBrain  # noqa: E402
from nawa_core.gateway.router import ModelRouter  # noqa: E402
from nawa_core.orchestrator import AgentMatcher, OrchestratorLoop, match_task  # noqa: E402
from nawa_core.policy import Policy  # noqa: E402
from nawa_core.scope import Scope, ScopeTarget  # noqa: E402
from nawa_core.tools.base import ToolResult, ToolSpec  # noqa: E402
from nawa_core.tools.registry import ToolRegistry  # noqa: E402


class Planner:
    """A planner whose answers are written in advance, so the loop's decisions are what is tested."""

    def __init__(self, plans) -> None:
        self.plans = list(plans)
        self.goals: list[str] = []

    def plan_for(self, goal, tools):
        self.goals.append(goal)
        item = self.plans[min(len(self.goals) - 1, len(self.plans) - 1)]
        if isinstance(item, Exception):
            raise item
        return item


class Flag:
    spec = ToolSpec("flag", "record a critical finding", frozenset({"report.write"}), {})

    def run(self, call, ctx):
        fact = ctx.evidence.add_fact(ctx.run_id, "the staging host serves .env", kind="inference")
        ctx.evidence.add_finding(ctx.run_id, "served .env", "critical",
                                 "reachable without a session", [fact])
        return ToolResult(ok=True, output={"fact": fact})


class Quiet:
    spec = ToolSpec("quiet", "look and find nothing", frozenset({"report.write"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"nothing": True})


def _engine(tmp_path, script, tools):
    audit = AuditChain()
    engine = RunEngine(router=ModelRouter({"default": ScriptedBrain(script)}),
                       registry=ToolRegistry(tools), policy=Policy(),
                       evidence=EvidenceStore(tmp_path / "ev"), audit=audit,
                       workdir=tmp_path / "work")
    return engine, audit


def _scope():
    scope = Scope(id="s1", name="engagement", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="example.com")])
    scope.sign("op", datetime.now(timezone.utc) + timedelta(hours=1))
    return scope


def _plan(title="check the staging host", needs="", agent=""):
    return Plan(goal="prove what the staging host exposes",
                tasks=[Task(id="t1", title=title, acceptance="a finding cites a fact",
                            needs=needs, agent=agent)])


# ---- the matcher ----------------------------------------------------------------------

def test_an_explicit_known_agent_wins_without_scoring():
    assignment = match_task("anything at all", explicit="report")
    assert assignment.agent_id == "report" and assignment.source == "task"


def test_a_planned_agent_is_never_auto_assigned():
    assignment = match_task("audit the binaries with a disassembler", explicit="binary-research")
    assert assignment.agent_id == "" and "planned" in assignment.note


def test_an_unknown_explicit_agent_is_reported_not_swapped():
    assignment = match_task("anything", explicit="the-mythical-agent")
    assert assignment.agent_id == "" and "does not hold" in assignment.note


def test_a_recon_task_matches_the_recon_agent():
    assignment = match_task("map the signed attack surface and audit the response headers")
    assert assignment.agent_id == "recon" and assignment.source == "matched"


def test_a_report_task_matches_the_report_agent():
    assignment = match_task("write the client-facing report from the record")
    assert assignment.agent_id == "report"


def test_no_overlap_falls_back_and_says_so():
    assignment = match_task("zzz qqq vv")
    assert assignment.source == "fallback" and assignment.agent_id == "recon"


def test_the_same_input_gives_the_same_answer():
    first = match_task("map the signed attack surface and audit the response headers")
    second = match_task("map the signed attack surface and audit the response headers")
    assert first.to_dict() == second.to_dict()


def test_the_matcher_scoring_covers_every_runnable_profile():
    """Every active and partial profile must be reachable by its own words at least once."""
    reachable = set()
    for profile in AGENT_PROFILES.values():
        if profile.status == "planned":
            continue
        text = profile.name + " " + profile.description
        if match_task(text).agent_id == profile.id:
            reachable.add(profile.id)
    runnable = {p.id for p in AGENT_PROFILES.values() if p.status != "planned"}
    assert runnable <= reachable, sorted(runnable - reachable)


# ---- the loop -------------------------------------------------------------------------

def test_the_loop_assigns_agents_and_stops_on_a_proven_critical(tmp_path):
    engine, audit = _engine(tmp_path, [{"tool": "flag"}, {"final": "recorded"}], [Flag()])
    planner = Planner([_plan()])

    outcome = OrchestratorLoop(engine, planner, max_rounds=3).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "critical_finding_proven"
    assert outcome.critical == ["served .env"]
    round_ = outcome.rounds[0]
    assert round_.assignments, "the round must record who got what"
    kinds = [event["action"] for event in audit.dump()]
    assert "orchestrator.round" in kinds and "run.start" in kinds


def test_the_plan_explicit_agent_is_used_and_recorded(tmp_path):
    engine, _audit = _engine(tmp_path, [{"tool": "flag"}, {"final": "recorded"}], [Flag()])
    planner = Planner([_plan(agent="evidence")])

    outcome = OrchestratorLoop(engine, planner, max_rounds=2).run("r1", "prove it", _scope())

    assert outcome.rounds[0].assignments[0]["agent"] == "evidence"
    assert outcome.rounds[0].assignments[0]["source"] == "task"


def test_a_task_that_needs_an_account_stops_before_acting(tmp_path):
    engine, audit = _engine(tmp_path, [{"final": "should not run"}], [Quiet()])
    planner = Planner([_plan(title="sign in to the customer portal", needs="account")])

    outcome = OrchestratorLoop(engine, planner, max_rounds=2).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "needs_account"
    assert "customer portal" in outcome.needs
    assert "run.start" not in [event["action"] for event in audit.dump()]


def test_a_planner_that_cannot_answer_stops_honestly(tmp_path):
    engine, audit = _engine(tmp_path, [{"final": "unused"}], [Quiet()])

    outcome = OrchestratorLoop(engine, Planner([PlanError("planner returned invalid JSON")]),
                               max_rounds=2).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "planner_failed"
    assert [event["action"] for event in audit.dump()] == ["orchestrator.round"]


def test_rounds_go_again_with_the_record_in_the_goal(tmp_path):
    engine, _audit = _engine(tmp_path, [{"tool": "quiet"}, {"final": "nothing"},
                                        {"tool": "quiet"}, {"final": "nothing"}], [Quiet()])
    planner = Planner([_plan()])

    outcome = OrchestratorLoop(engine, planner, max_rounds=2).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "rounds_exhausted"
    assert len(planner.goals) == 2 and "Round 2" in planner.goals[1]


# ---------------------------------------------------------------- through the queue, end to end
def test_orchestrator_mode_runs_through_the_worker_and_records_the_rounds(tmp_path, monkeypatch):
    """The mode the API offers is the mode the worker runs: not a flag nothing reads."""
    pytest.importorskip("celery")
    from nawa_core.db.accounts import Accounts
    from nawa_core.db.runs import RunStore
    from nawa_core.db.store import open_database
    from nawa_core.engine import executor
    from nawa_core.gateway.failover import FailoverRouter
    from nawa_core.jobs import tasks as jobs_tasks

    scope = _scope()
    scope_dict = {"id": scope.id, "name": scope.name, "kind": scope.kind,
                  "targets": [{"kind": t.kind, "pattern": t.pattern} for t in scope.targets],
                  "status": "signed", "signed_by": scope.signed_by,
                  "signed_at": scope.signed_at.isoformat(),
                  "expires_at": scope.expires_at.isoformat()}
    plan = {"goal": "prove what the staging host exposes",
            "tasks": [{"id": "t1", "title": "check the staging host",
                       "acceptance": "a finding cites a fact"}]}
    brain = ScriptedBrain([{"final": __import__("json").dumps(plan)},
                           {"tool": "flag"}, {"final": "recorded"}])
    monkeypatch.setattr(jobs_tasks, "_router",
                        lambda config=None: FailoverRouter({"work": [("scripted", brain)]}))
    monkeypatch.setattr(executor, "default_registry", lambda: ToolRegistry([Flag()]))

    db_path = tmp_path / "orchestrator.sqlite"
    db = open_database(str(db_path))
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    run = RunStore(db).create(owner, "prove what the staging host exposes")
    db.close()

    result = jobs_tasks.answer_run.apply(
        args=[str(db_path), run["id"], owner.id, "orchestrator", scope_dict]).get()

    assert result["status"] == "done", result
    assert result["orchestrator"]["stopped_because"] == "critical_finding_proven"
    db = open_database(str(db_path))
    user = Accounts(db).get(owner.id)
    kinds = [item["kind"] for item in RunStore(db).items(user, run["id"])]
    assert "orchestrator.round" in kinds and "orchestrator.summary" in kinds, kinds
    rounds = [item for item in RunStore(db).items(user, run["id"])
              if item["kind"] == "orchestrator.round"]
    assert rounds[0]["payload"]["assignments"], "the assignment with its reasoning is on the record"
    assert RunStore(db).get(user, run["id"])["status"] == "done"


# ---- dependencies are execution promises, not sorting hints ---------------------------------

def _multi_plan():
    return Plan(goal="prove what the staging host exposes", tasks=[
        Task(id="t1", title="prove the host", acceptance="evidence of the exposure is recorded"),
        Task(id="t2", title="exploit what t1 proved", acceptance="a finding cites a fact",
             depends_on=["t1"]),
        Task(id="t3", title="independent sweep", acceptance="done"),
        Task(id="t4", title="report on t2's work", acceptance="done", depends_on=["t2"]),
    ])


def test_a_dependency_that_failed_skips_its_dependents_and_says_so(tmp_path):
    # t1's acceptance demands evidence and its script records none, so it fails; t2 and t4
    # must not run on top of work that did not happen
    engine, audit = _engine(tmp_path, [{"final": "nothing came of it"}], [Quiet()])
    planner = Planner([_multi_plan()])

    outcome = OrchestratorLoop(engine, planner, max_rounds=1).run("r1", "prove it", _scope())

    round_ = outcome.rounds[0]
    skipped = {row["task"]: row for row in round_.skipped}
    assert set(skipped) == {"t2", "t4"}, "the dependents of a failed task do not run"
    assert "t1" in skipped["t2"]["blocked_by"]
    assert skipped["t2"]["why"].startswith("depends on")
    # the skip is transitive: t4 hangs off t2, which never ran
    assert "t2" in skipped["t4"]["blocked_by"]
    # the independent task ran regardless
    assert round_.tasks == 4
    # the round's audit row carries the skips, so a reader sees why work did not happen
    recorded = [event for event in audit.events if event.action == "orchestrator.round"]
    assert recorded and recorded[-1].payload["skipped"] == round_.skipped


def test_a_dependency_that_passed_lets_its_dependent_run(tmp_path):
    engine, _audit = _engine(tmp_path, [{"tool": "flag"}, {"final": "recorded"},
                                        {"final": "reported"}], [Flag()])
    plan = Plan(goal="prove what the staging host exposes", tasks=[
        Task(id="t1", title="prove the host", acceptance="a finding cites a fact"),
        Task(id="t2", title="write the report", acceptance="done", depends_on=["t1"]),
    ])
    planner = Planner([plan])

    outcome = OrchestratorLoop(engine, planner, max_rounds=1).run("r1", "prove it", _scope())

    round_ = outcome.rounds[0]
    assert round_.skipped == [], "a passed dependency holds its dependents to the run"
    results = outcome.results[0] if isinstance(outcome.results[0], list) else outcome.results
    assert len(results) == 2, "both tasks executed, in dependency order"
