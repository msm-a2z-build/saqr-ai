"""The brain loop: it plans, acts, verifies, and states why it stopped.

What is proved here is the loop's own decisions, on a real engine with a real evidence store, a real
audit chain and real tool dispatch. The planner and the model are scripted, and the tests say so:
they prove the loop, not the intelligence of a model. The one thing no test can prove is a real
provider's plan, because no completion has been spent on a real key.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.audit import AuditChain  # noqa: E402
from nawa_core.engine.brain import BrainLoop  # noqa: E402
from nawa_core.engine.plan import Plan, PlanError, Task  # noqa: E402
from nawa_core.engine.run import RunEngine  # noqa: E402
from nawa_core.evidence.store import EvidenceStore  # noqa: E402
from nawa_core.gateway.fake import ScriptedBrain  # noqa: E402
from nawa_core.gateway.router import ModelRouter  # noqa: E402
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
    """Records a critical finding that cites a fact, which is what "proven" means to the loop."""

    spec = ToolSpec("flag", "record a critical finding", frozenset({"report.write"}), {})

    def run(self, call, ctx):
        fact = ctx.evidence.add_fact(ctx.run_id, "the staging host serves .env", kind="inference")
        ctx.evidence.add_finding(ctx.run_id, "served .env", "critical", "reachable without a session", [fact])
        return ToolResult(ok=True, output={"fact": fact})


class Quiet:
    """Runs, finds nothing, and proves nothing."""

    spec = ToolSpec("quiet", "look and find nothing", frozenset({"report.write"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"nothing": True})


def _engine(tmp_path, script, tools):
    audit = AuditChain()
    engine = RunEngine(router=ModelRouter({"default": ScriptedBrain(script)}),
                       registry=ToolRegistry(tools), policy=Policy(),
                       evidence=EvidenceStore(tmp_path / "ev"), audit=audit, workdir=tmp_path / "work")
    return engine, audit


def _scope():
    scope = Scope(id="s1", name="engagement", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="example.com")])
    scope.sign("op", datetime.now(timezone.utc) + timedelta(hours=1))
    return scope


def _plan(title="check the staging host", needs=""):
    return Plan(goal="prove what the staging host exposes",
                tasks=[Task(id="t1", title=title, acceptance="a finding cites a fact", needs=needs)])


def test_the_loop_stops_when_a_critical_finding_is_proven(tmp_path):
    engine, audit = _engine(tmp_path, [{"tool": "flag"}, {"final": "recorded"}], [Flag()])
    planner = Planner([_plan()])

    outcome = BrainLoop(engine, planner, max_rounds=3).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "critical_finding_proven"
    assert len(outcome.rounds) == 1, "it kept planning after a critical finding was proven"
    assert outcome.critical == ["served .env"]
    kinds = [event["action"] for event in audit.dump()]
    assert "brain.round" in kinds and "run.start" in kinds
    assert len(planner.goals) == 1


def test_the_loop_goes_another_round_when_nothing_is_proven_and_says_why(tmp_path):
    engine, audit = _engine(tmp_path, [{"tool": "quiet"}, {"final": "nothing"},
                                       {"tool": "quiet"}, {"final": "nothing"}], [Quiet()])
    planner = Planner([_plan()])

    outcome = BrainLoop(engine, planner, max_rounds=2).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "rounds_exhausted"
    assert [r.index for r in outcome.rounds] == [1, 2]
    assert outcome.rounds[0].decision == "continue"
    assert "nothing proven yet" in outcome.rounds[0].reason
    assert len(planner.goals) == 2 and "Nothing has been proven yet" in planner.goals[1]


def test_a_claim_without_a_fact_does_not_stop_the_loop(tmp_path):
    """A critical title with no fact behind it is a claim. The loop must not stop on one."""
    engine, _audit = _engine(tmp_path, [{"tool": "quiet"}, {"final": "nothing"},
                                        {"tool": "quiet"}, {"final": "nothing"}], [Quiet()])
    engine.evidence.add_fact("r1", "an unbacked opinion", kind="inference")
    from nawa_core.evidence.store import Finding
    engine.evidence.findings["fi-x"] = Finding(id="fi-x", run_id="r1", title="claimed critical",
                                              severity="critical", reason="no evidence", fact_ids=[])
    outcome = BrainLoop(engine, Planner([_plan()]), max_rounds=2).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "rounds_exhausted"
    assert outcome.critical == []


def test_a_task_that_needs_an_account_stops_before_acting_and_names_it(tmp_path):
    engine, audit = _engine(tmp_path, [{"final": "should not run"}], [Quiet()])
    planner = Planner([_plan(title="sign in to the customer portal as the auditor", needs="account")])

    outcome = BrainLoop(engine, planner, max_rounds=3).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "needs_account"
    assert outcome.needs == "sign in to the customer portal as the auditor"
    kinds = [event["action"] for event in audit.dump()]
    assert "run.start" not in kinds, "it acted on a plan that needs an account it does not have"


def test_a_planner_that_cannot_answer_stops_honestly(tmp_path):
    engine, audit = _engine(tmp_path, [{"final": "unused"}], [Quiet()])

    outcome = BrainLoop(engine, Planner([PlanError("planner returned invalid JSON")]),
                        max_rounds=3).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "planner_failed"
    assert "invalid JSON" in outcome.rounds[0].reason
    assert [event["action"] for event in audit.dump()] == ["brain.round"]


# ---------------------------------------------------------------- through the queue, end to end
def test_brain_mode_runs_through_the_worker_and_records_the_round(tmp_path, monkeypatch):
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
                  "signed_at": scope.signed_at.isoformat(), "expires_at": scope.expires_at.isoformat()}
    plan = {"goal": "prove what the staging host exposes",
            "tasks": [{"id": "t1", "title": "check the staging host",
                       "acceptance": "a finding cites a fact"}]}
    brain = ScriptedBrain([{"final": __import__("json").dumps(plan)},
                           {"tool": "flag"}, {"final": "recorded"}])
    monkeypatch.setattr(jobs_tasks, "_router", lambda config=None: FailoverRouter({"work": [("scripted", brain)]}))
    monkeypatch.setattr(executor, "default_registry", lambda: ToolRegistry([Flag()]))

    db_path = tmp_path / "brain.sqlite"
    db = open_database(str(db_path))
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    run = RunStore(db).create(owner, "prove what the staging host exposes")
    db.close()

    result = jobs_tasks.answer_run.apply(args=[str(db_path), run["id"], owner.id, "brain", scope_dict]).get()

    assert result["status"] == "done", result
    assert result["brain"]["stopped_because"] == "critical_finding_proven"
    db = open_database(str(db_path))
    user = Accounts(db).get(owner.id)
    kinds = [item["kind"] for item in RunStore(db).items(user, run["id"])]
    assert "brain.round" in kinds and "brain.summary" in kinds, kinds
    assert RunStore(db).get(user, run["id"])["status"] == "done"


def test_a_run_that_needs_an_account_asks_a_person_and_waits(tmp_path, monkeypatch):
    """The stop is actionable: a request with the run id reaches the approvals screen."""
    pytest.importorskip("celery")
    from nawa_core.db.accounts import Accounts
    from nawa_core.db.approvals import ApprovalStore
    from nawa_core.db.runs import RunStore
    from nawa_core.db.store import open_database
    from nawa_core.engine import executor
    from nawa_core.gateway.failover import FailoverRouter
    from nawa_core.jobs import tasks as jobs_tasks

    scope = _scope()
    scope_dict = {"id": scope.id, "name": scope.name, "kind": scope.kind,
                  "targets": [{"kind": t.kind, "pattern": t.pattern} for t in scope.targets],
                  "status": "signed", "signed_by": scope.signed_by,
                  "signed_at": scope.signed_at.isoformat(), "expires_at": scope.expires_at.isoformat()}
    plan = {"goal": "read the customer portal",
            "tasks": [{"id": "t1", "title": "sign in to the customer portal as the auditor",
                       "acceptance": "the audit log is read", "needs": "account"}]}
    brain = ScriptedBrain([{"final": __import__("json").dumps(plan)}])
    monkeypatch.setattr(jobs_tasks, "_router", lambda config=None: FailoverRouter({"work": [("scripted", brain)]}))
    monkeypatch.setattr(executor, "default_registry", lambda: ToolRegistry([Quiet()]))

    db_path = tmp_path / "needs.sqlite"
    db = open_database(str(db_path))
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    run = RunStore(db).create(owner, "read the customer portal")
    db.close()

    result = jobs_tasks.answer_run.apply(args=[str(db_path), run["id"], owner.id, "brain", scope_dict]).get()

    assert result["status"] == "waiting", result
    assert result["brain"]["needs"] == "sign in to the customer portal as the auditor"
    db = open_database(str(db_path))
    user = Accounts(db).get(owner.id)
    pending = ApprovalStore(db).pending(user)
    assert len(pending) == 1 and pending[0]["tool"] == "account"
    assert pending[0]["run_id"] == run["id"]
    assert "customer portal" in pending[0]["reason"]
    assert RunStore(db).get(user, run["id"])["status"] == "waiting"


def test_a_granted_account_is_told_to_the_planner_so_the_run_does_not_stop_again(tmp_path):
    """The resume half of the account stop: once a person provides it, the plan is not blocked by it."""
    engine, _audit = _engine(tmp_path, [{"tool": "flag"}, {"final": "recorded"}], [Flag()])
    planner = Planner([_plan()])

    outcome = BrainLoop(engine, planner, max_rounds=2,
                        granted=["the customer portal as the auditor"]).run("r1", "prove it", _scope())

    assert outcome.stopped_because == "critical_finding_proven"
    assert "The following accounts are now available" in planner.goals[0]
    assert "the customer portal as the auditor" in planner.goals[0]
    assert "Do not stop for them" in planner.goals[0]
