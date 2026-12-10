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
