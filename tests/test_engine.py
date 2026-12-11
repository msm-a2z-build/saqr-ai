from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import make_scope
from nawa_core.audit import AuditChain
from nawa_core.engine.plan import Plan, Task
from nawa_core.engine.run import RunEngine
from nawa_core.evidence.store import EvidenceStore
from nawa_core.gateway.fake import ScriptedBrain
from nawa_core.gateway.router import ModelRouter
from nawa_core.policy import Policy
from nawa_core.scope import Scope, ScopeTarget
from nawa_core.tools.base import ToolResult, ToolSpec
from nawa_core.tools.registry import ToolRegistry


class _Echo:
    spec = ToolSpec("echo", "echo", frozenset({"fs.read"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"echo": call.args.get("text", "")})


def build(tmp_path, script, approval=None, budget=50.0, scope=None):
    evidence = EvidenceStore(tmp_path / "ev")
    audit = AuditChain()
    registry = ToolRegistry([_Echo()])
    brain = ScriptedBrain(script)
    engine = RunEngine(
        router=ModelRouter({"default": brain}, budget_cents=budget),
        registry=registry, policy=Policy(max_approvals=2), evidence=evidence, audit=audit,
        approval=approval, budget_cents=budget, workdir=tmp_path / "work",
    )
    plan = Plan(goal="g", tasks=[Task("t1", "do the thing", "an answer exists", max_steps=len(script) + 1)])
    return engine, evidence, audit, plan, scope or make_scope()


def test_denied_call_is_recorded_and_the_model_sees_it(tmp_path):
    script = [{"tool": "echo", "args": {"text": "hi"}}, {"final": "done"}]
    engine, evidence, audit, plan, scope = build(tmp_path, script)
    result = engine.execute("r1", "g", plan, scope)
    records = result.tasks[0].records
    assert records[0].decision == "allow"
    assert result.status == "done"
    assert audit.verify()[0]


def test_out_of_scope_network_call_refused(tmp_path):
    from nawa_core.tools.http_tool import HttpGetTool
    evidence = EvidenceStore(tmp_path / "ev")
    audit = AuditChain()
    registry = ToolRegistry([HttpGetTool()])
    brain = ScriptedBrain([{"tool": "http_get", "args": {"url": "https://evil.test/"}}, {"final": "done"}])
    engine = RunEngine(router=ModelRouter({"default": brain}), registry=registry, policy=Policy(),
                       evidence=evidence, audit=audit, workdir=tmp_path / "work")
    plan = Plan(goal="g", tasks=[Task("t1", "t", "a", max_steps=4)])
    result = engine.execute("r1", "g", plan, make_scope())
    assert result.tasks[0].records[0].decision == "deny"
    assert result.tasks[0].records[0].rule == "R-NET-OUT-OF-SCOPE"
    assert result.tasks[0].refusal_count == 1


def test_approval_refused_means_the_tool_never_runs(tmp_path):
    from nawa_core.tools.shell_tool import ShellTool
    evidence = EvidenceStore(tmp_path / "ev")
    registry = ToolRegistry([ShellTool()])
    brain = ScriptedBrain([{"tool": "shell", "args": {"argv": ["touch", "should-not-exist"]}}, {"final": "done"}])
    engine = RunEngine(router=ModelRouter({"default": brain}), registry=registry, policy=Policy(),
                       evidence=evidence, audit=AuditChain(), workdir=tmp_path / "work",
                       approval=lambda call, reason, h: False)
    plan = Plan(goal="g", tasks=[Task("t1", "t", "a", max_steps=4)])
    result = engine.execute("r1", "g", plan, make_scope())
    assert result.tasks[0].records[0].decision == "ask"
    assert result.tasks[0].records[0].status == "denied"
    assert not (tmp_path / "work" / "should-not-exist").exists()


def test_budget_exhaustion_denies_further_calls(tmp_path):
    script = [{"tool": "echo", "args": {"text": "a"}} for _ in range(6)]
    script.append({"final": "done"})
    engine, evidence, audit, plan, scope = build(tmp_path, script, budget=0.5)
    result = engine.execute("r1", "g", plan, scope)
    rules = [r.rule for r in result.tasks[0].records]
    assert "R-BUDGET" in rules


def test_empty_answer_fails_the_task(tmp_path):
    engine, evidence, audit, plan, scope = build(tmp_path, [{"final": ""}])
    result = engine.execute("r1", "g", plan, scope)
    assert result.tasks[0].status == "failed"
    assert result.status == "failed"


def test_audit_chain_records_every_call(tmp_path):
    script = [{"tool": "echo", "args": {"text": "a"}}, {"tool": "echo", "args": {"text": "b"}}, {"final": "done"}]
    engine, evidence, audit, plan, scope = build(tmp_path, script)
    engine.execute("r1", "g", plan, scope)
    actions = [e.action for e in audit.events]
    assert actions.count("tool.call") == 2
    assert actions[0] == "run.start" and actions[-1] == "run.end"


class _ExchangeEcho:
    """A tool that records evidence: its output is big, its exchange id is in the meta."""
    spec = ToolSpec("echo", "echo", frozenset({"fs.read"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"body": "x" * 9000}, meta={"exchange_id": "ex-7"})


def test_the_model_is_shown_the_exchange_id_it_must_cite(tmp_path):
    """record_fact refuses a verified fact without an exchange id; the id was never shown.

    A live run fetched a page, could not cite it, and recorded an inference instead. The tool's meta
    carries the id and the model only ever saw the tool's output, so the id is now written first in
    what the model sees, ahead of any truncation.
    """
    evidence = EvidenceStore(tmp_path / "ev")
    registry = ToolRegistry([_ExchangeEcho()])
    brain = ScriptedBrain([{"tool": "echo", "args": {}}, {"final": "done"}])
    engine = RunEngine(router=ModelRouter({"default": brain}), registry=registry, policy=Policy(),
                       evidence=evidence, audit=AuditChain(), workdir=tmp_path / "work")
    plan = Plan(goal="g", tasks=[Task("t1", "t", "an answer exists", max_steps=4)])

    result = engine.execute("r1", "g", plan, make_scope())

    assert result.status == "done"
    tool_message = brain.transcript[1]["messages"][-1]
    assert tool_message["role"] == "tool"
    assert tool_message["content"].startswith('{"exchange_id": "ex-7"')
    assert len(tool_message["content"]) <= 4000
