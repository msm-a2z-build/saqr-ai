"""The kill switch, the run cancel flag and the scope revocation: a person's stops.

Each test proves one thing: the switch a person throws is read by the gate that is about to
act, and the refusal names the switch. Nothing here trusts an in-process boolean; the flag
lives in the database the same way it does between the API and a real worker.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from conftest import make_scope
from nawa_core.audit import AuditChain
from nawa_core.db.accounts import Accounts
from nawa_core.db.scopes import ScopeNotFound, ScopeRefused, ScopeStore, revocation_check
from nawa_core.db.store import Database
from nawa_core.egress import EgressGuard
from nawa_core.engine.plan import Plan, Task
from nawa_core.engine.run import RunEngine
from nawa_core.evidence.store import EvidenceStore
from nawa_core.errors import PolicyDenied
from nawa_core.gateway.fake import ScriptedBrain
from nawa_core.gateway.router import ModelRouter
from nawa_core.killswitch import cancel, cancel_check, clear, engage, live_checks, status
from nawa_core.policy import Policy
from nawa_core.tools.base import CallContext, ToolCall, ToolResult, ToolSpec
from nawa_core.tools.http_tool import HttpGetTool
from nawa_core.tools.registry import ToolRegistry


class _Echo:
    spec = ToolSpec("echo", "echo", frozenset({"fs.read"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"echo": call.args.get("text", "")})


def _engine(tmp_path, db, script, cancel=None):
    registry = ToolRegistry([_Echo()])
    return RunEngine(
        router=ModelRouter({"default": ScriptedBrain(script)}),
        registry=registry, policy=Policy(max_approvals=2),
        evidence=EvidenceStore(tmp_path / "ev"), audit=AuditChain(),
        workdir=tmp_path / "work",
        live_checks=live_checks(db, "r1"),
        cancel_check=cancel or cancel_check(db, "r1"),
    )


def _plan(tasks=2):
    return Plan(goal="g", tasks=[Task(f"t{i}", "task", "an answer exists", max_steps=3)
                                 for i in range(1, tasks + 1)])


# ---- the global switch ---------------------------------------------------------------------

def test_engaged_switch_stops_the_run_between_tasks(tmp_path):
    db = Database(":memory:")
    db.migrate()
    script = [{"tool": "echo", "args": {"text": "hi"}}, {"final": "done"}]
    engine = _engine(tmp_path, db, script)
    engage(db, "an out-of-scope noise complaint", user_id="u1")
    result = engine.execute("r1", "g", _plan(1), make_scope())
    assert result.status == "canceled"
    assert result.tasks == []                 # no task ran, so no tool ran either
    reasons = [e.payload for e in engine.audit.events if e.action == "run.canceled"]
    assert reasons and "R-KILL-SWITCH" in str(reasons[0])


def test_engaged_switch_refuses_the_tool_call_itself_and_names_itself(tmp_path):
    """Per-call enforcement: even inside a task, a switch thrown mid-task stops the next call."""
    from nawa_core.evidence.store import EvidenceStore

    db = Database(":memory:")
    db.migrate()
    registry = ToolRegistry([_Echo()])
    ctx = CallContext(run_id="r1", scope=make_scope(), workdir=tmp_path, evidence=EvidenceStore(tmp_path / "ev"),
                      live_checks=live_checks(db, "r1"))
    engage(db, "stop now", user_id="u1")
    with pytest.raises(PolicyDenied) as exc:
        registry.dispatch(ToolCall(tool="echo", args={"text": "x"}), ctx, Policy())
    assert exc.value.rule == "R-KILL-SWITCH"
    assert ctx.records[0].decision == "deny"
    assert ctx.records[0].status == "denied"


def test_cleared_switch_lets_the_run_finish(tmp_path):
    db = Database(":memory:")
    db.migrate()
    engine = _engine(tmp_path, db, [{"final": "done"}])
    engage(db, "drill")
    clear(db, user_id="u1")
    result = engine.execute("r1", "g", _plan(1), make_scope())
    assert result.status == "done"


def test_the_switch_is_a_row_not_a_boolean():
    db = Database(":memory:")
    db.migrate()
    assert status(db) == {"engaged": False}
    engage(db, "reason on the record", user_id="owner")
    state = status(db)
    assert state["engaged"] is True and state["reason"] == "reason on the record"
    clear(db)
    assert status(db) == {"engaged": False}


def test_egress_refuses_when_engaged_even_before_resolving(tmp_path):
    db = Database(":memory:")
    db.migrate()
    scope = make_scope()
    guard = EgressGuard(scope, resolver=lambda host: ["93.184.216.34"],
                        live_checks=live_checks(db, "r1"))
    assert guard.check("GET", "https://example.com/").allowed
    engage(db, "stop")
    decision = guard.check("GET", "https://example.com/")
    assert not decision.allowed
    assert "R-KILL-SWITCH" in decision.reason


# ---- the per-run cancel ---------------------------------------------------------------------

def test_cancel_stops_the_run_between_tasks(tmp_path):
    db = Database(":memory:")
    db.migrate()
    calls = {"n": 0}

    def mid_run_stop():
        """The person cancels after the first task finished."""
        calls["n"] += 1
        if calls["n"] > 1:
            return ("R-RUN-CANCELED", "canceled by a person")
        return None

    engine = _engine(tmp_path, db, [{"final": "answer one"}], cancel=mid_run_stop)
    result = engine.execute("r1", "g", _plan(3), make_scope())
    assert result.status == "canceled"
    assert len(result.tasks) == 1          # the first task ran, the rest never started


def test_cancel_before_the_first_task_runs_nothing(tmp_path):
    db = Database(":memory:")
    db.migrate()
    engine = _engine(tmp_path, db, [{"final": "never read"}])
    cancel(db, "r1", user_id="u1")
    result = engine.execute("r1", "g", _plan(2), make_scope())
    assert result.status == "canceled"
    assert result.tasks == []


def test_cancel_flag_is_a_row_other_processes_can_read():
    db = Database(":memory:")
    db.migrate()
    assert cancel_check(db, "r42")() is None
    cancel(db, "r42", user_id="u1")
    assert cancel_check(db, "r42")() == ("R-RUN-CANCELED", "this run was canceled by a person")


# ---- scope revocation as a live check --------------------------------------------------------

def _signed_document(scope_id="scope-live"):
    """A document shaped like the ones the registry actually stores: signed, with a window."""
    targets = [{"kind": "host", "pattern": "example.com", "ports": [443], "methods": ["GET"]}]
    document = {"id": scope_id, "name": "engagement", "kind": "security_engagement",
                "targets": targets, "max_requests_per_minute": 100,
                "status": "signed", "signed_by": "programme owner"}
    document["signed_at"] = datetime.now(timezone.utc).isoformat()
    document["expires_at"] = (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat()
    return document


def test_revocation_check_refuses_a_revoked_row(tmp_path):
    db = Database(":memory:")
    db.migrate()
    user = Accounts(db).create_user("owner@example.com", "correct horse", role="owner")
    row = ScopeStore(db).save(user, _signed_document())
    check = revocation_check(db, row["id"])
    assert check() is None
    ScopeStore(db).revoke(user, row["id"], "the programme withdrew the asset")
    assert check() == ("R-SCOPE-REVOKED", "the stored scope was revoked")


def test_a_revoked_scope_refuses_to_load_again():
    db = Database(":memory:")
    db.migrate()
    user = Accounts(db).create_user("owner@example.com", "correct horse", role="owner")
    store = ScopeStore(db)
    row = store.save(user, _signed_document("scope-x"))
    store.revoke(user, row["id"], "no longer authorized")
    with pytest.raises(ScopeRefused, match="revoked"):
        store.load(user, row["id"])
    with pytest.raises(ScopeRefused, match="already revoked"):
        store.revoke(user, row["id"], "again")


def test_a_scope_with_no_row_passes_the_revocation_check():
    db = Database(":memory:")
    db.migrate()
    assert revocation_check(db, "scope-that-never-existed")() is None
