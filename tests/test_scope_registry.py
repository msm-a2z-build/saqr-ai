"""The scope registry and the resume path: authority is a row, and a run reloads it before it acts.

What these tests prove, and where the proof comes from:

- the scope is stored once, with the hash of the document that was signed, and the run holds the id;
- a document edited after it was signed is refused, and an expired window is refused, both with the
  reason, before any tool runs;
- the full resume: a brain run stops because it needs an account, a person allows the request through
  the API, the run is queued again by itself, reloads its own scope row, and finishes on the finding.

The queue in the last test is inline, so the worker really runs; the model and the planner are
scripted, and that is what they prove.
"""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.approvals import ApprovalStore  # noqa: E402
from nawa_core.db.runs import RunStore  # noqa: E402
from nawa_core.db.scopes import ScopeRefused, ScopeStore  # noqa: E402
from nawa_core.db.store import open_database  # noqa: E402
from nawa_core.scope import Scope, ScopeTarget  # noqa: E402
from nawa_core.tools.base import ToolResult, ToolSpec  # noqa: E402
from nawa_core.tools.registry import ToolRegistry  # noqa: E402


def _document(hours: float = 2.0) -> dict:
    scope = Scope(id="s1", name="engagement", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="example.com")])
    scope.sign("op", datetime.now(timezone.utc) + timedelta(hours=hours))
    return {"id": scope.id, "name": scope.name, "kind": scope.kind,
            "targets": [{"kind": t.kind, "pattern": t.pattern} for t in scope.targets],
            "status": "signed", "signed_by": scope.signed_by,
            "signed_at": scope.signed_at.isoformat(), "expires_at": scope.expires_at.isoformat()}


def _db(tmp_path):
    db = open_database(str(tmp_path / "scope.sqlite"))
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    return db, owner


def test_a_scope_is_a_row_and_the_run_holds_the_reference(tmp_path):
    db, owner = _db(tmp_path)
    store = ScopeStore(db)
    stored = store.save(owner, _document())

    run = RunStore(db).create(owner, "prove it")
    RunStore(db).attach_scope(owner, run["id"], stored["id"])

    assert RunStore(db).get(owner, run["id"])["scope_id"] == stored["id"]
    assert stored["content_hash"].startswith("sha256:")
    assert json.loads(stored["document"])["id"] == "s1"
    assert store.for_run(owner, run["id"])["id"] == stored["id"]
    assert store.load(owner, stored["id"]).id == "s1"


def test_a_document_edited_after_signing_is_refused(tmp_path):
    db, owner = _db(tmp_path)
    store = ScopeStore(db)
    stored = store.save(owner, _document())
    db.conn.execute("UPDATE scopes SET document = ? WHERE id = ?",
                    (stored["document"].replace("example.com", "attacker.example"), stored["id"]))
    db.conn.commit()

    with pytest.raises(ScopeRefused) as refused:
        store.load(owner, stored["id"])
    assert "no longer matches what was signed" in str(refused.value)


def test_an_expired_window_is_refused(tmp_path):
    db, owner = _db(tmp_path)
    store = ScopeStore(db)
    stored = store.save(owner, _document())
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    db.conn.execute("UPDATE scopes SET expires_at = ? WHERE id = ?", (past, stored["id"]))
    db.conn.commit()

    with pytest.raises(ScopeRefused) as refused:
        store.load(owner, stored["id"])
    assert "expired at" in str(refused.value)


def test_a_scope_that_is_not_signed_is_not_authority(tmp_path):
    db, owner = _db(tmp_path)
    document = _document()
    document["status"] = "draft"

    with pytest.raises(Exception) as refused:
        ScopeStore(db).save(owner, document)
    assert "sign" in str(refused.value).lower()


# ---------------------------------------------------------------- the resume, end to end
class Flag:
    spec = ToolSpec("flag", "record a critical finding", frozenset({"report.write"}), {})

    def run(self, call, ctx):
        fact = ctx.evidence.add_fact(ctx.run_id, "the staging host serves .env", kind="inference")
        ctx.evidence.add_finding(ctx.run_id, "served .env", "critical", "reachable", [fact])
        return ToolResult(ok=True, output={"fact": fact})


class InlineQueue:
    """A queue that runs the task where it stands, so the worker path is real and not a stub."""

    def __init__(self, task) -> None:
        self.task = task          # the celery task object, so the real worker body runs
        self.calls: list[list] = []

    def delay(self, *args, **kwargs):
        self.calls.append(list(args))
        outcome = self.task.apply(args=list(args))
        return type("Queued", (), {"id": "task-inline", "result": outcome.get()})()


def test_a_person_allows_the_account_and_the_run_resumes_on_its_own_scope(tmp_path, monkeypatch):
    pytest.importorskip("celery")
    from nawa_core.api.server import Api
    from nawa_core.engine import executor
    from nawa_core.gateway.failover import FailoverRouter
    from nawa_core.gateway.fake import ScriptedBrain
    from nawa_core.jobs import tasks as jobs_tasks

    blocked = {"goal": "read the customer portal",
               "tasks": [{"id": "t1", "title": "sign in to the customer portal as the auditor",
                          "acceptance": "the audit log is read", "needs": "account"}]}
    workable = {"goal": "prove what the staging host exposes",
                "tasks": [{"id": "t1", "title": "check the staging host",
                           "acceptance": "a finding cites a fact"}]}
    brain = ScriptedBrain([{"final": json.dumps(blocked)}, {"final": json.dumps(workable)},
                           {"tool": "flag"}, {"final": "recorded"}])
    monkeypatch.setattr(jobs_tasks, "_router", lambda config=None: FailoverRouter({"work": [("scripted", brain)]}))
    monkeypatch.setattr(executor, "default_registry", lambda: ToolRegistry([Flag()]))
    monkeypatch.setattr(jobs_tasks, "answer_run", InlineQueue(jobs_tasks.answer_run))

    db, owner = _db(tmp_path)
    api = Api(db)
    run = RunStore(db).create(owner, "read the customer portal")
    status, payload = api.execute_run(owner, run["id"], {"mode": "brain", "scope": _document()})
    assert status == 202, payload
    scope_row = ScopeStore(db).for_run(owner, run["id"])
    assert RunStore(db).get(owner, run["id"])["status"] == "waiting"

    pending = ApprovalStore(db).pending(owner)
    assert len(pending) == 1 and pending[0]["tool"] == "account"
    assert pending[0]["run_id"] == run["id"]

    status, answer = api.decide_approval(owner, pending[0]["id"], {"decision": "allow"})
    assert status == 200, answer
    assert answer["resume"]["queued"] is True, answer
    assert answer["resume"]["scope"] == scope_row["id"]

    fresh = RunStore(db).get(owner, run["id"])
    assert fresh["status"] == "done", fresh["status"]
    kinds = [item["kind"] for item in RunStore(db).items(owner, run["id"])]
    assert "brain.round" in kinds and "brain.summary" in kinds
    summary = [item for item in RunStore(db).items(owner, run["id"]) if item["kind"] == "brain.summary"]
    assert len(summary) == 2, "one summary for the stop, one for the resumed run"
    assert summary[0]["payload"]["stopped_because"] == "needs_account"
    assert summary[-1]["payload"]["stopped_because"] == "critical_finding_proven"
    actions = [row["action"] for row in db.conn.execute("SELECT action FROM audit_log")]
    assert "scope.record" in actions and "run.resume" in actions
    # the resumed worker was handed the reference and the granted account, not a scope document
    resumed = jobs_tasks.answer_run.calls[-1]
    assert resumed[4] == scope_row["id"] and resumed[6] == [pending[0]["target"]]


def test_a_resume_is_blocked_when_the_scope_expired_while_it_waited(tmp_path, monkeypatch):
    pytest.importorskip("celery")
    from nawa_core.api.server import Api
    from nawa_core.engine import executor
    from nawa_core.gateway.failover import FailoverRouter
    from nawa_core.gateway.fake import ScriptedBrain
    from nawa_core.jobs import tasks as jobs_tasks

    blocked = {"goal": "read the customer portal",
               "tasks": [{"id": "t1", "title": "sign in as the auditor", "acceptance": "read",
                          "needs": "account"}]}
    brain = ScriptedBrain([{"final": json.dumps(blocked)}])
    monkeypatch.setattr(jobs_tasks, "_router", lambda config=None: FailoverRouter({"work": [("scripted", brain)]}))
    monkeypatch.setattr(executor, "default_registry", lambda: ToolRegistry([Flag()]))
    queue = InlineQueue(jobs_tasks.answer_run)
    monkeypatch.setattr(jobs_tasks, "answer_run", queue)

    db, owner = _db(tmp_path)
    api = Api(db)
    run = RunStore(db).create(owner, "read the customer portal")
    api.execute_run(owner, run["id"], {"mode": "brain", "scope": _document()})
    scope_row = ScopeStore(db).for_run(owner, run["id"])
    past = (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()
    db.conn.execute("UPDATE scopes SET expires_at = ? WHERE id = ?", (past, scope_row["id"]))
    db.conn.commit()

    pending = ApprovalStore(db).pending(owner)
    status, answer = api.decide_approval(owner, pending[0]["id"], {"decision": "allow"})

    assert status == 200
    assert answer["resume"]["queued"] is False
    assert "expired" in answer["resume"]["reason"]
    assert len(queue.calls) == 1, "the run was queued again on a scope that had expired"
    assert RunStore(db).get(owner, run["id"])["status"] == "waiting"
