"""Queuing a run, and the two modes it can run in.

`POST /api/runs/<id>/execute` used to queue one thing: a model answer. It now carries a mode, and
`engine` mode drives the real engine, which means it acts on the network inside a scope. So the scope
rule is the point of most of these tests: no scope, an unsigned scope, and an expired scope are all
refused, at the API and again in the worker. The last tests run the worker's engine path for real and
read the rows it wrote.
"""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app                                  # noqa: E402
from nawa_core.api.server import Api                                      # noqa: E402
from nawa_core.db.accounts import Accounts                                # noqa: E402
from nawa_core.db.runs import RunStore                                    # noqa: E402
from nawa_core.db.store import Database                                   # noqa: E402
from nawa_core.gateway.messages import Brain, Completion                   # noqa: E402
from nawa_core.gateway.router import ModelRouter                          # noqa: E402
from nawa_core.scope import Scope, ScopeTarget                            # noqa: E402


def scope_dict(name="local", sign=True, expired=False) -> dict:
    """A scope as JSON, the way a caller posts it.

    `expired` signs a scope that was valid when it was signed and has since run out, which is the
    real case: a scope cannot be signed with an expiry already in the past.
    """
    scope = Scope(id="scope-" + name, name=name, kind="web_research",
                  targets=[ScopeTarget(kind="host", pattern="127.0.0.1", ports=(1,), methods=("GET",))])
    if sign:
        scope.sign("owner:test", datetime.now(timezone.utc) + timedelta(seconds=3600))
        if expired:
            scope.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
    return {
        "id": scope.id,
        "name": scope.name,
        "kind": scope.kind,
        "targets": [{"kind": t.kind, "pattern": t.pattern, "ports": list(t.ports),
                     "methods": list(t.methods)} for t in scope.targets],
        "status": scope.status,
        "signed_by": scope.signed_by,
        "signed_at": scope.signed_at.isoformat() if scope.signed_at else None,
        "expires_at": scope.expires_at.isoformat() if scope.expires_at else None,
    }


class FakeTask:
    """Stands in for the Celery task so the queue hand-off can be read without a broker."""

    def __init__(self) -> None:
        self.id = "task-fake-1"
        self.calls: list[tuple] = []

    def delay(self, *args):
        self.calls.append(args)
        return self


@pytest.fixture()
def seeded(tmp_path, monkeypatch):
    from nawa_core.jobs import tasks as jobs_tasks

    db = Database(str(tmp_path / "execute.sqlite"))
    db.migrate()
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    run = RunStore(db).create(owner, "record what happened")
    fake = FakeTask()
    monkeypatch.setattr(jobs_tasks, "answer_run", fake)
    monkeypatch.setenv("HOME", str(tmp_path))          # the engine's workdir lands in the temp home
    yield db, owner, run["id"], fake
    db.close()


# ---- the API refuses engine mode without a usable scope -------------------------------------

def test_engine_mode_without_a_scope_is_refused(seeded):
    db, owner, run_id, fake = seeded
    status, payload = Api(db).execute_run(owner, run_id, {"mode": "engine"})
    assert status == 400
    assert "needs a signed scope" in payload["error"]
    assert fake.calls == []


def test_an_unsigned_scope_is_refused(seeded):
    db, owner, run_id, fake = seeded
    status, payload = Api(db).execute_run(owner, run_id, {"mode": "engine", "scope": scope_dict(sign=False)})
    assert status == 400
    assert "scope is not signed" in payload["error"]
    assert fake.calls == []


def test_an_expired_scope_is_refused(seeded):
    db, owner, run_id, fake = seeded
    status, payload = Api(db).execute_run(
        owner, run_id, {"mode": "engine", "scope": scope_dict("old", expired=True)})
    assert status == 400
    assert "scope expired" in payload["error"]
    assert fake.calls == []


def test_a_signed_scope_is_queued_and_the_scope_id_is_audited(seeded):
    db, owner, run_id, fake = seeded
    status, payload = Api(db).execute_run(owner, run_id, {"mode": "engine", "scope": scope_dict()})
    assert status == 202, payload
    assert payload["mode"] == "engine"
    dsn, queued_run, user_id, mode, scope = fake.calls[0]
    assert queued_run == run_id and mode == "engine" and scope["id"] == "scope-local"
    rows = [row for row in db.conn.execute("SELECT detail FROM audit_log WHERE action='run.enqueue'")]
    assert rows and "scope-local" in rows[-1][0]


def test_answer_mode_is_still_the_default(seeded):
    db, owner, run_id, fake = seeded
    status, payload = Api(db).execute_run(owner, run_id, {})
    assert status == 202 and payload["mode"] == "answer"
    assert fake.calls[0][3] == "answer" and fake.calls[0][4] is None


def test_an_unknown_mode_is_refused(seeded):
    db, owner, run_id, fake = seeded
    status, payload = Api(db).execute_run(owner, run_id, {"mode": "yolo"})
    assert status == 400 and "unknown mode" in payload["error"]
    assert fake.calls == []


# ---- the same rules over HTTP ----------------------------------------------------------------

def test_the_http_endpoint_refuses_engine_mode_without_a_scope(tmp_path, monkeypatch):
    from nawa_core.jobs import tasks as jobs_tasks

    monkeypatch.setattr(jobs_tasks, "answer_run", FakeTask())
    db = Database(str(tmp_path / "http.sqlite"))
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    with TestClient(create_app(db)) as client:
        token = client.post("/api/login", json={"email": "owner@example.com",
                                               "password": "owner password 1"}).json()["token"]
        headers = {"authorization": "Bearer " + token}
        run = client.post("/api/runs", json={"goal": "look around"}, headers=headers).json()["run"]

        refused = client.post(f"/api/runs/{run['id']}/execute", json={"mode": "engine"}, headers=headers)
        assert refused.status_code == 400, refused.text
        assert "needs a signed scope" in refused.json()["error"]

        queued = client.post(f"/api/runs/{run['id']}/execute",
                             json={"mode": "engine", "scope": scope_dict()}, headers=headers)
        assert queued.status_code == 202, queued.text
        assert queued.json()["mode"] == "engine"
    db.close()


# ---- the worker runs the engine, not a chat reply -------------------------------------------

class TwoStep(Brain):
    """One tool call, then an answer. No model, no network."""

    name = "two-step"
    provider = "scripted"

    def __init__(self) -> None:
        self.step = 0

    def complete(self, messages, tools, role="work"):
        self.step += 1
        if self.step == 1:
            return Completion(tool_calls=[{
                "id": "call-01", "tool": "record_fact",
                "args": {"statement": "the worker ran the engine", "kind": "inference",
                         "confidence": "high"},
            }], model=self.name, provider="scripted", cost_cents=0.0)
        return Completion(text="Recorded one statement.", model=self.name, provider="scripted",
                          cost_cents=0.0)


@pytest.fixture()
def queued(tmp_path, monkeypatch):
    from nawa_core.jobs import tasks as jobs_tasks

    dsn = str(tmp_path / "worker.sqlite")
    db = Database(dsn)
    db.migrate()
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    run = RunStore(db).create(owner, "record what happened when the worker ran")
    db.close()
    monkeypatch.setattr(jobs_tasks, "_router",
                        lambda config=None: ModelRouter({"default": TwoStep()}, budget_cents=10.0))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("NAWA_APPROVAL_TIMEOUT", "1")
    return dsn, run["id"], owner.id


def test_the_worker_in_engine_mode_writes_engine_items(queued):
    from nawa_core.jobs import tasks as jobs_tasks

    dsn, run_id, user_id = queued
    result = jobs_tasks.answer_run.apply(args=[dsn, run_id, user_id, "engine", scope_dict()]).get()
    assert result["status"] == "done", result

    db = Database(dsn)
    owner = Accounts(db).get(user_id)
    runs = RunStore(db)
    kinds = [item["kind"] for item in runs.items(owner, run_id)]
    assert "engine.summary" in kinds and "engine.audit" in kinds
    assert "chat.answer" not in kinds            # engine mode does not go through the chat path
    assert runs.get(owner, run_id)["status"] == "done"
    db.close()


def test_the_worker_refuses_engine_mode_without_a_scope(queued):
    from nawa_core.jobs import tasks as jobs_tasks

    dsn, run_id, user_id = queued
    result = jobs_tasks.answer_run.apply(args=[dsn, run_id, user_id, "engine", None]).get()
    assert result["status"] == "failed"
    assert "needs a signed scope" in result["error"]

    db = Database(dsn)
    owner = Accounts(db).get(user_id)
    runs = RunStore(db)
    assert runs.get(owner, run_id)["status"] == "failed"
    assert [item["kind"] for item in runs.items(owner, run_id)] == ["engine.error"]
    db.close()


def test_the_worker_refuses_an_unsigned_scope_even_if_the_api_would_have(queued):
    from nawa_core.jobs import tasks as jobs_tasks

    dsn, run_id, user_id = queued
    result = jobs_tasks.answer_run.apply(
        args=[dsn, run_id, user_id, "engine", scope_dict(sign=False)]).get()
    assert result["status"] == "failed"
    assert "scope rejected" in result["error"]
