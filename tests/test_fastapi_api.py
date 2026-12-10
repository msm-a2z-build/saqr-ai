"""The FastAPI surface: same contract as before, now typed and validated.

These tests run the ASGI app in process through FastAPI's TestClient, so they cover the Pydantic
models, the session dependency, the error shape and the SSE stream. The standard-library server
keeps its own tests in `test_api.py`; both stacks are held to the same behaviour while both exist.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app                            # noqa: E402
from nawa_core.db.accounts import Accounts                          # noqa: E402
from nawa_core.db.approvals import ApprovalStore                    # noqa: E402
from nawa_core.db.runs import RunStore                              # noqa: E402
from nawa_core.db.store import Database                             # noqa: E402
from nawa_core.gateway.failover import FailoverRouter               # noqa: E402
from nawa_core.gateway.messages import Brain, Completion            # noqa: E402


class StreamingBrain(Brain):
    def complete(self, messages, tools, role="work"):
        return Completion(text="one two three", model="fake", provider="fake")

    def stream(self, messages, tools, role="work"):
        for piece in ("one ", "two ", "three"):
            yield piece


@pytest.fixture()
def client():
    db = Database(":memory:")
    db.migrate()
    accounts = Accounts(db)
    accounts.create_user("owner@example.com", "owner password 1", "owner")
    accounts.create_user("member@example.com", "member password 1", "member")
    router = FailoverRouter({"work": [("fake:model", StreamingBrain())]})
    app = create_app(db, router=router)
    with TestClient(app) as test_client:
        test_client.db = db
        yield test_client


def sign_in(client: TestClient, email="owner@example.com", password="owner password 1") -> dict:
    response = client.post("/api/login", json={"email": email, "password": password})
    assert response.status_code == 200, response.text
    return {"authorization": "Bearer " + response.json()["token"]}


def test_login_sets_a_cookie_and_me_uses_it(client):
    response = client.post("/api/login", json={"email": "owner@example.com", "password": "owner password 1"})
    assert response.status_code == 200
    assert "nawa_session" in response.cookies
    me = client.get("/api/me")            # no header: the cookie carries the session
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "owner@example.com"
    assert "run:create" in me.json()["permissions"]

    bad = client.post("/api/login", json={"email": "owner@example.com", "password": "wrong password"})
    assert bad.status_code == 401
    assert "error" in bad.json() and "detail" not in bad.json()


def test_validation_failures_keep_the_error_shape(client):
    assert client.get("/api/runs").status_code == 401      # no session yet
    headers = sign_in(client)
    empty = client.post("/api/runs", json={"goal": ""}, headers=headers)
    assert empty.status_code == 400
    assert empty.json()["error"].startswith("goal:")
    missing = client.post("/api/runs", json={}, headers=headers)
    assert missing.status_code == 400 and "error" in missing.json()


def test_runs_are_created_read_and_isolated(client):
    owner = sign_in(client)
    member = sign_in(client, "member@example.com", "member password 1")
    created = client.post("/api/runs", json={"goal": "prove the API on FastAPI"}, headers=owner)
    assert created.status_code == 201
    run_id = created.json()["run"]["id"]

    detail = client.get(f"/api/runs/{run_id}", headers=owner)
    assert detail.status_code == 200
    assert detail.json()["run"]["goal"] == "prove the API on FastAPI"
    assert detail.json()["items"] == []

    # the member gets the same answer as for a run that does not exist
    assert client.get(f"/api/runs/{run_id}", headers=member).status_code == 404
    assert client.get("/api/runs/run_doesnotexist", headers=member).status_code == 404
    assert [row["id"] for row in client.get("/api/runs", headers=owner).json()["runs"]] == [run_id]


def test_a_run_exposes_its_audit_chain(client):
    headers = sign_in(client)
    run_id = client.post("/api/runs", json={"goal": "audited"}, headers=headers).json()["run"]["id"]
    audit = client.get(f"/api/runs/{run_id}/audit", headers=headers)
    assert audit.status_code == 200
    entries = audit.json()["audit"]
    assert entries[0]["action"] == "run.create"
    assert entries[-1]["chain_ok"] is True and entries[-1]["broken_at"] is None


def test_approvals_are_listed_and_decided_once(client):
    headers = sign_in(client)
    owner = Accounts(client.db).by_email("owner@example.com")
    approval = ApprovalStore(client.db).request(owner, "http.request", "net:fetch", "fetch a page")

    pending = client.get("/api/approvals", headers=headers).json()["pending"]
    assert [row["id"] for row in pending] == [approval["id"]]

    allowed = client.post(f"/api/approvals/{approval['id']}",
                          json={"decision": "allow", "note": "go ahead"}, headers=headers)
    assert allowed.status_code == 200
    assert allowed.json()["approval"]["status"] == "allowed"
    assert client.get("/api/approvals", headers=headers).json()["pending"] == []

    again = client.post(f"/api/approvals/{approval['id']}", json={"decision": "deny"}, headers=headers)
    assert again.status_code == 409

    bad = client.post(f"/api/approvals/{approval['id']}", json={"decision": "maybe"}, headers=headers)
    assert bad.status_code == 400


def test_chat_streams_and_records_a_run(client):
    headers = sign_in(client)
    chunks = []
    with client.stream("POST", "/api/chat", json={"message": "what can you do?"}, headers=headers) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        for line in response.iter_lines():
            if line:
                chunks.append(line)
    body = "\n".join(chunks)
    assert "event: delta" in body and "event: done" in body
    assert "one " in body and "three" in body

    runs = client.get("/api/runs", headers=headers).json()["runs"]
    assert len(runs) == 1 and runs[0]["status"] == "done"
    items = client.get(f"/api/runs/{runs[0]['id']}", headers=headers).json()["items"]
    assert [item["kind"] for item in items] == ["chat.question", "chat.answer"]
    assert items[1]["payload"]["text"] == "one two three"


def test_executing_a_run_queues_it_and_reports_a_dead_broker(client, monkeypatch):
    headers = sign_in(client)
    run_id = client.post("/api/runs", json={"goal": "queue me"}, headers=headers).json()["run"]["id"]

    from nawa_core.jobs import tasks as jobs_tasks

    class Queued:
        id = "task-1234"

    monkeypatch.setattr(jobs_tasks.answer_run, "delay", lambda *args: Queued())
    accepted = client.post(f"/api/runs/{run_id}/execute", headers=headers)
    assert accepted.status_code == 202
    assert accepted.json() == {"run_id": run_id, "task_id": "task-1234", "status": "queued",
                                  "mode": "answer", "agent": None}
    actions = [row["action"] for row in client.db.conn.execute("SELECT action FROM audit_log")]
    assert "run.enqueue" in actions

    def dead_broker(*args):
        raise ConnectionError("connection refused")

    monkeypatch.setattr(jobs_tasks.answer_run, "delay", dead_broker)
    broken = client.post(f"/api/runs/{run_id}/execute", headers=headers)
    assert broken.status_code == 503
    assert "not reachable" in broken.json()["error"]

    # somebody else's run cannot be queued, and does not even confirm it exists
    member = sign_in(client, "member@example.com", "member password 1")
    assert client.post(f"/api/runs/{run_id}/execute", headers=member).status_code == 404


def test_the_dashboard_and_the_schema_are_served(client):
    page = client.get("/")
    assert page.status_code == 200
    assert "Saqr AI" in page.text
    # the first pages are still reachable under /legacy until the port is finished
    assert client.get("/legacy/models.html").status_code == 200
    assert client.get("/legacy/approvals.html").status_code == 200
    schema = client.get("/api/openapi.json").json()
    assert "/api/runs" in schema["paths"] and "/api/chat" in schema["paths"]
    assert json.dumps(schema).count("goal") >= 1
