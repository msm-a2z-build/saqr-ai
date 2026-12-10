"""The dashboard chat: a conversation that survives a reload and reaches the model with its history.

The proof that matters here is provider-side: the second turn's request must carry the first turn's
question and answer. A test that only reads the reply would pass on a chat that has no memory at all.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app  # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.store import open_database  # noqa: E402
from nawa_core.gateway.fake import ScriptedBrain  # noqa: E402
from nawa_core.gateway.router import ModelRouter  # noqa: E402

PASSWORD = "pw-1234567890"


def _app(tmp_path, script=None, router=None, no_router=False):
    db = open_database(str(tmp_path / "nawa.db"))
    accounts = Accounts(db)
    owner = accounts.by_email("owner@local") or accounts.create_user("owner@local", PASSWORD, "owner")
    brain = ScriptedBrain(script or [{"final": "first answer"}, {"final": "second answer"}])
    chosen = None if no_router else (router if router is not None
                                     else ModelRouter({"default": brain}))
    app = create_app(db, router=chosen)
    client = TestClient(app)
    token = client.post("/api/login", json={"email": "owner@local", "password": PASSWORD}).json()["token"]
    return client, {"authorization": "Bearer " + token}, brain, db, owner


def _send(client, headers, thread_id, text):
    with client.stream("POST", f"/api/chat/threads/{thread_id}/messages", json={"message": text},
                       headers=headers) as response:
        return response.status_code, "".join(response.iter_text())


def test_a_second_turn_sends_the_first_turn_to_the_model(tmp_path):
    client, headers, brain, _db, _owner = _app(tmp_path)
    thread = client.post("/api/chat/threads", json={"title": ""}, headers=headers).json()
    _send(client, headers, thread["id"], "what is in my evidence store?")
    _send(client, headers, thread["id"], "and the second question?")

    assert len(brain.transcript) == 2
    second = brain.transcript[1]["messages"]
    assert [m["role"] for m in second] == ["system", "user", "assistant", "user"]
    assert second[1]["content"] == "what is in my evidence store?"
    assert second[2]["content"] == "first answer"
    assert second[3]["content"] == "and the second question?"


def test_the_conversation_is_stored_in_order_and_survives_a_reload(tmp_path):
    client, headers, _brain, db, owner = _app(tmp_path)
    thread = client.post("/api/chat/threads", json={"title": ""}, headers=headers).json()
    _send(client, headers, thread["id"], "first question")
    _send(client, headers, thread["id"], "second question")

    fresh = TestClient(create_app(db, router=ModelRouter({"default": ScriptedBrain([])})))
    token = fresh.post("/api/login", json={"email": "owner@local", "password": PASSWORD}).json()["token"]
    read = fresh.get(f"/api/chat/threads/{thread['id']}",
                     headers={"authorization": "Bearer " + token}).json()
    assert [(m["role"], m["content"]) for m in read["messages"]] == [
        ("user", "first question"), ("assistant", "first answer"),
        ("user", "second question"), ("assistant", "second answer")]
    assert read["title"] == "first question"
    assert [item["id"] for item in fresh.get("/api/chat/threads",
                                            headers={"authorization": "Bearer " + token}).json()["threads"]] \
        == [thread["id"]]


def test_a_conversation_belongs_to_the_person_who_started_it(tmp_path):
    client, headers, _brain, db, _owner = _app(tmp_path)
    thread = client.post("/api/chat/threads", json={"title": ""}, headers=headers).json()
    Accounts(db).create_user("someone@local", PASSWORD, "viewer")
    other = client.post("/api/login", json={"email": "someone@local", "password": PASSWORD}).json()["token"]
    other_headers = {"authorization": "Bearer " + other}
    assert client.get(f"/api/chat/threads/{thread['id']}", headers=other_headers).status_code == 404
    status, _ = _send(client, other_headers, thread["id"], "hello")
    assert status == 404
    assert client.get("/api/chat/threads", headers=other_headers).json()["threads"] == []


def test_with_no_model_connected_the_chat_says_so_and_stores_nothing(tmp_path):
    client, headers, _brain, db, owner = _app(tmp_path, no_router=True)
    thread = client.post("/api/chat/threads", json={"title": ""}, headers=headers).json()
    status, _ = _send(client, headers, thread["id"], "anyone there?")
    assert status == 409
    from nawa_core.chat import Chat

    assert Chat(db, router=None).messages(owner, thread["id"]) == []


def test_a_provider_failure_keeps_the_question_and_reports_the_error(tmp_path):
    client, headers, _brain, db, owner = _app(tmp_path, router=ModelRouter(
        {"default": ScriptedBrain([])}), script=[])
    # a brain that errors on the first call
    class Broken:
        name = "broken"

        def complete(self, messages, tools, role="work"):
            from nawa_core.gateway.messages import Completion

            return Completion(error="provider said no", model="broken", provider="broken")

    broken = TestClient(create_app(db, router=ModelRouter({"default": Broken()})))
    token = broken.post("/api/login", json={"email": "owner@local", "password": PASSWORD}).json()["token"]
    h = {"authorization": "Bearer " + token}
    thread = broken.post("/api/chat/threads", json={"title": ""}, headers=h).json()
    with broken.stream("POST", f"/api/chat/threads/{thread['id']}/messages",
                       json={"message": "will this survive?"}, headers=h) as response:
        body = "".join(response.iter_text())
    assert "event: error" in body and "provider said no" in body
    from nawa_core.chat import Chat

    stored = Chat(db, router=None).messages(owner, thread["id"])
    assert [(m["role"], m["content"]) for m in stored] == [("user", "will this survive?")]
