"""The run, pushed live over one open connection.

The run page used to poll the detail endpoint every two seconds. Now the server tails the database
and pushes the status, the items and the audit rows the moment they land, whoever wrote them — the
worker, the brain loop, the orchestrator. The stream opens with a snapshot of what is already on
record and ends when the run reaches a settled status. These tests move a run while a reader is
connected and read what the reader actually received.
"""
import json
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app    # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.runs import RunStore      # noqa: E402
from nawa_core.db.store import Database     # noqa: E402


@pytest.fixture()
def seeded(tmp_path):
    db = Database(str(tmp_path / "stream.sqlite"))
    db.migrate()
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    other = Accounts(db).create_user("other@example.com", "other password 1", "member")
    run = RunStore(db).create(owner, "stream what happens")
    yield db, owner, other, run["id"]
    db.close()


def _read_stream(lines):
    """An SSE byte stream into (event, data) pairs, read until the stream ends itself."""
    events = []
    event = ""
    data = ""
    for line in lines:
        text = line.decode("utf-8") if isinstance(line, bytes) else line
        if text.startswith("event: "):
            event = text[7:].strip()
        elif text.startswith("data: "):
            data = text[6:].strip()
        elif text == "" and event:
            events.append((event, json.loads(data)))
            if event in ("run.end", "run.gone"):
                break
            event, data = "", ""
    return events


def test_the_stream_pushes_the_run_as_it_moves(seeded):
    db, owner, _other, run_id = seeded
    token = Accounts(db).login_as(owner)[0]
    client = TestClient(create_app(db))

    # the run moves while a reader is connected, exactly the way a worker's writes arrive
    def move():
        store = RunStore(db)
        time.sleep(0.2)
        store.set_status(owner, run_id, "running")
        time.sleep(0.6)
        store.add_item(owner, run_id, "engine.item", {"text": "the plan had one task"})
        time.sleep(0.6)
        store.set_status(owner, run_id, "done")

    mover = threading.Thread(target=move)
    mover.start()
    try:
        with client.stream("GET", "/api/runs/" + run_id + "/stream",
                           cookies={"nawa_session": token}) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            events = _read_stream(response.iter_lines())
    finally:
        mover.join()

    statuses = [payload["status"] for event, payload in events if event == "run.status"]
    # the snapshot status first, then every move the mover made, in the order it made them
    assert statuses[0] == "queued"
    assert "running" in statuses
    assert statuses[-1] == "done"

    items = [payload for event, payload in events if event == "run.item"]
    assert len(items) == 1
    assert items[0]["kind"] == "engine.item"
    assert items[0]["payload"]["text"] == "the plan had one task"

    audits = [payload for event, payload in events if event == "run.audit"]
    actions = [a["action"] for a in audits]
    assert "run.create" in actions
    assert actions.count("run.status") >= 2

    chains = [payload for event, payload in events if event == "run.chain"]
    assert chains, "the chain health arrives on its own event"
    assert chains[-1]["chain_ok"] is True

    ends = [payload for event, payload in events if event == "run.end"]
    assert ends == [{"status": "done"}]


def test_a_missing_run_is_refused_before_the_stream_opens(seeded):
    db, owner, _other, _run_id = seeded
    token = Accounts(db).login_as(owner)[0]
    client = TestClient(create_app(db))
    response = client.get("/api/runs/run-nope/stream", cookies={"nawa_session": token})
    assert response.status_code == 404


def test_another_users_run_is_not_readable_on_the_stream(seeded):
    db, _owner, other, run_id = seeded
    token = Accounts(db).login_as(other)[0]
    client = TestClient(create_app(db))
    response = client.get("/api/runs/" + run_id + "/stream", cookies={"nawa_session": token})
    assert response.status_code == 404
    assert "no such run" in response.json()["error"]


def test_the_stream_covers_what_was_already_on_record(seeded):
    db, owner, _other, run_id = seeded
    store = RunStore(db)
    store.set_status(owner, run_id, "running")
    store.add_item(owner, run_id, "engine.item", {"text": "written before anyone watched"})
    token = Accounts(db).login_as(owner)[0]
    client = TestClient(create_app(db))

    def settle():
        time.sleep(0.4)
        store.set_status(owner, run_id, "done")

    settler = threading.Thread(target=settle)
    settler.start()
    try:
        with client.stream("GET", "/api/runs/" + run_id + "/stream",
                           cookies={"nawa_session": token}) as response:
            events = _read_stream(response.iter_lines())
    finally:
        settler.join()

    items = [payload for event, payload in events if event == "run.item"]
    assert len(items) == 1
    assert items[0]["payload"]["text"] == "written before anyone watched"
    statuses = [payload["status"] for event, payload in events if event == "run.status"]
    assert statuses[0] == "running"
