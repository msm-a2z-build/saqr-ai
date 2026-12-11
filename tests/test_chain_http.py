"""The chain's HTTP surface: start inside a signed scope, wait for the ask, answer it,
stop the walk, and read the catalog's shape.

The full walk runs here against a scripted router — hundreds of real steps, the real
account gate, the real scope guard. If the chain works over HTTP, the person's
promise holds: hand it a domain and it walks.
"""
import json
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app    # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.scopes import ScopeStore  # noqa: E402
from nawa_core.db.store import Database     # noqa: E402
from nawa_core.gateway.messages import Completion  # noqa: E402


class ScriptedRouter:
    """A router whose answers are one honest record, every step — and a small pause,
    so a test can catch the walk mid-stride instead of after it."""

    spent_cents = 0.0

    def complete(self, role, messages, tools):  # noqa: ARG002
        time.sleep(0.005)
        return Completion(text=json.dumps({
            "summary": "the step ran and observed the target",
            "flags": {"webapp": True, "auth": True, "cookies": True, "forms": True},
            "findings": [],
            "needs_accounts": None,
            "next_hint": "",
        }), model="scripted", provider="test", cost_cents=0.0)


@pytest.fixture()
def env(tmp_path):
    db = Database(str(tmp_path / "chain.sqlite"))
    db.migrate()
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    token = Accounts(db).login_as(owner)[0]
    document = {
        "id": "s-chain", "name": "chain engagement", "kind": "security_engagement",
        "targets": [{"kind": "host", "pattern": "example.com",
                     "ports": [80, 443], "methods": ["GET", "HEAD"]}],
        "status": "signed", "signed_by": "owner",
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=2)).isoformat(),
    }
    scope_row = ScopeStore(db).save(owner, document)
    client = TestClient(create_app(db, router=ScriptedRouter()))
    yield {"db": db, "owner": owner, "token": token,
           "client": client, "scope_id": scope_row["id"]}
    db.close()


def _auth(token):
    return {"Authorization": "Bearer " + token}


def _wait_for(client, run_id, status, timeout=15.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        payload = client.get("/api/chain/" + run_id, headers=_auth_token).json()
        if payload.get("status") == status:
            return payload
        time.sleep(0.1)
    return payload


class TestChainHttp:
    def test_the_catalog_reports_its_honest_shape(self, env):
        payload = env["client"].get("/api/chain/catalog", headers=_auth(env["token"])).json()
        assert payload["steps"] >= 800
        assert payload["phases"] == 11
        assert payload["account_steps"] > 100
        # the vocabulary rides with the catalog, so the screen never invents a flag
        assert "webapp" in payload["flag_vocabulary"]
        assert all(isinstance(v, str) and v for v in payload["flag_vocabulary"].values())

    def test_start_without_a_scope_is_refused(self, env):
        response = env["client"].post("/api/chain/start", headers=_auth(env["token"]),
                                      json={"target": "example.com"})
        assert response.status_code == 400
        assert "scope" in response.json()["error"].lower()

    def test_a_target_outside_the_scope_is_refused(self, env):
        response = env["client"].post("/api/chain/start", headers=_auth(env["token"]),
                                      json={"target": "stranger.example",
                                            "scope_id": env["scope_id"]})
        assert response.status_code == 400
        assert "never walks outside" in response.json()["error"]

    def test_the_full_walk_starts_asks_and_resumes(self, env):
        client = env["client"]
        response = client.post("/api/chain/start", headers=_auth(env["token"]),
                               json={"target": "example.com",
                                     "scope_id": env["scope_id"],
                                     "notes": "the operator's own words"})
        assert response.status_code == 202
        run_id = response.json()["run_id"]
        assert response.json()["plan_size"] >= 800

        global _auth_token
        _auth_token = _auth(env["token"])
        awaiting = _wait_for(client, run_id, "awaiting_credentials")
        assert awaiting["status"] == "awaiting_credentials"
        assert awaiting["waiting_step"], "the ask names the step that stopped the walk"
        assert "needs" in awaiting and awaiting["needs"]

        answer = client.post(f"/api/chain/{run_id}/credentials",
                             headers=_auth_token,
                             json={"credentials": [{"kind": "web",
                                                    "username": "tester",
                                                    "password": "secret 123"}]})
        assert answer.status_code == 200
        assert answer.json()["was_waiting"] is True

        # the walk moves again: it either runs, asks for the next role, or finishes —
        # every one of those is the honest continuation
        time.sleep(1.0)
        state = client.get("/api/chain/" + run_id, headers=_auth_token,
                           params={"include_steps": "false"}).json()
        assert state["status"] in {"running", "awaiting_credentials", "completed"}

        client.post(f"/api/chain/{run_id}/cancel", headers=_auth_token)
        ended = _wait_for(client, run_id, "canceled", timeout=15)
        assert ended["status"] == "canceled"
        assert ended["done"] >= 1, "steps actually ran before the stop"
        assert len(ended["events"]) > 0

    def test_an_unknown_run_is_a_404(self, env):
        client = env["client"]
        assert client.get("/api/chain/chain-nope", headers=_auth(env["token"])).status_code == 404
        assert client.post("/api/chain/chain-nope/cancel",
                           headers=_auth(env["token"])).status_code == 404
        assert client.post("/api/chain/chain-nope/credentials",
                           headers=_auth(env["token"]),
                           json={"credentials": [{"kind": "web", "username": "u",
                                                  "password": "p"}]}).status_code == 404

    def test_an_empty_credentials_answer_is_refused(self, env):
        client = env["client"]
        start = client.post("/api/chain/start", headers=_auth(env["token"]),
                            json={"target": "example.com", "scope_id": env["scope_id"]})
        run_id = start.json()["run_id"]
        global _auth_token
        _auth_token = _auth(env["token"])
        _wait_for(client, run_id, "awaiting_credentials")
        empty = client.post(f"/api/chain/{run_id}/credentials", headers=_auth_token,
                            json={"credentials": []})
        assert empty.status_code == 400

    def test_the_stream_announces_the_ask_and_the_end(self, env):
        client = env["client"]
        start = client.post("/api/chain/start", headers=_auth(env["token"]),
                            json={"target": "example.com", "scope_id": env["scope_id"]})
        run_id = start.json()["run_id"]
        global _auth_token
        _auth_token = _auth(env["token"])
        time.sleep(0.3)
        client.post(f"/api/chain/{run_id}/cancel", headers=_auth_token)

        events = []
        with client.stream("GET", f"/api/chain/{run_id}/stream",
                           headers=_auth_token) as response:
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("text/event-stream")
            event, data = "", ""
            for line in response.iter_lines():
                text = line.decode("utf-8") if isinstance(line, bytes) else line
                if text.startswith("event: "):
                    event = text[7:].strip()
                elif text.startswith("data: "):
                    data = text[6:].strip()
                elif text == "" and event:
                    events.append((event, json.loads(data)))
                    if event in ("chain.end", "chain.gone"):
                        break
                    event, data = "", ""
        assert events, "the stream said something"
        assert events[-1][0] == "chain.end"
        assert events[-1][1]["status"] == "canceled"


_auth_token = None
