"""The fallback chain: a model that ran out is passed over, the run keeps going, and the record says so.

Two kinds of proof live here and the difference is stated on purpose:

- the chain itself against brains in the same process: every branch, deterministic;
- the chain against a real HTTP server that speaks the OpenAI protocol, through the real adapter,
  so a real 429 with a real quota body travels the real request path and a real HTTP client.

The server in the second group is local. It is not a provider's quota and nothing here spends
money; what it proves is that a 429 arriving over the wire is classified, the chain moves, the
next model answers, and the failed one is not asked again on the next step.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app  # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.store import open_database  # noqa: E402
from nawa_core.gateway.factory import build_failover_router  # noqa: E402
from nawa_core.gateway.failover import FailoverRouter  # noqa: E402
from nawa_core.gateway.fake import ScriptedBrain  # noqa: E402
from nawa_core.gateway.messages import Brain, Completion  # noqa: E402
from nawa_core.gateway.openai_compat import OpenAICompatBrain  # noqa: E402

PASSWORD = "pw-1234567890"


class Broken(Brain):
    """A provider that answers with an error, which is what a quota and a rate limit look like."""

    def __init__(self, name: str = "broken", error: str = "insufficient_quota: exceeded your current quota",
                 status: int | None = 429) -> None:
        self.name = name
        self.error = error
        self.status = status
        self.calls = 0

    def complete(self, messages, tools, role="work") -> Completion:
        self.calls += 1
        return Completion(error=self.error, model=self.name, provider=self.name, status=self.status)


class Good(Brain):
    def __init__(self, name: str = "good") -> None:
        self.name = name
        self.calls = 0

    def complete(self, messages, tools, role="work") -> Completion:
        self.calls += 1
        return Completion(text="answered by " + self.name, model=self.name, provider=self.name)


# ---------------------------------------------------------------- the chain, in process
def test_a_model_that_ran_out_is_not_asked_again_on_the_next_step():
    dead, alive = Broken("claude"), Good("gpt")
    router = FailoverRouter({"work": [("claude", dead), ("gpt", alive)]})

    first = router.complete("work", [], [])
    second = router.complete("work", [], [])

    assert first.text == second.text == "answered by gpt"
    assert dead.calls == 1, "the exhausted model was asked again on the next step"
    assert alive.calls == 2


def test_the_record_names_the_model_it_passed_over_and_why():
    dead, alive = Broken("claude"), Good("gpt")
    router = FailoverRouter({"work": [("claude", dead), ("gpt", alive)]})
    router.complete("work", [], [])

    completion = router.complete("work", [], [])

    skipped = [a for a in completion.attempts if a["reason"] == "skipped"]
    assert skipped and skipped[0]["label"] == "claude" and "quota_exhausted" in skipped[0]["error"]
    assert router.cooldowns()["claude"]["reason"] == "quota_exhausted"


def test_a_model_comes_back_when_its_stay_out_expires():
    now = [1000.0]
    dead, alive = Broken("claude"), Good("gpt")
    router = FailoverRouter({"work": [("claude", dead), ("gpt", alive)]}, clock=lambda: now[0])

    router.complete("work", [], [])
    now[0] += router.cooldown["quota_exhausted"] - 1
    router.complete("work", [], [])
    assert dead.calls == 1, "it was tried again before its stay-out ended"

    now[0] += 2
    router.complete("work", [], [])
    assert dead.calls == 2, "it never came back after its stay-out ended"


def test_a_rate_limit_clears_sooner_than_an_exhausted_quota():
    router = FailoverRouter({"work": [("a", Good("a"))]})
    assert router.cooldown["rate_limited"] < router.cooldown["quota_exhausted"]

    router = FailoverRouter({"work": [("a", Broken("a", "429 Too Many Requests", 429)),
                                      ("b", Good("b"))]})
    router.complete("work", [], [])
    assert router.cooldowns()["a"]["reason"] == "rate_limited"


def test_the_only_model_in_the_chain_is_still_tried():
    """Being out is a reason to prefer another model, never a reason to skip work entirely."""
    dead = Broken("only")
    router = FailoverRouter({"work": [("only", dead)]})
    router.complete("work", [], [])
    second = router.complete("work", [], [])
    assert dead.calls == 2
    assert second.error is not None


# ---------------------------------------------------------------- the chain, over real HTTP
class Provider:
    """A real HTTP server on the loopback, answering like an OpenAI-compatible provider."""

    def __init__(self, status: int, body: dict) -> None:
        self.status, self.body = status, body
        self.hits = 0
        self.seen: dict = {}
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the stdlib name
                provider.hits += 1
                length = int(self.headers.get("content-length") or 0)
                provider.seen = json.loads(self.rfile.read(length) or b"{}")
                payload = json.dumps(provider.body).encode()
                self.send_response(provider.status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args) -> None:  # keep the test output clean
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = "http://127.0.0.1:%d/v1" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def brain(self, provider: str, model: str = "m-1") -> OpenAICompatBrain:
        return OpenAICompatBrain(model, base_url=self.base_url, api_key="test-key", provider=provider)

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


ANSWER = {"choices": [{"message": {"content": "answered by the backup"}}],
          "usage": {"prompt_tokens": 5, "completion_tokens": 4}}
QUOTA = {"error": {"message": "You exceeded your current quota, please check your plan and billing",
                   "type": "insufficient_quota", "code": "insufficient_quota"}}
RATE = {"error": {"message": "Rate limit reached for requests per minute", "type": "requests"}}


@pytest.fixture
def quota_provider():
    provider = Provider(429, QUOTA)
    yield provider
    provider.close()


@pytest.fixture
def rate_provider():
    provider = Provider(429, RATE)
    yield provider
    provider.close()


@pytest.fixture
def backup_provider():
    provider = Provider(200, ANSWER)
    yield provider
    provider.close()


def test_a_real_429_with_a_quota_body_moves_down_the_chain(quota_provider, backup_provider):
    moves = []
    router = FailoverRouter({"work": [("quota", quota_provider.brain("quota")),
                                      ("backup", backup_provider.brain("backup"))]},
                            on_move=moves.append)

    completion = router.complete("work", [], [])

    assert completion.error is None
    assert completion.text == "answered by the backup"
    assert moves and moves[0]["reason"] == "quota_exhausted" and moves[0]["to"] == "backup"
    assert quota_provider.seen["model"] == "m-1", "the request never reached the first provider"
    assert router.last_label == "backup:m-1"


def test_the_failed_provider_is_not_asked_again_over_the_wire(quota_provider, backup_provider):
    router = FailoverRouter({"work": [("quota", quota_provider.brain("quota")),
                                      ("backup", backup_provider.brain("backup"))]})
    router.complete("work", [], [])
    router.complete("work", [], [])

    assert quota_provider.hits == 1, "the exhausted provider was called again on the next step"
    assert backup_provider.hits == 2


def test_a_real_rate_limit_is_told_apart_from_a_quota(rate_provider, backup_provider):
    router = FailoverRouter({"work": [("rate", rate_provider.brain("rate")),
                                      ("backup", backup_provider.brain("backup"))]})
    completion = router.complete("work", [], [])
    assert completion.text == "answered by the backup"
    assert router.moves[0].reason == "rate_limited"


# ---------------------------------------------------------------- the conversation says who answered
def _chat_app(tmp_path, router):
    db = open_database(str(tmp_path / "nawa.db"))
    accounts = Accounts(db)
    accounts.by_email("owner@local") or accounts.create_user("owner@local", PASSWORD, "owner")
    client = TestClient(create_app(db, router=router))
    token = client.post("/api/login", json={"email": "owner@local", "password": PASSWORD}).json()["token"]
    return client, {"authorization": "Bearer " + token}, db


def _failover_chat():
    dead = Broken("claude")
    return FailoverRouter({"work": [("claude", dead),
                                    ("backup", ScriptedBrain([{"final": "second model answered"}]))]}), dead


def test_the_conversation_stores_the_model_that_answered(tmp_path):
    router, _dead = _failover_chat()
    client, headers, db = _chat_app(tmp_path, router)
    thread = client.post("/api/chat/threads", json={"title": ""}, headers=headers).json()

    with client.stream("POST", f"/api/chat/threads/{thread['id']}/messages",
                       json={"message": "which model answered this?"}, headers=headers) as response:
        wire = "".join(response.iter_text())

    assert "second model answered" in wire
    assert "event: model.failover" in wire, "the move was not shown to the reader"
    read = client.get(f"/api/chat/threads/{thread['id']}", headers=headers).json()
    assistant = [m for m in read["messages"] if m["role"] == "assistant"]
    assert assistant and assistant[0]["model"] == "backup", assistant
    rows = db.conn.execute("SELECT detail FROM audit_log WHERE action='model.failover'").fetchall()
    assert rows and "quota_exhausted" in rows[0]["detail"]


def test_a_second_message_does_not_pay_the_failed_model_again(tmp_path):
    router, dead = _failover_chat()
    client, headers, _db = _chat_app(tmp_path, router)
    thread = client.post("/api/chat/threads", json={"title": ""}, headers=headers).json()
    for text in ("first", "second"):
        with client.stream("POST", f"/api/chat/threads/{thread['id']}/messages",
                           json={"message": text}, headers=headers) as response:
            "".join(response.iter_text())

    assert dead.calls == 1, "the exhausted model was asked again on the next message"


# ---------------------------------------------------------------- two models of one provider
class ByModelProvider(Provider):
    """One provider, two models: the first is out of quota, the second answers.

    The user's words were "if a model's limit is done it moves to the one after it", so the chain
    has to be able to hold two models of the same provider, not one entry per provider.
    """

    def __init__(self, plan: dict) -> None:
        self.plan = plan
        self.models: list[str] = []
        self.hits = 0
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - the stdlib name
                provider.hits += 1
                length = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(length) or b"{}")
                provider.models.append(body.get("model"))
                status, payload = provider.plan.get(body.get("model"), (400, {"error": {"message": "no"}}))
                raw = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args) -> None:
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = "http://127.0.0.1:%d/v1" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


def test_two_models_of_one_provider_fail_over_to_each_other(tmp_path):
    provider = ByModelProvider({"m-1": (429, QUOTA),
                                "m-2": (200, {"choices": [{"message": {"content": "answered by m-2"}}]})})
    try:
        config = tmp_path / "models.json"
        config.write_text(json.dumps({
            "providers": {"pair": {"base_url": provider.base_url, "default_model": "m-1"}},
            "chains": {"work": ["pair:m-1", "pair:m-2"]},
        }), encoding="utf-8")

        router = build_failover_router(str(config))
        completion = router.complete("work", [], [])

        assert completion.error is None
        assert completion.text == "answered by m-2"
        assert provider.models == ["m-1", "m-2"], provider.models
        assert router.moves[0].from_label == "pair:m-1" and router.moves[0].to_label == "pair:m-2"
        assert router.moves[0].reason == "quota_exhausted"
    finally:
        provider.close()


def test_saving_a_chain_keeps_a_model_level_entry(tmp_path, monkeypatch):
    from nawa_core.gateway import catalog

    monkeypatch.setenv("NAWA_CHAINS", str(tmp_path / "chains.json"))
    saved = catalog.save_chains({"work": ["gemini:gemini-2.5-flash", "nonsense:m-1", "gemini"]})
    assert saved["work"] == ["gemini:gemini-2.5-flash", "gemini"]
