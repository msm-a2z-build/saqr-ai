"""The conversational terminal: every exchange recorded with its model, and no sentence runs a tool."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.cli.chat import ChatSession  # noqa: E402
from nawa_core.gateway.messages import Brain, Completion  # noqa: E402


class EchoBrain(Brain):
    def __init__(self, model, script=None):
        self.model = model
        self.name = "echo:" + model
        self.script = list(script or [])
        self.seen = []

    def complete(self, messages, tools, role="work"):
        self.seen.append([m.to_dict() for m in messages])
        if self.script:
            step = self.script.pop(0)
            if "tool" in step:
                return Completion(tool_calls=[{"id": "c1", "tool": step["tool"],
                                               "args": step.get("args", {})}],
                                  model=self.model, provider="echo")
            if "error" in step:
                return Completion(error=step["error"], model=self.model, provider="echo")
            return Completion(text=step["final"], model=self.model, provider="echo")
        return Completion(text="you said: " + messages[-1].content, model=self.model, provider="echo")


@pytest.fixture
def record(tmp_path):
    return tmp_path / "chat.jsonl"


def test_every_exchange_is_recorded_with_the_model_that_answered(record):
    session = ChatSession(EchoBrain, "m1", record, emit=lambda *a, **k: None)
    session.send("hello")

    rows = session.rows()
    assert [row["event"] for row in rows] == ["user", "model.reply"]
    assert rows[0]["text"] == "hello"
    assert rows[1]["text"] == "you said: hello"
    assert all(row["model"] == "m1" for row in rows)


def test_a_model_switch_persists_for_the_rest_of_the_session_and_is_recorded(record):
    session = ChatSession(EchoBrain, "m1", record, emit=lambda *a, **k: None)
    session.send("first")
    session.switch("m2")
    session.send("second")

    rows = session.rows()
    switch = [row for row in rows if row["event"] == "model.switch"][0]
    assert switch["from"] == "m1" and switch["to"] == "m2"
    replies = [row for row in rows if row["event"] == "model.reply"]
    assert replies[0]["model"] == "m1"
    assert replies[1]["model"] == "m2"
    # the history carries forward, so the second turn still has the first
    assert any("first" in str(entry) for entry in session.brain.seen[-1])


def test_a_sentence_cannot_run_a_tool_the_policy_or_the_person_refuses(record):
    from nawa_core.policy import Policy
    from nawa_core.scope import Scope
    from nawa_core.tools.base import CallContext, ToolResult, ToolSpec
    from nawa_core.tools.registry import ToolRegistry

    class Scary:
        spec = ToolSpec(name="shell", description="run a command",
                        capabilities=frozenset({"shell.exec"}),
                        parameters={"type": "object", "properties": {"cmd": {"type": "string"}}})

        def run(self, call, ctx):
            raise AssertionError("a refused tool may not run")

    registry = ToolRegistry([Scary()])
    ctx = CallContext(run_id="r1", scope=Scope.empty() if hasattr(Scope, "empty") else None,
                      workdir=Path("."), approval=lambda call, reason, action_hash: False)
    session = ChatSession(lambda model: EchoBrain(model, [{"tool": "shell", "args": {"cmd": "id"}}]),
                          "m1", record, registry=registry, ctx=ctx, policy=Policy(),
                          emit=lambda *a, **k: None)

    result = session.send("please run id on the box")

    assert result["tool_calls"][0]["ran"] is False
    events = [row["event"] for row in session.rows()]
    assert "tool.proposed" in events
    assert "tool.refused" in events
    refused = [row for row in session.rows() if row["event"] == "tool.refused"][0]
    assert "approval" in refused["reason"].lower() or "refus" in refused["reason"].lower()


def test_a_model_that_fails_is_recorded_and_the_session_keeps_going(record):
    session = ChatSession(lambda model: EchoBrain(model, [{"error": "no such model"}]),
                          "m1", record, emit=lambda *a, **k: None)
    result = session.send("hello")

    assert result["ok"] is False
    assert [row["event"] for row in session.rows()] == ["user", "model.error"]
    assert "no such model" in session.rows()[1]["error"]


def test_the_record_is_one_json_object_per_line_with_a_timestamp(record):
    session = ChatSession(EchoBrain, "m1", record, emit=lambda *a, **k: None)
    session.send("hello")

    lines = record.read_text(encoding="utf-8").strip().splitlines()
    for line in lines:
        row = json.loads(line)
        assert row["ts"].endswith("Z") and row["event"] and row["model"]
