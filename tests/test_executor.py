"""The engine driven from a run row: tools, approvals and the record left behind.

The brain here is scripted, not a model: this test is about the wiring between a run in the database
and a real engine execution. What is real: the engine, the tool registry, the scope, the policy, the
approvals store, the evidence store, the audit chain, and the rows written back.
"""
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.db.accounts import Accounts                        # noqa: E402
from nawa_core.db.approvals import ApprovalStore                  # noqa: E402
from nawa_core.db.runs import RunStore                            # noqa: E402
from nawa_core.db.store import open_database                      # noqa: E402
from nawa_core.engine.executor import run_engine                  # noqa: E402
from nawa_core.gateway.messages import Brain, Completion, Message  # noqa: E402
from nawa_core.gateway.router import ModelRouter                  # noqa: E402
from nawa_core.scope import Scope, ScopeTarget                    # noqa: E402


class ScriptedBrain(Brain):
    """Two steps: record a fact, then answer. No model, no network."""

    name = "scripted"
    provider = "scripted"

    def __init__(self) -> None:
        self.step = 0

    def complete(self, messages, tools, role="work"):
        self.step += 1
        if self.step == 1:
            return Completion(tool_calls=[{
                "id": "call-01", "tool": "record_fact",
                "args": {"statement": "the run was executed by the engine", "kind": "inference",
                         "confidence": "high"},
            }], model=self.name, provider="scripted", cost_cents=0.0)
        return Completion(text="Recorded one statement about the run.", model=self.name,
                          provider="scripted", cost_cents=0.0)


def signed_scope(name: str = "local") -> Scope:
    """The engine refuses an unsigned scope, so a test signs one the way an operator would."""
    # a scope needs at least one target to be signable; this one covers a local port only
    scope = Scope(id="scope-" + name, name=name, kind="task",
                  targets=[ScopeTarget(kind="host", pattern="127.0.0.1", ports=(1,), methods=("GET",))])
    scope.sign("owner:test", datetime.now(timezone.utc) + timedelta(hours=1))
    return scope


@pytest.fixture()
def seeded(tmp_path):
    db = open_database(str(tmp_path / "engine.sqlite"))
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    run = RunStore(db).create(owner, "record what happened when the engine ran")
    yield db, owner, run["id"], tmp_path
    db.close()


def test_the_engine_runs_from_a_run_row_and_writes_the_outcome(seeded):
    db, owner, run_id, tmp_path = seeded
    router = ModelRouter({"default": ScriptedBrain()}, budget_cents=10.0)

    result = run_engine(db, owner, run_id, router, signed_scope("one"),
                        workdir=tmp_path / "run", approval_timeout=5.0)

    assert result["status"] == "done", result
    runs = RunStore(db)
    assert runs.get(owner, run_id)["status"] == "done"
    kinds = [item["kind"] for item in runs.items(owner, run_id)]
    assert "engine.summary" in kinds and "engine.audit" in kinds
    actions = [row["action"] for row in db.conn.execute("SELECT action FROM audit_log")]
    assert actions.count("run.engine") == 2       # started, then done


def test_an_unanswered_approval_stops_the_tool_instead_of_hanging(seeded):
    db, owner, run_id, tmp_path = seeded

    class NeedsPermission(ScriptedBrain):
        def complete(self, messages, tools, role="work"):
            self.step += 1
            if self.step == 1:
                return Completion(tool_calls=[{
                    "id": "call-01", "tool": "http_get",
                    "args": {"url": "http://127.0.0.1:1/never"},
                }], model=self.name, provider="scripted", cost_cents=0.0)
            return Completion(text="could not fetch", model=self.name, provider="scripted")

    # a person never answers; the callback must time out and refuse, not block the worker forever
    router = ModelRouter({"default": NeedsPermission()}, budget_cents=10.0)
    started = time.time()
    result = run_engine(db, owner, run_id, router, signed_scope("two"),
                        workdir=tmp_path / "run2", approval_timeout=0.5)
    assert time.time() - started < 60

    runs = RunStore(db)
    items = runs.items(owner, run_id)
    asked = [item for item in items if item["kind"] == "engine.summary"]
    assert asked, items
    assert runs.get(owner, run_id)["status"] in ("done", "failed")


def test_a_failed_task_is_a_failed_run_not_a_done_one(seeded):
    """The verifier fails an empty answer, and the run row has to say failed.

    This caught a real bug: the executor read `summary["ok"]`, a key the summary did not have, so
    every run came out `done` even when its task failed.
    """
    db, owner, run_id, tmp_path = seeded

    class Silent(ScriptedBrain):
        def complete(self, messages, tools, role="work"):
            self.step += 1
            return Completion(text="", model=self.name, provider="scripted", cost_cents=0.0)

    router = ModelRouter({"default": Silent()}, budget_cents=10.0)
    result = run_engine(db, owner, run_id, router, signed_scope("three"),
                        workdir=tmp_path / "run3", approval_timeout=5.0)

    assert result["status"] == "failed", result
    assert result["summary"]["ok"] is False
    assert RunStore(db).get(owner, run_id)["status"] == "failed"
