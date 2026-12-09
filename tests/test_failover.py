"""Failover: the run moves to the next model, and the move is on the record."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.audit import AuditChain                                   # noqa: E402
from nawa_core.engine.plan import Plan, Task                              # noqa: E402
from nawa_core.engine.run import RunEngine                                # noqa: E402
from nawa_core.evidence.store import EvidenceStore                         # noqa: E402
from nawa_core.gateway.failover import FailoverRouter, NoModelBrain, chains_from_config  # noqa: E402
from nawa_core.gateway.messages import Brain, Completion, Message          # noqa: E402
from nawa_core.policy import Policy                                        # noqa: E402
from nawa_core.scope import Scope, ScopeTarget                             # noqa: E402
from nawa_core.tools.base import ToolResult, ToolSpec                      # noqa: E402
from nawa_core.tools.registry import ToolRegistry                          # noqa: E402


class Broken(Brain):
    def __init__(self, label: str, error: str, status: int | None = None) -> None:
        self.label, self.error, self.status = label, error, status

    def complete(self, messages, tools, role="work") -> Completion:
        return Completion(error=self.error, model=self.label, provider=self.label, status=self.status)


class Good(Brain):
    def __init__(self, label: str = "good") -> None:
        self.label = label

    def complete(self, messages, tools, role="work") -> Completion:
        return Completion(text="done by " + self.label, model=self.label, provider=self.label)


class Boom(Brain):
    """A provider that raises instead of returning an error, which is what a socket timeout does."""

    def complete(self, messages, tools, role="work") -> Completion:
        raise TimeoutError("read timed out after 30s")


def router(*entries) -> FailoverRouter:
    return FailoverRouter({"work": list(entries)})


def test_quota_exhausted_moves_to_the_next_model():
    moves = []
    r = FailoverRouter({"work": [("claude", Broken("claude", "insufficient_quota: exceeded your current quota", 429)),
                                 ("gpt", Good("gpt-4o"))]}, on_move=moves.append)
    completion = r.complete("work", [], [])
    assert completion.error is None and completion.model == "gpt-4o"
    assert moves[0]["reason"] == "quota_exhausted" and moves[0]["from"] == "claude" and moves[0]["to"] == "gpt"


@pytest.mark.parametrize("error,status,reason", [
    ("429 Too Many Requests", 429, "rate_limited"),
    ("invalid api key", 401, "auth_rejected"),
    ("503 Service Unavailable", 503, "provider_down"),
    ("connection refused", None, "provider_down"),
    ("request timed out", None, "timeout"),
])
def test_each_retryable_failure_moves_down_the_chain(error, status, reason):
    r = router(("first", Broken("first", error, status)), ("second", Good("second")))
    completion = r.complete("work", [], [])
    assert completion.error is None
    assert r.moves[-1].reason == reason


def test_a_provider_that_raises_is_treated_as_a_failed_provider():
    r = router(("slow", Boom()), ("second", Good("second")))
    assert r.complete("work", [], []).model == "second"
    assert r.moves[-1].reason == "timeout"


def test_a_bad_request_is_not_retried_down_the_chain():
    r = router(("first", Broken("first", "400 bad request: messages[0].role is invalid", 400)),
               ("second", Good("second")))
    completion = r.complete("work", [], [])
    assert completion.error is not None and "another model cannot fix" in completion.error
    assert r.moves == []


def test_when_every_model_fails_the_error_names_all_of_them():
    r = router(("a", Broken("a", "quota exhausted")), ("b", Broken("b", "rate limit")))
    completion = r.complete("work", [], [])
    assert completion.error is not None
    assert "a:" in completion.error and "b:" in completion.error
    assert [m.reason for m in r.moves] == ["quota_exhausted"]      # the last one has nowhere to move
    assert [a["reason"] for a in completion.attempts] == ["quota_exhausted", "rate_limited"]


def test_the_rules_entry_keeps_the_run_going_with_no_model_at_all():
    r = router(("a", Broken("a", "quota exhausted")), ("rules", NoModelBrain()))
    completion = r.complete("work", [], [])
    assert completion.error is None and completion.provider == "rules"
    assert r.moves[-1].to_label == "rules"


def test_the_chain_comes_from_config_and_unknown_names_are_skipped():
    brains = {"openai": Good("gpt-4o"), "local": Good("qwen"), "rules": NoModelBrain()}
    chains = chains_from_config({"chains": {"work": ["anthropic", "openai", "nonsense", "local"]}}, brains)
    assert [label for label, _ in chains["work"]] == ["openai", "local"]


class Echo:
    spec = ToolSpec("echo", "", frozenset({"fs.read"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"ok": True})


class Flaky(Brain):
    """Fails the first call, then answers, so a run has to survive a mid-run failover."""

    def __init__(self) -> None:
        self.calls = 0

    def complete(self, messages, tools, role="work") -> Completion:
        self.calls += 1
        if self.calls == 1:
            return Completion(error="insufficient_quota", model="claude", provider="anthropic", status=429)
        return Completion(text="finished on the backup", model="gpt-4o", provider="openai")


def test_a_run_continues_across_a_failover_and_records_both_models(tmp_path):
    flaky = Flaky()
    router_ = FailoverRouter({"work": [("anthropic", flaky), ("openai", flaky)]})
    engine = RunEngine(router=router_, registry=ToolRegistry([Echo()]), policy=Policy(),
                       evidence=EvidenceStore(tmp_path / "ev"), audit=AuditChain(),
                       workdir=tmp_path / "work")
    scope = Scope(id="s", name="n", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="example.com")])
    from datetime import datetime, timedelta, timezone
    scope.sign("op", datetime.now(timezone.utc) + timedelta(hours=1))
    result = engine.execute("r1", "goal", Plan(goal="g", tasks=[Task("t1", "t", "answer")]), scope)
    assert result.status == "done"
    assert result.tasks[0].models[0] == "anthropic (failed: quota_exhausted)"
    assert result.tasks[0].models[-1] == "openai:gpt-4o"
    kinds = [event["action"] for event in engine.audit.dump()]
    assert "model.failover" in kinds and "model.step" in kinds
