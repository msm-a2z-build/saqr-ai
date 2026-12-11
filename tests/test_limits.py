"""No cap we invented. The only non-negotiable boundary is the scope."""
from conftest import make_scope
from nawa_core.audit import AuditChain
from nawa_core.engine.plan import Plan, Task
from nawa_core.engine.run import RunEngine
from nawa_core.evidence.store import EvidenceStore
from nawa_core.gateway.fake import ScriptedBrain
from nawa_core.gateway.router import ModelRouter
from nawa_core.policy import Policy
from nawa_core.tools.base import ToolCall, ToolResult, ToolSpec
from nawa_core.tools.registry import ToolRegistry

SPEC_SHELL = ToolSpec("shell", "", frozenset({"shell.exec"}), {})
SPEC_HTTP = ToolSpec("http_get", "", frozenset({"net.http.read"}), {})


class Echo:
    spec = ToolSpec("echo", "", frozenset({"fs.read"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"n": call.args.get("n")})


def test_task_runs_past_the_old_six_step_default(tmp_path):
    script = [{"tool": "echo", "args": {"n": i}} for i in range(9)] + [{"final": "done"}]
    engine = RunEngine(router=ModelRouter({"default": ScriptedBrain(script)}),
                       registry=ToolRegistry([Echo()]), policy=Policy(),
                       evidence=EvidenceStore(tmp_path / "ev"), audit=AuditChain(),
                       workdir=tmp_path / "work")
    plan = Plan(goal="g", tasks=[Task("t1", "t", "answer")])
    result = engine.execute("r1", "g", plan, make_scope())
    assert result.status == "done" and result.tasks[0].steps == 10


def test_approvals_are_not_capped_by_default(ctx):
    for _ in range(25):
        decision = Policy().evaluate(ToolCall("shell", {"argv": ["ls"]}), ctx, SPEC_SHELL)
        assert decision.decision == "ask"
        ctx.approvals_used += 1


def test_scope_boundary_is_still_enforced(ctx):
    decision = Policy().evaluate(ToolCall("http_get", {"url": "https://evil.test/"}), ctx, SPEC_HTTP)
    assert decision.decision == "deny" and decision.rule == "R-NET-OUT-OF-SCOPE"
