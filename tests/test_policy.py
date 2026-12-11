from nawa_core.policy import Policy
from nawa_core.scope import ScopeTarget
from nawa_core.tools.base import CallContext, ToolCall, ToolSpec

SPEC_HTTP = ToolSpec("http_get", "", frozenset({"net.http.read"}), {})
SPEC_SHELL = ToolSpec("shell", "", frozenset({"shell.exec"}), {})


def evaluate(policy, call, ctx, spec):
    return policy.evaluate(call, ctx, spec)


def test_unknown_tool_denied(ctx):
    decision = evaluate(Policy(), ToolCall("nope", {}), ctx, None)
    assert decision.decision == "deny" and decision.rule == "R-TOOL-UNKNOWN"


def test_in_scope_get_allowed(ctx):
    call = ToolCall("http_get", {"url": "https://example.com/x"})
    decision = evaluate(Policy(), call, ctx, SPEC_HTTP)
    assert decision.decision == "allow"


def test_out_of_scope_denied(ctx):
    call = ToolCall("http_get", {"url": "https://evil.test/x"})
    decision = evaluate(Policy(), call, ctx, SPEC_HTTP)
    assert decision.decision == "deny" and decision.rule == "R-NET-OUT-OF-SCOPE"


def test_metadata_endpoint_denied_even_in_demo_mode(ctx):
    call = ToolCall("http_get", {"url": "http://169.254.169.254/latest/meta-data/"})
    decision = evaluate(Policy(allow_private=True), call, ctx, SPEC_HTTP)
    assert decision.decision == "deny" and decision.rule == "R-NET-METADATA"


def test_unsigned_scope_blocks_network_tool(ctx):
    ctx.scope.status = "draft"
    call = ToolCall("http_get", {"url": "https://example.com/"})
    decision = evaluate(Policy(), call, ctx, SPEC_HTTP)
    assert decision.decision == "deny" and decision.rule == "R-SCOPE-INACTIVE"


def test_destructive_capability_asks(ctx):
    call = ToolCall("shell", {"argv": ["ls"]})
    decision = evaluate(Policy(), call, ctx, SPEC_SHELL)
    assert decision.decision == "ask" and decision.rule == "R-CAPABILITY-ASK"


def test_approval_limit_turns_ask_into_deny(ctx):
    ctx.approvals_used = 10
    call = ToolCall("shell", {"argv": ["ls"]})
    decision = evaluate(Policy(max_approvals=10), call, ctx, SPEC_SHELL)
    assert decision.decision == "deny" and decision.rule == "R-APPROVAL-LIMIT"


def test_budget_exhausted_denies(ctx):
    ctx.spent_cents = 100
    ctx.budget_cents = 100
    call = ToolCall("http_get", {"url": "https://example.com/"})
    decision = evaluate(Policy(), call, ctx, SPEC_HTTP)
    assert decision.decision == "deny" and decision.rule == "R-BUDGET"


def test_same_policy_gives_same_decision_for_every_agent(ctx):
    """The ARTEX two-guard test: one policy object, identical answers for every caller."""
    policy = Policy()
    call = ToolCall("http_get", {"url": "https://evil.test/"})
    planner_ctx = CallContext(run_id="r1", scope=ctx.scope, workdir=ctx.workdir)
    worker_ctx = CallContext(run_id="r1", scope=ctx.scope, workdir=ctx.workdir)
    assert evaluate(policy, call, planner_ctx, SPEC_HTTP) == evaluate(policy, call, worker_ctx, SPEC_HTTP)


def test_undeclared_capability_denied(ctx):
    spec = ToolSpec("weird", "", frozenset({"quantum.read"}), {})
    decision = evaluate(Policy(), ToolCall("weird", {}), ctx, spec)
    assert decision.decision == "deny" and decision.rule == "R-CAPABILITY-UNDECLARED"
