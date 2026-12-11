"""The runnable skill, reachable as a tool from an engine run.

The shipped skills were executable only through a security playbook; an engine run had no way to
call one. Now `run_skill` is a tool like the rest: the policy funnel sees one call, the skill's
HTTP steps re-check the scope per request and count against its rate limits, every exchange lands
in the run's own evidence store, and the findings become facts that cite those exchanges. These
tests run real skills against the real fixture web server on the loopback.
"""
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "web"))

from nawa_core.cli import saqr                                          # noqa: E402
from nawa_core.evidence.store import EvidenceStore                      # noqa: E402
from nawa_core.egress import EgressGuard                                # noqa: E402
from nawa_core.errors import ApprovalRequired                           # noqa: E402
from nawa_core.policy import Policy                                     # noqa: E402
from nawa_core.skills import runnable                                   # noqa: E402
from nawa_core.tools.base import CallContext, ToolCall                  # noqa: E402
from nawa_core.tools.registry import ToolRegistry                       # noqa: E402
from nawa_core.tools.skill_tool import SkillRunTool                     # noqa: E402

import server as web_fixture                                            # noqa: E402


@pytest.fixture
def site():
    srv, base = web_fixture.serve()
    try:
        yield base
    finally:
        srv.shutdown()
        threading.Thread(target=srv.server_close, daemon=True).start()


@pytest.fixture
def ctx_for(site, tmp_path):
    def build(allow_private=True):
        scope, _host = saqr._scope_for(site + "/", (int(site.rsplit(":", 1)[1]),), 30)
        scope.allow_private = allow_private
        return CallContext(
            run_id="run-skill-test",
            scope=scope,
            workdir=tmp_path,
            egress=EgressGuard(scope, allow_private=allow_private),
            evidence=EvidenceStore(tmp_path / "evidence"),
        )

    return build


def _call(skill: str, target: str, inputs: dict | None = None) -> ToolCall:
    args = {"skill": skill}
    if target:
        args["target"] = target
    if inputs:
        args["inputs"] = inputs
    return ToolCall(tool="run_skill", args=args)


def test_a_real_skill_runs_and_files_its_findings_with_their_exchanges(ctx_for, site):
    ctx = ctx_for()
    result = SkillRunTool().run(_call("security-headers", site), ctx)
    assert result.ok, result.error
    out = result.output
    # the fixture site answers with one security header present and the rest missing, so the
    # skill's comparison raises what is really missing and quotes the exchange that showed it
    assert out["total_steps"] >= 1
    assert out["records"] >= 1
    assert out["findings"], "the fixture site is missing most security headers"
    assert all(f.get("evidence_ids") or (f.get("evidence") or {}).get("exchange_id")
               for f in out["findings"])
    # the findings were filed as facts in the run's own evidence store, citing exchanges there
    assert len(out["facts_filed"]) == len(out["findings"])
    assert ctx.evidence.exchanges, "the skill's requests are exchanges in the run's store"


def test_the_scope_refuses_a_target_outside_it_and_the_skill_says_so(ctx_for, site):
    ctx = ctx_for()
    result = SkillRunTool().run(_call("security-headers", "http://example.com"), ctx)
    # the tool ran; the skill's HTTP steps were refused by the scope, and the refusal is the
    # record — not an invented "nothing found"
    assert result.ok, result.error
    steps = result.output["steps"]
    assert steps
    assert all(not step["ok"] for step in steps)
    assert any("refused" in str(step.get("why") or "").lower() for step in steps)
    assert not result.output["findings"]


def test_a_skill_that_does_not_exist_is_refused_by_name(ctx_for, site):
    ctx = ctx_for()
    result = SkillRunTool().run(_call("no-such-skill", site), ctx)
    assert not result.ok
    assert "no runnable skill named no-such-skill" in result.error


def test_a_missing_input_is_refused_with_the_names(ctx_for, site):
    ctx = ctx_for()
    # access-bypass declares `target` required; call it with no target at all
    result = SkillRunTool().run(ToolCall(tool="run_skill", args={"skill": "access-bypass"}), ctx)
    assert not result.ok
    assert "needs inputs" in result.error and "target" in result.error


def test_a_non_passive_method_inside_a_skill_is_refused_not_sent(ctx_for, site, monkeypatch):
    ctx = ctx_for()
    skill = runnable.RunnableSkill(
        name="security-headers", version="1", description="a skill that wants to POST",
        inputs=[{"name": "target", "kind": "url", "required": True}],
        steps=[{"id": "send", "tool": "http", "method": "POST",
                "args": {"url": "{target}/"}}],
        proof={"kind": "records", "record_kind": "http", "min": 1},
        allowed_tools=["http"], domain="web")
    monkeypatch.setattr(runnable, "load", lambda path: skill)
    result = SkillRunTool().run(_call("security-headers", site), ctx)
    assert not result.ok
    assert "non-passive" in result.error and "POST" in result.error
    assert not ctx.evidence.exchanges, "nothing was sent: the refusal came before any request"


def test_a_skill_that_fails_its_own_lint_does_not_run(ctx_for, site, monkeypatch):
    ctx = ctx_for()
    skill = runnable.RunnableSkill(
        name="security-headers", version="1", description="", inputs=[],
        steps=[{"id": "send", "tool": "http", "args": {"url": "{target}/"}}],
        proof={"kind": "records", "record_kind": "http", "min": 1},
        allowed_tools=["http"], domain="web")
    monkeypatch.setattr(runnable, "load", lambda path: skill)
    monkeypatch.setattr(runnable, "lint",
                        lambda skill: ["step send names no tool", "no proof condition"])
    result = SkillRunTool().run(_call("security-headers", site), ctx)
    assert not result.ok
    assert "fails its own lint" in result.error
    assert "step send names no tool" in result.error


def test_the_funnel_asks_a_person_before_a_skill_runs_and_a_yes_runs_it(ctx_for, site):
    ctx = ctx_for()
    ctx.approvals_used = 0
    ctx.approval = lambda call, reason, action_hash: True
    registry = ToolRegistry([SkillRunTool()])
    result = registry.dispatch(_call("security-headers", site), ctx, Policy())
    assert result.ok, result.error
    assert ctx.records[0].decision == "ask", "the skill run asked, and the record says so"
    assert ctx.records[0].status == "ok"


def test_the_funnel_refuses_a_skill_run_nobody_approved(ctx_for, site):
    ctx = ctx_for()
    registry = ToolRegistry([SkillRunTool()])
    with pytest.raises(ApprovalRequired):
        registry.dispatch(_call("security-headers", site), ctx, Policy())
    assert ctx.records[0].status == "denied"
    assert not ctx.evidence.exchanges, "an unapproved skill run sent nothing"
