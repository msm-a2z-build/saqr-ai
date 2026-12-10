"""A skill that runs: its steps execute, its proof can fail, and its finding needs a comparison."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.skills import runnable  # noqa: E402

SKILLS = ROOT / "skills" / "runnable"


def _skill(**changes):
    base = dict(name="probe-skill", version="1", description="probe", inputs=[{"name": "target"}],
                steps=[{"id": "baseline", "tool": "http", "args": {"url": "{target}"}}],
                proof={"kind": "records", "record_kind": "http", "min": 1},
                allowed_tools=["http"])
    base.update(changes)
    return runnable.RunnableSkill(**base)


def test_the_shipped_skills_load_and_lint_clean():
    rows = runnable.discover(SKILLS)
    names = [row["skill"].name for row in rows if row["skill"]]
    assert names == ["access-bypass", "api-spec-exposure", "contract-triage", "cookie-flags",
                     "cors-reflect", "crossdomain-policy", "directory-listing", "exposed-paths",
                     "git-exposure", "host-header-reflect", "host-triage", "http-methods",
                     "nmap-service-scan", "nuclei-safe-scan", "open-redirect", "phpinfo-exposure",
                     "security-headers", "server-status-exposure", "transport"], rows
    assert all(row["problem"] == "" for row in rows), rows


def test_a_skill_that_uses_a_tool_it_did_not_declare_is_refused():
    problems = runnable.lint(_skill(allowed_tools=[]))
    assert any("allowed_tools" in problem for problem in problems)


def test_a_skill_that_names_a_tool_the_runner_cannot_execute_is_refused():
    problems = runnable.lint(_skill(
        steps=[{"id": "s", "tool": "sqlmap", "args": {"url": "{target}"}}], allowed_tools=["sqlmap"]))
    assert any("not one this runner executes" in problem for problem in problems)


def test_a_step_reading_an_input_the_skill_did_not_declare_is_refused():
    problems = runnable.lint(_skill(steps=[{"id": "s", "tool": "http", "args": {
        "url": "{target}/", "headers": {"X": "{scope}"}}}]))
    assert any("inputs does not declare" in problem for problem in problems)


def test_a_skill_with_no_proof_is_refused():
    problems = runnable.lint(_skill(proof={}))
    assert any("no proof condition" in problem for problem in problems)


def test_render_fills_the_placeholders_and_refuses_an_unfilled_one():
    assert runnable.render({"url": "{target}/x", "n": 1}, {"target": "http://h"}) == {
        "url": "http://h/x", "n": 1}
    with pytest.raises(runnable.SkillRunError):
        runnable.render({"url": "{other}"}, {"target": "http://h"})


def _fetcher(statuses):
    calls = []

    def fetch(url, headers, method="GET"):
        calls.append((url, headers, method))
        status = statuses.get(url, 404)
        return {"status": status, "resp_body": "<html>" + str(status) + "</html>",
                "body_bytes": 20, "evidence_id": len(calls), "body_sha256": "hash"}

    return fetch, calls


def test_a_bypass_is_raised_from_the_comparison_and_carries_both_sides():
    skill = runnable.load(SKILLS / "access-bypass.yaml")
    fetch, calls = _fetcher({"http://h/admin": 403, "http://h/admin/": 200})
    result = runnable.run(skill, {"target": "http://h/admin"}, fetch=fetch, emit=lambda *_: None)
    assert result["proof_met"] is True
    assert len(calls) == 5
    findings = [finding for finding in result["findings"]
                if finding["check_id"] == "web-access-bypass"]
    assert len(findings) == 1
    evidence = findings[0]["evidence"]
    assert evidence["baseline_status"] == 403 and evidence["variant_status"] == 200
    assert evidence["step"] == "trailing-slash"
    assert findings[0]["evidence_ids"] == [2], "the variant exchange is cited"


def test_nothing_is_raised_when_the_baseline_was_never_refused():
    skill = runnable.load(SKILLS / "access-bypass.yaml")
    fetch, _calls = _fetcher({"http://h/public": 200, "http://h/public/": 403})
    result = runnable.run(skill, {"target": "http://h/public"}, fetch=fetch, emit=lambda *_: None)
    assert result["proof_met"] is True, "the procedure ran even though it found nothing"
    assert result["findings"] == []


def test_nothing_is_raised_without_a_baseline_step():
    skill = _skill(steps=[{"id": "variant", "tool": "http", "args": {"url": "{target}/"}}])
    fetch, _calls = _fetcher({"http://h/admin/": 200})
    result = runnable.run(skill, {"target": "http://h/admin"}, fetch=fetch, emit=lambda *_: None)
    assert result["findings"] == [], "a bypass needs the baseline it is compared against"


def test_a_step_that_does_not_run_means_the_proof_is_not_met():
    skill = runnable.load(SKILLS / "contract-triage.yaml")

    def dispatch(step, target):
        return {"ok": False, "why": "the registry answered nothing"}

    result = runnable.run(skill, {"target": "1:0x" + "1" * 40}, dispatch=dispatch,
                          emit=lambda *_: None)
    assert result["proof_met"] is False
    assert "did not run" in result["proof_why"]


def test_a_missing_required_input_is_refused_before_any_step_runs():
    skill = runnable.load(SKILLS / "access-bypass.yaml")
    with pytest.raises(runnable.SkillRunError):
        runnable.run(skill, {}, fetch=lambda url, headers: {}, emit=lambda *_: None)


def test_the_web3_skill_records_what_its_checks_return():
    skill = runnable.load(SKILLS / "contract-triage.yaml")
    seen = []

    def dispatch(step, target):
        seen.append(step["args"]["check"])
        return {"ok": True, "records": [{"kind": "contract", "data": {"verified": True}}],
                "findings": [], "why": "read"}

    result = runnable.run(skill, {"target": "1:0x" + "1" * 40}, dispatch=dispatch,
                          emit=lambda *_: None)
    assert seen == ["verified", "owner", "admin", "source_patterns"]
    assert result["proof_met"] is True
    assert len(result["records"]) == 4
