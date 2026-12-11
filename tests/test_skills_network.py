"""A skill that reaches the network is gated the same way everything else is.

The first test is the one that matters: a skill step aimed outside the signed scope must be refused
by the gate, recorded as refused, and leave nothing behind. Breadth comes after that.
"""
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.scope import Scope, ScopeTarget  # noqa: E402
from nawa_core.security.playbook_run import make_dispatch  # noqa: E402
from nawa_core.security.runner import engagement_from_scope  # noqa: E402
from nawa_core.skills import runnable  # noqa: E402
from scopeproof.audit import AuditLog  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402
from scopeproof.scope import ScopeGate  # noqa: E402

SKILLS = ROOT / "skills" / "runnable"


def _signed(host="127.0.0.1", ports=(80,)):
    scope = Scope(id="scope-skill-test", name="skill test", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern=host, ports=ports,
                                       methods=("GET", "HEAD"))])
    scope.sign("test", datetime.now(timezone.utc) + timedelta(minutes=10))
    scope.allow_private = True
    return scope


def _wiring(tmp_path, target, host="127.0.0.1", ports=(80,)):
    store = Store(str(tmp_path / "evidence.db"))
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    engagement = engagement_from_scope(_signed(host, ports), "skill-test")
    gate = ScopeGate(engagement)
    dispatch = make_dispatch(target, data_dir=str(tmp_path), approver=lambda *asked: True,
                             gate=gate, store=store, audit=audit, emit=lambda *_: None)
    return {"store": store, "audit": audit, "gate": gate, "dispatch": dispatch,
            "audit_path": tmp_path / "audit.jsonl", "engagement": engagement}


def _net_skill(step_tool="nmap", record_kind="port"):
    return runnable.RunnableSkill(
        name="host-probe", version="1", description="probe one host inside the scope",
        inputs=[{"name": "target", "kind": "url", "required": True}],
        steps=[{"id": "scan", "tool": step_tool, "args": {}}],
        proof={"kind": "records", "record_kind": record_kind, "min": 1},
        allowed_tools=[step_tool])


def test_a_skill_step_aimed_outside_the_scope_is_refused_and_recorded(tmp_path):
    """The scope-escape test: signed for 127.0.0.1, the skill is aimed at 127.0.0.2."""
    target = "http://127.0.0.2:80/"
    wiring = _wiring(tmp_path, target)
    result = runnable.run(_net_skill(), {"target": target},
                          tool_dispatch=wiring["dispatch"], audit=wiring["audit"],
                          emit=lambda *_: None)

    assert result["proof_met"] is False, "a refused step is not a covered step"
    assert result["ran"] == 0
    why = result["steps"][0]["why"]
    assert "refused" in why.lower(), why
    assert "127.0.0.2" in why, why

    # nothing ran: no tool run reached the store
    assert wiring["store"].tool_runs(wiring["engagement"].id) == []

    # and the refusal is in the chain as its own event
    events = [json.loads(line) for line in
              wiring["audit_path"].read_text(encoding="utf-8").splitlines() if line.strip()]
    refusals = [event for event in events if event.get("event") == "skill_refused"]
    assert refusals, events
    assert refusals[0]["step"] == "scan"
    assert "127.0.0.2" in refusals[0]["why"]
    assert wiring["audit"].verify()[0] is True


def test_a_skill_cannot_name_a_network_tool_it_did_not_declare():
    skill = _net_skill()
    skill.allowed_tools = []
    problems = runnable.lint(skill)
    assert any("allowed_tools" in problem for problem in problems)


def test_the_network_tools_a_skill_may_name_are_the_ones_the_dispatcher_runs():
    assert set(runnable.NETWORK_TOOLS) <= set(runnable.STEP_TOOLS)
    for tool in runnable.NETWORK_TOOLS:
        skill = _net_skill(step_tool=tool)
        assert runnable.lint(skill) == [], (tool, runnable.lint(skill))


def test_the_nuclei_skill_runs_the_safe_profile_the_corpus_describes():
    """The corpus entry lists the safe profile as prose. In a runnable skill it is the procedure.

    Shipped templates only, a severity floor, a request rate, and nothing that fetches or updates a
    template set: a scan that can reach out for templates is a scan whose coverage changes between
    two runs of the same engagement.
    """
    skill = next(row["skill"] for row in runnable.discover(SKILLS)
                 if row["skill"] and row["skill"].name == "nuclei-safe-scan")
    assert runnable.lint(skill) == [], runnable.lint(skill)
    step = skill.steps[0]
    assert step["tool"] == "nuclei"
    args = step["args"]
    assert args["templates"] == ["-t", "{nuclei_templates}"], args["templates"]
    assert args["severity"] == ["-severity", "medium,high,critical"], args["severity"]
    assert "-rl" in args["flags"], args["flags"]
    flat = " ".join(str(part) for value in args.values() for part in value)
    for forbidden in ("-update-templates", "-ut", "-headless", "-dast", "-oast"):
        assert forbidden not in flat, forbidden + " is in the skill's arguments"
    assert skill.proof["record_kind"] == "vulnerability", skill.proof


def test_the_nmap_skill_asks_for_versions_and_not_for_a_root_scan():
    """The corpus entry opens with a full-range SYN scan at -T4. This skill runs the safe part.

    A SYN scan needs a raw socket and therefore root; OS detection is a guess; script scanning sends
    a second round of traffic nobody approved. The version step is the part that produces a fact a
    CVE index can be checked against, so that is the part that runs.
    """
    skill = next(row["skill"] for row in runnable.discover(SKILLS)
                 if row["skill"] and row["skill"].name == "nmap-service-scan")
    assert runnable.lint(skill) == [], runnable.lint(skill)
    args = skill.steps[0]["args"]
    assert skill.steps[0]["tool"] == "nmap"
    assert "-sV" in args["flags"], args["flags"]
    flat = " ".join(str(part) for part in args["flags"])
    for forbidden in ("-sS", "-O", "-sC", "-T4", "-T5", "--min-rate"):
        assert forbidden not in flat, forbidden + " is in the skill's arguments"
    assert skill.proof["record_kind"] == "port", skill.proof
