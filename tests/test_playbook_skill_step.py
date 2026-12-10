"""A skill as a playbook step, and the rule that one fact is reported once.

Two checks reporting one fact at two severities leave a reader to decide which to believe. The
specific check owns the severity; the general one says it is not reporting, and why.
"""
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "web"))

from nawa_core.cli import saqr  # noqa: E402
from nawa_core.security import playbook_run  # noqa: E402
from nawa_core.security.runner import engagement_from_scope  # noqa: E402
from scopeproof import playbook as engine  # noqa: E402
from scopeproof.audit import AuditLog  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402
from scopeproof.scope import ScopeGate  # noqa: E402


@pytest.fixture
def site():
    import server as web_fixture

    srv, base = web_fixture.serve()
    try:
        yield base
    finally:
        srv.shutdown()
        threading.Thread(target=srv.server_close, daemon=True).start()


@pytest.fixture
def wired(site, tmp_path):
    scope, _host = saqr._scope_for(site + "/", (int(site.rsplit(":", 1)[1]),), 30)
    scope.allow_private = True
    engagement = engagement_from_scope(scope, "skill-step-test")
    store = Store(str(tmp_path / "evidence.db"))
    store.engagement_id = engagement.id
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    return {"site": site, "engagement": engagement, "store": store, "audit": audit,
            "gate": ScopeGate(engagement), "tmp": tmp_path}


def _playbook(tmp_path, body):
    path = tmp_path / "one.yaml"
    path.write_text(body, encoding="utf-8")
    return path


SKILL_ENTRY = """
domain: network
version: 1
source: test
entries:
  - id: net-header-001
    domain: network
    title: The headers a browser needs
    technique: read one response and raise each named header it did not send
    looks_for: a response that does not send one of the named headers
    proof: {kind: finding, check_id: web-security-headers}
    severity_hint: low
    selector: {target_kind: [url]}
    steps:
      - tool: skill
        skill: security-headers
        args: {target: "{target}"}
"""


def test_a_skill_step_runs_inside_the_playbooks_own_engagement(wired, tmp_path):
    """The findings must land in the engagement the playbook already holds, not a new one."""
    path = _playbook(tmp_path, SKILL_ENTRY)
    result = playbook_run.run_playbook(path, wired["site"] + "/", data_dir=str(tmp_path),
                                       approver=lambda *a: True, emit=lambda *a: None,
                                       gate=wired["gate"], store=wired["store"],
                                       audit=wired["audit"])
    rows = result["rows"]
    assert [row["id"] for row in rows] == ["net-header-001"]
    assert rows[0]["status"] == "ran", rows[0]
    assert rows[0]["proof_met"] is True, rows[0].get("proof_why")
    # one check id, one finding per header the response did not send, each with its own severity
    found = rows[0]["findings"]
    assert {finding["check_id"] for finding in found} == {"web-security-headers"}, found
    assert sorted(finding["severity"] for finding in found) == ["low", "medium"], found
    stored = wired["store"].findings(wired["engagement"].id)
    assert {item["check_id"] for item in stored} == {"web-security-headers"}, stored
    assert sorted(item["severity"] for item in stored) == ["low", "medium"], stored


def test_a_general_check_does_not_report_beside_the_specific_one():
    rows = [{"id": "net-header-001", "findings": [
                {"check_id": "web-security-headers", "severity": "medium",
                 "matched_at": "http://h/"}]},
            {"id": "frame-001", "findings": [
                {"check_id": "saqr-missing-security-header", "severity": "info",
                 "matched_at": "http://h/"}]}]
    entries = [engine.Entry(id="net-header-001", domain="network", title="", technique="",
                            looks_for="", proof={}, steps=[]),
               engine.Entry(id="frame-001", domain="network", title="", technique="",
                            looks_for="", steps=[],
                            proof={"kind": "finding", "check_id": "saqr-missing-security-header"},
                            superseded_by=["web-security-headers"])]
    playbook_run.drop_superseded(rows, entries)
    assert rows[0]["findings"], "the specific check keeps its finding"
    assert rows[1]["findings"] == [], "the general check must not report the same fact"
    assert rows[1]["not_reported"][0]["check_id"] == "saqr-missing-security-header"
    assert "web-security-headers" in rows[1]["not_reported"][0]["why"]

    lines = "\n".join(playbook_run.finding_lines(rows))
    assert "finding web-security-headers (medium)" in lines
    assert "not reported saqr-missing-security-header" in lines
    assert "finding saqr-missing-security-header" not in lines


def test_a_general_check_still_reports_when_the_specific_one_found_nothing():
    rows = [{"id": "net-header-001", "findings": []},
            {"id": "frame-001", "findings": [
                {"check_id": "saqr-missing-security-header", "severity": "info",
                 "matched_at": "http://h/"}]}]
    entries = [engine.Entry(id="net-header-001", domain="network", title="", technique="",
                            looks_for="", proof={}, steps=[]),
               engine.Entry(id="frame-001", domain="network", title="", technique="",
                            looks_for="", steps=[],
                            proof={"kind": "finding", "check_id": "saqr-missing-security-header"},
                            superseded_by=["web-security-headers"])]
    playbook_run.drop_superseded(rows, entries)
    assert rows[1]["findings"], "nothing specific was reported, so the general finding stands"
    assert not rows[1].get("not_reported")


def test_the_network_playbook_runs_the_per_header_check_for_headers():
    entries = engine.load(ROOT / "playbooks" / "network.yaml")
    by_id = {entry.id: entry for entry in entries}
    header = by_id["net-header-001"]
    assert header.steps[0]["tool"] == "skill"
    assert header.steps[0]["skill"] == "security-headers"
    assert header.proof["check_id"] == "web-security-headers"
    frame = by_id["net-frame-001"]
    assert frame.superseded_by == ["web-security-headers"], (
        "the general template must declare what supersedes it, or it reports beside it")


def test_a_superseded_entrys_status_line_says_it_did_not_report():
    """A line reading "proof met" beside a finding that never reached the report is the defect."""
    lines = ["  net-header-001  ran, proof met: 3 finding(s) with check id web-security-headers",
             "  net-frame-001  ran, proof met: 1 finding(s) with check id saqr-missing-security-header"]
    rows = [{"id": "net-header-001", "findings": [], "not_reported": []},
            {"id": "net-frame-001", "findings": [],
             "not_reported": [{"check_id": "saqr-missing-security-header",
                               "why": "covered by web-security-headers, which reports the same fact "
                                      "more specifically"}]}]
    out = playbook_run._honest_lines(lines, rows)
    assert out[0] == lines[0], "the entry that reported keeps its own line"
    assert out[1] == ("  net-frame-001  found saqr-missing-security-header, not reported "
                      "(covered by web-security-headers)"), out[1]
    assert "proof met" not in out[1]


def test_a_skill_step_gets_a_target_without_a_trailing_slash(wired, tmp_path):
    """`{target}/.env` with a target that already ends in a slash is `//.env`: one fact, two URLs."""
    path = _playbook(tmp_path, SKILL_ENTRY)
    result = playbook_run.run_playbook(path, wired["site"] + "/", data_dir=str(tmp_path),
                                       approver=lambda *a: True, emit=lambda *a: None,
                                       gate=wired["gate"], store=wired["store"],
                                       audit=wired["audit"])
    urls = [str(finding.get("matched_at") or "") for finding in result["rows"][0]["findings"]]
    assert urls, "the skill raised nothing to check"
    for url in urls:
        rest = url.split("://", 1)[-1]
        assert "//" not in rest, url
