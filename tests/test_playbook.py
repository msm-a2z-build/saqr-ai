"""The playbook layer: entries that carry a technique, a proof condition and their own result.

The tests here are about the distinctions the layer exists to keep: an entry that does not apply is
not an entry that did not run, an entry that ran and proved nothing is not an entry that never ran,
and an entry that only says "be stronger" never loads at all.
"""
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from scopeproof import playbook  # noqa: E402

PLAYBOOKS = ROOT / "playbooks"


def test_both_playbooks_load_and_every_entry_is_a_technique():
    network = playbook.load(PLAYBOOKS / "network.yaml")
    mobile = playbook.load(PLAYBOOKS / "mobile.yaml")
    assert len(network) == 17 and len(mobile) == 6
    assert playbook.lint(network + mobile) == []
    for entry in network + mobile:
        assert entry.technique.strip() and entry.looks_for.strip()
        assert entry.proof.get("kind") in playbook.PROOF_KINDS
        assert entry.steps and entry.steps[0]["tool"]


def test_an_entry_that_only_says_be_stronger_is_refused():
    wish = playbook.Entry(id="web-x-001", domain="web", title="Go deeper",
                          technique="be stronger and more thorough", looks_for="more bugs",
                          proof={"kind": "records", "record_kind": "finding", "min": 1},
                          steps=[{"tool": "nmap"}])
    problems = playbook.lint([wish])
    assert any("technique is a wish" in problem for problem in problems)

    vague_proof = playbook.Entry(
        id="web-x-002", domain="web", title="Look around",
        technique="Request the login page and record the status code it answers with.",
        looks_for="the status of the login page", proof={"kind": "vibes"},
        steps=[{"tool": "httpx"}])
    assert any("proof needs a kind" in problem for problem in playbook.lint([vague_proof]))

    no_step = playbook.Entry(
        id="web-x-003", domain="web", title="Think about it",
        technique="Consider the application's authentication model in the abstract.",
        looks_for="a weak authentication model",
        proof={"kind": "finding", "check_id": "x"}, steps=[])
    assert any("no step" in problem for problem in playbook.lint([no_step]))


def test_a_selector_decides_whether_an_entry_applies_and_says_why_not():
    entries = playbook.load(PLAYBOOKS / "network.yaml")
    rows = {row["entry"].id: row for row in
            playbook.select(entries, {"target_kind": ["url"], "port": ["8941"]})}
    assert rows["net-http-001"]["applicable"] is True
    assert rows["net-subdomain-001"]["applicable"] is False
    assert "needs target_kind in domain" in rows["net-subdomain-001"]["why"]

    rows = {row["entry"].id: row for row in
            playbook.select(entries, {"target_kind": ["domain"], "port": ["443"]})}
    assert rows["net-subdomain-001"]["applicable"] is True


def test_a_run_keeps_three_separate_results_apart():
    entries = [
        playbook.Entry(id="web-a-001", domain="web", title="Applies and runs",
                       technique="Request the root and record the status the server answers with.",
                       looks_for="the status of the root",
                       proof={"kind": "records", "record_kind": "endpoint", "min": 1},
                       steps=[{"tool": "one"}]),
        playbook.Entry(id="web-a-002", domain="web", title="Applies and proves nothing",
                       technique="Request the admin path and record the status it answers with.",
                       looks_for="an admin path that answers",
                       proof={"kind": "finding", "check_id": "admin-open"},
                       steps=[{"tool": "two"}]),
        playbook.Entry(id="web-a-003", domain="web", title="Does not apply",
                       technique="Request the package's manifest and record its exported providers.",
                       looks_for="an exported provider", proof={"kind": "finding",
                                                                "check_id": "x"},
                       steps=[{"tool": "three"}], selector={"target_kind": ["apk"]}),
        playbook.Entry(id="web-a-004", domain="web", title="Applies and cannot run",
                       technique="Send a template scan and record the matches it reports back.",
                       looks_for="a template match", proof={"kind": "records",
                                                            "record_kind": "vulnerability",
                                                            "min": 1},
                       steps=[{"tool": "four"}]),
    ]

    def dispatch(entry, step, context=None):
        if step["tool"] == "one":
            return {"ok": True, "records": [{"kind": "endpoint", "data": {}}], "exit_code": 0}
        if step["tool"] == "two":
            return {"ok": True, "records": [{"kind": "endpoint", "data": {}}], "findings": [],
                    "exit_code": 0}
        return {"ok": False, "why": "binary not present", "records": []}

    result = playbook.run(entries, {"target_kind": "url"}, dispatch, emit=None)
    statuses = {row["id"]: row for row in result["rows"]}
    assert statuses["web-a-001"]["status"] == "ran" and statuses["web-a-001"]["proof_met"] is True
    assert statuses["web-a-002"]["status"] == "ran" and statuses["web-a-002"]["proof_met"] is False
    assert statuses["web-a-003"]["status"] == "not_applicable"
    assert statuses["web-a-004"]["status"] == "not_run"
    assert statuses["web-a-004"]["why"] == "binary not present"
    assert (result["ran"], result["not_run"], result["not_applicable"]) == (2, 1, 1)


def test_the_mobile_playbook_proves_itself_on_the_committed_package():
    from scopeproof import mobile

    apk = Path(__file__).resolve().parent / "fixtures" / "mobile" / "adbkeyboard.apk"
    entries = playbook.load(PLAYBOOKS / "mobile.yaml")
    cache = {}

    def dispatch(entry, step, context=None):
        if step["tool"] != "mobile_audit":
            return {"ok": False, "why": "this dispatch only knows mobile_audit"}
        if "report" not in cache:
            cache["report"] = mobile.audit(str(apk))
        report = cache["report"]
        return {"ok": True, "exit_code": 0,
                "records": [{"kind": "file", "data": {"package": report["package"],
                                                      "sha256": report["sha256"]}}],
                "findings": report["findings"]}

    result = playbook.run(entries, {"target_kind": "apk"}, dispatch, emit=None)
    by_id = {row["id"]: row for row in result["rows"]}
    assert result["ran"] == len(entries)
    assert by_id["mob-manifest-001"]["proof_met"] is True, "the package decodes to its facts"
    assert by_id["mob-backup-001"]["proof_met"] is True, "allowBackup is true on this package"
    assert by_id["mob-debuggable-001"]["proof_met"] is False, (
        "the package is not debuggable, so this entry ran and proved nothing, which is a result")
    assert by_id["mob-exported-001"]["proof_met"] is False
