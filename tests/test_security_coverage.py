"""The coverage record: what a security run covered, what it skipped, and why.

This is the run's exit condition. A run that finds nothing is a run that covered this much and found
nothing; it is not a failure, and it is not a reason to look harder until something appears.
"""
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security.runner import coverage_record  # noqa: E402

ENGAGEMENT = SimpleNamespace(id="eng-1")


def verification(reportable=0, refused=0, verdicts=None):
    return {"report_set": ["fnd-{}".format(i) for i in range(reportable)],
            "refused": [{"finding_id": "fnd-r{}".format(i), "verdict": "False Positive",
                         "reason": "the quote is not in the record"} for i in range(refused)],
            "summary": {"total": reportable + refused,
                        "by_verdict": verdicts or {"Strong Evidence": reportable,
                                                   "False Positive": refused},
                        "reportable": reportable}}


def plan(plan_id="plan-1", test="headers", target="staging.example.com"):
    return {"id": plan_id, "test_id": test, "target": target, "requests": [{"url": "x"}]}


def result(plan_id="plan-1", sent=2, refused=None, status="ran", findings=None):
    return {"plan_id": plan_id, "test_id": "headers", "target": "staging.example.com",
            "status": status, "requests_sent": sent, "requests_refused": refused or [],
            "findings": findings or []}


def test_a_run_that_found_nothing_says_so_with_its_coverage_attached():
    record = coverage_record(ENGAGEMENT, None, {"blocked": []}, [plan()], ["plan-1"], [],
                             {"results": [result()]}, verification())

    assert record["exit"] == "coverage"
    assert record["nothing_found"] is True
    assert "not a failure" in record["note"]
    assert record["complete"] is True
    assert record["tested"] == [{"plan": "plan-1", "test": "headers",
                                 "target": "staging.example.com", "requests_sent": 2}]
    assert "covered: 1 test(s) ran" in record["plain"]


def test_a_plan_nobody_approved_is_skipped_with_that_reason():
    record = coverage_record(ENGAGEMENT, None, {"blocked": []}, [plan()], [], ["plan-1"],
                             {"results": []}, verification())

    assert record["complete"] is False
    assert record["skipped"][0]["why"] == "not approved at the run's approval gate"


def test_a_request_the_scope_gate_refused_is_skipped_with_its_reason():
    refused = [{"url": "https://staging.example.com/admin", "reason": "path not in scope"}]
    record = coverage_record(ENGAGEMENT, None, {"blocked": []}, [plan()], ["plan-1"], [],
                             {"results": [result(refused=refused)]}, verification())

    entry = [row for row in record["skipped"] if row["what"].endswith("/admin")][0]
    assert entry["why"] == "path not in scope"


def test_a_spent_budget_is_named_as_the_cut_off():
    scope = SimpleNamespace(max_requests_total=2)
    record = coverage_record(ENGAGEMENT, None, {"blocked": []}, [plan()], ["plan-1"], [],
                             {"results": [result(sent=2)]}, verification(), scope=scope)

    assert record["budget"]["cut_off"] is True
    assert record["complete"] is False
    assert any(row["why"] == "the request budget was spent" for row in record["skipped"])


def test_tool_coverage_carries_each_tool_and_why_it_did_not_run():
    tool_pass = [
        {"tool": "nmap", "ran": False, "records": 0, "reason": "nmap binary not found"},
        {"tool": "httpx", "ran": False, "records": 0,
         "reason": "/usr/local/bin/httpx answers to the name but is a different program"},
    ]
    record = coverage_record(ENGAGEMENT, None, {"blocked": []}, [plan()], ["plan-1"], [],
                             {"results": [result()]}, verification(), tool_pass=tool_pass)

    assert [row["tool"] for row in record["tools"]] == ["nmap", "httpx"]
    assert all(row["ran"] is False for row in record["tools"])
    assert {row["what"] for row in record["skipped"]} == {"tool nmap", "tool httpx"}


def test_without_a_tool_pass_the_record_says_so_instead_of_claiming_coverage():
    record = coverage_record(ENGAGEMENT, None, {"blocked": []}, [plan()], ["plan-1"], [],
                             {"results": [result()]}, verification())

    assert record["tools"] == []
    entry = [row for row in record["skipped"] if row["what"].startswith("tool-based checks")][0]
    assert "not wired into the platform run" in entry["why"]


def test_the_modules_own_result_key_is_read_not_silently_missed():
    """`plans.run_approved` returns its per-plan rows under "run". Reading "results" gave an empty
    coverage record that claimed nothing had been tested while a test had in fact run."""
    ran = {"plan_id": "plan-1", "test_id": "sensitive-paths", "target": "staging.example.com",
           "status": "run", "requests_sent": 4,
           "refused": [{"url": "https://staging.example.com/server-status",
                        "reason": "not in scope"}],
           "findings": [{"id": "fnd-1", "severity": "high", "title": "t", "url": "u"}]}
    record = coverage_record(ENGAGEMENT, None, {"blocked": []}, [plan()], ["plan-1"], [],
                             {"run": [ran], "requests_sent": 4}, verification())

    assert record["tested"] == [{"plan": "plan-1", "test": "sensitive-paths",
                                 "target": "staging.example.com", "requests_sent": 4}]
    assert record["budget"]["requests_sent"] == 4
    assert any(row["what"].endswith("/server-status") and row["why"] == "not in scope"
               for row in record["skipped"])
