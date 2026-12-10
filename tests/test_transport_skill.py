"""The transport skill: a page served in clear is a finding, a page moved to https is not.

The corpus names three checks for transport. One of them, plain-http-served, the record can answer
without a certificate. These tests hold the rule to that: it reports a plain answer, and it stays
quiet when the request was moved to https or when nothing was served at all.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.skills import runnable  # noqa: E402

SKILL = runnable.load(ROOT / "skills" / "runnable" / "transport.yaml")


def records(url, status=200, final_url=""):
    return [{"kind": "http", "data": {"step": "baseline", "url": url, "status": status,
                                      "final_url": final_url, "exchange_id": 7}}]


def test_a_page_served_over_plain_http_is_a_finding():
    result = runnable.compare(SKILL, records("http://site.test/"), {})
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["check_id"] == "web-plain-http"
    assert finding["severity"] == "medium"
    assert finding["evidence_ids"] == [7]
    # the quote has to be in the record, so it is the url the exchange recorded
    assert finding["quote"] == "http://site.test/"


def test_a_request_moved_to_https_is_not_a_finding():
    result = runnable.compare(SKILL, records("http://site.test/", final_url="https://site.test/"), {})
    assert result["findings"] == []
    assert "moved to https" in result["why"]


def test_a_target_that_answered_over_tls_has_nothing_to_report():
    result = runnable.compare(SKILL, records("https://site.test/"), {})
    assert result["findings"] == []
    assert "TLS" in result["why"]


def test_a_plain_request_that_was_refused_is_not_a_finding():
    result = runnable.compare(SKILL, records("http://site.test/", status=403), {})
    assert result["findings"] == []
    assert "nothing was served" in result["why"]


def test_the_playbook_entry_runs_this_skill():
    playbook = (ROOT / "playbooks" / "network.yaml").read_text(encoding="utf-8")
    assert "id: net-transport-001" in playbook
    assert "skill: transport" in playbook
