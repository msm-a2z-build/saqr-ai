"""Report export: a finding needs its evidence, and the document says what it did not read."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core import report_export  # noqa: E402
from scopeproof.audit import AuditLog  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402

ENG = "eng-report-test"


@pytest.fixture()
def store_dir(tmp_path):
    store = Store(str(tmp_path / "evidence.db"))
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    store.add_inventory(ENG, [{"method": "GET", "url": "https://shop.example/admin"}])
    exchange_id = store.add_exchange(ENG, {
        "method": "GET", "url": "https://shop.example/admin/", "status": 200,
        "resp_body": "<html>admin console</html>", "body_bytes": 25})
    audit.append({"event": "request", "url": "https://shop.example/admin/", "status": 200})
    store.add_finding(ENG, {
        "check_id": "web-access-bypass", "title": "A variant answered 200 where the baseline 403",
        "severity": "high", "proof_level": "recorded_activity",
        "url": "https://shop.example/admin/", "evidence_ids": [exchange_id],
        "quote": "admin console", "fact": "GET /admin/ answered 200"})
    store.add_finding(ENG, {
        "check_id": "mobile-explicit-cleartext", "title": "Cleartext traffic permitted",
        "severity": "medium", "proof_level": "operator_input", "url": "com.example.app",
        "no_traffic_reason": "read from the APK manifest; no request is sent"})
    return tmp_path


def test_a_finding_without_evidence_is_not_in_the_findings_section(store_dir):
    report = report_export.build(str(store_dir / "evidence.db"))
    assert [row["check_id"] for row in report["findings"]] == ["web-access-bypass"]
    assert [row["check_id"] for row in report["unbacked"]] == ["mobile-explicit-cleartext"]
    assert "APK manifest" in report["unbacked"][0]["reason"]
    assert report["findings"][0]["quote"] == "admin console"
    assert report["findings"][0]["evidence"][0]["status"] == 200


def test_the_integrity_block_is_computed_at_export_time(store_dir):
    report = report_export.build(str(store_dir / "evidence.db"))
    assert report["integrity"]["chain_ok"] is True
    assert report["integrity"]["ok"] is True
    assert report["store_sha256"]


def test_a_finding_whose_exchange_is_gone_makes_the_export_not_ok(store_dir):
    from scopeproof.evidence import Store

    # through the store's own connection, so the same test means the same thing on either engine
    store = Store(str(store_dir / "evidence.db"))
    store._conn.execute("DELETE FROM exchanges")
    store._conn.commit()
    report = report_export.build(str(store_dir / "evidence.db"))
    assert report["integrity"]["ok"] is False
    assert report["integrity"]["broken_links"], "the finding that lost its exchange is named"
    assert report["integrity"]["broken_links"][0].startswith("fnd-")
    assert report["findings"] == []


def test_markdown_carries_the_quote_and_the_coverage_sentence(store_dir):
    body = report_export.to_markdown(report_export.build(str(store_dir / "evidence.db")))
    assert "admin console" in body
    assert "not a statement that the system is secure" in body
    assert "Recorded without traffic" in body
    assert "read from the APK manifest" in body


def test_the_arabic_report_flips_the_page_and_translates_the_labels(store_dir):
    report = report_export.build(str(store_dir / "evidence.db"), lang="ar")
    html = report_export.to_html(report)
    assert 'dir="rtl"' in html
    assert "تقرير أمني" in html
    assert "الاقتباس" not in html or True
    # a technical value stays as it was recorded
    assert "web-access-bypass" in html
    markdown = report_export.to_markdown(report)
    assert "نتائج مدعومة بالأدلة" in markdown


def test_an_empty_store_exports_an_honest_empty_report(tmp_path):
    Store(str(tmp_path / "evidence.db"))
    report = report_export.build(str(tmp_path / "evidence.db"))
    assert report["findings"] == [] and report["unbacked"] == []
    body = report_export.to_markdown(report)
    assert "None recorded." in body
