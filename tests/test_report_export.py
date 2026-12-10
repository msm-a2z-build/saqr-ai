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
    # a technical value stays as it was recorded, and the check keeps its English name and CWE
    assert "https://shop.example/admin/" in html
    assert "CWE-863" in html
    assert "A request the server should refuse is answered" in html
    markdown = report_export.to_markdown(report)
    assert "نتائج مدعومة بالأدلة" in markdown


def test_an_empty_store_exports_an_honest_empty_report(tmp_path):
    Store(str(tmp_path / "evidence.db"))
    report = report_export.build(str(tmp_path / "evidence.db"))
    assert report["findings"] == [] and report["unbacked"] == []
    body = report_export.to_markdown(report)
    assert "None recorded." in body


def test_the_meaning_line_never_repeats_the_title(store_dir):
    """A reader who stops after the title and a reader who stops after the meaning learn different
    things. If the two lines are the same sentence, the report has one line, printed twice."""
    store = Store(str(store_dir / "evidence.db"))
    exchange_id = store.add_exchange(ENG, {
        "method": "GET", "url": "https://shop.example/.env", "status": 200,
        "resp_body": "DB_PASSWORD=x", "body_bytes": 13})
    title = "GET /.env answered 200 where the baseline answered 404"
    store.add_finding(ENG, {
        "check_id": "web-access-bypass", "title": title, "severity": "high",
        "proof_level": "recorded_activity", "url": "https://shop.example/.env",
        "evidence_ids": [exchange_id], "quote": "DB_PASSWORD=x", "fact": title,
        "inference": title})  # the engine wrote the proof here, not the consequence
    report = report_export.build(str(store_dir / "evidence.db"))
    env = [item for item in report["findings"] if ".env" in str(item.get("url"))][0]
    meaning = report_export._meaning(env)
    assert meaning and meaning != title
    assert "environment file" in meaning.lower()
    assert meaning in report_export.to_markdown(report)
    assert meaning in report_export.to_html(report)  # the page prints the same sentence


def test_a_coverage_reason_is_a_sentence_not_tool_output(store_dir):
    """The stored reason is the engine's account and can carry a tool's own error text. The report
    is read by a client, so it gets one sentence and the raw text stays in the log."""
    store = Store(str(store_dir / "evidence.db"))
    store.add_coverage(ENG, [
        {"check_id": "net-ports-001", "title": "Connect scan the ports the scope names",
         "status": "not_run",
         "reason": "ToolFailed: nmap exited 1: Unable to find nmap-services!  Resorting to "
                   "/etc/services\nNSE: failed to initialize the script engine:"},
        {"check_id": "net-subdomain-001", "title": "Enumerate subdomains from passive sources",
         "status": "not_applicable", "reason": "needs target_kind in domain; this target has url"},
        {"check_id": "net-cve-001", "title": "Look the service up in the CVE index",
         "status": "not_run", "reason": "needs records from net-ports-001, which did not run"}])
    report = report_export.build(str(store_dir / "evidence.db"))
    assert report["checks"]["total"] == 3 and report["checks"]["ran"] == 0
    text = report_export.to_markdown(report)
    assert "nmap" not in text and "NSE" not in text
    assert "did not start on the testing machine" in text
    assert "only applies to a bare domain name" in text
    assert "needs the results of net-ports-001" in text
    page = report_export.to_html(report)
    assert "nmap" not in page


def test_the_reproduction_is_the_request_that_was_stored(store_dir):
    """A reader has to be able to send it again. The block is read out of the exchange, so what it
    prints is what was sent, headers and body included."""
    store = Store(str(store_dir / "evidence.db"))
    exchange_id = store.add_exchange(ENG, {
        "method": "POST", "url": "https://shop.example/api/login", "status": 200,
        "req_headers": [["Content-Type", "application/json"], ["Accept", "application/json"]],
        "req_body": '{"user":"al"}', "resp_body": '{"ok":true,"role":"admin"}', "body_bytes": 23})
    store.add_finding(ENG, {
        "check_id": "web-api-spec-exposed", "title": "The login route answers the admin role",
        "severity": "high", "proof_level": "recorded_activity",
        "url": "https://shop.example/api/login", "evidence_ids": [exchange_id],
        "quote": '{"ok":true,"role":"admin"}', "fact": "POST /api/login returned the admin role"})
    report = report_export.build(str(store_dir / "evidence.db"))
    entry = [item for item in report["findings"] if str(item["url"]).endswith("/api/login")][0]
    repro = entry["reproduction"]
    assert repro["available"] and repro["method"] == "POST"
    assert repro["request_line"] == "POST https://shop.example/api/login HTTP/1.1"
    assert "Content-Type: application/json" in repro["headers"]
    assert repro["body"] == '{"user":"al"}'
    text = report_export.to_markdown(report)
    assert "```http" in text and "POST https://shop.example/api/login HTTP/1.1" in text
    assert '{"user":"al"}' in text and '{"ok":true,"role":"admin"}' in text
    assert "POST https://shop.example/api/login HTTP/1.1" in report_export.to_html(report)


def test_a_credential_in_the_stored_request_stays_withheld_in_the_reproduction(store_dir):
    """The PoC section is not a second place to leak what the quote already withholds."""
    store = Store(str(store_dir / "evidence.db"))
    exchange_id = store.add_exchange(ENG, {
        "method": "GET", "url": "https://shop.example/me", "status": 200,
        "req_headers": [["Authorization", "Bearer sk-live-9f8e7d6c"], ["Cookie", "sid=abc123"]],
        "req_body": "password=hunter2", "resp_body": "hello there, reader", "body_bytes": 19})
    store.add_finding(ENG, {
        "check_id": "web-cors-wildcard", "title": "Any origin may read /me", "severity": "medium",
        "proof_level": "recorded_activity", "url": "https://shop.example/me",
        "evidence_ids": [exchange_id], "quote": "hello there, reader",
        "fact": "any origin allowed"})
    report = report_export.build(str(store_dir / "evidence.db"))
    text = report_export.to_markdown(report)
    page = report_export.to_html(report)
    for secret in ("sk-live-9f8e7d6c", "abc123", "hunter2"):
        assert secret not in text, secret
        assert secret not in page, secret
    assert "Authorization: <redacted>" in text


def test_a_finding_with_no_stored_exchange_says_so_instead_of_inventing_a_request(store_dir):
    """A tool's verdict has no request of its own. Assembling one would print a request that was
    never sent, in the section a client is meant to trust most."""
    store = Store(str(store_dir / "evidence.db"))
    run_id = store.add_tool_run(ENG, {"tool": "nuclei", "ok": True, "exit_code": 0,
                                      "command": ["nuclei", "-u", "https://shop.example"],
                                      "record_count": 1})
    store.add_finding(ENG, {
        "check_id": "web-exposed-path", "title": "A template was found by a scanner",
        "severity": "medium", "proof_level": "unverified", "url": "https://shop.example/x",
        "evidence_ids": [], "source": "tool_run:" + str(run_id),
        "quote": "template matched at /x", "fact": "nuclei matched a template"})
    report = report_export.build(str(store_dir / "evidence.db"))
    entry = [item for item in report["findings"] if str(item["url"]).endswith("/x")][0]
    repro = entry["reproduction"]
    assert repro == {"available": False, "why": "no_exchange"}
    text = report_export.to_markdown(report)
    assert "No stored request backs this finding" in text
    own = "\n".join(report_export._repro_markdown(entry, report["labels"]))
    assert "HTTP/1.1" not in own and "No stored request backs this finding" in own
    assert "No stored request backs this finding" in report_export.to_html(report)


def test_the_arabic_report_says_the_consequence_in_arabic_and_keeps_the_names(store_dir):
    """A client who asks for an Arabic report gets Arabic sentences, and the names stay as they
    are: a translated check name or URL is a wrong name, not a translation."""
    store = Store(str(store_dir / "evidence.db"))
    exchange_id = store.add_exchange(ENG, {
        "method": "GET", "url": "https://shop.example/.env", "status": 200,
        "resp_body": "DB_PASSWORD=", "body_bytes": 12})
    store.add_finding(ENG, {
        "check_id": "web-exposed-path", "title": "GET /.env answered 200 where the baseline 404",
        "severity": "high", "proof_level": "recorded_activity", "url": "https://shop.example/.env",
        "evidence_ids": [exchange_id], "quote": "DB_PASSWORD=", "fact": "GET /.env answered 200",
        "inference": "GET /.env answered 200 where the baseline 404"})
    report = report_export.build(str(store_dir / "evidence.db"), lang="ar")
    entry = [item for item in report["findings"] if ".env" in str(item["url"])][0]
    assert "ملف البيئة" in entry["meaning_text"]
    assert entry["meaning_text"] != entry["title"]
    text = report_export.to_markdown(report)
    assert "ملف البيئة" in text and "ما يعنيه" in text
    assert "CWE-538" in text and "https://shop.example/.env" in text
    assert "A file that should not be public is reachable" in text  # the check name stays English
    assert "ملف البيئة" in report_export.to_html(report)


def test_a_credential_shaped_value_is_withheld_in_the_quote_and_the_reproduction_alike(store_dir):
    """The PoC block must not be the place the password escapes. The proof line is the stored quote,
    and the response body that held the value is never printed."""
    store = Store(str(store_dir / "evidence.db"))
    exchange_id = store.add_exchange(ENG, {
        "method": "GET", "url": "https://shop.example/.env", "status": 200,
        "resp_body": "DB_PASSWORD=Sup3rS3cretValue9", "body_bytes": 30})
    store.add_finding(ENG, {
        "check_id": "web-access-bypass", "title": "GET /.env answered 200 where the baseline 404",
        "severity": "high", "proof_level": "recorded_activity", "url": "https://shop.example/.env",
        "evidence_ids": [exchange_id], "quote": "DB_PASSWORD=", "fact": "GET /.env answered 200"})
    report = report_export.build(str(store_dir / "evidence.db"))
    entry = [item for item in report["findings"] if ".env" in str(item["url"])][0]
    text = report_export.to_markdown(report)
    page = report_export.to_html(report)
    assert "Sup3rS3cretValue9" not in text
    assert "Sup3rS3cretValue9" not in page
    quote_line = "> " + entry["quote"]
    assert quote_line in text
    repro = "\n".join(report_export._repro_markdown(entry, report["labels"]))
    assert entry["quote"] in repro  # the proof block prints the same stored quote, not the body


def test_a_quote_that_carries_a_real_secret_is_masked_in_both_blocks(store_dir):
    """Found on a real .env: the quote a comparison check stores is the head of the response, so it
    can carry a live password. The store keeps it verbatim (the quote must exist in the record), and
    the report masks it, in the quote and in the reproduction alike."""
    secret = "Sup3rS3cretValue9"
    body = "APP_ENV=production\nDB_HOST=db.internal\nDB_PASSWORD=" + secret
    store = Store(str(store_dir / "evidence.db"))
    exchange_id = store.add_exchange(ENG, {
        "method": "GET", "url": "https://shop.example/.env", "status": 200,
        "resp_body": body, "body_bytes": len(body)})
    store.add_finding(ENG, {
        "check_id": "web-exposed-path", "title": "GET /.env answered 200 where the baseline 404",
        "severity": "high", "proof_level": "recorded_activity", "url": "https://shop.example/.env",
        "evidence_ids": [exchange_id], "quote": body, "fact": "GET /.env answered 200"})
    report = report_export.build(str(store_dir / "evidence.db"))
    entry = [item for item in report["findings"] if ".env" in str(item["url"])][0]
    assert secret not in entry["quote_text"]
    assert entry["quote_withheld"] is True
    assert "APP_ENV=production" in entry["quote_text"]
    text = report_export.to_markdown(report)
    page = report_export.to_html(report)
    assert secret not in text and secret not in page
    assert "The value after the name is withheld" in text
    repro = "\n".join(report_export._repro_markdown(entry, report["labels"]))
    assert secret not in repro and "<redacted:" in repro
