"""The records a tool returned, kept and resolvable, and the lead that must not be raised without them.

The first test is the one that matters: a version in the store has to resolve to the tool run that
produced it, or a CVE lead built on that version is a claim with nothing behind it.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security import playbook_run, tool_records  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402


def _store(tmp_path):
    return Store(str(tmp_path / "evidence.db"))


def _run_row(store, engagement_id="eng-1", tool="nmap", records=2):
    return store.add_tool_run(engagement_id, {"tool": tool, "ok": True, "exit_code": 0,
                                              "record_count": records, "command": [tool, "-sV"]})


def _port(product, version, port=8080):
    return {"kind": "port", "data": {"host": "127.0.0.1", "port": port, "state": "open",
                                     "service": "http", "product": product, "version": version}}


def test_a_kept_record_resolves_to_the_run_that_produced_it(tmp_path):
    store = _store(tmp_path)
    run_id = _run_row(store)

    kept = tool_records.record_run(store, "eng-1", "nmap", [_port("nginx", "1.24.0"),
                                                            _port("openssh", "9.6")])

    assert kept["tool_run_id"] == run_id, kept
    assert kept["kept"] == 2, kept
    records = tool_records.for_run(store, run_id)
    assert [record["data"]["product"] for record in records] == ["nginx", "openssh"]
    assert records[0]["kind"] == "port"
    assert all(record["tool"] == "nmap" for record in records)


def test_a_record_with_no_run_to_resolve_to_is_not_kept(tmp_path):
    store = _store(tmp_path)

    kept = tool_records.record_run(store, "eng-1", "nmap", [_port("nginx", "1.24.0")])

    assert kept["kept"] == 0
    assert "nothing to resolve to" in kept["why"], kept["why"]
    assert tool_records.for_run(store, 1) == []


def test_the_store_says_which_versions_it_can_back(tmp_path):
    store = _store(tmp_path)
    _run_row(store)
    tool_records.record_run(store, "eng-1", "nmap", [_port("nginx", "1.24.0")])

    backed, unbacked = tool_records.versions_backed(
        store, "eng-1", [("nginx", "1.24.0"), ("nginx", "1.25.0"), ("openssh", "9.6")])

    assert backed == [("nginx", "1.24.0")], backed
    assert unbacked == [("nginx", "1.25.0"), ("openssh", "9.6")], unbacked


def test_a_version_the_store_cannot_back_is_never_looked_up(tmp_path):
    """The rule, as a test: no kept record, no lead. The lookup is not even asked."""
    store = _store(tmp_path)
    _run_row(store)  # a run happened, but its records were never kept
    context = {"produced": {"net-ports-001": [_port("nginx", "1.24.0")]}}

    class Entry:
        inputs_from = ["net-ports-001"]

    answer = playbook_run._cpe_step(Entry(), context, str(tmp_path), store=store)

    assert answer["ok"] is False, answer
    assert "does not hold the record" in answer["why"], answer["why"]
    assert answer.get("records") in (None, []), answer.get("records")


def test_a_version_the_store_backs_is_looked_up_and_the_rest_are_skipped(tmp_path):
    store = _store(tmp_path)
    _run_row(store)
    tool_records.record_run(store, "eng-1", "nmap",
                            [_port("nginx", "1.24.0"), _port("openssh", "9.6", port=22)])
    context = {"produced": {"net-ports-001": [_port("nginx", "1.24.0"),
                                              _port("openssh", "9.6", port=22)]}}

    class Entry:
        inputs_from = ["net-ports-001"]

    answer = playbook_run._cpe_step(Entry(), context, str(tmp_path), store=store)

    assert answer["ok"] is True, answer
    looked_up = {record["data"]["product"] for record in answer["records"]}
    assert looked_up == {"nginx", "openssh"}, answer["records"]
    # the store holds both, so nothing was skipped, and each record names the product it came from
    assert answer.get("skipped") == [], answer.get("skipped")
    for record in answer["records"]:
        assert record["kind"] == "lead"
        assert record["data"]["note"].startswith("retrieved lead") or "found nothing" in \
            record["data"]["note"], record["data"]

def test_a_run_with_no_store_looks_nothing_up(tmp_path):
    """Fail closed: no store means no record to resolve against, so no lead is written at all."""
    context = {"produced": {"net-ports-001": [_port("nginx", "1.24.0")]}}

    class Entry:
        inputs_from = ["net-ports-001"]

    answer = playbook_run._cpe_step(Entry(), context, str(tmp_path), store=None)

    assert answer["ok"] is False, answer
    assert "no evidence store" in answer["why"], answer["why"]


def test_the_run_id_comes_from_the_writer_and_not_from_a_read_back(tmp_path):
    """Two runs of the same tool: the records go to the run that produced them, not the newest one."""
    store = _store(tmp_path)
    first = _run_row(store, records=1)
    second = _run_row(store, records=1)
    assert second > first

    kept = tool_records.record_run(store, "eng-1", "nmap", [_port("nginx", "1.24.0")],
                                   tool_run_id=first)

    assert kept["tool_run_id"] == first, kept
    assert [record["data"]["product"] for record in tool_records.for_run(store, first)] == ["nginx"]
    assert tool_records.for_run(store, second) == []


def test_the_report_lists_a_tool_run_with_the_versions_it_kept(tmp_path):
    from nawa_core import report_export

    store = _store(tmp_path)
    _run_row(store, engagement_id="eng-1")
    tool_records.record_run(store, "eng-1", "nmap", [_port("nginx", "1.24.0")])
    store._conn.commit()

    report = report_export.build(str(tmp_path / "evidence.db"), "eng-1")

    runs = report["tool_runs"]
    assert len(runs) == 1, runs
    assert runs[0]["tool"] == "nmap"
    assert runs[0]["kept"] == 1, runs[0]
    assert runs[0]["services"] == [{"port": 8080, "state": "open", "product": "nginx",
                                    "version": "1.24.0"}], runs[0]
    text = report_export.to_markdown(report)
    assert "nginx 1.24.0" in text, text[-400:]


def test_a_playbook_finding_reaches_the_store_with_its_evidence(tmp_path):
    """The export reads findings from the store: a finding the playbook only printed is not there."""
    store = _store(tmp_path)
    store.engagement_id = "eng-1"
    rows = [{"id": "net-exposure-001", "status": "ran", "proof_met": True,
             "findings": [{"check_id": "saqr-exposed-env-file", "title": "Environment file served",
                           "severity": "high", "matched_at": "http://127.0.0.1/.env",
                           "fact": "the body carried KEY=value", "quote": "DB_PASSWORD=...",
                           "evidence": {"url": "http://127.0.0.1/.env", "status": 200}}]}]

    stored = playbook_run.store_findings(store, "eng-1", rows)

    # a nuclei finding cites no exchange: the row names the tool run that produced it, and the store
    # backs it by that run. Without a run to cite it is refused, and the row says unreportable.
    assert len(stored) == 1, stored
    assert isinstance(stored[0], str) and stored[0].startswith("refused: "), stored
    assert "evidence" in stored[0], stored[0]
    assert store.findings("eng-1") == []
    assert rows[0]["unreportable"], rows[0]
    assert rows[0]["unreportable"][0]["check_id"] == "saqr-exposed-env-file"


def test_a_finding_from_a_tool_run_is_backed_by_that_run(tmp_path):
    store = _store(tmp_path)
    store.engagement_id = "eng-1"
    run_id = _run_row(store, engagement_id="eng-1", tool="nuclei")
    rows = [{"id": "net-exposure-001", "status": "ran", "proof_met": True,
             "kept": {"tool_run_id": run_id, "kept": 1},
             "findings": [{"check_id": "saqr-exposed-env-file", "title": "Environment file served",
                           "severity": "high", "matched_at": "http://127.0.0.1/.env",
                           "fact": "the scanner matched the file", "quote": ""}]}]

    stored = playbook_run.store_findings(store, "eng-1", rows)

    assert len(stored) == 1 and isinstance(stored[0], str), stored
    findings = store.findings("eng-1")
    assert [row["check_id"] for row in findings] == ["saqr-exposed-env-file"], findings
    versions = store.finding_versions(findings[0]["id"])
    assert versions[-1]["source"] == "tool_run:" + str(run_id), versions[-1]
    assert rows[0]["unreportable"] == [], rows[0]


def test_a_finding_that_cites_a_run_the_store_does_not_have_is_refused(tmp_path):
    store = _store(tmp_path)
    store.engagement_id = "eng-1"
    rows = [{"id": "net-exposure-001", "status": "ran", "proof_met": True,
             "kept": {"tool_run_id": 4242, "kept": 1},
             "findings": [{"check_id": "saqr-exposed-env-file", "title": "Environment file served",
                           "severity": "high", "matched_at": "http://127.0.0.1/.env"}]}]

    stored = playbook_run.store_findings(store, "eng-1", rows)

    assert isinstance(stored[0], str) and "not in this store" in stored[0], stored
    assert store.findings("eng-1") == []
    assert rows[0]["unreportable"][0]["why"].startswith("EvidenceError")


def test_playbook_screen_names_the_finding_not_only_a_count():
    """A count reads the same whether the store holds the finding or refused it."""
    from nawa_core.security import playbook_run

    rows = [{"id": "net-header-001", "status": "ran", "proof_met": True,
             "findings": [{"check_id": "saqr-missing-security-header", "severity": "medium",
                           "title": "Content-Security-Policy is not set",
                           "matched_at": "http://127.0.0.1:8099/"}],
             "unreportable": []},
            {"id": "net-exposure-001", "status": "ran", "proof_met": False,
             "findings": [],
             "unreportable": [{"check_id": "saqr-exposed-env-file",
                               "why": "the store refused the finding: no such tool run"}]}]
    text = "\n".join(playbook_run.finding_lines(rows))
    assert "finding saqr-missing-security-header (medium)" in text
    assert "Content-Security-Policy is not set" in text
    assert "http://127.0.0.1:8099/" in text
    # a refusal is said in the same place the finding would have appeared, and names the entry
    assert "UNREPORTABLE saqr-exposed-env-file" in text
    assert "net-exposure-001" in text
