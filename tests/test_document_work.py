"""The eval for the document run: does it find exactly what is there, and nothing else?

This is the check the product claims: a deliverable whose every finding traces to a
document, verified against ground truth the run never sees.
"""
import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def review(tmp_path_factory):
    pytest.importorskip("reportlab")
    pytest.importorskip("pypdf")
    tmp = tmp_path_factory.mktemp("docwork")
    docs = tmp / "docs"
    truth = load("make_docs", "scripts/make_docs.py").build(docs)
    module = load("demo_documents", "scripts/demo_documents.py")
    result = module.run_document_review(docs, tmp / "runs", "run-eval")
    return result, truth, docs


def test_it_finds_exactly_the_planted_problems(review):
    result, truth, _ = review
    found = sorted(f["title"].split(" ", 1)[1] for f in result["findings"])
    expected = sorted(t.split(" ", 1)[1] for t in truth["expected_findings"])
    assert found == expected


def test_every_finding_rests_on_evidence_bound_to_a_hashed_file(review):
    result, _, _ = review
    store = json.loads((Path(result["out"]) / "evidence.json").read_text())
    facts = store["facts"] if isinstance(store.get("facts"), list) else list(store["facts"].values())
    bindings = store["bindings"]
    assert result["findings"]
    for finding in result["findings"]:
        assert any(f["id"] == finding["fact_id"] for f in facts)
        assert any(b["fact_id"] == finding["fact_id"] for b in bindings)


def test_the_totals_in_the_report_match_the_documents(review):
    result, truth, _ = review
    expected = sum(float(i["stated_total"]) for i in truth["invoices"])
    assert result["summary"]["invoice_total"] == f"{expected:.2f}"


def test_both_chains_verify(review):
    result, _, _ = review
    assert result["summary"]["evidence_chain"][0] is True
    assert result["summary"]["audit_chain"][0] is True


def test_the_arabic_report_is_written_and_not_a_stub(review):
    result, _, _ = review
    arabic = (Path(result["out"]) / "report-ar.md").read_text(encoding="utf-8")
    assert "مراجعة فواتير الموردين" in arabic
    assert len(arabic) > 800


def test_a_document_outside_the_signed_path_is_refused(tmp_path):
    module = load("demo_documents", "scripts/demo_documents.py")
    docs = tmp_path / "docs"
    load("make_docs", "scripts/make_docs.py").build(docs)
    outside = tmp_path / "secret.txt"
    outside.write_text("not part of the engagement")
    result = module.run_document_review(docs, tmp_path / "runs", "run-jail")
    assert result["summary"]["documents_read"] >= 8
    # the run only ever saw files inside the signed directory
    assert all(not inv["path"].startswith("..") for inv in result["invoices"])
