import pytest

from nawa_core.errors import ReportRefused
from nawa_core.evidence.report import ReportMeta, render
from nawa_core.evidence.store import EvidenceStore


@pytest.fixture
def store(tmp_path):
    return EvidenceStore(tmp_path / "ev")


def test_fact_without_exchange_refused(store):
    with pytest.raises(ReportRefused):
        store.add_fact("r1", "unsourced claim")


def test_short_quote_refused(store):
    ex = store.record_exchange("r1", "GET", "https://x.test/", 200, {}, "body")
    fact = store.add_fact("r1", "claim", source_exchange_id=ex)
    with pytest.raises(ReportRefused):
        store.bind_evidence(fact, ex, "proof", "short")


def test_unknown_exchange_refused(store):
    with pytest.raises(ReportRefused):
        store.add_fact("r1", "claim", source_exchange_id="ex-9999")


def test_finding_needs_a_fact(store):
    with pytest.raises(ReportRefused):
        store.add_finding("r1", "t", "high", "r", [])


def test_render_refuses_fact_without_evidence(store):
    ex = store.record_exchange("r1", "GET", "https://x.test/", 200, {}, "body")
    fact = store.add_fact("r1", "claim", source_exchange_id=ex)
    store.add_finding("r1", "title", "high", "reason", [fact])
    with pytest.raises(ReportRefused):
        render(store, "en", ReportMeta("r1", "g", "s"))


def test_render_works_when_evidence_is_bound(store):
    ex = store.record_exchange("r1", "GET", "https://x.test/", 200, {"server": "x"},
                               "Strict-Transport-Security is missing on this host")
    fact = store.add_fact("r1", "no HSTS", source_exchange_id=ex)
    store.bind_evidence(fact, ex, "proof", "Strict-Transport-Security is missing on this host")
    store.add_finding("r1", "Missing HSTS", "medium", "downgrade possible", [fact])
    english = render(store, "en", ReportMeta("r1", "g", "s"))
    arabic = render(store, "ar", ReportMeta("r1", "g", "s"))
    assert "Missing HSTS" in english and "Strict-Transport-Security" in english
    assert "تقرير مراجعة أمنية" in arabic and "الخطورة" in arabic


def test_inference_is_allowed_without_exchange_and_labelled(store):
    store.add_fact("r1", "this stack probably runs nginx", kind="inference", confidence="medium")
    english = render(store, "en", ReportMeta("r1", "g", "s"))
    assert "Inferences (not evidence)" in english


def test_chain_detects_a_broken_link(store):
    ex = store.record_exchange("r1", "GET", "https://x.test/", 200, {}, "body")
    store.add_fact("r1", "claim", source_exchange_id=ex)
    assert store.verify_chain()[0]
    store._chain[0]["payload"]["id"] = "ex-tampered"
    ok, index = store.verify_chain()
    assert not ok and index == 0
