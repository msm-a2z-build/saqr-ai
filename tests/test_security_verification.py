"""A security run's report set comes from verdicts, not from the findings themselves.

The verifier is the module's own (`scopeproof.verify`). These tests drive it through the platform's
wiring, so a re-vendor that changes how a verdict is reached fails here rather than quietly shipping an
unconfirmed finding.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor" / "scopeproof"
if str(VENDOR) not in sys.path:
    sys.path.insert(0, str(VENDOR))

from scopeproof import verify as V  # noqa: E402
from scopeproof.audit import AuditLog  # noqa: E402
from scopeproof.config import Engagement, ScopeEntry  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402
from scopeproof.scope import ScopeGate  # noqa: E402

from nawa_core.security.runner import verify_engagement  # noqa: E402

BODY = "<html><body>order 1041 belongs to alice@example.com card ending 4242</body></html>"
QUOTE = "order 1041 belongs to alice@example.com"
URL = "https://example.com/app/orders/1041"


@pytest.fixture
def engagement():
    entry = ScopeEntry(host="example.com", schemes=["https"], ports=[443], paths=["/app"])
    return Engagement.new("Client", "Engagement", "Owner", "AUTH-1", [entry])


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "evidence.sqlite"))


@pytest.fixture
def audit(tmp_path):
    return AuditLog(str(tmp_path / "audit.jsonl"))


def seed(store, engagement, url=URL, body=BODY, status=200):
    return store.add_exchange(engagement.id, {
        "method": "GET", "url": url, "req_headers": [],
        "resp_headers": [["Content-Type", "text/html"]], "status": status,
        "resp_body": body, "body_bytes": len(body), "elapsed_ms": 12, "final_url": url,
    })


def finding(store, engagement, evidence_id, **overrides):
    base = {
        "check_id": "bola-object-read",
        "title": "Object read across accounts (IDOR/BOLA)",
        "severity": "high",
        "fact": "Replaying the order URL from the second account returned another user's order.",
        "inference": "The endpoint does not authorize the object against the caller.",
        "remediation": "Authorize the object server-side.",
        "url": URL,
        "quote": QUOTE,
        "proof_level": "recorded_activity",
        "source": "two-session check",
        "evidence": [{"id": evidence_id, "role": "proof"}],
        "impact": "Any signed-in user can read another customer's order and card last four.",
        "conditions": [{"name": "second account signed in", "verified": True}],
        "producer": "agent-producer",
    }
    base.update(overrides)
    return store.add_finding(engagement.id, base)


def run(engagement, store, audit, run_id="r1", **kwargs):
    return verify_engagement(engagement, store, audit, ScopeGate(engagement), None, run_id, **kwargs)


def test_a_finding_the_verifier_will_not_confirm_stays_out_of_the_report_set(engagement, store, audit):
    evidence_id = seed(store, engagement)
    # a high-severity claim with no stated impact: the store accepts it, the verifier will not confirm it
    refused_id = finding(store, engagement, evidence_id, impact="")
    good_id = finding(store, engagement, evidence_id)

    result = run(engagement, store, audit)

    assert result["report_set"] == [good_id]
    assert refused_id not in result["report_set"]
    refused = {row["finding_id"]: row for row in result["refused"]}
    assert refused[refused_id]["verdict"] == "Needs Manual Verification"
    assert "severity" in refused[refused_id]["reason"].lower()
    # the verdict is read back from the store, which is what the console and the report read
    stored = store.latest_verdicts(engagement.id)
    assert stored[refused_id]["verdict"] == "Needs Manual Verification"
    assert stored[refused_id]["reportable"] == 0
    assert stored[refused_id]["reasons"]


def test_the_verifier_may_not_approve_its_own_finding(engagement, store, audit):
    evidence_id = seed(store, engagement)
    finding(store, engagement, evidence_id, producer="run-r1-verifier")

    result = run(engagement, store, audit, run_id="r1")

    assert result["report_set"] == []
    assert result["refused"][0]["verdict"] == "Refused"
    assert "may not approve its own discovery" in result["refused"][0]["reason"]
    assert store.latest_verdicts(engagement.id) == {}


def test_agreement_between_agents_raises_nothing(engagement, store, audit):
    evidence_id = seed(store, engagement)
    finding(store, engagement, evidence_id, producer="agent-a")

    result = run(engagement, store, audit, verifier_id="agent-b")

    verdict = result["verdicts"][0]
    assert verdict["producer"] == "agent-a"
    assert "agreement is not evidence" in verdict["agreement"]
    assert verdict["confidence"] != "high"


def test_a_record_that_holds_up_reaches_the_report_set_without_being_re_run(engagement, store, audit):
    evidence_id = seed(store, engagement)
    finding_id = finding(store, engagement, evidence_id)

    result = run(engagement, store, audit)

    assert result["report_set"] == [finding_id]
    verdict = result["verdicts"][0]
    assert verdict["verdict"] in ("Strong Evidence", "Informational")
    assert result["live"] is False
    assert any("re-run" in item or "re-sent" in item for item in verdict["requires_manual"])


def test_a_finding_outside_the_engagement_scope_is_not_reportable(engagement, store, audit):
    outside = "https://elsewhere.example/app/orders/1041"
    evidence_id = seed(store, engagement, url=outside)
    finding(store, engagement, evidence_id, url=outside)

    result = run(engagement, store, audit)

    assert result["report_set"] == []
    assert result["refused"][0]["verdict"] == "Needs Manual Verification"
    assert "scope" in result["refused"][0]["reason"].lower()
