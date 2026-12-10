"""The console's read side of the security module.

The data here is made the way the vendored module makes it: a real ScopeProof evidence database,
written through its own `Store`, then read back through the bridge the API uses. Nothing is mocked,
because the point of the bridge is that it reads the real schema.
"""
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app                    # noqa: E402
from nawa_core.db.accounts import Accounts                  # noqa: E402
from nawa_core.db.store import Database                     # noqa: E402
from nawa_core.security import bridge                       # noqa: E402

QUOTE = "Server: nginx/1.24.0"


def make_security_db(path: Path) -> Path:
    """One engagement, one exchange, one finding, written by the vendored module itself."""
    from scopeproof.evidence import Store

    store = Store(str(path))
    exchange_id = store.add_exchange("eng-1", {
        "method": "GET", "url": "https://staging.example.com/.git/config", "status": 200,
        "resp_headers": [["Server", "nginx/1.24.0"]],
        "resp_body": "[core]\n\trepositoryformatversion = 0\n",
    })
    store.add_finding("eng-1", {
        "id": "fnd-1", "title": "/.git/config is publicly readable", "severity": "high",
        "url": "https://staging.example.com/.git/config", "evidence_ids": [exchange_id],
        "quote": QUOTE, "fact": "the file is served", "inference": "source code is exposed",
    })
    return path


def test_with_no_database_the_answer_says_so(tmp_path):
    result = bridge.summary(tmp_path / "nothing.sqlite")
    assert result["available"] is False
    # A file that is not there and a database with no store in it are the same absence, said in the
    # words that fit the engine the evidence would be in.
    assert "no security database yet" in result["reason"] or "no evidence store" in result["reason"]
    assert result["counts"]["findings"] == 0


def test_a_real_engagement_is_read_back_with_its_finding_and_quote(tmp_path):
    path = make_security_db(tmp_path / "evidence.sqlite")
    result = bridge.summary(path)

    assert result["available"] is True
    assert result["counts"]["engagements"] == 1
    assert result["counts"]["findings"] == 1
    assert result["counts"]["exchanges"] == 1
    assert result["counts"]["by_severity"]["high"] == 1
    finding = result["findings"][0]
    assert finding["title"] == "/.git/config is publicly readable"
    assert finding["severity"] == "high"
    assert finding["quote"] == QUOTE
    assert result["integrity"] == {"ok": True, "broken": []}


def test_a_broken_evidence_link_is_reported_not_hidden(tmp_path):
    path = make_security_db(tmp_path / "evidence.sqlite")
    # Written through the store's own connection, so the test corrupts the store it made rather
    # than reaching past it into whichever engine holds the rows.
    from scopeproof.evidence import Store

    store = Store(str(path))
    store._conn.execute("INSERT INTO finding_evidence (finding_id, version, evidence_id, role) "
                        "VALUES ('fnd-1', 1, 9999, 'proof')")
    store._conn.commit()

    result = bridge.summary(path)
    assert result["integrity"]["ok"] is False
    assert result["integrity"]["broken"][0]["evidence_id"] == 9999


def test_the_reader_cannot_write_to_the_evidence_database(tmp_path):
    path = make_security_db(tmp_path / "evidence.sqlite")
    conn = bridge._connect(path)
    try:
        with pytest.raises(bridge.READ_ERRORS):
            conn.execute("DELETE FROM findings")
    finally:
        conn.close()


def test_the_endpoint_serves_the_same_shape(tmp_path, monkeypatch):
    path = make_security_db(tmp_path / "evidence.sqlite")
    monkeypatch.setenv("NAWA_SECURITY_DB", str(path))
    db = Database(":memory:")
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    with TestClient(create_app(db)) as client:
        token = client.post("/api/login", json={"email": "owner@example.com",
                                               "password": "owner password 1"}).json()["token"]
        response = client.get("/api/security", headers={"authorization": "Bearer " + token})
    db.close()
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["available"] is True and body["counts"]["findings"] == 1
    assert body["integrity"]["ok"] is True


def test_a_findings_verdict_is_read_from_the_store_with_its_reason(tmp_path):
    """The console shows the verdict class and the reason, not a badge of its own making."""
    path = make_security_db(tmp_path / "evidence.sqlite")
    from scopeproof.evidence import Store

    store = Store(str(path))
    store.add_verification("eng-1", {
        "finding_id": "fnd-1", "verdict": "Needs Manual Verification", "confidence": "low",
        "reportable": False, "checks": [], "reasons": ["the claim's severity is not backed"],
        "requires_manual": ["impact: severity is high but no impact is stated"],
        "repro": None, "verifier": "run-1-verifier", "producer": "agent-producer",
        "finding_version": 1,
    })

    result = bridge.summary(path)

    finding = result["findings"][0]
    assert finding["verdict"]["verdict"] == "Needs Manual Verification"
    assert finding["verdict"]["reportable"] is False
    assert "severity" in finding["verdict"]["reason"]
    assert result["counts"]["by_verdict"]["Needs Manual Verification"] == 1
    assert result["counts"]["reportable"] == 0
    # a finding with no catalogue index carries no weakness label rather than a guess
    assert finding["weakness"] is None
