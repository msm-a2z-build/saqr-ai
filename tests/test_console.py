"""The console: assets and leads, each line marked backed or not, and never a line invented."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core import console  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402

ENG = "eng-console-test"


@pytest.fixture()
def store(tmp_path):
    store = Store(str(tmp_path / "evidence.db"))
    store.add_inventory(ENG, [
        {"method": "GET", "url": "https://shop.example/admin", "source": "probe"},
        {"method": "GET", "url": "https://shop.example/api/orders", "source": "probe"},
    ])
    exchange_id = store.add_exchange(ENG, {
        "method": "GET", "url": "https://shop.example/admin", "status": 403,
        "resp_body": "<html>403 Forbidden</html>", "body_bytes": 24,
    })
    store.add_finding(ENG, {
        "check_id": "web-access-bypass", "title": "A variant answered 200 where the baseline 403",
        "severity": "high", "proof_level": "recorded_activity",
        "url": "https://shop.example/admin", "evidence_ids": [exchange_id],
        "quote": "403 Forbidden",
    })
    store.add_finding(ENG, {
        "check_id": "mobile-explicit-cleartext", "title": "The app permits cleartext traffic",
        "severity": "medium", "proof_level": "operator_input", "url": "com.example.app",
        "no_traffic_reason": "read from the APK manifest; no request is sent",
    })
    return store


def test_an_asset_is_backed_only_when_the_store_holds_a_request_to_it(store, tmp_path):
    built = console.build([str(tmp_path / "evidence.db")])
    assets = {row["url"]: row for row in built["assets"]}
    assert assets["https://shop.example/admin"]["backed"] is True
    assert "holds a request" in assets["https://shop.example/admin"]["why"]
    assert assets["https://shop.example/api/orders"]["backed"] is False
    assert "no request to it" in assets["https://shop.example/api/orders"]["why"]
    assert built["totals"]["assets"] == 2 and built["totals"]["assets_backed"] == 1


def test_a_lead_without_evidence_is_shown_unbacked_with_its_reason(store, tmp_path):
    built = console.build([str(tmp_path / "evidence.db")])
    leads = {row["check_id"]: row for row in built["leads"]}
    assert leads["web-access-bypass"]["backed"] is True
    assert leads["web-access-bypass"]["evidence_count"] == 1
    assert leads["web-access-bypass"]["quote"] == "403 Forbidden"
    assert leads["mobile-explicit-cleartext"]["backed"] is False
    assert "APK manifest" in leads["mobile-explicit-cleartext"]["why"]
    assert built["totals"]["leads"] == 2 and built["totals"]["leads_backed"] == 1


def test_a_missing_store_is_reported_rather_than_dropped(tmp_path):
    built = console.build([str(tmp_path / "nothing.db")])
    assert built["stores"][0]["read"] is False
    assert built["stores"][0]["why"] == "no store at this path"
    assert built["totals"]["stores"] == 1 and built["totals"]["stores_read"] == 0
    assert built["assets"] == [] and built["leads"] == []


def test_the_console_route_returns_the_same_shape(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from nawa_core.api.app import create_app
    from nawa_core.db.accounts import Accounts
    from nawa_core.db.store import Database

    monkeypatch.setenv("SAQR_CONSOLE_STORES", str(tmp_path / "evidence.db"))
    db = Database(":memory:")
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    with TestClient(create_app(db)) as client:
        assert client.get("/api/console").status_code == 401
        login = client.post("/api/login", json={"email": "owner@example.com",
                                                "password": "owner password 1"})
        assert login.status_code == 200
        payload = client.get("/api/console").json()
    assert set(payload) >= {"assets", "leads", "stores", "totals"}
    assert payload["totals"]["stores"] == 1


def test_a_finding_backed_by_a_tool_run_is_backed_and_says_which_tool(tmp_path):
    """nmap and nuclei produce tool runs, not HTTP exchanges; the console says which one backs it."""
    from scopeproof.audit import AuditLog

    store = Store(str(tmp_path / "evidence.db"))
    AuditLog(str(tmp_path / "audit.jsonl"))
    store.add_finding(ENG, {
        "check_id": "saqr-missing-security-header", "title": "Response is missing a security header",
        "severity": "info", "proof_level": "recorded_activity", "url": "http://127.0.0.1:8963",
        "source": "tool_run:nuclei",
        "no_traffic_reason": "produced by the nuclei tool run recorded in this store",
    })
    built = console.build([str(tmp_path / "evidence.db")])
    lead = built["leads"][0]
    assert lead["backed"] is True
    assert lead["why"] == "backed by the nuclei tool run in this store"
    assert built["totals"]["leads_backed"] == 1
