"""The knowledge base: the store, the agent tools and the API surface.

The records in these tests are fixtures in a temporary store — the tests prove the store's
and tools' behaviour, not the world. The real corpus is whatever `scripts/kb_refresh.py`
pulled, and every answer the tools give carries that coverage with it.
"""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app  # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.store import Database  # noqa: E402
from nawa_core.knowledge.store import KnowledgeStore  # noqa: E402
from nawa_core.tools.base import CallContext, ToolCall  # noqa: E402
from nawa_core.tools.kb_tool import CveLookupTool, CveSearchTool  # noqa: E402


def _fixture_record(cve_id: str, description: str, severity: str = "HIGH",
                    score: float = 7.5, cwe_ids: list[str] | None = None) -> dict:
    return {"id": cve_id, "published": "2025-03-01", "modified": "2025-04-01",
            "description": description, "cvss_score": score, "cvss_vector": "CVSS:3.1/AV:N",
            "severity": severity, "cwe_ids": cwe_ids or [],
            "references": ["https://example.test/advisory"]}


@pytest.fixture()
def kb(tmp_path):
    """A small store with one CWE and three CVEs that mention reflected content."""
    store = KnowledgeStore(tmp_path / "kb.sqlite")
    store.put_cwe("CWE-79", "Improper Neutralization of Input During Web Page Generation",
                  "The product does not neutralize user-controllable input before it is "
                  "placed in output used as a web page.", category="Base", status="Stable")
    store.put_cwe("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command",
                  "SQL injection through unsanitized input reaching a query.",
                  category="Base", status="Stable")
    store.put_cve_page([
        _fixture_record("CVE-9999-0001", "reflected input reaches the page body unescaped "
                        "in the admin panel", severity="HIGH", score=7.5, cwe_ids=["CWE-79"]),
        _fixture_record("CVE-9999-0002", "reflected input in a search parameter allows "
                        "script execution", severity="CRITICAL", score=9.8, cwe_ids=["CWE-79"]),
        _fixture_record("CVE-9999-0003", "unsanitized parameter reaches an sql query",
                        severity="CRITICAL", score=9.1, cwe_ids=["CWE-89"]),
    ])
    yield store
    store.close()


# ---- the store -----------------------------------------------------------------------

def test_a_cwe_round_trips_with_its_cve_count(kb):
    record = kb.get_cwe("CWE-79")
    assert record["name"].startswith("Improper Neutralization")
    assert record["cve_count"] == 2


def test_full_text_search_finds_the_right_records(kb):
    rows = kb.search_cve("reflected input")
    assert {r["id"] for r in rows} == {"CVE-9999-0001", "CVE-9999-0002"}
    assert rows[0]["severity"] == "CRITICAL", "the worse score reads first"


def test_a_severity_filter_narrows_and_never_widens(kb):
    rows = kb.search_cve("reflected input", severity="CRITICAL")
    assert {r["id"] for r in rows} == {"CVE-9999-0002"}


def test_a_cwe_filter_narrows_to_that_weakness(kb):
    rows = kb.search_cve("sql", cwe_id="CWE-89")
    assert {r["id"] for r in rows} == {"CVE-9999-0003"}


def test_an_empty_query_is_an_empty_answer_not_everything(kb):
    assert kb.search_cve("   ") == []


def test_cves_for_cwe_orders_by_score(kb):
    rows = kb.cves_for_cwe("CWE-79")
    assert [r["id"] for r in rows] == ["CVE-9999-0002", "CVE-9999-0001"]


def test_status_counts_and_reports_incompleteness(kb):
    status = kb.status()
    assert status["cve_count"] == 3 and status["cwe_count"] == 2
    assert status["complete"] is False, "a fixture store never fetched nvd pages"


# ---- the agent tools -----------------------------------------------------------------

_CTX = CallContext(run_id="r1", scope=None, workdir=None, egress=None, evidence=None,
                   memory=None)


def test_cve_search_tool_answers_with_coverage(tmp_path, kb):
    os.environ["SAQR_KB_PATH"] = str(tmp_path / "kb.sqlite")
    try:
        result = CveSearchTool().run(ToolCall("cve_search", {"query": "reflected input"}), _CTX)
    finally:
        os.environ.pop("SAQR_KB_PATH", None)
    assert result.ok and len(result.output["results"]) == 2
    assert result.output["coverage"]["cve_count"] == 3


def test_cve_search_tool_names_the_missing_store(tmp_path):
    os.environ["SAQR_KB_PATH"] = str(tmp_path / "nothing.sqlite")
    try:
        result = CveSearchTool().run(ToolCall("cve_search", {"query": "x"}), _CTX)
    finally:
        os.environ.pop("SAQR_KB_PATH", None)
    assert not result.ok and "kb_refresh.py" in result.error


def test_cve_lookup_returns_the_record_and_its_weaknesses(tmp_path, kb):
    os.environ["SAQR_KB_PATH"] = str(tmp_path / "kb.sqlite")
    try:
        result = CveLookupTool().run(ToolCall("cve_lookup", {"cve_id": "CVE-9999-0002"}), _CTX)
    finally:
        os.environ.pop("SAQR_KB_PATH", None)
    assert result.ok
    assert result.output["cve"]["severity"] == "CRITICAL"
    assert result.output["weaknesses"][0]["id"] == "CWE-79"


def test_cve_lookup_refuses_an_absent_record_without_claiming_absence_in_the_world(tmp_path, kb):
    os.environ["SAQR_KB_PATH"] = str(tmp_path / "kb.sqlite")
    try:
        result = CveLookupTool().run(ToolCall("cve_lookup", {"cve_id": "CVE-9999-9999"}), _CTX)
    finally:
        os.environ.pop("SAQR_KB_PATH", None)
    assert not result.ok and "not evidence of absence" in result.error


def test_cve_lookup_refuses_a_malformed_id(tmp_path):
    os.environ["SAQR_KB_PATH"] = str(tmp_path / "kb.sqlite")
    try:
        result = CveLookupTool().run(ToolCall("cve_lookup", {"cve_id": "not-a-cve"}), _CTX)
    finally:
        os.environ.pop("SAQR_KB_PATH", None)
    assert not result.ok and "CVE-" in result.error


# ---- the API surface -----------------------------------------------------------------

@pytest.fixture()
def client(tmp_path, kb):
    os.environ["SAQR_KB_PATH"] = str(tmp_path / "kb.sqlite")
    db = Database(":memory:")
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    app = create_app(db)
    with TestClient(app) as test_client:
        test_client.db = db
        yield test_client
    os.environ.pop("SAQR_KB_PATH", None)


def _sign_in(client: TestClient) -> dict:
    response = client.post("/api/login", json={"email": "owner@example.com",
                                               "password": "owner password 1"})
    return {"authorization": "Bearer " + response.json()["token"]}


def test_the_kb_status_route_reports_the_store(client):
    headers = _sign_in(client)
    response = client.get("/api/kb/status", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["cve_count"] == 3 and body["exists"] is True


def test_the_kb_search_route_filters(client):
    headers = _sign_in(client)
    response = client.get("/api/kb/cve/search",
                          params={"q": "reflected input", "severity": "CRITICAL"},
                          headers=headers)
    assert response.status_code == 200
    assert [r["id"] for r in response.json()["results"]] == ["CVE-9999-0002"]


def test_the_kb_cve_route_serves_one_record(client):
    headers = _sign_in(client)
    response = client.get("/api/kb/cve/CVE-9999-0001", headers=headers)
    assert response.status_code == 200 and response.json()["cwe_ids"] == ["CWE-79"]
    missing = client.get("/api/kb/cve/CVE-9999-9999", headers=headers)
    assert missing.status_code == 404


def test_the_kb_cwe_route_carries_related_cves(client):
    headers = _sign_in(client)
    response = client.get("/api/kb/cwe/CWE-79", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["cve_count"] == 2 and len(body["related_cves"]) == 2


def test_the_skills_route_lists_the_runnable_directory(client):
    headers = _sign_in(client)
    response = client.get("/api/skills", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["skills"] or body["broken"], "the repository ships runnable skills; the " \
        "route reads the directory as it is, empty or not"
    for skill in body["skills"]:
        assert skill["status"] == "runnable" and "id" in skill


# ---- CISA's KEV catalog ---------------------------------------------------------------

KEV_FIXTURE = {
    "dateReleased": "2026-12-10T00:00:00.0000Z",
    "catalogVersion": "test-1",
    "count": 2,
    "vulnerabilities": [
        {"cveID": "CVE-9999-0002", "title": "the reflected XSS is exploited in the wild",
         "dateAdded": "2026-12-01", "dueDate": "2026-12-22",
         "requiredAction": "apply the vendor patch",
         "knownRansomwareCampaignUse": "Known", "notes": "https://example.test/kev-note"},
        {"cveID": "CVE-9999-0003", "title": "the sql injection is exploited",
         "dateAdded": "2026-11-20", "dueDate": "2026-12-11",
         "requiredAction": "apply the vendor patch",
         "knownRansomwareCampaignUse": "Unknown", "notes": ""},
    ],
}


def test_kev_rows_round_trip_and_flag_the_records(kb):
    from nawa_core.knowledge.sources import fetch_kev

    class _FakeResponse:
        status_code = 200

        def json(self):
            return KEV_FIXTURE

    import nawa_core.knowledge.sources as sources

    class _FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, *a, **k):
            return _FakeResponse()

    monkey = pytest.MonkeyPatch()
    monkey.setattr(sources.httpx, "Client", _FakeClient)
    try:
        result = fetch_kev(kb)
    finally:
        monkey.undo()
    assert result["records"] == 2
    assert result["date_released"] == "2026-12-10T00:00:00.0000Z"

    # the flag is CISA's own fact, travelling with the record it belongs to
    record = kb.get_cve("CVE-9999-0002")
    assert record["known_exploited"] is True
    assert record["kev"]["known_ransomware"] == "Known"
    assert record["kev"]["date_added"] == "2026-12-01"
    assert kb.get_cve("CVE-9999-0001")["known_exploited"] is False

    # a search that asks for exploited records narrows to the catalog, never widens
    rows = kb.search_cve("reflected input", exploited_only=True)
    assert [r["id"] for r in rows] == ["CVE-9999-0002"]
    assert rows[0]["known_exploited"] is True

    listing = kb.kev_list(limit=10)
    assert len(listing) == 2 and listing[0]["cve_id"] == "CVE-9999-0002"
    assert kb.kev_list(ransomware_only=True)[0]["cve_id"] == "CVE-9999-0002"
    status = kb.status()
    assert status["kev_count"] == 2 and status["kev_date_released"].startswith("2026-12-10")


def test_the_kev_catalog_falls_back_to_cisas_own_mirror(kb):
    """cisa.gov's CDN refuses this network with 403; CISA's mirror of the same
    catalog answers. The store still gets the exploitation facts either way."""
    from nawa_core.knowledge.sources import fetch_kev

    import nawa_core.knowledge.sources as sources

    class _RefusedThenMirror:
        def __init__(self, *a, **k):
            self._calls = 0

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, *a, **k):
            self._calls += 1
            if str(url) == sources.KEV_URL:
                return type("_R", (), {"status_code": 403})()
            assert str(url) == sources.KEV_MIRROR_URL
            return type("_R", (), {"status_code": 200,
                                   "json": lambda self: KEV_FIXTURE})()

    monkey = pytest.MonkeyPatch()
    monkey.setattr(sources.httpx, "Client", _RefusedThenMirror)
    try:
        result = fetch_kev(kb)
    finally:
        monkey.undo()
    assert result["records"] == 2
    assert kb.kev_count() == 2
    assert kb.get_cve("CVE-9999-0002")["known_exploited"] is True


def test_a_store_without_the_kev_catalog_says_so(kb):
    assert kb.kev_count() == 0
    assert kb.get_cve("CVE-9999-0002")["known_exploited"] is False


def test_the_kev_route_serves_the_catalog_with_its_own_date(tmp_path, kb):
    from nawa_core.knowledge.sources import fetch_kev

    kb.put_kev_page([
        {"cve_id": "CVE-9999-0002", "title": "exploited", "date_added": "2026-12-01",
         "due_date": "2026-12-22", "required_action": "patch",
         "known_ransomware": "Known", "notes": ""}])
    kb.set_meta("kev_date_released", "2026-12-10")
    kb.set_meta("kev_fetched_at", "2026-12-11T00:00:00+0000")

    os.environ["SAQR_KB_PATH"] = str(tmp_path / "kb.sqlite")
    db = Database(":memory:")
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    app = create_app(db)
    client = TestClient(app)
    headers = {"authorization": "Bearer " + client.post(
        "/api/login", json={"email": "owner@example.com",
                            "password": "owner password 1"}).json()["token"]}
    try:
        response = client.get("/api/kb/kev", params={"ransomware": "true"}, headers=headers)
        assert response.status_code == 200
        body = response.json()
        assert body["total"] == 1
        assert body["entries"][0]["cve_id"] == "CVE-9999-0002"
        assert body["date_released"] == "2026-12-10"
        # the search route carries the coverage with it
        search = client.get("/api/kb/cve/search",
                            params={"q": "reflected", "exploited": "true"}, headers=headers)
        assert [r["id"] for r in search.json()["results"]] == ["CVE-9999-0002"]
        assert search.json()["coverage"]["kev_count"] == 1
        assert search.json()["coverage"]["kev_date_released"] == "2026-12-10"
    finally:
        os.environ.pop("SAQR_KB_PATH", None)
        db.close()


def test_the_kev_route_refuses_a_catalog_that_was_never_loaded(tmp_path, kb):
    os.environ["SAQR_KB_PATH"] = str(tmp_path / "kb.sqlite")
    db = Database(":memory:")
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    app = create_app(db)
    client = TestClient(app)
    headers = {"authorization": "Bearer " + client.post(
        "/api/login", json={"email": "owner@example.com",
                            "password": "owner password 1"}).json()["token"]}
    try:
        response = client.get("/api/kb/kev", headers=headers)
        assert response.status_code == 404
        assert "kb_refresh" in response.json()["error"]
    finally:
        os.environ.pop("SAQR_KB_PATH", None)
        db.close()
