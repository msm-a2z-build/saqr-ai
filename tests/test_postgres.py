"""The same code against a real Postgres server.

`pgserver` bundles the Postgres binaries in a wheel, so this runs with no system install and no
root. If the package or its binaries are missing the module skips instead of pretending.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pgserver = pytest.importorskip("pgserver")

from nawa_core.db.accounts import Accounts, AuthError           # noqa: E402
from nawa_core.db.approvals import ApprovalStore                # noqa: E402
from nawa_core.db.runs import NotFound, RunStore                # noqa: E402
from nawa_core.db.store import open_database                    # noqa: E402


@pytest.fixture(scope="module")
def dsn(tmp_path_factory):
    data = tmp_path_factory.mktemp("pgdata")
    try:
        server = pgserver.get_server(data, cleanup_mode=None)
    except Exception as exc:  # noqa: BLE001 - a missing binary is a skip, not a failure
        pytest.skip("pgserver could not start: " + str(exc)[:120])
    return server.get_uri()


@pytest.fixture()
def db(dsn):
    database = open_database(dsn)
    yield database
    database.close()


def test_migrations_run_against_postgres_and_are_idempotent(db):
    assert db.migrate() == [1, 2, 3, 4, 5, 6, 7, 8, 9]
    assert db.migrate() == [1, 2, 3, 4, 5, 6, 7, 8, 9]


def test_users_sessions_and_rbac_work_on_postgres(db):
    accounts = Accounts(db)
    owner = accounts.create_user("owner@pg.example", "owner password 1", "owner")
    member = accounts.create_user("member@pg.example", "member password 1", "member")
    token, signed_in = accounts.login("owner@pg.example", "owner password 1")
    assert signed_in.id == owner.id and len(token) > 20
    assert accounts.resolve(token).id == owner.id
    accounts.logout(token)
    assert accounts.resolve(token) is None
    with pytest.raises((AuthError, ValueError)):
        accounts.create_user("x@pg.example", "short", "member")
    # the RBAC matrix holds on Postgres too: a member may not read every run
    from nawa_core.db.runs import RunStore as _Runs

    with pytest.raises(PermissionError):
        _Runs(db).list_all(member)


def test_runs_are_isolated_on_postgres(db):
    accounts = Accounts(db)
    runs = RunStore(db)
    # two members, so neither holds run:read:any: the isolation must come from the owner column
    one = accounts.create_user("one@pg.example", "one password 11", "member")
    two = accounts.create_user("two@pg.example", "two password 22", "member")
    run = runs.create(one, "goal")
    runs.add_item(one, run["id"], "note", {"text": "hello"})
    assert runs.get(one, run["id"])["id"] == run["id"]
    with pytest.raises(NotFound):
        runs.get(two, run["id"])
    assert [item["kind"] for item in runs.items(one, run["id"])] == ["note"]


def test_the_audit_chain_verifies_on_postgres(db):
    accounts = Accounts(db)
    user = accounts.create_user("audit@pg.example", "audit password 1", "owner")
    runs = RunStore(db)
    run = runs.create(user, "audited")
    ok, broken_at = db.audit_ok()
    assert ok is True and broken_at is None
    entries = runs.audit_for(user, run["id"])
    assert any(entry.get("action") == "run.create" for entry in entries)
    assert entries[-1]["chain_ok"] is True


def test_approvals_work_on_postgres(db):
    accounts = Accounts(db)
    user = accounts.create_user("approve@pg.example", "approve password 1", "owner")
    store = ApprovalStore(db)
    approval = store.request(user, "http.request", "net:fetch", "fetch a page")
    assert [row["id"] for row in store.pending(user)] == [approval["id"]]
    decided = store.decide(user, approval["id"], True, "go ahead")
    assert decided["status"] == "allowed"
    assert store.pending(user) == []


# ---- the evidence store, the same store the report reads from ------------------------------
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.db.postgres import _Connection                  # noqa: E402
from scopeproof.evidence import EvidenceError, Store           # noqa: E402


def test_placeholders_and_literals_translate_without_touching_quoted_text():
    from nawa_core.db.postgres import translate

    assert translate("SELECT * FROM t WHERE a=? AND b=?") == "SELECT * FROM t WHERE a=%s AND b=%s"
    assert translate("SELECT 'a?b' AS x, c=?") == "SELECT 'a?b' AS x, c=%s"
    assert translate("SELECT '50%' , d=?") == "SELECT '50%%' , d=%s"


def test_sqlite_constructions_translate():
    from nawa_core.db.postgres import translate_autoincrement, translate_pragma

    assert translate_autoincrement("id INTEGER PRIMARY KEY AUTOINCREMENT,") == \
        "id BIGSERIAL PRIMARY KEY,"
    assert "information_schema.columns" in translate_pragma("PRAGMA table_info(exchanges)")
    assert translate_pragma("SELECT 1") is None


@pytest.fixture()
def evidence_store(dsn):
    import psycopg2

    connection = _Connection(psycopg2.connect(dsn))
    connection.execute("DROP TABLE IF EXISTS exchanges, findings, finding_versions,"
                       " finding_evidence, proposals, plans, verifications, tool_runs,"
                       " program_profiles, program_changes, inventory_snapshots, inventory, proof"
                       " CASCADE")
    connection.commit()
    store = Store("postgres:" + dsn, connection=connection)
    yield store
    connection.close()


def test_evidence_store_runs_on_postgres_with_its_schema(evidence_store):
    tables = {row["table_name"] for row in evidence_store._conn.execute(
        "SELECT table_name FROM information_schema.tables WHERE table_schema='public'").fetchall()}
    for table in ("exchanges", "findings", "finding_versions", "finding_evidence", "tool_runs"):
        assert table in tables


def test_evidence_store_writes_and_reads_back_a_finding(evidence_store):
    exchange_id = evidence_store.add_exchange("eng-pg", {
        "method": "GET", "url": "http://127.0.0.1:8099/.env", "status": 200,
        "resp_body": "DB_PASSWORD=fixture-only"})
    assert exchange_id == 1
    finding_id = evidence_store.add_finding("eng-pg", {
        "check_id": "web-exposed-path", "title": "GET /.env answered 200", "severity": "high",
        "fact": "the server returned a dotenv file",
        "inference": "credentials are readable by anyone who can reach the host",
        "url": "http://127.0.0.1:8099/.env", "quote": "DB_PASSWORD=fixture-only",
        "evidence": [{"id": exchange_id, "role": "proof"}]})
    stored = evidence_store.findings("eng-pg")
    assert [row["check_id"] for row in stored] == ["web-exposed-path"]
    assert stored[0]["severity"] == "high"
    assert evidence_store.finding_versions(finding_id)[0]["quote"] == "DB_PASSWORD=fixture-only"
    assert evidence_store.integrity("eng-pg") == []


def test_evidence_store_keeps_its_quote_guard_on_postgres(evidence_store):
    exchange_id = evidence_store.add_exchange("eng-pg", {
        "method": "GET", "url": "http://127.0.0.1:8099/.env", "status": 200,
        "resp_body": "DB_PASSWORD=fixture-only"})
    with pytest.raises(EvidenceError):
        evidence_store.add_finding("eng-pg", {
            "check_id": "web-exposed-path", "title": "t", "severity": "high",
            "inference": "i", "quote": "not-in-the-response",
            "evidence": [{"id": exchange_id, "role": "proof"}]})


def test_evidence_store_upsert_path_updates_instead_of_duplicating(evidence_store):
    evidence_store.add_proposal("eng-pg", {"id": "prop-pg-1", "url": "http://x/.env",
                                           "title": "first", "rationale": "a"})
    evidence_store.add_proposal("eng-pg", {"id": "prop-pg-1", "url": "http://x/.env",
                                           "title": "second", "rationale": "b"})
    proposals = evidence_store.proposals("eng-pg")
    assert len(proposals) == 1
    assert proposals[0]["title"] == "second"


# ---- the run registry, the row the console reads ------------------------------------------
from nawa_core import runs as run_registry                          # noqa: E402


@pytest.fixture(scope="module")
def registry_dsn(dsn):
    """Its own database: the platform has two tables called `runs` with different columns.

    `nawa_core.runs` (the machine's run history) and `nawa_core.db.runs` (the API's run store)
    both create `runs`, which is invisible while each lives in its own SQLite file and is a
    collision the moment both share one Postgres database. Until that is settled, the registry
    is proved on a database of its own rather than silently writing into the other table.
    """
    import psycopg2

    admin = psycopg2.connect(dsn)
    admin.autocommit = True
    admin.cursor().execute("DROP DATABASE IF EXISTS run_registry")
    admin.cursor().execute("CREATE DATABASE run_registry")
    admin.close()
    return dsn.replace("/postgres?", "/run_registry?")


def test_run_registry_writes_and_reads_on_postgres(registry_dsn):
    dsn = registry_dsn
    run_id = run_registry.start("scan", "postgres run", "http://127.0.0.1:8099", path=dsn)
    row = run_registry.get(run_id, dsn)
    assert row["status"] == "running"
    assert row["target"] == "http://127.0.0.1:8099"

    done = run_registry.finish(run_id, "completed", steps=4, steps_ran=4, findings=2,
                               proof_met=True, path=dsn)
    assert done["status"] == "completed"
    assert done["findings"] == 2
    assert done["proof_met"] == 1

    history = run_registry.recent(10, dsn)
    assert [item["id"] for item in history] == [run_id]


def test_run_registry_default_path_accepts_a_postgres_url(monkeypatch, registry_dsn):
    monkeypatch.setenv("SAQR_RUNS_DB", registry_dsn)
    run_id = run_registry.start("scan", "from env", "http://127.0.0.1:8099")
    assert run_registry.get(run_id)["name"] == "from env"


def test_parsed_tool_records_land_in_the_postgres_store(evidence_store):
    """The records a later step resolves a version from: same table, now on Postgres."""
    from nawa_core.security import tool_records

    run_id = evidence_store.add_tool_run("eng-pg", {
        "tool": "httpx", "command": "httpx -u http://127.0.0.1:8099", "exit_code": 0,
        "stdout_sha256": "0" * 64, "records": 1})
    tool_records.ensure(evidence_store)
    tool_records.record_run(evidence_store, "eng-pg", "httpx",
                            [{"kind": "service",
                              "data": {"host": "127.0.0.1", "port": 8099,
                                       "version": "nginx/1.25.3"}}], tool_run_id=run_id)
    kept = tool_records.for_run(evidence_store, run_id)
    assert [row["kind"] for row in kept] == ["service"]
    assert kept[0]["data"]["version"] == "nginx/1.25.3"


# ---- the reference indexes, which a finding's label and CVE lead read --------------------
def test_the_weakness_catalogue_reads_from_postgres(dsn):
    sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))
    from scopeproof import catalogue

    import psycopg2

    connection = _Connection(psycopg2.connect(dsn))
    connection.execute("DROP TABLE IF EXISTS weaknesses, weakness_edges, patterns,"
                       " pattern_targets, pattern_techniques CASCADE")
    connection.commit()
    original = catalogue.CONNECT
    # a fresh connection per call, the way the platform's own factory works: these functions close
    # what they opened, so handing them one shared connection would close it under the next caller
    catalogue.CONNECT = lambda path: _Connection(psycopg2.connect(dsn))
    try:
        db = catalogue.connect("postgres:" + dsn)
        db.execute("INSERT INTO weaknesses (cwe_id, name, description, abstraction, status,"
                   " fetched_at) VALUES (?,?,?,?,?,?)",
                   (79, "Improper Neutralization of Input", "html injection", "Base", "Stable",
                    "2026-12-10T00:00:00+00:00"))
        db.commit()
        found = catalogue.weakness("postgres:" + dsn, 79)
        assert found["name"] == "Improper Neutralization of Input"
        assert catalogue.stats("postgres:" + dsn)["weaknesses"] == 1
    finally:
        catalogue.CONNECT = original
        connection.close()


def test_the_cve_index_writes_and_matches_on_postgres(dsn):
    import json

    from scopeproof import intel

    import psycopg2

    connection = _Connection(psycopg2.connect(dsn))
    connection.execute("DROP TABLE IF EXISTS advisories, advisory_cpe, meta CASCADE")
    connection.commit()
    original = intel.CONNECT
    intel.CONNECT = lambda path: _Connection(psycopg2.connect(dsn))
    try:
        index = intel.Index("postgres:" + dsn)
        fixtures = sorted((ROOT / "tests" / "fixtures" / "intel").glob("CVE-*.json"))
        rows = []
        for fixture in fixtures:
            rows.extend(intel.parse_nvd(json.loads(fixture.read_text(encoding="utf-8"))))
        kept = index.upsert(rows)
        assert kept > 0
        stats = index.stats()
        assert stats["entries"] == kept
        # no fts5 on Postgres: the search falls back to LIKE, which still answers
        found = index.match(tech=("apache",))
        assert found, "the CVE index answers a product lookup on Postgres"
        assert stats["path"].startswith("postgres")
    finally:
        intel.CONNECT = original
        connection.close()
