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
    assert db.migrate() == [1, 2, 3]
    assert db.migrate() == [1, 2, 3]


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
