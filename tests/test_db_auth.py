"""Users, sessions, roles and isolation. These are the tests that make a multi-user claim true."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.db.accounts import Accounts, AuthError, hash_password, verify_password  # noqa: E402
from nawa_core.db.runs import NotFound, RunStore                                        # noqa: E402
from nawa_core.db.store import Database                                                  # noqa: E402


@pytest.fixture()
def db():
    database = Database(":memory:")
    database.migrate()
    yield database
    database.close()


@pytest.fixture()
def accounts(db):
    return Accounts(db)


def test_migrations_run_once_and_are_idempotent(db):
    assert db.migrate() == [1, 2, 3, 4, 5, 6, 7, 8, 9]
    assert db.migrate() == [1, 2, 3, 4, 5, 6, 7, 8, 9]


def test_password_is_scrypt_with_a_salt_and_verifies(accounts):
    user = accounts.create_user("a@example.com", "a long enough password")
    row = accounts.db.conn.execute("SELECT * FROM users WHERE id = ?", (user.id,)).fetchone()
    assert row["kdf"].startswith("scrypt$")
    assert len(row["password_salt"]) == 32
    assert verify_password("a long enough password", row["password_hash"], row["password_salt"], row["kdf"])
    assert not verify_password("a long enough passworD", row["password_hash"], row["password_salt"], row["kdf"])


def test_two_users_with_the_same_password_get_different_hashes(accounts):
    first = accounts.create_user("a@example.com", "same password here")
    second = accounts.create_user("b@example.com", "same password here")
    rows = [accounts.db.conn.execute("SELECT password_hash, password_salt FROM users WHERE id = ?", (u.id,)).fetchone()
            for u in (first, second)]
    assert rows[0]["password_hash"] != rows[1]["password_hash"]
    assert rows[0]["password_salt"] != rows[1]["password_salt"]


def test_email_is_unique_and_case_insensitive(accounts):
    accounts.create_user("A@Example.com", "a long enough password")
    with pytest.raises(ValueError):
        accounts.create_user("a@example.com", "another long password")


def test_short_passwords_are_refused(accounts):
    with pytest.raises(ValueError):
        accounts.create_user("a@example.com", "short")


def test_login_issues_a_session_that_resolves_and_logout_revokes_it(accounts):
    user = accounts.create_user("a@example.com", "a long enough password")
    token, logged_in = accounts.login("a@example.com", "a long enough password", "test-agent")
    assert logged_in.id == user.id and accounts.resolve(token).id == user.id
    accounts.logout(token)
    assert accounts.resolve(token) is None


def test_the_database_stores_a_hash_of_the_session_token_not_the_token(accounts):
    accounts.create_user("a@example.com", "a long enough password")
    token, _ = accounts.login("a@example.com", "a long enough password")
    rows = [row["token_hash"] for row in accounts.db.conn.execute("SELECT token_hash FROM sessions")]
    assert token not in rows
    assert all(len(value) == 64 for value in rows)


def test_a_wrong_password_and_an_unknown_email_give_the_same_error(accounts):
    accounts.create_user("a@example.com", "a long enough password")
    with pytest.raises(AuthError) as wrong:
        accounts.login("a@example.com", "not the password")
    with pytest.raises(AuthError) as missing:
        accounts.login("nobody@example.com", "not the password")
    assert str(wrong.value) == str(missing.value)


def test_an_expired_session_does_not_resolve(accounts):
    accounts.create_user("a@example.com", "a long enough password")
    token, _ = accounts.login("a@example.com", "a long enough password")
    accounts.db.conn.execute("UPDATE sessions SET expires_at = '2000-01-01T00:00:00+0000'")
    accounts.db.conn.commit()
    assert accounts.resolve(token) is None


def test_a_disabled_account_cannot_log_in_and_its_sessions_die(accounts):
    owner = accounts.create_user("owner@example.com", "owner password 1", "owner")
    user = accounts.create_user("a@example.com", "a long enough password")
    token, _ = accounts.login("a@example.com", "a long enough password")
    accounts.disable(owner, user.id)
    assert accounts.resolve(token) is None
    with pytest.raises(AuthError):
        accounts.login("a@example.com", "a long enough password")


def test_roles_carry_the_permissions_they_should(accounts):
    member = accounts.create_user("m@example.com", "a long enough password", "member")
    viewer = accounts.create_user("v@example.com", "a long enough password", "viewer")
    admin = accounts.create_user("ad@example.com", "a long enough password", "admin")
    assert member.can("run:create") and not member.can("user:manage")
    assert viewer.can("run:read:own") and not viewer.can("run:create")
    assert admin.can("run:read:any") and not admin.can("settings:manage")


def test_a_member_cannot_promote_anyone(accounts):
    member = accounts.create_user("m@example.com", "a long enough password", "member")
    other = accounts.create_user("o@example.com", "a long enough password", "member")
    with pytest.raises(PermissionError):
        accounts.set_role(member, other.id, "owner")


def test_an_admin_cannot_touch_an_owner(accounts):
    owner = accounts.create_user("owner@example.com", "owner password 1", "owner")
    admin = accounts.create_user("ad@example.com", "a long enough password", "admin")
    with pytest.raises(PermissionError):
        accounts.set_role(admin, owner.id, "member")


def test_one_user_cannot_read_another_users_run(accounts, db):
    runs = RunStore(db)
    first = accounts.create_user("a@example.com", "a long enough password")
    second = accounts.create_user("b@example.com", "a long enough password")
    run = runs.create(first, "recon example.test")
    with pytest.raises(NotFound):
        runs.get(second, run["id"])
    with pytest.raises(NotFound):
        runs.items(second, run["id"])
    assert runs.list_for(second) == []
    assert [r["id"] for r in runs.list_for(first)] == [run["id"]]


def test_an_admin_with_read_any_can_read_but_not_own_the_run(accounts, db):
    runs = RunStore(db)
    member = accounts.create_user("m@example.com", "a long enough password", "member")
    admin = accounts.create_user("ad@example.com", "a long enough password", "admin")
    run = runs.create(member, "recon example.test")
    assert runs.get(admin, run["id"])["id"] == run["id"]
    assert len(runs.list_all(admin)) == 1
    assert runs.list_for(admin) == []          # read:any is not the same as owning it


def test_a_viewer_cannot_start_a_run(accounts, db):
    runs = RunStore(db)
    viewer = accounts.create_user("v@example.com", "a long enough password", "viewer")
    with pytest.raises(PermissionError):
        runs.create(viewer, "recon example.test")


def test_run_items_are_ordered_and_kept_with_their_run(accounts, db):
    runs = RunStore(db)
    user = accounts.create_user("a@example.com", "a long enough password")
    run = runs.create(user, "invoice review")
    runs.add_item(user, run["id"], "step", {"n": 1})
    runs.add_item(user, run["id"], "finding", {"title": "missing PO"})
    items = runs.items(user, run["id"])
    assert [i["kind"] for i in items] == ["step", "finding"]
    runs.delete(user, run["id"])
    assert runs.list_for(user) == []


def test_the_audit_log_chains_and_verifies(accounts, db):
    accounts.create_user("a@example.com", "a long enough password")
    accounts.login("a@example.com", "a long enough password")
    with pytest.raises(AuthError):
        accounts.login("a@example.com", "wrong password")
    ok, broken = db.audit_ok()
    assert ok is True and broken is None
    db.conn.execute("UPDATE audit_log SET detail = '{\"tampered\": true}' WHERE rowid = 1")
    db.conn.commit()
    ok, broken = db.audit_ok()
    assert ok is False and broken is not None
