"""Managing the accounts on this machine: who may, what is refused, and what is recorded.

The rules are the store's, so these tests go through the API and then read the store: a refusal has
to be a refusal at the door, and an allowed change has to be a row in the audit chain.
"""
import sys
import threading
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.api.app import create_app  # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.store import open_database  # noqa: E402


@pytest.fixture()
def admin(tmp_path, monkeypatch):
    monkeypatch.setenv("NAWA_SECRETS", str(tmp_path / "secrets.env"))
    monkeypatch.setenv("NAWA_MODELS_CACHE", str(tmp_path / "models.json"))
    db = open_database(str(tmp_path / "users.db"))
    accounts = Accounts(db)
    owner = accounts.create_user("owner@example.com", "owner password 1", "owner")
    second = accounts.create_user("second@example.com", "second password 1", "owner")
    admin_user = accounts.create_user("admin@example.com", "admin password 1", "admin")
    member = accounts.create_user("member@example.com", "member password 1", "member")
    import uvicorn

    app = create_app(db)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    import time

    for _ in range(80):
        if server.started:
            break
        time.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]
    base = f"http://127.0.0.1:{port}"

    def token(email, password):
        return httpx.post(base + "/api/login", json={"email": email, "password": password}).json()["token"]

    yield {"base": base, "token": token, "accounts": accounts, "db": db,
           "owner": owner, "second": second, "admin": admin_user, "member": member}
    server.should_exit = True
    thread.join(timeout=5)


def _get(env, path, who):
    headers = {"authorization": "Bearer " + env["token"](*who)}
    return httpx.get(env["base"] + path, headers=headers)


def _patch(env, path, body, who):
    headers = {"authorization": "Bearer " + env["token"](*who)}
    return httpx.patch(env["base"] + path, json=body, headers=headers)


def test_the_owner_reads_every_account_and_the_roles_that_exist(admin):
    response = _get(admin, "/api/users", ("owner@example.com", "owner password 1"))
    assert response.status_code == 200
    body = response.json()
    emails = sorted(item["email"] for item in body["users"])
    assert emails == ["admin@example.com", "member@example.com", "owner@example.com",
                      "second@example.com"]
    assert body["roles"] == ["owner", "admin", "member", "viewer"]
    assert "user:manage" in body["permissions"]["owner"]


def test_a_member_may_not_read_the_account_list_or_change_one(admin):
    listing = _get(admin, "/api/users", ("member@example.com", "member password 1"))
    assert listing.status_code == 403
    change = _patch(admin, "/api/users/" + admin["member"].id, {"role": "admin"},
                    ("member@example.com", "member password 1"))
    assert change.status_code == 403


def test_an_admin_may_change_a_member_and_the_change_is_in_the_audit_chain(admin):
    response = _patch(admin, "/api/users/" + admin["member"].id, {"role": "viewer"},
                      ("admin@example.com", "admin password 1"))
    assert response.status_code == 200
    assert response.json()["user"]["role"] == "viewer"
    actions = [row["action"] for row in admin["db"].conn.execute("SELECT action FROM audit_log")]
    assert "user.role" in actions
    assert admin["db"].audit_ok()[0] is True


def test_the_last_enabled_owner_cannot_be_demoted(admin):
    # two owners exist, so the first demotion is allowed and leaves one. The second owner then asks
    # to demote themselves, which would leave the machine with nobody who can administer it.
    first = _patch(admin, "/api/users/" + admin["owner"].id, {"role": "admin"},
                   ("second@example.com", "second password 1"))
    assert first.status_code == 200
    assert admin["accounts"].enabled_owners() == 1
    second = _patch(admin, "/api/users/" + admin["second"].id, {"role": "member"},
                    ("second@example.com", "second password 1"))
    assert second.status_code == 403
    assert "last enabled owner" in second.json()["error"]


def test_an_account_cannot_disable_itself_and_disabling_ends_the_session(admin):
    self_disable = _patch(admin, "/api/users/" + admin["owner"].id, {"disabled": True},
                          ("owner@example.com", "owner password 1"))
    assert self_disable.status_code == 403
    # the session the member already holds, taken before the account is disabled
    held = admin["token"]("member@example.com", "member password 1")
    other = _patch(admin, "/api/users/" + admin["member"].id, {"disabled": True},
                   ("owner@example.com", "owner password 1"))
    assert other.status_code == 200 and other.json()["user"]["disabled"] is True
    # that session is ended, so the disable is not only a flag on the row
    after = httpx.get(admin["base"] + "/api/users",
                      headers={"authorization": "Bearer " + held})
    assert after.status_code == 401
    # and the account cannot sign in again while it is disabled
    assert httpx.post(admin["base"] + "/api/login",
                      json={"email": "member@example.com",
                            "password": "member password 1"}).status_code == 401


def test_one_request_that_changes_two_things_is_refused(admin):
    response = _patch(admin, "/api/users/" + admin["member"].id,
                      {"role": "admin", "disabled": True},
                      ("owner@example.com", "owner password 1"))
    assert response.status_code == 400
    assert "not both" in response.json()["error"]
