"""The system shell: it works, and every condition that makes it acceptable holds in code."""
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app  # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.store import open_database  # noqa: E402
from nawa_core import shell  # noqa: E402

PASSWORD = "pw-1234567890"


@pytest.fixture(autouse=True)
def loopback(monkeypatch):
    monkeypatch.setenv("SAQR_BIND_HOST", "127.0.0.1")
    monkeypatch.delenv(shell.SWITCH, raising=False)


def _client(tmp_path, email="owner@local", role="owner"):
    db = open_database(str(tmp_path / "nawa.db"))
    accounts = Accounts(db)
    if not accounts.by_email(email):
        accounts.create_user(email, PASSWORD, role)
    client = TestClient(create_app(db))
    token = client.post("/api/login", json={"email": email, "password": PASSWORD}).json()["token"]
    return client, {"authorization": "Bearer " + token}, db


def _run(client, headers, command):
    with client.stream("POST", "/api/shell/run", json={"command": command}, headers=headers) as r:
        return r.status_code, "".join(r.iter_text())


def test_a_real_command_runs_and_its_output_is_streamed(tmp_path):
    client, headers, _db = _client(tmp_path)
    status, body = _run(client, headers, "echo hello from the shell; uname -s")
    assert status == 200
    assert "hello from the shell" in body and "Linux" in body
    assert "CWD:" not in body


def test_the_working_directory_survives_between_commands_and_is_recorded(tmp_path):
    client, headers, _db = _client(tmp_path)
    _run(client, headers, "cd /tmp && echo moved")
    _run(client, headers, "pwd")
    runs = client.get("/api/shell/history", headers=headers).json()["commands"]
    assert runs[0]["command"] == "pwd" and runs[0]["cwd"] == "/tmp"
    assert runs[1]["command"] == "cd /tmp && echo moved" and runs[1]["exit_code"] == 0
    assert client.get("/api/shell", headers=headers).json()["session"]["cwd"] == "/tmp"


def test_every_command_is_recorded_with_its_directory_and_exit_status(tmp_path):
    client, headers, db = _client(tmp_path)
    _run(client, headers, "exit 7")
    runs = client.get("/api/shell/history", headers=headers).json()["commands"]
    assert runs[0]["exit_code"] == 7
    assert runs[0]["cwd"] and runs[0]["started_at"] and runs[0]["ended_at"]
    row = db.conn.execute("SELECT command, exit_code, cwd FROM shell_commands").fetchone()
    assert (row["command"], row["exit_code"]) == ("exit 7", 7)


def test_a_non_owner_session_is_refused(tmp_path):
    client, headers, _db = _client(tmp_path, email="viewer@local", role="viewer")
    status, _ = _run(client, headers, "id")
    assert status == 403
    assert "owner" in client.post("/api/shell/run", json={"command": "id"},
                                  headers=headers).json()["error"]


def test_a_server_bound_beyond_loopback_refuses_to_run_the_shell(tmp_path, monkeypatch):
    client, headers, _db = _client(tmp_path)
    for host in ("0.0.0.0", "192.168.1.20", "::"):
        monkeypatch.setenv("SAQR_BIND_HOST", host)
        response = client.post("/api/shell/run", json={"command": "id"}, headers=headers)
        assert response.status_code == 403, host
        assert "loopback" in response.json()["error"]
        assert client.get("/api/shell", headers=headers).json()["loopback"] is False


def test_the_single_switch_turns_the_shell_off_and_the_page_is_told(tmp_path, monkeypatch):
    client, headers, _db = _client(tmp_path)
    monkeypatch.setenv(shell.SWITCH, "1")
    state = client.get("/api/shell", headers=headers).json()
    assert state["enabled"] is False and state["switch"] == shell.SWITCH
    response = client.post("/api/shell/run", json={"command": "id"}, headers=headers)
    assert response.status_code == 409
    assert "switched off" in response.json()["error"]


def test_the_state_says_what_privileges_a_command_has(tmp_path):
    client, headers, _db = _client(tmp_path)
    state = client.get("/api/shell", headers=headers).json()
    assert "full privileges of the user running this server" in state["privileges"]
    assert state["owner"] is True
