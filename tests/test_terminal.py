"""The dashboard terminal is the product's CLI, not a shell: same commands, same refusals, same output."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app  # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.store import open_database  # noqa: E402
from nawa_core import terminal  # noqa: E402

PASSWORD = "pw-1234567890"


def _client(tmp_path):
    db = open_database(str(tmp_path / "nawa.db"))
    Accounts(db).create_user("owner@local", PASSWORD, "owner")
    client = TestClient(create_app(db))
    token = client.post("/api/login", json={"email": "owner@local", "password": PASSWORD}).json()["token"]
    return client, {"authorization": "Bearer " + token}, db


def test_the_commands_are_the_cli_commands(tmp_path):
    client, headers, _db = _client(tmp_path)
    names = [item["name"] for item in client.get("/api/terminal/commands", headers=headers).json()["commands"]]
    from nawa_core.cli.saqr import build_parser

    cli = {name for action in build_parser()._subparsers._group_actions  # noqa: SLF001
           for name in action.choices}
    assert set(names) == cli - {"chat", "dashboard"}
    assert "playbook" in names and "export" in names


def test_a_real_command_runs_and_its_output_is_streamed_and_stored(tmp_path):
    client, headers, _db = _client(tmp_path)
    with client.stream("POST", "/api/terminal/run", json={"argv": ["export", "--help"]},
                       headers=headers) as response:
        body = "".join(response.iter_text())
    assert "event: start" in body and "event: done" in body
    assert "usage: saqr export" in body
    runs = client.get("/api/terminal/history", headers=headers).json()["runs"]
    assert runs[0]["command"] == "export --help" and runs[0]["exit_code"] == 0


def test_a_shell_command_is_refused_by_name(tmp_path):
    client, headers, _db = _client(tmp_path)
    for argv in (["rm", "-rf", "/"], ["/bin/sh", "-c", "id"], ["bash"], ["curl", "http://x"]):
        response = client.post("/api/terminal/run", json={"argv": argv}, headers=headers)
        assert response.status_code == 400, argv
        assert "not a command this terminal runs" in response.json()["error"]
    assert client.get("/api/terminal/history", headers=headers).json()["runs"] == []


def test_the_check_refuses_what_the_cli_cannot_be_asked_to_do():
    import pytest

    for bad in ([], ["export", "x\x00y"], ["export"] + ["a"] * 80, ["export", "a" * 5000]):
        with pytest.raises(terminal.TerminalError):
            terminal.check(bad)
    assert terminal.check(["export", "--help"]) == ["export", "--help"]
    assert terminal.check(["--help"]) == ["--help"]
