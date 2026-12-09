"""A session credential lives in the vault, never in a run parameter, a run item or the evidence DB."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security import sessions  # noqa: E402


@pytest.fixture(autouse=True)
def vault(tmp_path, monkeypatch):
    """A vault file of its own, so a test never touches the real one."""
    path = tmp_path / "secrets.env"
    monkeypatch.setenv("NAWA_SECRETS", str(path))
    yield path
    if path.exists():
        assert oct(path.stat().st_mode & 0o777) == "0o600"


def test_a_session_header_round_trips_and_the_console_can_only_see_that_it_exists(vault):
    sessions.put("req-1", "Cookie", "session=abc123; other=1")

    assert sessions.headers("req-1") == {"Cookie": "session=abc123; other=1"}
    assert sessions.describe("req-1") == {"request_id": "req-1", "provided": True}
    described = str(sessions.describe("req-1"))
    assert "abc123" not in described


def test_the_value_is_in_the_vault_file_and_nowhere_in_the_database(vault, tmp_path):
    from nawa_core.db.store import Database

    db = Database(str(tmp_path / "app.sqlite"))
    db.migrate()
    sessions.put("req-2", "Authorization", "Bearer tok-99887766")

    assert "tok-99887766" in vault.read_text()
    db_file = (tmp_path / "app.sqlite").read_bytes()
    assert b"tok-99887766" not in db_file
    db.close()


def test_dropping_the_session_leaves_nothing_behind(vault):
    sessions.put("req-3", "Cookie", "session=zzz")
    sessions.drop("req-3")

    assert sessions.headers("req-3") == {}
    assert sessions.describe("req-3")["provided"] is False
    assert "session=zzz" not in vault.read_text()


def test_a_missing_session_reads_as_missing_not_as_empty_permission():
    assert sessions.headers("never-provided") == {}
    assert sessions.describe("never-provided") == {"request_id": "never-provided",
                                                   "provided": False}


def test_a_header_with_a_newline_or_a_colon_in_its_name_is_refused():
    with pytest.raises(ValueError):
        sessions.put("req-4", "Cookie\nX", "value")
    with pytest.raises(ValueError):
        sessions.put("req-4", "Cookie", "value\r\nInjected: 1")
    with pytest.raises(ValueError):
        sessions.put("req-4", "Co:okie", "value")


def test_a_session_header_must_be_one_the_module_redacts(vault):
    """A header the module stores in clear would put the credential in the evidence database."""
    from scopeproof.httpclient import SENSITIVE_HEADERS

    # set-cookie is a response header, so it is the one redacted name a session never sends
    assert {name.lower() for name in sessions.REDACTED_HEADERS} == SENSITIVE_HEADERS - {"set-cookie"}

    with pytest.raises(ValueError) as refused:
        sessions.put("req-3", "X-Session", "abc123")
    assert "must be one the module redacts" in str(refused.value)
    assert not vault.exists() or "abc123" not in vault.read_text()


def test_a_session_is_dropped_on_the_way_out_even_when_the_work_failed(vault):
    sessions.put("req-4", "Cookie", "session=abc123")

    with pytest.raises(RuntimeError):
        with sessions.session("req-4") as headers:
            assert headers == {"Cookie": "session=abc123"}
            raise RuntimeError("the run blew up")

    assert sessions.headers("req-4") == {}
    assert sessions.describe("req-4")["provided"] is False
