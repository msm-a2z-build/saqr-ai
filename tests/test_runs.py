"""The run registry: the history of what this machine ran, which the console shows.

The first test is the point of the whole thing: a run that found nothing still has to be on the
record, and a run the gate refused has to say it was refused rather than vanish.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "web"))

from nawa_core import console, runs  # noqa: E402
from nawa_core.cli import saqr  # noqa: E402
from nawa_core.security.bridge import evidence_present  # noqa: E402
import server as web_fixture  # noqa: E402


@pytest.fixture()
def site():
    server, base = web_fixture.serve()
    yield base
    server.shutdown()


@pytest.fixture()
def registry(tmp_path, monkeypatch):
    path = tmp_path / "runs.db"
    monkeypatch.setenv("SAQR_RUNS_DB", str(path))
    return path


def test_a_run_is_on_the_record_from_start_to_finish(registry):
    run_id = runs.start(kind="skill", name="probe", target="http://h/", data_dir="/tmp/x",
                        store="/tmp/x/evidence.db")
    row = runs.get(run_id)
    assert row["status"] == "running" and row["finished_at"] is None

    runs.finish(run_id, "completed", steps=2, steps_ran=2, findings=0, proof_met=True,
                note="0 findings")
    row = runs.get(run_id)
    assert row["status"] == "completed"
    assert row["findings"] == 0 and row["proof_met"] == 1
    assert row["finished_at"]

    assert [item["id"] for item in runs.recent()] == [run_id]


def test_an_unknown_status_is_refused_rather_than_written(registry):
    run_id = runs.start(kind="skill", name="probe", target="http://h/")
    with pytest.raises(ValueError):
        runs.finish(run_id, "looks-fine")
    assert runs.get(run_id)["status"] == "running"


def test_a_completed_skill_run_is_recorded_with_its_findings(registry, site, tmp_path):
    code = saqr.main(["skill", "run", "exposed-paths", site, "--allow-private",
                      "--data-dir", str(tmp_path / "run"), "--minutes", "5"])
    assert code == 0
    rows = runs.recent()
    assert len(rows) == 1, rows
    row = rows[0]
    assert row["kind"] == "skill" and row["name"] == "exposed-paths"
    assert row["target"] == site
    assert row["status"] == "completed", row["status"]
    assert row["findings"] == 2, row["findings"]
    assert row["proof_met"] == 1
    assert evidence_present(row["store"]), row["store"]
    assert row["engagement_id"] and row["engagement_id"] != ""


def test_a_run_the_gate_refused_is_recorded_as_refused(registry, site, tmp_path):
    """http-methods sends OPTIONS, and the scope this run signs is GET and HEAD only."""
    code = saqr.main(["skill", "run", "http-methods", site, "--allow-private",
                      "--data-dir", str(tmp_path / "run"), "--minutes", "5"])
    assert code == 1
    row = runs.recent()[0]
    assert row["status"] == "refused", row
    assert row["proof_met"] == 0
    assert "OPTIONS" in row["note"] or row["steps_ran"] == 1


def _unreachable_evidence(tmp_path) -> str:
    """A place a run row can name that holds no evidence: a file that is not there, or a database."""
    from nawa_core import settings

    url = settings.database_url()
    if url:
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(url)
        return urlunsplit((parts.scheme, parts.netloc, "/saqr_no_such_store", parts.query, ""))
    return str(tmp_path / "run" / "gone.db")


def test_the_console_shows_the_history_and_says_when_evidence_is_gone(registry, site, tmp_path):
    saqr.main(["skill", "run", "security-headers", site + "/hardened", "--allow-private",
               "--data-dir", str(tmp_path / "run"), "--minutes", "5"])
    state = console.build(paths=[])
    assert state["runs_why"] == ""
    assert len(state["runs"]) == 1
    run = state["runs"][0]
    assert run["name"] == "security-headers" and run["store_present"] is True
    assert run["findings"] == 0, "a clean run is on the record with zero findings"

    # the evidence is taken away from where the row says it is, through the registry's own
    # connection, so the same test means the same thing on either engine
    connection = runs._connect()
    try:
        connection.execute("UPDATE run_history SET store=?", (_unreachable_evidence(tmp_path),))
        connection.commit()
    finally:
        connection.close()
    gone = console.build(paths=[])["runs"][0]
    assert gone["store_present"] is False, "a store that is gone is reported, not assumed"
    assert state["totals"]["runs"] == 1


def test_the_console_reports_a_registry_it_cannot_read(monkeypatch, tmp_path):
    from nawa_core import settings

    url = settings.database_url()
    if url:
        from urllib.parse import urlsplit, urlunsplit

        parts = urlsplit(url)
        broken = urlunsplit((parts.scheme, parts.netloc, "/saqr_no_such_registry", parts.query, ""))
    else:
        path = tmp_path / "broken.db"
        path.write_text("not a database", encoding="utf-8")
        broken = str(path)
    monkeypatch.setenv("SAQR_RUNS_DB", broken)
    state = console.build(paths=[])
    assert state["runs"] == []
    assert state["runs_why"], "an unreadable registry is said out loud"


# ---------------------------------------------------------------- what must not reach a screen

def test_a_body_with_a_credential_is_flagged_and_a_json_result_is_not():
    from nawa_core.security import sensitive

    assert sensitive.body_is_sensitive("DB_PASSWORD=hunter2hunter2\n") is True
    assert sensitive.body_is_sensitive('{"jsonrpc":"2.0","result":"0x0000000000000000"}') is False
    assert sensitive.body_is_sensitive("") is False


def test_a_quote_is_judged_by_its_shape_not_by_looking_random():
    from nawa_core.security import sensitive

    assert sensitive.quote_looks_like_secret("DB_PASSWORD=fixture-not-a-real-secret") is True
    assert sensitive.quote_looks_like_secret("postgres://user:pw@db.internal/app") is True
    assert sensitive.quote_looks_like_secret('"result":"0x0000000000000000000000"') is False


def test_the_registry_gains_the_sensitivity_columns_on_an_older_database(tmp_path):
    """A registry written before the sensitivity columns existed still opens and gains them."""
    import sqlite3

    from nawa_core import settings

    old_columns = ("id TEXT PRIMARY KEY, kind TEXT, name TEXT, target TEXT,"
                   " status TEXT, started_at TEXT, finished_at TEXT, steps INTEGER,"
                   " steps_ran INTEGER, findings INTEGER, proof_met INTEGER, engagement_id TEXT,"
                   " scope_id TEXT, data_dir TEXT, store TEXT, audit TEXT, note TEXT")
    url = settings.database_url()
    if url:
        import psycopg2

        conn = psycopg2.connect(url)
        conn.autocommit = True
        cursor = conn.cursor()
        cursor.execute("DROP TABLE IF EXISTS run_history")
        cursor.execute("CREATE TABLE run_history (" + old_columns + ")")
        cursor.execute("INSERT INTO run_history (id, status) VALUES ('run-old', 'completed')")
        cursor.close()
        conn.close()
        where = url
    else:
        path = tmp_path / "old.db"
        conn = sqlite3.connect(str(path))
        conn.execute("CREATE TABLE run_history (" + old_columns + ")")
        conn.execute("INSERT INTO run_history (id, status) VALUES ('run-old', 'completed')")
        conn.commit()
        conn.close()
        where = str(path)

    rows = runs.recent(path=where)
    assert rows[0]["id"] == "run-old"
    assert rows[0]["sensitive"] in (0, None)


def test_a_run_that_stored_a_credential_is_flagged_and_its_quote_is_hidden(registry, site, tmp_path):
    """exposed-paths stores the first bytes of /.env, which on a real host is a live secret."""
    code = saqr.main(["skill", "run", "exposed-paths", site, "--allow-private",
                      "--data-dir", str(tmp_path / "run"), "--minutes", "5"])
    assert code == 0
    run = runs.recent()[0]
    assert run["sensitive"] == 1, run
    assert "credential-shaped" in run["sensitive_why"]
    assert ".env" in run["sensitive_why"]
    assert "fixture-not-a-real-secret" not in run["sensitive_why"], "the flag must not carry the value"

    state = console.build(paths=[run["store"]])
    env_leads = [lead for lead in state["leads"] if lead["url"].endswith("/.env")]
    assert env_leads, state["leads"]
    assert env_leads[0]["quote_hidden"] is True
    assert env_leads[0]["quote"] == ""
    assert "store on this machine" in env_leads[0]["quote_why"]
    assert state["runs"][0]["sensitive"] is True


def test_a_run_that_stored_no_secret_keeps_its_quotes(registry, site, tmp_path):
    code = saqr.main(["skill", "run", "security-headers", site + "/", "--allow-private",
                      "--data-dir", str(tmp_path / "run"), "--minutes", "5"])
    assert code == 0
    run = runs.recent()[0]
    assert run["sensitive"] == 0, run
    state = console.build(paths=[run["store"]])
    assert state["leads"]
    assert all(lead["quote_hidden"] is False for lead in state["leads"])
    assert all(lead["quote"] for lead in state["leads"])


def test_the_main_run_command_records_itself(registry, site, tmp_path):
    """The whole engagement, not only the skill runner, has to leave a row on the console."""
    code = saqr.main(["run", site + "/", "--yes", "--allow-private",
                      "--data-dir", str(tmp_path / "run"), "--minutes", "5"])
    assert code == 0
    rows = runs.recent()
    assert len(rows) == 1, rows
    row = rows[0]
    assert row["kind"] == "run"
    assert row["name"].startswith("engagement ")
    assert row["target"] == site + "/"
    assert row["status"] in ("completed", "unproven"), row["status"]
    assert row["engagement_id"]
    assert evidence_present(row["store"]), row["store"]
    assert row["steps"] >= row["steps_ran"] >= 1
    assert row["note"], "the row carries the coverage record's own sentence"
