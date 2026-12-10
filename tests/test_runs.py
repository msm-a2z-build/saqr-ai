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
    assert Path(row["store"]).exists()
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


def test_the_console_shows_the_history_and_says_when_evidence_is_gone(registry, site, tmp_path):
    saqr.main(["skill", "run", "security-headers", site + "/hardened", "--allow-private",
               "--data-dir", str(tmp_path / "run"), "--minutes", "5"])
    state = console.build(paths=[])
    assert state["runs_why"] == ""
    assert len(state["runs"]) == 1
    run = state["runs"][0]
    assert run["name"] == "security-headers" and run["store_present"] is True
    assert run["findings"] == 0, "a clean run is on the record with zero findings"

    (tmp_path / "run" / "evidence.db").unlink()
    gone = console.build(paths=[])["runs"][0]
    assert gone["store_present"] is False, "a store that is gone is reported, not assumed"
    assert state["totals"]["runs"] == 1


def test_the_console_reports_a_registry_it_cannot_read(monkeypatch, tmp_path):
    broken = tmp_path / "broken.db"
    broken.write_text("not a database", encoding="utf-8")
    monkeypatch.setenv("SAQR_RUNS_DB", str(broken))
    state = console.build(paths=[])
    assert state["runs"] == []
    assert state["runs_why"], "an unreadable registry is said out loud"
