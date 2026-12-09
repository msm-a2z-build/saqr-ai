"""A tool runs on a worker that declared it, or the run records why it did not run."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.security import workers  # noqa: E402


@pytest.fixture
def data_dir(tmp_path):
    return str(tmp_path / "data")


def test_a_worker_declares_tools_and_the_registry_file_is_private(data_dir):
    row = workers.register("w1", ["nmap", "httpx", "nmap"], data_dir, note="scanner box")
    assert row["tools"] == ["httpx", "nmap"]
    assert workers.declared(data_dir) == {"w1": ["httpx", "nmap"]}
    assert oct(workers.registry_path(data_dir).stat().st_mode & 0o777) == "0o600"


def test_dispatch_picks_the_worker_that_declared_the_tool(data_dir):
    workers.register("w1", ["nmap"], data_dir)
    workers.register("w2", ["nuclei", "subfinder"], data_dir)

    picked = workers.pick("nuclei", data_dir)
    assert picked["worker"] == "w2"
    assert picked["reason"] == "worker w2 declared nuclei"


def test_dispatch_refuses_with_a_reason_naming_who_declared_what(data_dir):
    workers.register("w1", ["nmap"], data_dir)
    workers.register("w2", [], data_dir, note="declares nothing on purpose")

    with pytest.raises(workers.NoWorker) as refused:
        workers.pick("nuclei", data_dir)
    message = str(refused.value)
    assert "no registered worker declares nuclei" in message
    assert "w1 declares nmap" in message
    assert "w2 declares nothing" in message


def test_dispatch_refuses_when_nothing_is_registered(data_dir):
    with pytest.raises(workers.NoWorker) as refused:
        workers.pick("nmap", data_dir)
    assert "no worker is registered" in str(refused.value)


def test_every_dispatch_is_recorded_including_a_refusal(data_dir):
    workers.register("w1", ["nmap"], data_dir)
    workers.record("nmap", "w1", data_dir, ran=True, reason="worker w1 declared nmap")
    workers.record("nuclei", "", data_dir, ran=False, reason="no registered worker declares nuclei")

    rows = workers.dispatches(data_dir)
    assert len(rows) == 2
    assert rows[0]["ran"] is True and rows[0]["tool"] == "nmap"
    assert rows[1]["ran"] is False and "declares nuclei" in rows[1]["reason"]
    assert oct(workers.dispatch_log_path(data_dir).stat().st_mode & 0o777) == "0o600"


def test_a_worker_can_be_removed_and_an_empty_id_is_refused(data_dir):
    workers.register("w1", ["nmap"], data_dir)
    assert workers.unregister("w1", data_dir) is True
    assert workers.list_workers(data_dir) == []
    with pytest.raises(ValueError):
        workers.register("  ", ["nmap"], data_dir)
