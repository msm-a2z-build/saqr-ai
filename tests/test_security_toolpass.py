"""The tool pass: real recon through the funnel, and external tools only through a declared worker."""
import functools
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security import runner, workers  # noqa: E402


@pytest.fixture
def fixture_site(tmp_path):
    site = tmp_path / "site"
    site.mkdir()
    (site / "index.html").write_text("<html><title>fixture</title></html>", encoding="utf-8")
    (site / ".env").write_text("APP_NAME=staging\n", encoding="utf-8")
    handler = functools.partial(SimpleHTTPRequestHandler, directory=str(site))
    handler.log_message = lambda *a, **k: None
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:" + str(server.server_address[1])
    finally:
        server.shutdown()
        thread.join(timeout=5)


class _Gate:
    """A scope gate that allows the target, so a test can reach the tool-availability check."""

    def check(self, target):
        return type("Verdict", (), {"allowed": True, "reason": ""})()


def _scope(url):
    from nawa_core.cli import saqr

    scope, _host = saqr._scope_for(url, (int(url.rsplit(":", 1)[1]),), 30)
    scope.allow_private = True
    return scope


def test_the_recon_tools_run_through_the_funnel_and_report_what_they_saw(fixture_site):
    scope = _scope(fixture_site)
    rows = runner.recon_pass(scope, [fixture_site + "/"], "run-recon", workdir=ROOT)

    by_tool = {row["tool"]: row for row in rows}
    assert by_tool["header_audit"]["ran"] is True
    assert by_tool["header_audit"]["records"] > 0, "the audit should name the headers that are missing"
    assert by_tool["exposure_probe"]["ran"] is True
    assert by_tool["exposure_probe"]["records"] >= 1, "the fixture serves /.env, so it should be seen"


def test_a_tool_the_funnel_refuses_is_recorded_with_its_reason(tmp_path):
    from nawa_core.cli import saqr

    scope, _host = saqr._scope_for("https://example.com", (443,), 30)
    rows = runner.recon_pass(scope, ["http://127.0.0.1:1/"], "run-refused", workdir=tmp_path)

    assert rows and all(row["ran"] is False for row in rows)
    assert all(row["why"] for row in rows)


def test_the_engine_tool_pass_refuses_every_tool_when_no_worker_is_registered(tmp_path):
    class Engagement:
        id = "eng-1"

    rows = runner.engine_tool_pass(Engagement(), "http://127.0.0.1:9/", data_dir=str(tmp_path),
                                  emit=lambda *a, **k: None, gate=_Gate())

    assert [row["tool"] for row in rows] == list(runner.ENGINE_TOOLS)
    assert all(row["ran"] is False for row in rows)
    for row in rows:
        # httpx is refused earlier on a machine where the httpx on PATH is the python client
        assert ("no worker is registered" in row["why"]
                or "does not identify itself" in row["why"]), row
    # the refusal is a record, not a silent gap
    assert len(workers.dispatches(str(tmp_path))) == len(runner.ENGINE_TOOLS)


def test_a_declared_tool_that_this_machine_does_not_have_says_it_is_not_installed(tmp_path, monkeypatch):
    # this is a statement about a machine with no tools on it, so the machine running the test must
    # not answer instead: the probe searches the operator's tool directories before PATH
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SAQR_TOOL_PATH", raising=False)
    workers.register("w1", ["nmap"], str(tmp_path), note="declares nmap")

    class Engagement:
        id = "eng-1"

    rows = runner.engine_tool_pass(Engagement(), "http://127.0.0.1:9/", data_dir=str(tmp_path),
                                  emit=lambda *a, **k: None,
                                  approver=lambda tool, args: True, gate=_Gate())

    nmap = next(row for row in rows if row["tool"] == "nmap")
    assert nmap["ran"] is False
    assert "not installed on w1" in nmap["why"]
    others = [row for row in rows if row["tool"] not in ("nmap", "httpx")]
    assert all("no registered worker declares" in row["why"] for row in others)


def test_the_coverage_record_carries_the_tool_rows_when_a_pass_ran():
    class Engagement:
        id = "eng-1"

    verification = {"report_set": [], "refused": [], "verdicts": [],
                    "summary": {"total": 0, "by_verdict": {}}}
    tool_rows = [{"tool": "header_audit", "ran": True, "records": 4, "why": None},
                 {"tool": "nmap", "ran": False, "records": 0, "why": "no worker is registered"}]

    coverage = runner.coverage_record(Engagement(), None, {}, [], [], [], {}, verification,
                                      tool_pass=tool_rows)

    assert [row["tool"] for row in coverage["tools"]] == ["header_audit", "nmap"]
    assert coverage["tools"][1]["ran"] is False
    assert any(item["what"] == "tool nmap" for item in coverage["skipped"])


def test_an_external_tool_is_not_dispatched_without_a_person_approving_it(tmp_path):
    workers.register("w1", ["nmap"], str(tmp_path))

    class Engagement:
        id = "eng-1"

    rows = runner.engine_tool_pass(Engagement(), "http://127.0.0.1:9/", data_dir=str(tmp_path),
                                  emit=lambda *a, **k: None, gate=_Gate())

    nmap = next(row for row in rows if row["tool"] == "nmap")
    assert nmap["ran"] is False
    assert "needs a named human decision" in nmap["why"]


def test_a_binary_that_is_not_the_tool_it_is_named_after_is_not_dispatched(tmp_path, monkeypatch):
    """`httpx` on PATH is the python HTTP client here; running it would look like a clean scan."""
    import os
    import stat

    from nawa_core.security import installer

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "httpx"
    fake.write_text("#!/bin/sh\necho 'usage: httpx [--auth AUTH] ...'\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    # the operator's own tool directories are searched before PATH, so they have to be empty here or
    # the real httpx on this machine answers instead of the fake one this test is about
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SAQR_TOOL_PATH", raising=False)
    monkeypatch.setenv("PATH", str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))

    identified, why = installer.identity_ok("httpx", installer.probe("httpx"))
    assert identified is False
    assert "does not identify itself as projectdiscovery" in why

    workers.register("w1", ["httpx"], str(tmp_path))

    class Engagement:
        id = "eng-1"

    rows = runner.engine_tool_pass(Engagement(), "http://127.0.0.1:9/", data_dir=str(tmp_path),
                                  emit=lambda *a, **k: None, approver=lambda tool, args: True,
                                  gate=_Gate())

    row = next(item for item in rows if item["tool"] == "httpx")
    assert row["ran"] is False
    assert "does not identify itself as projectdiscovery" in row["why"]
