"""A version is claimed only when the version command answered, and nothing installs without a yes."""
import os
import stat
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security import installer  # noqa: E402


def _fake_binary(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


@pytest.fixture
def bin_dir(tmp_path, monkeypatch):
    directory = tmp_path / "bin"
    directory.mkdir()
    # the probe looks in the operator's own tool directories before PATH, so a test about what this
    # machine has must not see the machine it is running on
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SAQR_TOOL_PATH", raising=False)
    monkeypatch.setenv("PATH", str(directory) + os.pathsep + os.environ.get("PATH", ""))
    return directory


def test_a_version_is_reported_only_when_the_version_command_succeeded(bin_dir):
    _fake_binary(bin_dir, "nmap", 'echo "Nmap version 7.94 ( https://nmap.org )"')
    good = installer.probe("nmap")
    assert good["present"] is True and good["version"] == "7.94"
    assert good["path"].endswith("nmap")

    _fake_binary(bin_dir, "nuclei", 'echo "boom" >&2; exit 2')
    bad = installer.probe("nuclei")
    assert bad["present"] is True
    assert bad["version"] == ""
    assert "exited 2" in bad["reason"]

    _fake_binary(bin_dir, "httpx", 'echo "no numbers here"')
    quiet = installer.probe("httpx")
    assert quiet["version"] == "" and "reads as a version" in quiet["reason"]

    missing = installer.probe("subfinder")
    assert missing["present"] is False and missing["reason"] == "not on PATH"


def test_a_plan_prints_the_command_and_runs_nothing(monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("a plan may not run anything")

    monkeypatch.setattr(installer.subprocess, "run", explode)
    row = installer.plan("nmap")
    assert row["steps"][0]["command"] == ["apt-get", "install", "-y", "nmap"]
    assert row["steps"][0]["needs_root"] is True
    assert "projectdiscovery httpx" in installer.plan("httpx")["steps"][0]["note"]


def test_install_does_nothing_without_an_approver_that_says_yes(bin_dir, monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("an unapproved command may not run")

    monkeypatch.setattr(installer.subprocess, "run", explode)
    row = installer.install("nmap", lambda step: (False, "not on my shift"))
    assert row["ran"] is False
    assert row["command"] == ["apt-get", "install", "-y", "nmap"]
    assert "not approved: not on my shift" in row["reason"]


def test_an_approved_install_runs_and_the_probe_afterwards_decides_the_result(bin_dir, monkeypatch):
    real_run = installer.subprocess.run

    def fake_run(command, **kwargs):
        if command[0] == "apt-get":
            _fake_binary(bin_dir, "nmap", 'echo "Nmap version 7.95"')
            return type("Done", (), {"returncode": 0, "stdout": "installed", "stderr": ""})()
        return real_run(command, **kwargs)

    monkeypatch.setattr(installer.subprocess, "run", fake_run)
    seen = {}

    def approver(step):
        seen["command"] = step["command"]
        return True, "approved for this machine"

    row = installer.install("nmap", approver)
    assert seen["command"] == ["apt-get", "install", "-y", "nmap"]
    assert row["ran"] is True and row["returncode"] == 0
    assert row["after"]["version"] == "7.95"
    assert row["reason"] == "installed, version 7.95"


def test_an_install_that_exits_zero_without_putting_the_tool_on_path_is_not_a_success(bin_dir, monkeypatch):
    def fake_run(command, **kwargs):
        return type("Done", (), {"returncode": 0, "stdout": "ok", "stderr": ""})()

    monkeypatch.setattr(installer.subprocess, "run", fake_run)
    row = installer.install("nmap", lambda step: (True, "approved"))
    assert row["ran"] is True
    assert "still not on PATH" in row["reason"]
    assert row["after"]["present"] is False


def test_a_tool_already_present_is_not_installed_and_a_missing_source_says_so(bin_dir):
    _fake_binary(bin_dir, "nmap", 'echo "Nmap version 7.94"')
    present = installer.install("nmap", lambda step: (True, "approved"))
    assert present["ran"] is False and "already present" in present["reason"]

    release_only = installer.install("trivy", lambda step: (True, "approved"))
    assert release_only["ran"] is False
    assert "release archive" in release_only["reason"]

    unknown = installer.install("codeql", lambda step: (True, "approved"))
    assert unknown["ran"] is False and "no install source is recorded" in unknown["reason"]


def test_the_catalog_probe_covers_every_tool_the_engine_knows():
    rows = installer.catalog_rows()
    from scopeproof import tools as module_tools

    assert len(rows) == len(module_tools.CATALOG)
    assert {row["tool"] for row in rows} == set(module_tools.CATALOG)
    for row in rows:
        assert row["permission"] in {"allow", "ask", "deny"}
        assert isinstance(row["sends_traffic"], bool)
