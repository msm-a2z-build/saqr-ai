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


# ---- nmap's own data directory ------------------------------------------------------
#
# A build that keeps its scripts beside an unpacked tree cannot find them, and -sV then dies with
# "could not locate nse_main.lua" before it scans a single port: the run records a failed tool
# where it could have recorded a scan. The resolver is proved on a real tree, not on a name.


def test_nmap_datadir_is_found_beside_an_unpacked_build(tmp_path, monkeypatch):
    tree = tmp_path / "dl" / "nmap-7.95"
    tree.mkdir(parents=True)
    (tree / "nse_main.lua").write_text("-- nmap's script engine\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv(installer.NMAP_DATA_ENV, raising=False)
    assert installer.nmap_datadir("") == str(tree)


def test_nmap_datadir_named_by_the_operator_wins_and_is_checked_first(tmp_path, monkeypatch):
    named = tmp_path / "nmap-data"
    named.mkdir()
    (named / "nse_main.lua").write_text("-- named\n", encoding="utf-8")
    elsewhere = tmp_path / "dl" / "nmap-9.99"
    elsewhere.mkdir(parents=True)
    (elsewhere / "nse_main.lua").write_text("-- other\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv(installer.NMAP_DATA_ENV, str(named))
    assert installer.nmap_datadir("") == str(named)


def test_a_directory_without_nmaps_files_is_not_named_as_nmaps_data_directory(tmp_path, monkeypatch):
    # a directory is only the answer when it holds the file nmap reads: nmap trusts the directory it
    # is given for its service table, so a wrong one changes what the scan says a port is
    empty = tmp_path / "looks-like-nmap"
    empty.mkdir()
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv(installer.NMAP_DATA_ENV, str(empty))
    assert installer.nmap_datadir("") == ""


def test_the_nmap_arguments_carry_the_data_directory_only_when_one_is_found(monkeypatch):
    from nawa_core.security import runner

    monkeypatch.setattr(installer, "nmap_datadir", lambda binary="": "/tmp/nmap-data")
    args = runner._tool_args("nmap", "http://127.0.0.1:8934/")
    assert args["flags"] == ["--datadir", "/tmp/nmap-data"]
    assert args["ports"] == ["-p", "80,443,8080,8443,22,8934"]

    monkeypatch.setattr(installer, "nmap_datadir", lambda binary="": "")
    assert "flags" not in runner._tool_args("nmap", "http://127.0.0.1:8934/")


def test_a_step_flag_is_added_to_the_run_flags_and_does_not_replace_them():
    # the step asks for -sV; the run needs --datadir for nmap to start at all. A merge that replaced
    # one with the other would drop the flag the tool needs and the entry would fail for no reason
    # a reader could see in the playbook.
    from nawa_core.security.playbook_run import merge_step_args

    run_args = {"target": "127.0.0.1", "ports": ["-p", "80"],
                "flags": ["--datadir", "/tmp/nmap-data"]}
    step = {"args": {"flags": ["-sV", "--version-intensity", "2"]}}
    merged = merge_step_args(run_args, step)
    assert merged["flags"] == ["--datadir", "/tmp/nmap-data", "-sV", "--version-intensity", "2"]
    assert merged["ports"] == ["-p", "80"]
    # the caller's own dict is left as it was: a second step must not inherit the first one's flags
    assert run_args["flags"] == ["--datadir", "/tmp/nmap-data"]
