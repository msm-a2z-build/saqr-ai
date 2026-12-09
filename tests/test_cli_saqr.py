"""The terminal entry point: one command does the work, and the module's own commands pass through."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.cli import saqr  # noqa: E402


def test_the_command_surface_covers_a_run_and_the_modules_own_commands():
    parser = saqr.build_parser()
    choices = parser._subparsers._group_actions[0].choices
    assert set(choices) >= {"run", "recon", "assets", "verify", "intel", "tools", "report"}


def test_a_run_signs_a_scope_for_the_host_and_its_ports_only():
    scope, host = saqr._scope_for("https://staging.example.com/app?x=1", (443, 8443), 30)

    assert host == "staging.example.com"
    scope.require_active()
    assert scope.status == "signed"
    assert scope.targets[0].pattern == "staging.example.com"
    assert scope.targets[0].ports == (443, 8443)
    assert scope.targets[0].methods == ("GET", "HEAD")


def test_a_target_with_no_host_is_refused_before_anything_is_signed():
    with pytest.raises(SystemExit):
        saqr._scope_for("https://", (443,), 30)


def test_a_bad_port_list_is_refused():
    with pytest.raises(Exception):
        saqr._ports("0")
    with pytest.raises(Exception):
        saqr._ports("")
    assert saqr._ports("443, 443,80") == (80, 443)


def test_a_passthrough_prints_the_command_it_runs_and_runs_that_exact_command(monkeypatch, capsys):
    seen = {}

    def fake_call(command, env=None):
        seen["command"] = command
        seen["pythonpath"] = (env or {}).get("PYTHONPATH", "")
        return 0

    monkeypatch.setattr(saqr.subprocess, "call", fake_call)

    code = saqr.main(["tools", "discover", "--json"])

    assert code == 0
    assert seen["command"][1:] == ["-m", "scopeproof", "tools", "discover", "--json"]
    assert str(ROOT / "vendor" / "scopeproof") in seen["pythonpath"]
    assert "running: " in capsys.readouterr().out


def test_the_benchmark_policy_approves_reads_only_and_says_why():
    reads = {"test_id": "sensitive-paths", "target": "https://example.com",
             "requests": [{"method": "GET", "url": "https://example.com/.git/config"},
                          {"url": "https://example.com/.env"}]}
    allowed, why = saqr.read_only_approver(reads)
    assert allowed is True
    assert "every request it sends is a read" in why

    mutating = {"test_id": "form-post", "target": "https://example.com",
                "requests": [{"method": "POST", "url": "https://example.com/login"}]}
    allowed, why = saqr.read_only_approver(mutating)
    assert allowed is False
    assert "would send POST" in why

    nothing = {"test_id": "empty", "target": "https://example.com", "requests": []}
    allowed, why = saqr.read_only_approver(nothing)
    assert allowed is False and "nothing to approve" in why


def test_benchmark_mode_refuses_to_run_without_a_target_list(capsys):
    assert saqr.main(["run", "--benchmark", "--targets", "/nonexistent/targets.txt"]) == 2
    assert "needs --targets" in capsys.readouterr().err


def test_benchmark_mode_never_approves_more_than_it_prints():
    """The policy's decisions are carried into the result row, so a run cannot approve quietly."""
    import inspect

    source = inspect.getsource(saqr._benchmark)
    assert "read_only_approver" in source
    assert "quiet=True" in source
    assert "auto-approved" in source


def _policy(tmp_path, text):
    path = tmp_path / "policy.md"
    path.write_text(text, encoding="utf-8")
    return saqr._load_program(str(path))


def test_a_published_policy_is_checked_before_any_traffic_and_an_out_of_scope_target_stops(
        tmp_path, capsys):
    profile = _policy(tmp_path, "# Acme\n## In scope\n- *.example.com\n## Out of scope\n- 127.0.0.1\n")

    assert saqr._check_program(profile, "http://127.0.0.1:8931/") is False
    out = capsys.readouterr().out
    assert "REFUSED" in out and "127.0.0.1" in out
    assert "nothing was sent" in out


def test_an_in_scope_target_inside_the_terms_goes_ahead(tmp_path, capsys):
    profile = _policy(tmp_path, "# Acme\n## In scope\n- 127.0.0.1\n")

    assert saqr._check_program(profile, "http://127.0.0.1:8931/") is True
    assert "inside the program's terms" in capsys.readouterr().out


def test_a_policy_that_prohibits_automation_refuses_an_automated_run(tmp_path, capsys):
    profile = _policy(tmp_path, "# Acme\n## In scope\n- 127.0.0.1\nAutomated scanning is prohibited.\n")

    assert saqr._check_program(profile, "http://127.0.0.1:8931/") is False
    out = capsys.readouterr().out
    assert "prohibits automated tools" in out
    assert "Automated scanning is prohibited." in out


def test_a_fact_the_policy_never_states_is_printed_as_not_stated(tmp_path, capsys):
    profile = _policy(tmp_path, "# Acme\n## In scope\n- 127.0.0.1\n")

    saqr._check_program(profile, "http://127.0.0.1:8931/")

    assert "rate limit: not stated" in capsys.readouterr().out
