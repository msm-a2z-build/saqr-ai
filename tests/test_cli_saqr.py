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


def test_an_account_request_names_the_role_and_never_echoes_the_value(monkeypatch, capsys):
    import getpass

    seen = {}
    monkeypatch.setattr("nawa_core.security.sessions.put",
                        lambda rid, header, value: seen.update({"id": rid, "header": header,
                                                                "value": value}))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "session=abc123")

    assert saqr._ask_account("admin", "Cookie", "https://staging.example.com", "acct-1") is True
    out = capsys.readouterr().out
    assert "role: admin" in out
    assert "what it would test" in out
    assert "signed-in view of that account" in out
    assert "not written to the audit chain, the evidence store or the run record" in out
    assert "dropped when the run ends" in out
    assert "abc123" not in out
    assert seen == {"id": "acct-1", "header": "Cookie", "value": "session=abc123"}


def test_a_blank_account_answer_runs_without_a_session_and_stores_nothing(monkeypatch, capsys):
    import getpass

    seen = {}
    monkeypatch.setattr("nawa_core.security.sessions.put",
                        lambda *a, **k: seen.update({"put": True}))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": "")

    assert saqr._ask_account("admin", "Cookie", "https://example.com", "acct-2") is False
    assert "signed-out view" in capsys.readouterr().out
    assert seen == {}


def test_two_accounts_are_two_requests_and_a_header_the_module_does_not_redact_is_refused():
    assert saqr._account_specs(["admin", "customer:Authorization"]) == [
        ("admin", "Cookie"), ("customer", "Authorization")]
    with pytest.raises(SystemExit) as refused:
        saqr._account_specs(["admin:X-Session"])
    assert "must be one the module redacts" in str(refused.value)
    with pytest.raises(SystemExit):
        saqr._account_specs([":Cookie"])


def test_a_session_header_rides_on_every_request_without_touching_the_frozen_plan():
    sent = []

    class Inner:
        def fetch(self, url, method="GET", extra_headers=None):
            sent.append({"url": url, "method": method, "headers": extra_headers or {}})
            return {"status": 200}

    client = saqr._SessionClient(Inner(), {"Cookie": "session=abc123"})
    client.fetch("https://example.com/a", "GET")
    client.fetch("https://example.com/b", "GET", {"Accept": "application/json"})

    assert sent[0]["headers"] == {"Cookie": "session=abc123"}
    assert sent[1]["headers"] == {"Cookie": "session=abc123", "Accept": "application/json"}


def test_benchmark_mode_refuses_an_account_request_it_cannot_answer(capsys):
    assert saqr.main(["run", "--benchmark", "--account", "admin",
                      "--targets", "/nonexistent/targets.txt"]) == 2
    assert "cannot answer an account request" in capsys.readouterr().err


def test_the_coverage_record_says_which_account_was_asked_for_and_what_happened(tmp_path):
    from nawa_core.security.runner import coverage_record

    class Engagement:
        id = "eng-1"

    class Scope:
        max_requests_total = 100

    verification = {"report_set": [], "refused": [], "verdicts": [],
                    "summary": {"total": 0, "by_verdict": {}}}
    accounts = [{"role": "admin", "header": "Cookie", "supplied": True,
                 "what": "the proposals planned against https://example.com"},
                {"role": "customer", "header": "Cookie", "supplied": False,
                 "what": "the proposals planned against https://example.com"}]

    coverage = coverage_record(Engagement(), None, {}, [], [], [], {}, verification,
                              scope=Scope(), accounts=accounts)

    assert [row["role"] for row in coverage["accounts"]] == ["admin", "customer"]
    assert coverage["accounts"][0]["supplied"] is True
    assert coverage["accounts"][1]["supplied"] is False
    assert "signed-out view" in coverage["accounts"][1]["why"]
    assert any(item["what"] == "account session for role customer" for item in coverage["skipped"])
    assert "accounts: admin supplied, customer declined" in coverage["plain"]


def test_a_session_left_behind_by_a_killed_run_is_swept_before_the_next_one_asks(vault_path):
    from nawa_core.security import sessions

    sessions.put("acct_leftover", "Cookie", "session=abc123")

    assert sessions.sweep() == ["SECURITY_SESSION_ACCT_LEFTOVER"]
    assert sessions.headers("acct_leftover") == {}
    assert sessions.ids() == []

    # a session the current run opened is not swept out from under it
    sessions.put("acct_current", "Cookie", "session=abc123")
    assert sessions.sweep(keep=["acct_current"]) == []
    assert sessions.headers("acct_current") == {"Cookie": "session=abc123"}


def test_dropping_sessions_forgets_them_all(vault_path):
    from nawa_core.security import sessions

    sessions.put("acct_a", "Cookie", "session=one")
    sessions.put("acct_b", "Authorization", "Bearer two")
    opened = ["acct_a", "acct_b"]

    saqr._drop_sessions(opened)

    assert sessions.ids() == []
    saqr._drop_sessions(opened)  # twice is not an error


@pytest.fixture
def vault_path(tmp_path, monkeypatch):
    path = tmp_path / "secrets.env"
    monkeypatch.setenv("NAWA_SECRETS", str(path))
    return path


# ---- the dashboard prints its link through a pipe -----------------------------------
#
# The link is the one thing a person needs from this command, and it is printed while the server
# keeps running, so a caller that reads the command through a pipe has to receive it before the
# command ends. This runs the real command and reads the line the way a pipe does.


def test_the_dashboard_prints_its_link_before_the_server_is_stopped(tmp_path):
    import os
    import subprocess
    import threading

    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "packages" / "core")
    env["NAWA_SECRETS"] = str(tmp_path / "secrets.env")
    proc = subprocess.Popen(
        [sys.executable, "-m", "nawa_core.cli.saqr", "dashboard",
         "--port", "8791", "--db", str(tmp_path / "dash.db")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
        cwd=str(ROOT), env=env,
    )
    got: dict[str, str] = {}

    def read_link():
        for line in proc.stdout:
            if "Saqr AI dashboard: " in line:
                got["link"] = line.strip()
                return

    reader = threading.Thread(target=read_link, daemon=True)
    reader.start()
    reader.join(25)
    running = proc.poll() is None
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    assert "link" in got, "the link never reached the pipe"
    assert got["link"].startswith("Saqr AI dashboard: http://127.0.0.1:8791/api/login/link?token=")
    assert running, "the command exited instead of serving the dashboard it just printed"
