"""Two accounts, one object: a real server decides whether the platform records a finding or a negative."""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security import cross_account  # noqa: E402

OBJECT = "/orders/1001"


class Handler(BaseHTTPRequestHandler):
    """The bug is a choice of the test: `leaky` serves the object to any session."""

    leaky = True

    def log_message(self, *args):
        return

    def do_GET(self):
        cookie = self.headers.get("Cookie") or ""
        if "session=" not in cookie:
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"sign in first")
            return
        if self.path != OBJECT:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"no such page")
            return
        if not self.leaky and "session=bob" in cookie:
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b"not yours")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"order 1001 owner=alice total=42\n")

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()


@pytest.fixture
def site():
    servers = []

    def start(leaky=True):
        handler = type("H", (Handler,), {"leaky": leaky})
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return "http://127.0.0.1:" + str(server.server_address[1])

    yield start
    for server in servers:
        server.shutdown()


def _engagement(tmp_path, base):
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store
    from scopeproof.scope import ScopeGate

    from nawa_core.cli import saqr
    from nawa_core.security.runner import engagement_from_scope

    scope, _host = saqr._scope_for(base, (int(base.rsplit(":", 1)[1]),), 30)
    scope.allow_private = True
    engagement = engagement_from_scope(scope, "run-ca")
    store = Store(str(tmp_path / "evidence.db"))
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    return engagement, store, audit, ScopeGate(engagement)


def test_a_second_account_reading_the_object_is_a_finding_with_impact_and_a_real_quote(tmp_path, site):
    base = site(leaky=True)
    engagement, store, audit, gate = _engagement(tmp_path, base)

    row = cross_account.check(engagement, store, audit, gate, base + OBJECT,
                              {"Cookie": "session=alice"}, {"Cookie": "session=bob"},
                              emit=lambda *a, **k: None)

    assert row["ran"] is True and row["finding"]
    stored = store._conn.execute("SELECT * FROM findings WHERE id=?", (row["finding"],)).fetchone()
    assert stored["severity"] == "high"
    assert stored["check_id"] == "platform-cross-account"
    assert stored["url"] == base + OBJECT
    # the quote is a real line of the second account's response, which is what the store demands
    assert "order 1001 owner=alice total=42" in (store._conn.execute(
        "SELECT resp_body FROM exchanges").fetchone()["resp_body"])


def test_two_accounts_that_get_different_answers_produce_a_recorded_negative(tmp_path, site):
    base = site(leaky=False)
    engagement, store, audit, gate = _engagement(tmp_path, base)

    row = cross_account.check(engagement, store, audit, gate, base + OBJECT,
                              {"Cookie": "session=alice"}, {"Cookie": "session=bob"},
                              emit=lambda *a, **k: None)

    assert row["ran"] is True
    assert row["finding"] == ""
    assert "HTTP 403" in row["why"]
    assert store.findings(engagement.id) == []


def test_an_anonymous_first_request_is_not_read_as_a_cross_account_finding(tmp_path, site):
    base = site(leaky=True)
    engagement, store, audit, gate = _engagement(tmp_path, base)

    row = cross_account.check(engagement, store, audit, gate, base + OBJECT,
                              {"Cookie": "session=alice"}, {},
                              emit=lambda *a, **k: None)

    assert row["finding"] == ""
    assert "HTTP 401" in row["why"]
    assert store.findings(engagement.id) == []


def test_the_finding_the_platform_writes_is_judged_by_the_engine_verifier(tmp_path, site):
    """The platform does not decide its own finding: the engine's verifier does, with a live re-run."""
    from nawa_core.security.runner import verify_engagement

    base = site(leaky=True)
    engagement, store, audit, gate = _engagement(tmp_path, base)
    row = cross_account.check(engagement, store, audit, gate, base + OBJECT,
                              {"Cookie": "session=alice"}, {"Cookie": "session=bob"},
                              emit=lambda *a, **k: None)

    from scopeproof.httpclient import GatedClient
    from nawa_core.security.sessions import SessionClient

    client = SessionClient(GatedClient(engagement, gate, store, audit), {"Cookie": "session=bob"})
    verification = verify_engagement(engagement, store, audit, gate, client, "run-ca", live=True)

    verdict = next(v for v in verification["verdicts"] if v["finding_id"] == row["finding"])
    assert verdict["verdict"] == "Confirmed", verdict
    assert row["finding"] in verification["report_set"]


def test_a_cross_account_check_without_two_sessions_is_refused_before_any_traffic(capsys):
    from nawa_core.cli import saqr

    code = saqr.main(["run", "http://127.0.0.1:9/", "--allow-private", "--yes",
                      "--account", "alice", "--object-path", "/orders/1001"])

    assert code == 2
    assert "needs two sessions" in capsys.readouterr().err
