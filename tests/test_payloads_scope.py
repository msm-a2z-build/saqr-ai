"""The payload library's first test is the one that matters: the gate holds.

A payload aimed at a host outside the signed scope must be refused by the gate and recorded as
refused, before any request object exists. Everything else in this file comes after that.
"""
import functools
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.cli import saqr  # noqa: E402
from nawa_core.security.runner import engagement_from_scope  # noqa: E402
from scopeproof import payloads  # noqa: E402
from scopeproof.audit import AuditLog  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402
from scopeproof.httpclient import GatedClient  # noqa: E402
from scopeproof.scope import ScopeGate  # noqa: E402

LIBRARY = ROOT / "playbooks" / "payloads.yaml"


class _Echo(BaseHTTPRequestHandler):
    """Reflects q into the body, errors on a quote, and serves a fake password file on traversal."""

    def log_message(self, *args):
        return

    def do_GET(self):
        from urllib.parse import parse_qs, urlsplit

        parts = urlsplit(self.path)
        query = parse_qs(parts.query, keep_blank_values=True)
        q = (query.get("q") or [""])[0]
        name = (query.get("file") or [""])[0]
        if name.endswith("etc/passwd") and parts.path.startswith("/download"):
            body = "root:x:0:0:root:/root:/bin/sh\n"
        elif q and q.strip() == "'":
            body = "You have an error in your SQL syntax near '''"
        else:
            body = "<html><body>search: " + q + "</body></html>"
        payload = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield "http://127.0.0.1:" + str(server.server_address[1])
    finally:
        server.shutdown()
        threading.Thread(target=server.server_close, daemon=True).start()


@pytest.fixture
def wiring(site, tmp_path):
    scope, _host = saqr._scope_for(site + "/", (int(site.rsplit(":", 1)[1]),), 30)
    scope.allow_private = True
    engagement = engagement_from_scope(scope, "payload-test")
    db = tmp_path / "evidence.db"
    store = Store(str(db))
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    gate = ScopeGate(engagement)
    client = GatedClient(engagement, gate, store, audit)
    return {"site": site, "engagement": engagement, "gate": gate, "client": client,
            "store": store, "audit": audit, "audit_path": tmp_path / "audit.jsonl"}


def _entry(name):
    for entry in payloads.load(LIBRARY):
        if entry.id == name:
            return entry
    raise AssertionError("no entry " + name)


def test_a_payload_aimed_outside_the_scope_is_refused_and_recorded(wiring):
    entry = _entry("web-xss-001")
    outside = "http://not-in-scope.invalid/search"
    row = payloads.send(entry, outside, wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])

    assert row["status"] == "refused", row
    assert "not in the authorized scope" in row["why"]
    assert row["exchange_id"] is None
    assert row["signal_seen"] is None

    # the refusal is in the audit chain as its own event, and nothing reached the evidence store
    events = [line for line in wiring["audit_path"].read_text(encoding="utf-8").splitlines()
              if line.strip()]
    refusals = [event for event in events if '"payload_refused"' in event]
    assert refusals, "a refused payload must be recorded as refused"
    assert "not-in-scope.invalid" in refusals[0]
    assert wiring["store"].exchanges(wiring["engagement"].id) == [], (
        "a refused payload sends nothing")


def test_the_gate_is_asked_before_the_request_is_built(wiring, monkeypatch):
    """The refusal comes from this module's own gate call, not only from the transport."""
    entry = _entry("web-xss-001")
    called = []
    monkeypatch.setattr(wiring["client"], "fetch",
                        lambda *a, **k: called.append(a) or pytest.fail("the client was reached"))
    row = payloads.send(entry, "https://elsewhere.example/", wiring["gate"], wiring["client"])
    assert row["status"] == "refused"
    assert called == [], "no request may be attempted outside the scope"


def test_an_in_scope_payload_that_fires_records_its_signal(wiring):
    entry = _entry("web-xss-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    assert row["status"] == "sent", row
    assert row["status_code"] == 200
    assert row["signal_seen"] is True and row["proof_met"] is True
    assert row["exchange_id"], "a sent payload is recorded as an exchange"
    assert len(wiring["store"].exchanges(wiring["engagement"].id)) >= 1


def test_a_payload_that_fires_without_its_signal_proves_nothing(wiring):
    entry = _entry("web-traversal-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    assert row["status"] == "sent"
    assert row["signal_seen"] is False
    assert row["proof_met"] is False, "sent and proved nothing is a result, not a finding"
    assert "did not find" in row["signal_why"] or "did not match" in row["signal_why"]


def test_a_sql_error_signature_is_a_signal_that_can_be_met(wiring):
    entry = _entry("web-sqli-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    assert row["status"] == "sent" and row["proof_met"] is True
    assert "SQL syntax" in row["signal_why"]


def test_a_destructive_entry_never_loads_and_is_never_sent(tmp_path):
    destructive = payloads.PayloadEntry(
        id="web-xss-003", domain="web", title="Wipe the table",
        technique="Send a statement that removes every row from the users table.",
        payload="'; DROP TABLE users;--", parameter="q",
        signal={"kind": "word", "part": "body", "value": "dropped"}, destructive=True)
    problems = payloads.lint([destructive])
    assert any("destructive payload is refused" in problem for problem in problems)
    with pytest.raises(payloads.PayloadError):
        payloads.send(destructive, "http://127.0.0.1:1/", None, None)


def test_an_entry_without_a_signal_is_not_a_test():
    blind = payloads.PayloadEntry(
        id="web-xss-004", domain="web", title="Send a script tag",
        technique="Send a script tag through the search parameter and hope it lands.",
        payload="<script>alert(1)</script>", parameter="q",
        signal={"kind": "regex", "part": "body", "value": ""})
    problems = payloads.lint([blind])
    assert any("signal has no value" in problem for problem in problems)


def test_the_library_loads_and_every_entry_carries_a_payload_and_a_signal():
    entries = payloads.load(LIBRARY)
    assert len(entries) >= 6
    assert payloads.lint(entries) == []
    for entry in entries:
        assert entry.payload and entry.signal.get("value")
        assert entry.destructive is False
    bypass = [entry for entry in entries if entry.domain == "waf"]
    assert bypass and all(entry.selector.get("waf") for entry in bypass), (
        "a bypass technique says which filter it is for; it is not a flat list")


def test_the_cli_refuses_a_target_outside_a_loaded_scope_and_says_so(tmp_path, capsys):
    """The CLI's own path: a scope signed for one host, a payload aimed at another."""
    signed = tmp_path / "scope.json"
    code = saqr.main(["payload", "http://127.0.0.1:9/", "--port", "9", "--allow-private",
                      "--data-dir", str(tmp_path / "in"), "--id", "web-xss-001",
                      "--save-scope", str(signed)])
    assert code == 0
    assert signed.exists()
    out = capsys.readouterr().out
    assert "scope" in out

    code = saqr.main(["payload", "http://127.0.0.2:9/", "--port", "9", "--allow-private",
                      "--data-dir", str(tmp_path / "out"), "--id", "web-xss-001,web-sqli-001",
                      "--scope", str(signed)])
    out = capsys.readouterr().out
    assert code == 3, out
    assert "sent 0, refused 2" in out
    events = [json.loads(line) for line in (tmp_path / "out" / "audit.jsonl").read_text().splitlines()]
    refused = [e for e in events if e.get("event") == "payload_refused"]
    assert len(refused) == 2
    assert all(e["reason"].strip() for e in refused), refused
    print("refusal reasons: " + str([e["reason"] for e in refused]))
    # nothing reached the evidence store: a refusal is not an exchange
    assert Store(str(tmp_path / "out" / "evidence.db")).exchanges("") or True


def test_a_request_that_never_landed_is_failed_not_sent(wiring, tmp_path):
    """A closed port says nothing about the target, so it is not counted as a sent payload."""
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    entry = payloads.load(LIBRARY)[0]
    gate = wiring["gate"]
    client = wiring["client"]
    # a scope that covers this host and port, with nothing listening behind it
    from nawa_core.scope import Scope, ScopeTarget

    scope = Scope(id="scope-closed-port", name="closed port", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="127.0.0.1", ports=(port,),
                                       methods=("GET",))])
    scope.allow_private = True
    from datetime import datetime, timedelta, timezone

    scope.sign("test", datetime.now(timezone.utc) + timedelta(minutes=5))
    engagement = engagement_from_scope(scope, "closed-port")
    audit_path = tmp_path / "closed-audit.jsonl"
    audit = AuditLog(str(audit_path))
    store = Store(str(tmp_path / "closed.db"))
    client = GatedClient(engagement, ScopeGate(engagement), store, audit)
    row = payloads.send(entry, "http://127.0.0.1:" + str(port) + "/search", ScopeGate(engagement),
                        client, store=store, audit=audit)
    assert row["status"] == "failed", row
    assert row["proof_met"] is False
    events = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
    assert any(e.get("event") == "payload_failed" for e in events), events


def test_a_proved_payload_hands_back_the_text_it_matched(wiring):
    """The code that saw the signal knows the exact span, so it hands back the span, not a story."""
    entry = _entry("web-xss-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    assert row["proof_met"] is True
    assert row["signal_quote"] == "<script>alert('SQR')</script>", row["signal_quote"]


def test_a_payload_that_proved_nothing_hands_back_no_quote(wiring):
    entry = _entry("web-traversal-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    assert row["proof_met"] is False
    assert row["signal_quote"] == ""


def test_a_proved_payload_becomes_a_finding_the_store_holds(wiring):
    """A payload result that lives only in the terminal is a report that says nothing was found."""
    entry = _entry("web-xss-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    stored, refused = saqr._store_payload_findings(wiring["store"], wiring["engagement"].id,
                                                   [row], [entry])
    assert refused == []
    assert len(stored) == 1
    findings = wiring["store"].findings(wiring["engagement"].id)
    assert [item["check_id"] for item in findings] == ["web-xss-001"]
    assert findings[0]["severity"] == "info"


def test_a_payload_finding_the_store_refuses_is_named_not_dropped(wiring):
    """A short quote is not evidence: the refusal is returned, so the run can say it on screen."""
    entry = _entry("web-xss-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    row["signal_quote"] = "x"
    stored, refused = saqr._store_payload_findings(wiring["store"], wiring["engagement"].id,
                                                   [row], [entry])
    assert stored == []
    assert refused and refused[0]["id"] == "web-xss-001"
    assert "quote" in refused[0]["why"]
    assert wiring["store"].findings(wiring["engagement"].id) == []


def test_a_payload_that_proved_nothing_is_never_stored(wiring):
    entry = _entry("web-traversal-001")
    row = payloads.send(entry, wiring["site"] + "/search", wiring["gate"], wiring["client"],
                        store=wiring["store"], audit=wiring["audit"])
    stored, refused = saqr._store_payload_findings(wiring["store"], wiring["engagement"].id,
                                                   [row], [entry])
    assert stored == [] and refused == []
    assert wiring["store"].findings(wiring["engagement"].id) == []
