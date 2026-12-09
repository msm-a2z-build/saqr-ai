"""A security scan is a tool call inside the platform's engine, not a parallel path.

These tests drive the real engine with a scripted brain that asks for `security_scan`, a real local
HTTP server, the real policy (which says ask), a real approval callback, the vendored security module's
own scope gate and check table, and the real evidence database. Nothing is stubbed except the brain.
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.audit import AuditChain                          # noqa: E402
from nawa_core.engine.plan import Plan, Task                   # noqa: E402
from nawa_core.engine.run import RunEngine                     # noqa: E402
from nawa_core.evidence.store import EvidenceStore              # noqa: E402
from nawa_core.gateway.fake import ScriptedBrain                # noqa: E402
from nawa_core.gateway.router import ModelRouter                # noqa: E402
from nawa_core.policy import Policy                             # noqa: E402
from nawa_core.scope import Scope, ScopeTarget                  # noqa: E402
from nawa_core.security import bridge                           # noqa: E402
from nawa_core.security.tool import SecurityScanTool            # noqa: E402
from nawa_core.tools.registry import ToolRegistry               # noqa: E402


class Lab(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - the stdlib's spelling
        body = b"[core]\n\trepositoryformatversion = 0\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # noqa: D401 - quiet on purpose
        return


@pytest.fixture()
def lab():
    server = HTTPServer(("127.0.0.1", 0), Lab)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/.git/config"
    server.shutdown()


def build(tmp_path, url, approval, evidence_db):
    scope = Scope(id="scope-sec", name="security", kind="web_research",
                  targets=[ScopeTarget(kind="host", pattern="127.0.0.1",
                                       ports=(int(url.split(":")[2].split("/")[0]),),
                                       methods=("GET",))])
    from datetime import datetime, timedelta, timezone

    scope.sign("owner:test", datetime.now(timezone.utc) + timedelta(hours=1))
    brain = ScriptedBrain([{"tool": "security_scan", "args": {"url": url}}, {"final": "done"}])
    engine = RunEngine(
        router=ModelRouter({"default": brain}), registry=ToolRegistry([SecurityScanTool()]),
        policy=Policy(), evidence=EvidenceStore(tmp_path / "ev"), audit=AuditChain(),
        approval=approval, workdir=tmp_path / "work",
    )
    plan = Plan(goal="scan it", tasks=[Task("t1", "scan the target", "an answer exists", max_steps=4)])
    return engine, plan, scope


def test_a_scan_goes_through_the_policy_and_the_approval_callback(tmp_path, lab, monkeypatch):
    evidence_db = tmp_path / "evidence.sqlite"
    monkeypatch.setenv("NAWA_SECURITY_DB", str(evidence_db))
    asked = []

    def approve(call, reason, action_hash):
        asked.append((call.tool, reason))
        return True

    # The transport is stubbed, nothing else: a loopback fixture cannot pass the security module's
    # own public-IP gate, and that gate has its own tests. What this test is about is the platform
    # wiring, so the fetch is replaced with the record a real fetch produces and stores, and the real
    # check table, evidence store and bridge do the rest.
    import scopeproof.httpclient as sp_client

    def fake_fetch(self, url, method="GET", extra_headers=None):
        record = {"method": method, "url": url, "status": 200,
                  "resp_headers": [["Content-Type", "text/plain"], ["Server", "nginx/1.24.0"]],
                  "resp_body": "[core]\n\trepositoryformatversion = 0\n",
                  "final_url": url, "elapsed_ms": 3, "tls": {}}
        record["evidence_id"] = self.store.add_exchange(self.engagement.id, record)
        return record

    monkeypatch.setattr(sp_client.GatedClient, "fetch", fake_fetch)

    engine, plan, scope = build(tmp_path, lab, approve, evidence_db)
    result = engine.execute("r1", "scan it", plan, scope)

    records = result.tasks[0].records
    assert records[0].tool == "security_scan"
    assert records[0].decision == "ask"          # the policy asks for this capability
    assert records[0].status == "ok", records[0].error
    assert asked and asked[0][0] == "security_scan"

    summary = bridge.summary(evidence_db)
    assert summary["available"] is True
    assert summary["counts"]["findings"] >= 1
    assert summary["counts"]["exchanges"] == 1
    titles = " ".join(item["title"] for item in summary["findings"])
    # the security module's own check table decided these, not this test
    assert "plain HTTP" in titles or "Version disclosure" in titles
    assert summary["integrity"]["ok"] is True


def test_a_refused_approval_means_the_scan_never_happens(tmp_path, lab, monkeypatch):
    evidence_db = tmp_path / "evidence.sqlite"
    monkeypatch.setenv("NAWA_SECURITY_DB", str(evidence_db))
    engine, plan, scope = build(tmp_path, lab, lambda call, reason, h: False, evidence_db)

    result = engine.execute("r1", "scan it", plan, scope)

    records = result.tasks[0].records
    assert records[0].decision == "ask"
    assert records[0].status == "denied"
    assert not evidence_db.exists() or bridge.summary(evidence_db)["counts"]["findings"] == 0


def test_the_security_modules_own_gate_is_in_the_path(tmp_path, lab, monkeypatch):
    """Loopback is refused by ScopeProof's gate even when the platform approval allows the call."""
    evidence_db = tmp_path / "evidence.sqlite"
    monkeypatch.setenv("NAWA_SECURITY_DB", str(evidence_db))
    engine, plan, scope = build(tmp_path, lab, lambda call, reason, h: True, evidence_db)

    result = engine.execute("r1", "scan it", plan, scope)

    record = result.tasks[0].records[0]
    assert record.decision == "ask"
    assert record.status == "error"
    assert "scope gate" in (record.error or "")
