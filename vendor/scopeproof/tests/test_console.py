"""The console shows numbers read from the database, never from memory."""
import os
import tempfile
import unittest

from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import Store
from scopeproof.server import Session


class AuditStub:
    def __init__(self):
        self.rows = []

    def append(self, row):
        self.rows.append(row)

    def read(self, limit=5000):
        return self.rows

    @property
    def head(self):
        return self.rows[-1]["hash"] if self.rows else ""

    def verify(self):
        return True, ""


class ConsoleNumbersTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.engagement = Engagement.new(
            "Client", "Engagement", "Owner", "AUTH-1",
            [ScopeEntry(host="example.com", schemes=["https"], ports=[443], paths=["/"])])
        self.store = Store(os.path.join(self.dir, "evidence.db"))
        self.audit = AuditStub()
        self.session = Session(self.dir, self.engagement)
        self.session.store = self.store
        self.session.audit = self.audit

    def test_an_empty_engagement_still_reports_zero_rather_than_nothing(self):
        state = self.session.state()
        numbers = {row["label"]: row["value"] for row in state["numbers"]}
        self.assertEqual(numbers["exchanges recorded"], 0)
        self.assertEqual(numbers["findings"], 0)
        self.assertEqual(numbers["findings without a verdict"], 0)
        self.assertEqual(numbers["audit rows"], 0)
        self.assertIn("stop switch", numbers)

    def test_findings_verdicts_and_tool_runs_appear_with_their_real_counts(self):
        eid = self.store.add_exchange(self.engagement.id, {
            "method": "GET", "url": "https://example.com/", "req_headers": [],
            "resp_headers": [["Server", "nginx"]], "status": 200,
            "resp_body": "<html>hello</html>", "body_bytes": 19, "elapsed_ms": 5})
        fid = self.store.add_finding(self.engagement.id, {
            "check_id": "server-version", "title": "Server version", "severity": "low",
            "fact": "The response names the server.", "inference": "It narrows the search.",
            "remediation": "Hide it.", "url": "https://example.com/",
            "quote": "Server: nginx", "evidence": [{"id": eid, "role": "proof"}],
            "proof_level": "recorded_activity"})
        self.store.add_verification(self.engagement.id, {
            "finding_id": fid, "finding_version": 1, "verdict": "Strong Evidence",
            "confidence": "medium", "reportable": True, "reasons": ["recorded only"],
            "checks": [], "requires_manual": [], "verifier": "agent-verifier"})
        self.store.add_tool_run(self.engagement.id, {"tool": "nmap", "ok": False,
                                                     "reason": "denied by the registry"})
        state = self.session.state()
        numbers = {row["label"]: row["value"] for row in state["numbers"]}
        self.assertEqual(numbers["exchanges recorded"], 1)
        self.assertEqual(numbers["findings"], 1)
        self.assertEqual(numbers["findings verified"], 1)
        self.assertEqual(numbers["reportable verdicts"], 1)
        self.assertEqual(numbers["verdict Strong Evidence"], 1)
        self.assertEqual(numbers["tool runs failed or refused"], 1)
        self.assertEqual(state["verdicts"][fid]["verdict"], "Strong Evidence")
        self.assertEqual(state["tool_runs"][0]["tool"], "nmap")

    def test_the_console_html_carries_the_new_panels(self):
        html = Session(self.dir, self.engagement).index_html() if hasattr(
            Session, "index_html") else None
        if html is None:
            with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(
                    __file__))), "scopeproof", "ui", "index.html"), encoding="utf-8") as fh:
                html = fh.read()
        for marker in ('id="numbers"', 'id="verdicts"', 'id="toolruns"'):
            self.assertIn(marker, html)


if __name__ == "__main__":
    unittest.main()
