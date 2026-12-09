"""A request that produced no response is a recorded fact, not a request that went through.

The runner used to count a plan's requests as sent whatever came back, so a plan that never
reached the target reported four sent requests with nothing behind them and the replay had
nothing to read. These tests hold both halves: the failure is stored with its reason, and the
replay reads whichever of the two the record holds.
"""
from __future__ import annotations

import os
import tempfile
import unittest

from scopeproof import active, plans, verify
from scopeproof.audit import AuditLog
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import Store
from scopeproof.scope import ScopeGate


def public(host, port=None):
    return [(2, 1, 6, "", ("93.184.216.34", 0))]


class RefusingClient:
    """A client whose request never reaches the target: the connection is refused."""

    def __init__(self, reason="ConnectionRefusedError: [Errno 111] Connection refused"):
        self.reason = reason
        self.calls = []

    def fetch(self, url, method="GET", extra_headers=None):
        self.calls.append((method, url))
        raise ConnectionRefusedError(self.reason)


class SilentClient:
    """A client that records an attempt and comes back with no status and a transport note."""

    def __init__(self, store, engagement, note="transport error: ConnectionRefusedError"):
        self.store = store
        self.engagement = engagement
        self.note = note
        self.calls = []

    def fetch(self, url, method="GET", extra_headers=None):
        self.calls.append((method, url))
        evidence_id = self.store.add_exchange(self.engagement.id, {
            "method": method, "url": url, "req_headers": [], "status": 0,
            "resp_headers": [], "resp_body": "", "body_bytes": 0, "elapsed_ms": 1,
        })
        return {"url": url, "status": 0, "resp_body": "", "resp_headers": [],
                "note": self.note, "evidence_id": evidence_id}


def engagement():
    return Engagement.new(
        client="Test Client", name="Test engagement", authorized_by="Tester",
        authorization_ref="TEST-1",
        scope=[ScopeEntry(host="shop.test", schemes=["http"], ports=[80], paths=["/"],
                          allow_private_ip=True)],
    )


def proposal():
    url = "http://shop.test/.env"
    return {
        "test_id": "sensitive-paths",
        "title": "Well-known path check",
        "why": "the site root",
        "target": "http://shop.test/",
        "requests": [{"method": "GET", "url": url, "headers": {},
                      "note": "environment file", "meta": {"path": "/.env"}}],
        "request_count": 1, "risk": "low", "changes_state": False,
        "expected": "one of them answers 200 with file content",
        "safe_because": "reads fixed public paths", "priority": 1, "evidence_id": None,
    }


class RunnerResponseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "evidence.db"))
        self.audit = AuditLog(os.path.join(self.tmp, "audit.log"))
        self.engagement = engagement()
        self.plan_id = self.store.add_plans(self.engagement.id, [proposal()])[0]
        self.store.decide_plan(self.plan_id, "approved", "Dana", "TICKET-9")

    def test_a_request_that_raises_is_recorded_as_a_failure_not_a_send(self):
        client = RefusingClient()
        result = plans.run_approved(self.engagement, self.store, self.audit, client)
        item = result["run"][0]
        self.assertEqual(result["requests_sent"], 0)
        self.assertEqual(item["requests_sent"], 0)
        self.assertEqual(len(item["failed"]), 1)
        self.assertIn("Connection refused", item["failed"][0]["reason"])
        self.assertEqual(item["failed"][0]["url"], "http://shop.test/.env")

    def test_a_response_with_no_status_is_recorded_with_its_transport_note(self):
        client = SilentClient(self.store, self.engagement)
        result = plans.run_approved(self.engagement, self.store, self.audit, client)
        item = result["run"][0]
        self.assertEqual(item["requests_sent"], 0)
        self.assertEqual(len(item["failed"]), 1)
        self.assertIn("transport error", item["failed"][0]["reason"])
        self.assertEqual(item["failed"][0]["evidence_id"], 1)

    def test_the_failure_is_in_the_audit_trail(self):
        client = RefusingClient()
        plans.run_approved(self.engagement, self.store, self.audit, client)
        rows = self.audit.read()
        run_rows = [r for r in rows if r.get("event") == "plan_run"]
        self.assertEqual(run_rows[0]["requests_sent"], 0)
        self.assertEqual(run_rows[0]["requests_failed"], 1)


class ReplayReadsTheRecordTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "evidence.db"))
        self.engagement = engagement()

    def test_a_recorded_exchange_is_read_back_and_not_counted_as_new_evidence(self):
        url = "http://shop.test/.env"
        body = "APP_NAME=acme\nDB_PASSWORD=supersecretvalue123\n"
        evidence_id = self.store.add_exchange(self.engagement.id, {
            "method": "GET", "url": url, "req_headers": [], "status": 200,
            "resp_headers": [["Content-Type", "text/plain"]], "resp_body": body,
            "body_bytes": len(body), "elapsed_ms": 3,
        })
        stored = self.store.latest_exchange_for(self.engagement.id, url)
        self.assertEqual(stored["id"], evidence_id)
        claim = {"url": url, "severity": "high", "impact": "the environment file was returned",
                 "evidence": [{"evidence_id": evidence_id, "role": "proof"}],
                 "quote": "APP_NAME=acme"}
        repro = {"url": url, "status": stored["status"],
                 "body_sha256": stored["body_sha256"],
                 "replay_source": "recorded exchange " + str(stored["id"])}
        verifier = verify.Verifier(self.engagement, ScopeGate(self.engagement,
                                                              resolver=public), self.store)
        check = verifier.verify(claim, repro=repro)
        reproducible = next(c for c in check["checks"] if c["check"] == "reproducible")
        self.assertIsNone(reproducible["passed"])
        self.assertIn("recorded exchange", reproducible["detail"])

    def test_a_failed_attempt_is_not_a_reproduction(self):
        url = "http://shop.test/.env"
        self.store.add_exchange(self.engagement.id, {
            "method": "GET", "url": url, "req_headers": [], "status": 0,
            "resp_headers": [], "resp_body": "", "body_bytes": 0, "elapsed_ms": 1,
        })
        claim = {"url": url, "severity": "high", "impact": "the environment file was returned",
                 "evidence": [{"evidence_id": 1, "role": "proof"}], "quote": "APP_NAME=acme"}
        repro = {"url": url, "status": 0, "body_sha256": verify.body_hash(""),
                 "failed": True, "note": "transport error: ConnectionRefusedError"}
        verifier = verify.Verifier(self.engagement, ScopeGate(self.engagement,
                                                              resolver=public), self.store)
        check = verifier.verify(claim, repro=repro)
        reproducible = next(c for c in check["checks"] if c["check"] == "reproducible")
        self.assertIs(reproducible["passed"], False)


if __name__ == "__main__":
    unittest.main()
