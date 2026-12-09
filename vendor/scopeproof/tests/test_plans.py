"""Approval is the only door: a test runs when a named person approved it, and not before."""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from scopeproof import active, plans
from scopeproof.audit import AuditLog
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import EvidenceError, Store


class FakeClient:
    """Stands in for the gated client: records what it was asked to send."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def fetch(self, url, method="GET", extra_headers=None):
        self.calls.append((method, url))
        return self.responses[url]


def engagement():
    return Engagement.new(
        client="Test Client", name="Test engagement", authorized_by="Tester",
        authorization_ref="TEST-1",
        scope=[ScopeEntry(host="shop.test", schemes=["http"], ports=[80], paths=["/"])],
    )


REFLECT_BODY = f"<html><body><p>You searched for {active.MARKER}</p></body></html>"


def proposal():
    url = f"http://shop.test/search?q={active.MARKER}"
    return {
        "test_id": "param-reflection",
        "title": "Reflected input check",
        "why": "the page takes a query parameter",
        "target": "http://shop.test/search?q=shoes",
        "requests": [{"method": "GET", "url": url, "headers": {},
                      "note": "marker in q", "meta": {"param": "q", "marker": active.MARKER}}],
        "request_count": 1, "risk": "low", "changes_state": False,
        "expected": "the marker comes back unencoded", "safe_because": "one read request",
        "priority": 1, "evidence_id": None,
    }


class PlansTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "evidence.db"))
        self.audit = AuditLog(os.path.join(self.tmp, "audit.log"))
        self.engagement = engagement()
        self.plan_id = self.store.add_plans(self.engagement.id, [proposal()])[0]

    def record(self):
        url = f"http://shop.test/search?q={active.MARKER}"
        eid = self.store.add_exchange(self.engagement.id, {
            "method": "GET", "url": url, "req_headers": [], "status": 200,
            "resp_headers": [["Content-Type", "text/html"]], "resp_body": REFLECT_BODY,
            "body_bytes": len(REFLECT_BODY), "elapsed_ms": 5,
        })
        return {"url": url, "status": 200, "resp_body": REFLECT_BODY,
                "resp_headers": [("Content-Type", "text/html")], "evidence_id": eid}

    def test_a_proposal_does_nothing_on_its_own(self):
        client = FakeClient({})
        result = plans.run_approved(self.engagement, self.store, self.audit, client)
        self.assertEqual(result["run"], [])
        self.assertEqual(result["not_approved"], 1)
        self.assertEqual(client.calls, [])
        self.assertEqual(self.store.plan(self.plan_id)["status"], "proposed")

    def test_approval_needs_a_name_and_a_reference(self):
        with self.assertRaises(EvidenceError):
            self.store.decide_plan(self.plan_id, "approved", "", "ref-1")
        with self.assertRaises(EvidenceError):
            self.store.decide_plan(self.plan_id, "approved", "Dana", "  ")
        self.assertEqual(self.store.plan(self.plan_id)["status"], "proposed")

    def test_a_decided_test_cannot_be_decided_again(self):
        self.store.decide_plan(self.plan_id, "approved", "Dana", "TICKET-9")
        with self.assertRaises(EvidenceError):
            self.store.decide_plan(self.plan_id, "rejected", "Dana", "TICKET-9")

    def test_a_decline_needs_a_reason(self):
        with self.assertRaises(EvidenceError):
            self.store.decide_plan(self.plan_id, "rejected", "Dana", "", "   ")
        self.assertEqual(self.store.plan(self.plan_id)["status"], "proposed")

    def test_a_decline_keeps_the_reason_the_client_gave(self):
        reason = "لا نريد اختبار هذا المسار الآن"
        self.store.decide_plan(self.plan_id, "rejected", "Dana", "", reason)
        stored = self.store.plan(self.plan_id)
        self.assertEqual(stored["status"], "rejected")
        self.assertEqual(stored["decision_reason"], reason)

    def test_rejected_never_runs(self):
        self.store.decide_plan(self.plan_id, "rejected", "Dana", "no thanks")
        client = FakeClient({})
        result = plans.run_approved(self.engagement, self.store, self.audit, client)
        self.assertEqual(result["run"], [])
        self.assertEqual(client.calls, [])

    def test_approved_test_runs_once_and_stores_the_finding(self):
        self.store.decide_plan(self.plan_id, "approved", "Dana", "TICKET-9")
        record = self.record()
        client = FakeClient({record["url"]: record})
        result = plans.run_approved(self.engagement, self.store, self.audit, client)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(result["run"][0]["status"], "run")
        self.assertEqual(len(result["run"][0]["findings"]), 1)

        stored = self.store.findings(self.engagement.id)
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["plan_id"], self.plan_id)
        self.assertEqual(stored[0]["severity"], "medium")
        self.assertEqual(stored[0]["evidence_ids"], [record["evidence_id"]])

        plan = self.store.plan(self.plan_id)
        self.assertEqual(plan["status"], "run")
        self.assertEqual(json.loads(plan["run_summary"]), {"tried": 1, "hits": 1})
        self.assertEqual(plan["decided_by"], "Dana")
        self.assertEqual(plan["decision_ref"], "TICKET-9")

        # running again is refused: the approval was spent on one run
        again = plans.run_approved(self.engagement, self.store, self.audit, client)
        self.assertEqual(again["run"], [])
        self.assertEqual(len(client.calls), 1)

    def test_the_request_list_is_frozen_at_approval(self):
        self.store.decide_plan(self.plan_id, "approved", "Dana", "TICKET-9")
        tampered = [{"method": "GET", "url": "http://shop.test/elsewhere", "headers": {},
                     "note": "extra", "meta": {}}]
        self.store._conn.execute("UPDATE plans SET requests=? WHERE id=?",
                                 (json.dumps(tampered), self.plan_id))
        self.store._conn.commit()
        client = FakeClient({})
        result = plans.run_approved(self.engagement, self.store, self.audit, client)
        self.assertEqual(result["run"][0]["status"], "refused")
        self.assertEqual(client.calls, [])
        self.assertEqual(self.store.plan(self.plan_id)["status"], "approved")

    def test_an_approved_plan_is_not_proposed_twice(self):
        added = self.store.add_plans(self.engagement.id, [proposal()])
        self.assertEqual(added, [])

    def test_audit_records_the_run_with_who_approved_it(self):
        self.store.decide_plan(self.plan_id, "approved", "Dana", "TICKET-9")
        record = self.record()
        client = FakeClient({record["url"]: record})
        plans.run_approved(self.engagement, self.store, self.audit, client)
        rows = self.audit.read()
        events = [row.get("event") for row in rows]
        self.assertIn("plan_run", events)
        run_row = [row for row in rows if row.get("event") == "plan_run"][0]
        self.assertEqual(run_row["approved_by"], "Dana")
        self.assertEqual(run_row["approval_ref"], "TICKET-9")
        self.assertEqual(run_row["requests_sent"], 1)
        ok, _count, _message = self.audit.verify()
        self.assertTrue(ok)


if __name__ == "__main__":
    unittest.main()
