"""The independent verifier: five verdicts, and the rules that produce them."""
import json
import os
import tempfile
import unittest

from scopeproof import verify as V
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import Store
from scopeproof.scope import ScopeGate

BODY = ('<html><body>order 1041 belongs to alice@example.com '
        'card ending 4242</body></html>')
QUOTE = "order 1041 belongs to alice@example.com"
URL = "https://example.com/app/orders/1041"


def public(host, port=None):
    return [(2, 1, 6, "", ("93.184.216.34", 0))]


def engagement():
    entry = ScopeEntry(host="example.com", schemes=["https"], ports=[443], paths=["/app"])
    return Engagement.new("Client", "Engagement", "Owner", "AUTH-1", [entry])


def seed(store, url=URL, body=BODY, status=200, headers=None):
    return store.add_exchange("eng-1", {
        "method": "GET", "url": url, "req_headers": [],
        "resp_headers": headers or [["Content-Type", "text/html"]],
        "status": status, "resp_body": body, "body_bytes": len(body), "elapsed_ms": 12,
        "final_url": url,
    })


def claim(store, evidence_id, **overrides):
    base = {
        "check_id": "bola-object-read",
        "title": "Object read across accounts (IDOR/BOLA)",
        "severity": "high",
        "fact": "Replaying the order URL from the second account returned another user's order.",
        "inference": "The endpoint does not authorize the object against the caller.",
        "remediation": "Authorize the object server-side.",
        "url": URL,
        "quote": QUOTE,
        "proof_level": "recorded_activity",
        "source": "browser two-session check",
        "evidence": [{"id": evidence_id, "role": "proof"}],
        "impact": "Any signed-in user can read another customer's order and card last four.",
        "conditions": [{"name": "second account signed in", "verified": True}],
        "producer": "agent-producer",
    }
    base.update(overrides)
    finding_id = store.add_finding("eng-1", base)
    return V.claim_from_store(store, finding_id)


def repro(status=200, body=BODY, final_url=URL):
    return {"url": URL, "status": status, "body_sha256": V.body_hash(body),
            "final_url": final_url, "exchange_id": None}


def raw_finding(store, evidence_ids, quote="", **fields):
    """A claim that reached the store by a route other than add_finding."""
    finding_id = fields.pop("id", "fnd-" + os.urandom(3).hex())
    row = {
        "title": "Object read across accounts", "severity": "high",
        "fact": "fact", "inference": "inference", "remediation": "fix",
        "proof_level": "recorded_activity", "no_traffic_reason": "",
        "impact": "impact", "conditions": "[]", "producer": "agent-producer",
    }
    row.update(fields)
    store._conn.execute(
        """INSERT INTO finding_versions (finding_id, engagement_id, version, fact, inference,
           source, skill, proof_level, quote, no_traffic_reason, title, severity, remediation,
           url, affected, created_at, plan_id, impact, conditions, producer)
           VALUES (?,?,1,?,?,?,?,?,?,?,?,?,?,?,'[]','2026-12-10T00:00:00+00:00',NULL,?,?,?)""",
        (finding_id, "eng-1", row["fact"], row["inference"], "src", "skill",
         row["proof_level"], quote, row["no_traffic_reason"], row["title"], row["severity"],
         row["remediation"], URL, row["impact"], row["conditions"], row["producer"]))
    store._conn.execute(
        """INSERT INTO findings (id, engagement_id, check_id, title, severity, description,
           remediation, url, evidence_ids, affected, version, created_at, plan_id)
           VALUES (?,?,?,?,?,?,?,?,?,'[]',1,'2026-12-10T00:00:00+00:00',NULL)""",
        (finding_id, "eng-1", "bola", row["title"], row["severity"], row["inference"],
         row["remediation"], URL, json.dumps(list(evidence_ids))))
    store._conn.commit()
    return finding_id


class VerifierTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.dir, "evidence.db"))
        self.gate = ScopeGate(engagement(), resolver=public)
        self.eid = seed(self.store)
        self.verifier = V.Verifier(engagement(), self.gate, self.store,
                                   agent_id="agent-verifier")

    def verdict(self, repro_record=None, **overrides):
        return self.verifier.verify(claim(self.store, self.eid, **overrides),
                                    repro=repro_record)

    # -- independence ---------------------------------------------------
    def test_an_agent_may_not_verify_its_own_finding(self):
        own = V.Verifier(engagement(), self.gate, self.store, agent_id="agent-producer")
        with self.assertRaises(V.VerificationRefused):
            own.verify(claim(self.store, self.eid))

    def test_a_claim_with_no_producer_cannot_show_independence(self):
        record = self.verdict(producer="")
        check = [c for c in record["checks"] if c["check"] == "independence"][0]
        self.assertIsNone(check["passed"])
        self.assertNotEqual(record["verdict"], "Confirmed")

    # -- evidence and the quote ------------------------------------------
    def test_no_evidence_and_no_reason_needs_manual_verification(self):
        fid = raw_finding(self.store, [], quote="")
        record = self.verifier.verify(V.claim_from_store(self.store, fid))
        self.assertEqual(record["verdict"], "Needs Manual Verification")
        self.assertFalse(record["reportable"])

    def test_a_broken_evidence_link_needs_manual_verification(self):
        fid = raw_finding(self.store, [999], quote=QUOTE)
        record = self.verifier.verify(V.claim_from_store(self.store, fid))
        self.assertEqual(record["verdict"], "Needs Manual Verification")
        self.assertFalse(record["reportable"])

    def test_a_quote_that_is_not_in_the_record_is_a_false_positive(self):
        fid = raw_finding(self.store, [self.eid], quote="card ending 9999")
        record = self.verifier.verify(V.claim_from_store(self.store, fid))
        self.assertEqual(record["verdict"], "False Positive")
        self.assertFalse(record["reportable"])

    # -- scope -----------------------------------------------------------
    def test_an_asset_outside_the_scope_is_not_reportable(self):
        record = self.verdict(url="https://elsewhere.example.net/app/orders/1")
        self.assertEqual(record["verdict"], "Needs Manual Verification")
        self.assertIn("scope", record["reasons"][0])

    # -- reproducibility -------------------------------------------------
    def test_the_same_response_twice_confirms(self):
        record = self.verdict(repro())
        self.assertEqual(record["verdict"], "Confirmed")
        self.assertEqual(record["confidence"], "high")
        self.assertTrue(record["reportable"])

    def test_no_re_run_is_strong_evidence_not_confirmed(self):
        record = self.verdict()
        self.assertEqual(record["verdict"], "Strong Evidence")
        self.assertEqual(record["confidence"], "medium")
        self.assertTrue(record["reportable"])

    def test_a_changed_response_sends_it_back_for_manual_verification(self):
        record = self.verdict(repro(status=404, body="<html>not found</html>"))
        self.assertEqual(record["verdict"], "Needs Manual Verification")
        self.assertIn("no longer matches", record["reasons"][0])

    # -- alternative explanations ---------------------------------------
    def test_a_body_identical_to_the_app_shell_is_a_false_positive(self):
        shell = "<html><body>the app</body></html>"
        shell_hash = V.body_hash(shell)
        verifier = V.Verifier(engagement(), self.gate, self.store,
                              agent_id="agent-verifier", seed_pages={"/app": shell_hash})
        record = verifier.verify(claim(self.store, self.eid),
                                 repro=repro(body=shell, status=200))
        self.assertEqual(record["verdict"], "False Positive")
        self.assertIn("shell", record["reasons"][0])

    def test_a_finding_about_the_shell_page_itself_is_not_refuted_by_it(self):
        shell = "<html><body>the app</body></html>"
        eid = seed(self.store, url="https://example.com/app", body=shell)
        verifier = V.Verifier(engagement(), self.gate, self.store,
                              agent_id="agent-verifier",
                              seed_pages={"/app": V.body_hash(shell)})
        record = verifier.verify(
            claim(self.store, eid, url="https://example.com/app",
                  quote="<html><body>the app</body></html>"),
            repro=repro(body=shell, final_url="https://example.com/app"))
        self.assertEqual(record["verdict"], "Confirmed")

    def test_a_refused_live_request_points_at_an_auth_gate(self):
        record = self.verdict(repro(status=401, body="unauthorized"))
        self.assertEqual(record["verdict"], "Needs Manual Verification")
        self.assertIn("ordinary explanation", record["reasons"][0])

    def test_a_redirect_to_sign_in_points_at_the_session(self):
        record = self.verdict(repro(status=200, body="<html>sign in</html>",
                                    final_url="https://example.com/app/login"))
        self.assertEqual(record["verdict"], "Needs Manual Verification")

    # -- impact and preconditions ---------------------------------------
    def test_high_severity_without_a_stated_impact_needs_manual_verification(self):
        record = self.verdict(repro(), impact="")
        self.assertEqual(record["verdict"], "Needs Manual Verification")

    def test_an_unverified_precondition_blocks_confirmation(self):
        record = self.verdict(repro(), conditions=[{"name": "second account", "verified": False}])
        self.assertEqual(record["verdict"], "Needs Manual Verification")
        self.assertTrue(any("second account" in item for item in record["requires_manual"]))

    def test_an_informational_fact_stays_informational(self):
        record = self.verdict(repro(), severity="info", impact="")
        self.assertEqual(record["verdict"], "Informational")
        self.assertTrue(record["reportable"])

    # -- agreement is not evidence --------------------------------------
    def test_agents_agreeing_does_not_raise_confidence(self):
        single = self.verdict()
        two = self.verdict()
        self.assertEqual(single["confidence"], two["confidence"])
        self.assertIn("not evidence", V.agreement_note(["a", "b", "c"]))
        self.assertEqual(V.agreement_note(["a"]), "single source")

    # -- the gate in front of a report ----------------------------------
    def test_the_report_gate_refuses_a_set_with_an_unverified_finding(self):
        good = self.verdict(repro())
        bad = self.verdict(repro(status=404, body="gone"))
        V.assert_reportable([good])
        with self.assertRaises(V.VerificationRefused):
            V.assert_reportable([good, bad])

    def test_summary_counts_every_verdict_class(self):
        verdicts = [self.verdict(repro()), self.verdict(), self.verdict(repro(status=404, body="x"))]
        counts = V.summarize(verdicts)
        self.assertEqual(counts["total"], 3)
        self.assertEqual(counts["by_verdict"]["Confirmed"], 1)
        self.assertEqual(counts["by_verdict"]["Strong Evidence"], 1)
        self.assertEqual(counts["by_verdict"]["Needs Manual Verification"], 1)
        self.assertEqual(counts["reportable"], 2)

    # -- the store keeps the verdict ------------------------------------
    def test_a_verdict_is_recorded_and_the_latest_one_wins(self):
        one = claim(self.store, self.eid)
        first = self.verifier.verify(one)
        self.store.add_verification("eng-1", {**first, "finding_version": 1})
        second = self.verifier.verify(one, repro=repro())
        self.store.add_verification("eng-1", {**second, "finding_version": 1})
        rows = self.store.verifications("eng-1")
        self.assertEqual(len(rows), 2)
        latest = self.store.latest_verdicts("eng-1")
        self.assertEqual(len(latest), 1)
        self.assertEqual(latest[one["id"]]["verdict"], "Confirmed")
        self.assertEqual(latest[one["id"]]["reportable"], 1)


if __name__ == "__main__":
    unittest.main()
