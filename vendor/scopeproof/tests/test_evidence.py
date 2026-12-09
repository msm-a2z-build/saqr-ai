import os
import tempfile
import unittest

from scopeproof.audit import AuditLog
from scopeproof.evidence import EvidenceError, StaleVersion, Store

HEADERS = [["Content-Type", "text/html"], ["Server", "nginx/1.18.0"]]
BODY = "<html><body>hello</body></html>"


def seed(store, engagement="eng-1"):
    return store.add_exchange(engagement, {
        "method": "GET", "url": "https://example.com/", "req_headers": [],
        "resp_headers": HEADERS, "status": 200, "resp_body": BODY,
        "body_bytes": len(BODY), "elapsed_ms": 9,
    })


def finding(evidence_id, **overrides):
    base = {
        "id": "f1", "check_id": "version-banner", "title": "Version disclosure",
        "severity": "low", "fact": "The response advertised nginx/1.18.0.",
        "inference": "It narrows the search for a known issue.",
        "remediation": "Remove the banner.", "quote": "Server: nginx/1.18.0",
        "proof_level": "recorded_activity", "source": "check:version-banner",
        "url": "https://example.com/", "evidence_ids": [evidence_id],
    }
    base.update(overrides)
    return base


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "evidence.db"))
        self.eid = seed(self.store)

    def test_finding_without_evidence_is_refused(self):
        with self.assertRaises(EvidenceError):
            self.store.add_finding("eng-1", finding(self.eid, evidence_ids=[]))

    def test_finding_may_state_why_there_is_no_traffic(self):
        fid = self.store.add_finding("eng-1", finding(
            self.eid, evidence_ids=[], quote="",
            no_traffic_reason="Client asked for a review of a page that requires login."))
        stored = [f for f in self.store.findings("eng-1") if f["id"] == fid][0]
        self.assertIn("requires login", stored["no_traffic_reason"])

    def test_quote_must_be_in_the_record(self):
        with self.assertRaises(EvidenceError):
            self.store.add_finding("eng-1", finding(self.eid, quote="Server: apache/9.9.9"))

    def test_quote_must_be_long_enough(self):
        with self.assertRaises(EvidenceError):
            self.store.add_finding("eng-1", finding(self.eid, quote="nginx"))

    def test_finding_round_trip_keeps_fact_and_proof_level(self):
        self.store.add_finding("eng-1", finding(self.eid))
        stored = self.store.findings("eng-1")[0]
        self.assertEqual(stored["fact"], "The response advertised nginx/1.18.0.")
        self.assertEqual(stored["proof_level"], "recorded_activity")
        self.assertEqual(stored["version"], 1)
        self.assertEqual(stored["evidence"], [{"id": self.eid, "role": "proof"}])

    def test_revision_appends_a_version(self):
        self.store.add_finding("eng-1", finding(self.eid))
        new_version = self.store.revise_finding("f1", 1, {"inference": "Re-checked after fix."})
        self.assertEqual(new_version, 2)
        versions = self.store.finding_versions("f1")
        self.assertEqual([v["version"] for v in versions], [1, 2])
        self.assertEqual(versions[0]["inference"], "It narrows the search for a known issue.")
        self.assertEqual(self.store.findings("eng-1")[0]["version"], 2)

    def test_stale_revision_is_refused(self):
        self.store.add_finding("eng-1", finding(self.eid))
        self.store.revise_finding("f1", 1, {"inference": "first change"})
        with self.assertRaises(StaleVersion):
            self.store.revise_finding("f1", 1, {"inference": "second change from a stale read"})

    def test_broken_evidence_link_is_reported(self):
        self.store.add_finding("eng-1", finding(self.eid))
        self.assertEqual(self.store.integrity("eng-1"), [])
        self.store._conn.execute("DELETE FROM exchanges WHERE id=?", (self.eid,))
        self.store._conn.commit()
        broken = self.store.integrity("eng-1")
        self.assertEqual(len(broken), 1)
        self.assertEqual(broken[0]["evidence_id"], self.eid)

    def test_evidence_roles_are_recorded(self):
        second = seed(self.store)
        self.store.add_finding("eng-1", finding(
            self.eid, evidence_ids=[], evidence=[{"id": self.eid, "role": "baseline"},
                                                {"id": second, "role": "verification"}]))
        roles = {link["role"] for link in self.store.findings("eng-1")[0]["evidence"]}
        self.assertEqual(roles, {"baseline", "verification"})

    def test_unknown_proof_level_is_refused(self):
        with self.assertRaises(EvidenceError):
            self.store.add_finding("eng-1", finding(self.eid, proof_level="guess"))


class AuditTests(unittest.TestCase):
    def test_chain_verifies_and_detects_tampering(self):
        path = os.path.join(tempfile.mkdtemp(), "audit.log")
        log = AuditLog(path)
        for i in range(5):
            log.append({"event": "gate", "n": i})
        ok, count, _ = log.verify()
        self.assertTrue(ok)
        self.assertEqual(count, 5)
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        lines[2] = lines[2].replace('"n": 2', '"n": 99')
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        ok, _, message = AuditLog(path).verify()
        self.assertFalse(ok)
        self.assertIn("chain broken", message)


if __name__ == "__main__":
    unittest.main()
