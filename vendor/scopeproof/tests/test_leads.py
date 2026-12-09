"""Retrieved advisory records steer tests and never become findings."""
import os
import tempfile
import unittest

from scopeproof import intel, planner
from scopeproof.evidence import Store


def seed_index(path):
    index = intel.Index(path)
    index.upsert([
        {"source": "nvd", "adv_id": "CVE-2021-44228", "title": "Log4j remote code execution",
         "summary": "log4j jndi lookup allows remote code execution", "severity": "critical",
         "cvss": 10.0, "published": "2021-12-10", "modified": "2021-12-10",
         "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
        {"source": "kev", "adv_id": "CVE-2021-44228", "title": "Apache Log4j RCE",
         "summary": "log4j exploited in the wild", "severity": "critical", "exploited": 1,
         "published": "2021-12-10", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"},
    ])
    return index


def exchange():
    return {
        "id": 1, "url": "https://example.com/search?q=log4j", "status": 200,
        "resp_headers": [["Content-Type", "text/html"], ["Server", "nginx"]],
        "resp_body": "<html><body><form action='/search' method='get'>"
                     "<input name='q'></form></body></html>",
        "method": "GET", "req_headers": [],
    }


class LeadTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "cve.db")
        seed_index(self.db)

    def test_the_same_cve_from_two_sources_is_two_rows(self):
        rows = intel.leads(self.db, tech=("log4j",))
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["source"] for row in rows}, {"nvd", "kev"})

    def test_every_lead_says_it_is_a_lead(self):
        rows = intel.leads(self.db, tech=("log4j",))
        self.assertTrue(all(row["is_lead"] for row in rows))
        self.assertIn("never a finding", rows[0]["note"])

    def test_a_missing_index_yields_no_leads_instead_of_an_error(self):
        self.assertEqual(intel.leads(os.path.join(self.dir, "nope.db"), tech=("log4j",)), [])

    def test_a_proposal_carries_the_lead_and_its_rationale_says_so(self):
        leads = intel.leads(self.db, tech=("log4j",))
        proposals = planner.plan(planner.analyze(exchange()), leads=leads)
        self.assertTrue(proposals)
        first = proposals[0]
        self.assertEqual(len(first["leads"]), 2)
        self.assertIn("Retrieved leads", first["why"])
        self.assertIn("not to report", first["why"])

    def test_a_lead_never_becomes_a_finding(self):
        store = Store(os.path.join(self.dir, "evidence.db"))
        leads = intel.leads(self.db, tech=("log4j",))
        planner.plan(planner.analyze(exchange()), leads=leads)
        self.assertEqual(store.findings("eng-1"), [])


if __name__ == "__main__":
    unittest.main()
