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


    def test_a_fingerprint_label_is_dropped_and_the_product_is_searched(self):
        # "server: nginx" is what the fingerprint writes; "server" is not a product.
        intel.Index(self.db).upsert([
            {"source": "nvd", "adv_id": "CVE-2021-23017", "title": "nginx resolver off by one",
             "summary": "nginx resolver bug", "severity": "high", "cvss": 7.7,
             "published": "2021-06-01", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"}])
        rows = intel.leads(self.db, tech=("server: nginx",))
        self.assertEqual([row["adv_id"] for row in rows], ["CVE-2021-23017"])
        self.assertEqual(intel._terms(["x-powered-by: PHP/8.1.2"]), ["php"])
        self.assertEqual(intel._terms(["server: nginx"]), ["nginx"])

    def test_one_term_the_index_cannot_parse_does_not_silence_the_others(self):
        # a colon or a bare operator inside a term used to make the whole query fail
        rows = intel.leads(self.db, tech=("x-powered-by: PHP/8.1.2", "log4j"), limit=10)
        self.assertEqual(len(rows), 2)
        self.assertEqual({row["adv_id"] for row in rows}, {"CVE-2021-44228"})

    def test_a_term_the_full_text_index_cannot_parse_falls_back_to_a_substring_scan(self):
        intel.Index(self.db).upsert([
            {"source": "nvd", "adv_id": "CVE-2021-0001", "title": "libxml c++ parser overflow",
             "summary": "c++ parser overflow", "severity": "high", "cvss": 8.1,
             "published": "2021-01-01", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-0001"}])
        # the full text index has no token for "c++", so the substring scan has to answer
        rows = intel.Index(self.db)._one("c++", 5)
        self.assertEqual([row["adv_id"] for row in rows], ["CVE-2021-0001"])


if __name__ == "__main__":
    unittest.main()
