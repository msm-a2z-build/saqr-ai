"""Passive subdomain sources: each one parsed on its own, and only when the engagement says so."""
import json
import unittest

from scopeproof import recon

CRTSH = json.dumps([
    {"name_value": "www.example.com\n*.api.example.com"},
    {"name_value": "EXAMPLE.com"},
])
CERTSPOTTER = json.dumps([
    {"dns_names": ["www.example.com", "*.dev.example.com"]},
    {"dns_names": ["shop.example.com"]},
])
OTX = json.dumps({"passive_dns": [{"hostname": "mail.example.com"},
                                  {"hostname": "*.old.example.com"}]})


class ParserTests(unittest.TestCase):
    def test_crtsh_names_are_lowercased_and_wildcards_dropped(self):
        self.assertEqual(recon.parse_crtsh(CRTSH),
                         ["www.example.com", "api.example.com", "example.com"])

    def test_certspotter_names(self):
        self.assertEqual(recon.parse_certspotter(CERTSPOTTER),
                         ["www.example.com", "dev.example.com", "shop.example.com"])

    def test_otx_names(self):
        self.assertEqual(recon.parse_otx(OTX), ["mail.example.com", "old.example.com"])

    def test_an_answer_that_is_not_json_yields_no_names_instead_of_raising(self):
        for parser in (recon.parse_crtsh, recon.parse_certspotter, recon.parse_otx):
            self.assertEqual(parser("<html>blocked</html>"), [])

    def test_the_same_name_from_two_sources_appears_once_in_the_merge(self):
        self.assertEqual(len(set(recon.parse_crtsh(CRTSH)) & set(recon.parse_certspotter(
            CERTSPOTTER))), 1)


class PermissionTests(unittest.TestCase):
    def test_a_source_the_engagement_does_not_name_is_not_queried(self):
        audit = []
        row = recon.passive_subdomains("example.com", audit, ["crt.sh"], source="certspotter")
        self.assertIn("not listed", row["skipped"])
        self.assertEqual(row["names"], [])
        self.assertEqual(audit, [])

    def test_only_the_named_sources_run_and_each_is_audited(self):
        audit = []
        found = recon.passive_subdomains_all("example.com", audit, ["crt.sh", "otx"])
        self.assertEqual(set(found["counts"]), {"crt.sh", "otx"})
        self.assertEqual(len(audit), 2)
        self.assertEqual({row["source"] for row in audit}, {"crt.sh", "otx"})

    def test_a_source_that_fails_is_recorded_as_failing_not_as_no_names(self):
        audit = []
        row = recon.passive_subdomains("example.invalid", audit, ["crt.sh"], timeout=1.0)
        self.assertEqual(row["names"], [])
        self.assertTrue(row["note"], "a failed source must say why it failed")
        self.assertEqual(audit[-1]["names"], 0)


if __name__ == "__main__":
    unittest.main()
