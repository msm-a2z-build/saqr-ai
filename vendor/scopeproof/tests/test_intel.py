"""Intel index: upsert, matching, and the numbers the UI is allowed to show."""
import os
import tempfile
import unittest

from scopeproof import intel


class IndexTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "cve.db")
        self.index = intel.Index(self.path)

    def test_upsert_is_idempotent_by_source_and_id(self):
        row = {"source": "kev", "adv_id": "CVE-2024-0001", "title": "RCE in widget",
               "summary": "widget before 1.2 allows remote code execution",
               "severity": "critical", "exploited": 1, "package": "widget"}
        self.assertEqual(self.index.upsert([row]), 1)
        self.assertEqual(self.index.upsert([row]), 1)
        self.assertEqual(self.index.stats()["entries"], 1)

    def test_stats_report_size_entries_and_last_update(self):
        self.index.upsert([{"source": "nvd", "adv_id": "CVE-2024-0002", "title": "t",
                            "summary": "s"}])
        stats = self.index.stats()
        self.assertEqual(stats["entries"], 1)
        self.assertGreater(stats["bytes"], 0)
        self.assertTrue(stats["last_update"])
        self.assertEqual(stats["by_source"], {"nvd": 1})

    def test_match_finds_by_package_and_puts_exploited_first(self):
        self.index.upsert([
            {"source": "nvd", "adv_id": "CVE-2024-0003", "package": "lodash",
             "title": "lodash prototype pollution", "summary": "lodash prototype pollution",
             "severity": "medium", "cvss": 5.0},
            {"source": "kev", "adv_id": "CVE-2024-0004", "package": "lodash",
             "title": "lodash code injection", "summary": "lodash code injection exploited",
             "severity": "critical", "cvss": 9.8, "exploited": 1},
        ])
        hits = self.index.match(packages=["lodash"])
        self.assertEqual(len(hits), 2)
        self.assertEqual(hits[0]["adv_id"], "CVE-2024-0004")

    def test_match_with_no_terms_returns_nothing(self):
        self.assertEqual(self.index.match(), [])


if __name__ == "__main__":
    unittest.main()
