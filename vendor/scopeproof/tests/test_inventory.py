"""The asset inventory: one row per asset, with its source and the date it was seen."""
import json
import os
import tempfile
import unittest

from scopeproof import inventory

ROBOTS = """# a comment
User-agent: *
Disallow: /admin
Disallow: /backup
Allow: /admin/public
Sitemap: https://example.com/sitemap.xml
"""

SITEMAP = """<?xml version="1.0"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <url><loc>https://example.com/pricing</loc></url>
  <url><loc>https://example.com/docs</loc></url>
</urlset>"""

SITEMAP_INDEX = """<?xml version="1.0"?>
<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
  <sitemap><loc>https://example.com/a.xml</loc></sitemap>
  <sitemap><loc>https://example.com/b.xml</loc></sitemap>
</sitemapindex>"""

SECURITY = """Contact: mailto:security@example.com
Expires: 2020-01-01T00:00:00Z
Policy: https://example.com/policy
"""


def surface():
    return {
        "engagement": "eng-1",
        "hosts": [{"host": "example.com", "url": "https://example.com/", "status": 200,
                   "tech": ["nginx"], "evidence_id": 1}],
        "endpoints": [
            {"url": "https://example.com/", "method": "GET", "status": 200, "params": [],
             "evidence_id": 1},
            {"url": "https://example.com/login", "method": "GET", "status": 200, "params": [],
             "evidence_id": 2},
        ],
        "js": [{"url": "https://example.com/app.js", "status": 200, "evidence_id": 3}],
        "forms": [{"action": "https://example.com/login", "method": "POST", "inputs": ["user"],
                   "evidence_id": 2}],
        "secrets": [{"kind": "aws_access_key", "severity": "critical",
                     "url": "https://example.com/app.js", "redacted": "AKIA…WXYZ",
                     "length": 20}],
    }


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_robots_is_parsed_for_paths_and_sitemaps(self):
        parsed = inventory.parse_robots(ROBOTS)
        self.assertEqual(parsed["disallow"], ["/admin", "/backup"])
        self.assertEqual(parsed["allow"], ["/admin/public"])
        self.assertEqual(parsed["sitemaps"], ["https://example.com/sitemap.xml"])
        self.assertEqual(parsed["agents"], ["*"])

    def test_a_sitemap_index_is_not_read_as_a_list_of_pages(self):
        index = inventory.parse_sitemap(SITEMAP_INDEX)
        self.assertEqual(index["locs"], [])
        self.assertEqual(len(index["nested"]), 2)
        self.assertEqual(len(inventory.parse_sitemap(SITEMAP)["locs"]), 2)

    def test_security_txt_reports_an_expired_file(self):
        parsed = inventory.parse_security_txt(SECURITY)
        self.assertEqual(parsed["contact"], ["mailto:security@example.com"])
        self.assertTrue(parsed["expired"])

    def test_every_asset_carries_a_source_and_a_date(self):
        built = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        self.assertEqual(built["total"], len(built["assets"]))
        for row in built["assets"]:
            self.assertTrue(row["sources"])
            self.assertTrue(row["first_seen"])
            self.assertEqual(row["sources"][0]["seen"], row["first_seen"])

    def test_the_same_asset_found_twice_is_one_row(self):
        twice = surface()
        twice["endpoints"].append(dict(twice["endpoints"][0], evidence_id=9))
        built = inventory.build(twice, now="2026-12-10T00:00:00+00:00")
        rows = [r for r in built["assets"] if r["value"] == "GET https://example.com/"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(len(rows[0]["sources"]), 2)

    def test_a_disallowed_path_is_a_candidate_with_its_source(self):
        files = [{"url": "https://example.com/robots.txt", "status": 200, "evidence_id": 4,
                  "parsed": inventory.parse_robots(ROBOTS)}]
        built = inventory.build(surface(), files, now="2026-12-10T00:00:00+00:00")
        paths = [r for r in built["assets"] if r["kind"] == "path"]
        self.assertEqual([r["value"] for r in paths], ["/admin", "/backup"])
        self.assertEqual({r["sources"][0]["source"] for r in paths}, {"robots.txt"})

    def test_sitemap_pages_enter_the_inventory_as_endpoints(self):
        files = [{"url": "https://example.com/sitemap.xml", "status": 200, "evidence_id": 5,
                  "parsed": inventory.parse_sitemap(SITEMAP)}]
        built = inventory.build(surface(), files, now="2026-12-10T00:00:00+00:00")
        values = {r["value"] for r in built["assets"] if r["kind"] == "endpoint"}
        self.assertIn("GET https://example.com/pricing", values)
        self.assertIn("GET https://example.com/docs", values)

    def test_no_secret_value_reaches_the_inventory(self):
        built = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        text = json.dumps(built)
        self.assertIn("aws_access_key", text)
        self.assertNotIn("AKIA", text)

    def test_compare_names_what_appeared_and_what_went_away(self):
        first = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        later_surface = surface()
        later_surface["endpoints"] = later_surface["endpoints"][:1]
        later_surface["js"] = []
        second = inventory.build(later_surface, now="2026-12-11T00:00:00+00:00")
        diff = inventory.compare(first, second)
        self.assertTrue(diff["removed"])
        self.assertEqual(diff["added"], [])
        self.assertTrue(diff["unchanged"])
        self.assertEqual(diff["previous_generated_at"], "2026-12-10T00:00:00+00:00")

    def test_the_inventory_is_written_as_json(self):
        built = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        path = inventory.write(built, os.path.join(self.dir, "inventory.json"))
        with open(path, encoding="utf-8") as fh:
            back = json.load(fh)
        self.assertEqual(back["total"], built["total"])

    def test_a_page_answering_for_a_text_file_is_not_read_as_that_file(self):
        # a single-page site answers 200 with its own page for every unknown path
        self.assertTrue(inventory._looks_like_page("<!doctype html><html>hi</html>", ""))
        self.assertTrue(inventory._looks_like_page("hi", "text/html; charset=utf-8"))
        self.assertFalse(inventory._looks_like_page("User-agent: *\nDisallow: /admin", "text/plain"))
        self.assertFalse(inventory._looks_like_page("<urlset><url><loc>/a</loc></url></set>",
                                                    "application/xml"))

    def test_the_graph_joins_each_asset_to_its_host_with_a_relation(self):
        built = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        found = inventory.graph(built)
        self.assertEqual(found["counts"]["nodes"], built["total"])
        self.assertEqual(found["counts"]["edges"], built["total"] - 1)  # one host
        self.assertEqual({edge["kind"] for edge in found["edges"]},
                         {"serves", "loads", "carries", "leaks"})

    def test_priority_keeps_its_reasons_and_is_not_a_severity(self):
        twice = surface()
        twice["panels"] = [{"kind": "login", "url": "https://example.com/login"}]
        built = inventory.build(twice, now="2026-12-10T00:00:00+00:00")
        scored = inventory.score(built, {"nginx": [{"adv_id": "CVE-1", "exploited": False}]})
        # a leaked secret outranks a login page, and both keep the reasons for their number
        self.assertEqual(scored["top"][0]["kind"], "secret")
        panel = [row for row in scored["scored"] if row["kind"] == "panel"][0]
        self.assertGreaterEqual(panel["priority"], 30)
        self.assertIn("a way in", panel["reasons"])
        for row in scored["scored"]:
            self.assertNotIn("severity", row)

    def test_an_asset_nothing_scores_for_says_so_with_no_reasons(self):
        built = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        scored = inventory.score(built)
        hosts = [row for row in scored["scored"] if row["kind"] == "host"]
        self.assertEqual(hosts[0]["priority"], 0)
        self.assertEqual(hosts[0]["reasons"], [])

    def test_every_asset_is_checked_against_the_exchanges_the_store_holds(self):
        built = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        backed = inventory.evidence_check(built, [1, 2, 3])
        self.assertEqual(backed["unbacked"], 0)
        # the fixture's secret row carries no evidence id, so it is counted on its own
        self.assertEqual(backed["backed"] + backed["without_evidence"], built["total"])
        partial = inventory.evidence_check(built, [1])
        self.assertGreater(partial["unbacked"], 0)
        self.assertTrue(partial["unbacked_rows"][0]["missing_evidence"])

    def test_an_asset_with_no_evidence_id_is_counted_separately(self):
        built = inventory.build(surface(), now="2026-12-10T00:00:00+00:00")
        built["assets"].append({"id": "x", "kind": "product", "value": "nginx", "host": "h",
                                "sources": [{"source": "fingerprint", "evidence_id": None,
                                             "seen": "2026-12-10T00:00:00+00:00"}],
                                "first_seen": "", "last_seen": ""})
        found = inventory.evidence_check(built, [1, 2, 3])
        self.assertEqual(found["without_evidence"], 2)

    def test_an_asset_found_only_in_a_sitemap_is_an_orphan(self):
        files = [{"url": "https://example.com/sitemap.xml", "status": 200, "evidence_id": 5,
                  "parsed": inventory.parse_sitemap(SITEMAP)}]
        built = inventory.build(surface(), files, now="2026-12-10T00:00:00+00:00")
        found = inventory.orphans(built)
        values = {row["value"] for row in found["orphans"]}
        self.assertIn("GET https://example.com/pricing", values)
        self.assertNotIn("GET https://example.com/login", values)


if __name__ == "__main__":
    unittest.main()
