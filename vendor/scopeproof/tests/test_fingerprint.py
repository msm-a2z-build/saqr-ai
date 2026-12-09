"""What the site says it runs, and where its front doors are."""
import os
import tempfile
import unittest

from scopeproof import fingerprint, intel


class ProductTests(unittest.TestCase):
    def test_the_server_header_gives_the_product_and_the_version(self):
        found = fingerprint.products([["Server", "nginx/1.18.0 (Ubuntu)"]], "")
        self.assertEqual(found[0]["product"], "nginx")
        self.assertEqual(found[0]["version"], "1.18.0")

    def test_a_powered_by_header_gives_the_framework_version(self):
        found = fingerprint.products([["X-Powered-By", "PHP/8.1.2"]], "")
        self.assertEqual((found[0]["product"], found[0]["version"]), ("PHP", "8.1.2"))

    def test_an_edge_header_names_the_cdn(self):
        found = fingerprint.products([["CF-RAY", "8a1b2c3d4e5f-LHR"]], "")
        self.assertEqual(found[0]["product"], "Cloudflare")
        self.assertEqual(fingerprint.category("Cloudflare"), "cdn")

    def test_a_cookie_names_the_platform(self):
        found = fingerprint.products([["Set-Cookie", "wp-settings-1=abc; path=/"]], "")
        self.assertEqual(found[0]["product"], "WordPress")
        self.assertEqual(fingerprint.category("WordPress"), "cms")

    def test_the_page_names_its_generator_and_its_javascript_versions(self):
        body = ('<meta name="generator" content="WordPress 6.4.2">'
                '<script src="/js/jquery-3.6.0.min.js"></script>')
        found = {row["product"]: row["version"] for row in fingerprint.products([], body)}
        self.assertEqual(found["WordPress"], "6.4.2")
        self.assertEqual(found["jQuery"], "3.6.0")

    def test_the_same_product_twice_is_one_row_with_two_sources(self):
        headers = [["Server", "nginx/1.18.0"], ["Set-Cookie", "wp-settings-1=abc"]]
        body = "<script src='/js/jquery-3.6.0.min.js'></script>"
        found = fingerprint.products(headers, body)
        nginx = [row for row in found if row["product"] == "nginx"]
        self.assertEqual(len(nginx), 1)
        twice = fingerprint.products(headers + [["Server", "nginx/1.18.0"]], body)
        self.assertEqual(len([row for row in twice if row["product"] == "nginx"]), 1)

    def test_products_are_placed_on_a_shelf(self):
        self.assertEqual(fingerprint.category("nginx"), "web server")
        self.assertEqual(fingerprint.category("PHP"), "framework")
        self.assertEqual(fingerprint.category("AWS API Gateway"), "api gateway")
        self.assertEqual(fingerprint.category("something else"), "product")


class PanelTests(unittest.TestCase):
    def test_a_password_field_is_a_way_in(self):
        found = fingerprint.panels("https://example.com/account",
                                   "<form><input type='password' name='p'></form>")
        self.assertEqual(found[0]["kind"], "login")
        self.assertIn("password field", found[0]["reasons"])

    def test_an_admin_path_without_a_form_is_still_reported(self):
        found = fingerprint.panels("https://example.com/admin", "<html>nothing here</html>")
        self.assertEqual(found[0]["kind"], "admin")

    def test_a_plain_page_is_not_a_way_in(self):
        self.assertEqual(fingerprint.panels("https://example.com/pricing",
                                            "<html><title>Pricing</title></html>"), [])


class BindingTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = os.path.join(self.dir, "cve.db")
        intel.Index(self.db).upsert([
            {"source": "nvd", "adv_id": "CVE-2021-23017", "title": "nginx resolver off by one",
             "summary": "nginx resolver bug", "severity": "high", "cvss": 7.7,
             "published": "2021-06-01", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"}])

    def test_a_product_carries_the_advisories_that_mention_it(self):
        bound = fingerprint.bind_versions(
            [{"product": "nginx", "version": "1.18.0", "sources": ["server header"]}], self.db)
        self.assertEqual([lead["adv_id"] for lead in bound[0]["leads"]], ["CVE-2021-23017"])
        self.assertFalse(bound[0]["version_checked"])
        self.assertIn("lead to confirm", bound[0]["note"])

    def test_a_missing_index_binds_nothing_and_does_not_raise(self):
        bound = fingerprint.bind_versions(
            [{"product": "nginx", "version": "1.18.0", "sources": []}],
            os.path.join(self.dir, "nope.db"))
        self.assertEqual(bound[0]["leads"], [])


if __name__ == "__main__":
    unittest.main()
