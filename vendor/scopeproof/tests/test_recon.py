"""Recon: parsing, fingerprinting, secret redaction, and the scope discipline."""
import unittest

from scopeproof import recon


class ParseTest(unittest.TestCase):
    def test_links_made_absolute_and_deduplicated(self):
        html = ('<a href="/login">x</a><a href="/login">x</a>'
                '<a href="https://demos.tolvix.xyz/a?b=1">y</a>'
                '<a href="mailto:a@b.c">m</a><script src="/app.js"></script>')
        got = recon.links(html, "https://demos.tolvix.xyz/")
        self.assertEqual(got, ["https://demos.tolvix.xyz/login",
                               "https://demos.tolvix.xyz/a?b=1",
                               "https://demos.tolvix.xyz/app.js"])

    def test_forms_carry_action_method_and_input_names(self):
        html = ('<form action="/api/login" method="post">'
                '<input name="email"><input name="password"><input type="submit">'
                "</form>")
        got = recon.forms(html, "https://demos.tolvix.xyz/")
        self.assertEqual(got, [{"action": "https://demos.tolvix.xyz/api/login",
                                "method": "POST",
                                "inputs": ["email", "password"]}])

    def test_params_lists_query_names(self):
        self.assertEqual(recon.params("https://h/p?a=1&b=2&a=3"), ["a", "b"])
        self.assertEqual(recon.params("https://h/p"), [])

    def test_fingerprint_reads_headers_cookies_and_meta(self):
        headers = [("Server", "nginx/1.24.0"), ("X-Powered-By", "PHP/8.2"),
                   ("Set-Cookie", "PHPSESSID=abc; path=/"), ("Cf-Ray", "1")]
        html = '<meta name="generator" content="WordPress 6.5">'
        tech = recon.fingerprint(headers, html)
        self.assertIn("PHP", tech)
        self.assertIn("Cloudflare", tech)
        self.assertTrue(any(t.startswith("WordPress") for t in tech))
        self.assertTrue(any(t.startswith("server: nginx") for t in tech))


class SecretTest(unittest.TestCase):
    def test_finds_key_and_redacts_it(self):
        body = 'var k = "AKIAIOSFODNN7EXAMPLE"; var g = "AIza' + "a" * 35 + '";'
        found = recon.secrets_in(body, "https://h/app.js")
        kinds = sorted(f["kind"] for f in found)
        self.assertEqual(kinds, ["aws_access_key", "google_api_key"])
        for item in found:
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", item["redacted"])
            self.assertIn("…", item["redacted"])
            self.assertEqual(item["url"], "https://h/app.js")

    def test_one_hit_per_kind_per_file(self):
        body = "AKIAIOSFODNN7EXAMPLE AKIAIOSFODNN7EXAMPLF"
        found = recon.secrets_in(body, "https://h/a.js")
        self.assertEqual(len([f for f in found if f["kind"] == "aws_access_key"]), 1)

    def test_private_key_header_is_critical(self):
        found = recon.secrets_in("-----BEGIN RSA PRIVATE KEY-----", "https://h/a.js")
        self.assertEqual(found[0]["severity"], "critical")


class FakeAudit:
    def __init__(self):
        self.rows = []

    def append(self, row):
        self.rows.append(row)


class FakeClient:
    """Stands in for the gated client: returns canned responses, records calls."""

    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def fetch(self, url, method="GET"):
        self.calls.append(url)
        rec = self.pages.get(url)
        if rec is None:
            return {"url": url, "status": 404, "resp_headers": [], "resp_body": "",
                    "evidence_id": 0}
        out = {"url": url, "evidence_id": len(self.calls)}
        out.update(rec)
        return out


class FakeEngagement:
    id = "eng-test"
    passive_sources = []


class RunTest(unittest.TestCase):
    def test_run_maps_pages_forms_js_and_secrets(self):
        base = "https://h.test/"
        pages = {
            base: {"status": 200,
                   "resp_headers": [("Content-Type", "text/html"), ("Server", "nginx")],
                   "resp_body": ('<html><title>Home</title>'
                                 '<a href="/admin">a</a>'
                                 '<form action="/login" method="post"><input name="u">'
                                 '</form><script src="/static/app.js"></script>'
                                 '<script>var t="AKIAIOSFODNN7EXAMPLE";</script></html>')},
            "https://h.test/admin": {"status": 200,
                                     "resp_headers": [("Content-Type", "text/html")],
                                     "resp_body": "<html><title>Admin</title></html>"},
            "https://h.test/static/app.js": {"status": 200,
                                             "resp_headers": [("Content-Type", "application/javascript")],
                                             "resp_body": 'var s="AIza' + "b" * 35 + '";'},
        }
        client = FakeClient(pages)
        surface = recon.run(FakeEngagement(), client, FakeAudit(), [base], max_pages=5, max_js=5)
        self.assertEqual(surface["counts"]["pages"], 3)  # base, /admin, /login
        self.assertEqual(surface["counts"]["js_files"], 1)
        self.assertEqual(surface["counts"]["forms"], 1)
        self.assertEqual(surface["counts"]["secrets"], 2)
        kinds = sorted(s["kind"] for s in surface["secrets"])
        self.assertEqual(kinds, ["aws_access_key", "google_api_key"])
        self.assertIn("https://h.test/admin", client.calls)
        urls = [e["url"] for e in surface["endpoints"]]
        self.assertIn("https://h.test/login", urls)

    def test_passive_source_is_skipped_unless_listed(self):
        audit = FakeAudit()
        result = recon.passive_subdomains("h.test", audit, [])
        self.assertEqual(result["names"], [])
        self.assertIn("not listed", result["skipped"])
        self.assertEqual(audit.rows, [])


if __name__ == "__main__":
    unittest.main()
