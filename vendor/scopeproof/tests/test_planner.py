"""Planner and active-test behaviour: what is proposed, and what it does with a response."""
from __future__ import annotations

import unittest

from scopeproof import active, planner


def exchange(body="", status=200, url="http://shop.test/search?q=shoes", headers=None):
    return {
        "url": url, "status": status, "resp_body": body,
        "resp_headers": headers or [("Content-Type", "text/html; charset=utf-8")],
        "evidence_id": 1,
    }


PAGE = """<!doctype html><html><head><title>Search</title>
<meta name="generator" content="WordPress 6.2"></head><body>
<form action="/find" method="get"><input name="term"><input name="page"></form>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>
<a href="/about">About</a><a href="https://outside.test/x">Outside</a>
</body></html>"""


class PlannerTest(unittest.TestCase):
    def test_analyze_reads_the_page(self):
        surface = planner.analyze(exchange(PAGE, headers=[
            ("Content-Type", "text/html"), ("Server", "nginx/1.24"),
            ("Set-Cookie", "sid=abc; Path=/; HttpOnly")]))
        self.assertEqual(surface.title, "Search")
        self.assertEqual(surface.param_names, ["q"])
        self.assertEqual(len(surface.forms), 2)
        self.assertEqual(surface.get_form_fields, ["term", "page"])
        self.assertEqual(len(surface.post_forms), 1)
        self.assertIn("WordPress 6.2", surface.tech)
        self.assertIn("nginx/1.24", surface.tech)
        self.assertEqual(surface.cookies[0]["name"], "sid")
        self.assertIn("http://shop.test/about", surface.links)
        self.assertIn("https://outside.test/x", surface.links)

    def test_analyze_accepts_a_stored_row(self):
        row = exchange(PAGE)
        row["resp_headers"] = '[["Content-Type", "text/html"], ["Server", "nginx"]]'
        surface = planner.analyze(row)
        self.assertEqual(surface.content_type, "text/html")
        self.assertIn("nginx", surface.tech)

    def test_plan_proposes_from_the_page_and_sends_nothing(self):
        surface = planner.analyze(exchange(PAGE))
        proposals = planner.plan(surface)
        ids = {p["test_id"] for p in proposals}
        self.assertIn("param-reflection", ids)
        self.assertIn("param-sqli-error", ids)
        for proposal in proposals:
            self.assertGreaterEqual(proposal["request_count"], 1)
            self.assertEqual(proposal["request_count"], len(proposal["requests"]))
            self.assertTrue(proposal["why"])
            self.assertFalse(proposal["changes_state"])
            for request in proposal["requests"]:
                self.assertIn(request["method"], ("GET", "HEAD", "OPTIONS"))

    def test_no_reflection_on_a_redirect(self):
        surface = planner.analyze(exchange("", status=302, url="http://shop.test/go?next=/"))
        ids = {p["test_id"] for p in planner.plan(surface)}
        self.assertNotIn("param-reflection", ids)
        self.assertNotIn("param-sqli-error", ids)
        self.assertIn("open-redirect", ids)

    def test_post_form_is_handed_to_a_person_not_run(self):
        surface = planner.analyze(exchange(PAGE))
        notes = planner.manual_notes(surface)
        self.assertTrue(any("POST form" in n["title"] for n in notes))
        self.assertTrue(any("GET, HEAD and OPTIONS" in n["rationale"] for n in notes))


class ReflectionTest(unittest.TestCase):
    def _pairs(self, body):
        request = {"method": "GET", "url": "http://shop.test/search?q=x",
                   "meta": {"param": "q", "marker": active.MARKER}}
        record = {"url": "http://shop.test/search?q=x", "status": 200, "resp_body": body,
                  "resp_headers": [], "evidence_id": 7}
        return [{"request": request, "record": record}]

    def test_unencoded_reflection_is_a_finding(self):
        body = f"<html><body><p>You searched for {active.MARKER}</p></body></html>"
        findings = active.analyze("param-reflection", self._pairs(body))
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["evidence_ids"], [7])
        self.assertIn(active.MARKER, finding["quote"])
        self.assertEqual(finding["proof_level"], "recorded_activity")

    def test_encoded_output_is_not_a_finding(self):
        body = "<html><body><p>You searched for &lt;spx7Qz9&gt;</p></body></html>"
        self.assertEqual(active.analyze("param-reflection", self._pairs(body)), [])
        counts = active.summarize("param-reflection", self._pairs(body))
        self.assertEqual(counts, {"tried": 1, "hits": 0})
        self.assertIn("encoded correctly", active.summary_text("en", "param-reflection", counts))
        self.assertIn("رُمّزت", active.summary_text("ar", "param-reflection", counts))

    def test_summary_counts_the_hits(self):
        body = f"<p>{active.MARKER}</p>"
        counts = active.summarize("param-reflection", self._pairs(body))
        self.assertEqual(counts, {"tried": 1, "hits": 1})
        self.assertIn("1 of 1", active.summary_text("en", "param-reflection", counts))


class OtherActiveTestsTest(unittest.TestCase):
    def _pair(self, request_meta, record):
        return [{"request": {"method": "GET", "url": record["url"], "meta": request_meta},
                 "record": record}]

    def test_sql_error_text_is_high(self):
        record = {"url": "http://shop.test/search?q=%27", "status": 500,
                  "resp_body": "<pre>You have an error in your SQL syntax; check the manual</pre>",
                  "resp_headers": [], "evidence_id": 3}
        findings = active.analyze("param-sqli-error", self._pair({"param": "q"}, record))
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("SQL syntax", findings[0]["quote"])

    def test_clean_response_is_not_a_finding(self):
        record = {"url": "http://shop.test/search?q=%27", "status": 200,
                  "resp_body": "<p>no results</p>", "resp_headers": [], "evidence_id": 3}
        self.assertEqual(active.analyze("param-sqli-error", self._pair({"param": "q"}, record)), [])

    def test_cors_reflection_with_credentials_is_high(self):
        record = {"url": "http://shop.test/api/me", "status": 200, "resp_body": "{}",
                  "resp_headers": [("Access-Control-Allow-Origin", active.ORIGIN_PROBE),
                                   ("Access-Control-Allow-Credentials", "true")],
                  "evidence_id": 4}
        findings = active.analyze("cors-origin", self._pair({"origin": active.ORIGIN_PROBE}, record))
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("Access-Control-Allow-Origin", findings[0]["quote"])

    def test_wildcard_is_not_a_reflection_finding(self):
        record = {"url": "http://shop.test/api/me", "status": 200, "resp_body": "{}",
                  "resp_headers": [("Access-Control-Allow-Origin", "*")], "evidence_id": 4}
        self.assertEqual(
            active.analyze("cors-origin", self._pair({"origin": active.ORIGIN_PROBE}, record)), [])

    def test_exposed_env_file(self):
        record = {"url": "http://shop.test/.env", "status": 200,
                  "resp_body": "APP_KEY=base64:abc\nDB_PASSWORD=secret\n",
                  "resp_headers": [("Content-Type", "text/plain")], "evidence_id": 5}
        findings = active.analyze("sensitive-paths", self._pair({"path": "/.env"}, record))
        self.assertEqual(findings[0]["severity"], "high")
        # the quote proves the file without carrying a value: a variable name and its equals
        # sign, never the secret on the other side of it
        self.assertEqual(findings[0]["quote"], "DB_PASSWORD=")
        self.assertNotIn("secret", findings[0]["quote"])
        self.assertNotIn("base64:abc", findings[0]["quote"])

    def test_open_redirect(self):
        record = {"url": "http://shop.test/go?next=x", "status": 302, "resp_body": "",
                  "resp_headers": [("Location", active.REDIRECT_PROBE)], "evidence_id": 6}
        findings = active.analyze("open-redirect",
                                  self._pair({"probe": active.REDIRECT_PROBE}, record))
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("scopeproof.invalid", findings[0]["quote"])

    def test_unknown_test_is_refused(self):
        with self.assertRaises(KeyError):
            active.get("write-my-own-test")


if __name__ == "__main__":
    unittest.main()
