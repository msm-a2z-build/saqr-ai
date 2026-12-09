import unittest

from scopeproof import report
from scopeproof.config import Engagement, ScopeEntry

EXCHANGE = {"id": 1, "ts": "2026-01-01", "method": "GET", "url": "https://acme.example/",
            "req_headers": "[]", "resp_headers": "[]", "status": 200,
            "resp_body": "hello", "body_sha256": "b" * 64, "body_bytes": 5, "elapsed_ms": 3}


def engagement():
    return Engagement.new("Acme Ltd", "External review", "CISO", "AUTH-9",
                          [ScopeEntry(host="acme.example")])


def finding(**overrides):
    base = {
        "id": "f1", "check_id": "csp-missing", "title": "No Content-Security-Policy",
        "severity": "medium", "fact": "The response carried no Content-Security-Policy header.",
        "inference": "Any injected script runs with the origin's authority.",
        "remediation": "Add a policy.", "quote": "Server: acme/1.0",
        "proof_level": "recorded_activity", "source": "check:csp-missing", "skill": "headers",
        "url": "https://acme.example/", "evidence_ids": [1], "affected": [],
        "evidence": [{"id": 1, "role": "proof"}], "version": 1,
    }
    base.update(overrides)
    return base


def build(**kwargs):
    return report.build(engagement(), kwargs.pop("findings", [finding()]),
                        kwargs.pop("exchanges", [EXCHANGE]), kwargs.pop("rows", [
                            {"event": "gate", "hash": "a" * 64,
                             "decision": {"allowed": False,
                                          "reason": "host evil.example is not in scope"},
                             "url": "https://evil.example/"}]),
                        "Summary text.", **kwargs)


class ReportTests(unittest.TestCase):

    def test_a_declined_test_shows_its_reason_in_arabic(self):
        plan = {"id": "p1", "test_id": "cors-methods", "title": "CORS allows any origin",
                "target": "https://acme.example/", "request_count": 2, "status": "rejected",
                "decided_by": "al", "decision_ref": "", "decision_reason": "قرار المالك: لا تختبروا هذا المسار"}
        html = build(plans=[plan], lang="ar")
        self.assertIn("قرار المالك", html)
        self.assertIn("رُفض", html)

    def test_a_declined_test_without_a_reason_says_so(self):
        plan = {"id": "p1", "test_id": "cors-methods", "title": "CORS allows any origin",
                "target": "https://acme.example/", "request_count": 2, "status": "rejected",
                "decided_by": "al", "decision_ref": "", "decision_reason": ""}
        html = build(plans=[plan], lang="en")
        self.assertIn("no reason recorded", html)
    def test_contains_client_scope_and_digest(self):
        doc = build()
        self.assertIn("Acme Ltd", doc)
        self.assertIn("AUTH-9", doc)
        self.assertIn("acme.example", doc)
        self.assertIn("evil.example", doc)
        self.assertIn("Report digest", doc)

    def test_separates_recorded_fact_from_inference(self):
        doc = build()
        self.assertIn("What was recorded", doc)
        self.assertIn("What it means", doc)
        self.assertIn("The response carried no Content-Security-Policy header.", doc)
        self.assertIn("Any injected script runs with the origin", doc)

    def test_quote_and_proof_metadata_are_rendered(self):
        doc = build()
        self.assertIn("Literal quote from the response", doc)
        self.assertIn("Server: acme/1.0", doc)
        self.assertIn("recorded activity", doc)
        self.assertIn("Skill", doc)
        self.assertIn("headers", doc)

    def test_finding_and_evidence_are_included(self):
        doc = build()
        self.assertIn("Evidence #1", doc)
        self.assertIn("b" * 16, doc)

    def test_arabic_report_is_rtl_and_translated(self):
        doc = build(lang="ar")
        self.assertIn('dir="rtl"', doc)
        self.assertIn("الملاحظات", doc)
        self.assertIn("ما تم تسجيله", doc)
        self.assertIn("لا يوجد Content-Security-Policy", doc)
        self.assertIn("متوسطة", doc)
        self.assertIn("الإصلاح المقترح", doc)
        self.assertNotIn("What was recorded", doc)

    def test_html_is_escaped(self):
        doc = build(findings=[finding(title="<script>alert(1)</script>",
                                      fact="<img src=x>")])
        self.assertNotIn("<script>alert(1)</script>", doc)
        self.assertIn("&lt;script&gt;", doc)

    # ---- the quality gate ---------------------------------------------
    def test_refuses_a_finding_without_evidence(self):
        with self.assertRaises(report.ReportRefused):
            build(findings=[finding(evidence_ids=[], evidence=[])])

    def test_refuses_a_finding_without_a_quote(self):
        with self.assertRaises(report.ReportRefused):
            build(findings=[finding(quote="")])

    def test_refuses_when_an_evidence_link_is_broken(self):
        with self.assertRaises(report.ReportRefused):
            build(broken_links=[{"finding_id": "f1", "version": 1, "evidence_id": 1}])

    def test_accepts_a_stated_reason_instead_of_traffic(self):
        doc = build(findings=[finding(
            evidence_ids=[], evidence=[], quote="",
            no_traffic_reason="The client asked about a page behind login.")])
        self.assertIn("Acme Ltd", doc)


if __name__ == "__main__":
    unittest.main()


class ReportNeverCarriesASecretTest(unittest.TestCase):
    """A report goes to people who did not run the test. A live credential must not be in it."""

    def test_an_environment_file_body_is_redacted_by_name_length_and_hash(self):
        body = "APP_NAME=acme\nDB_PASSWORD=supersecretvalue123\nAPI_TOKEN=tok_9f8e7d6c5b\n"
        exchange = dict(EXCHANGE, resp_body=body, body_bytes=len(body))
        page = report.build(engagement(), [finding()], [exchange], [], "Summary text.")
        self.assertNotIn("supersecretvalue123", page)
        self.assertNotIn("tok_9f8e7d6c5b", page)
        self.assertIn("APP_NAME=acme", page)
        self.assertIn("DB_PASSWORD=&lt;redacted: 19 chars, sha256 ", page)

    def test_a_credential_inside_a_url_is_redacted(self):
        body = '[remote "origin"]\n\turl = https://deploy:hunter2@git.acme.example/site.git\n'
        exchange = dict(EXCHANGE, resp_body=body, body_bytes=len(body))
        page = report.build(engagement(), [finding()], [exchange], [], "Summary text.")
        self.assertNotIn("hunter2", page)
        self.assertIn("https://&lt;redacted&gt;@git.acme.example/site.git", page)

    def test_the_arabic_report_redacts_the_same_way(self):
        body = "DB_PASSWORD=supersecretvalue123\n"
        exchange = dict(EXCHANGE, resp_body=body, body_bytes=len(body))
        page = report.build(engagement(), [finding()], [exchange], [], "Summary text.",
                            lang="ar")
        self.assertNotIn("supersecretvalue123", page)
        self.assertIn("redacted: 19 chars, sha256 ", page)
