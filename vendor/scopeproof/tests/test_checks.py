import unittest

from scopeproof import checks


def exchange(url="https://example.com/", status=200, headers=None, body="<html></html>",
             tls=None, evidence_id=1):
    hdrs = list(headers or [])
    if not any(k.lower() == "content-type" for k, _ in hdrs):
        hdrs.append(("Content-Type", "text/html; charset=utf-8"))
    return {
        "evidence_id": evidence_id, "url": url, "status": status,
        "resp_headers": hdrs, "resp_body": body, "tls": tls or {},
        "method": "GET", "body_sha256": "0" * 64, "body_bytes": len(body),
        "elapsed_ms": 5, "ts": "2026-01-01T00:00:00+00:00",
    }


class CheckTests(unittest.TestCase):
    def ids(self, findings):
        return {f["check_id"] for f in findings}

    def test_missing_headers_are_reported(self):
        found = self.ids(checks.run_checks(exchange()))
        self.assertIn("hsts-missing", found)
        self.assertIn("csp-missing", found)
        self.assertIn("nosniff-missing", found)
        self.assertIn("frame-options-missing", found)
        self.assertIn("referrer-policy-missing", found)

    def test_clean_response_reports_nothing(self):
        headers = [
            ("Strict-Transport-Security", "max-age=63072000"),
            ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ("Content-Type", "text/html"),
        ]
        self.assertEqual(checks.run_checks(exchange(headers=headers)), [])

    def test_cookie_flags(self):
        found = self.ids(checks.run_checks(exchange(headers=[
            ("Set-Cookie", "sid=<redacted>; Path=/")])))
        self.assertIn("cookie-no-httponly", found)
        self.assertIn("cookie-no-samesite", found)

    def test_cors_wildcard_with_credentials(self):
        found = self.ids(checks.run_checks(exchange(headers=[
            ("Access-Control-Allow-Origin", "*"),
            ("Access-Control-Allow-Credentials", "true")])))
        self.assertIn("cors-wildcard-credentials", found)

    def test_stack_trace_and_listing(self):
        found = self.ids(checks.run_checks(exchange(
            status=500, body="Traceback (most recent call last): boom")))
        self.assertIn("stack-trace", found)
        found = self.ids(checks.run_checks(exchange(body="<title>Index of /x</title>")))
        self.assertIn("directory-listing", found)

    def test_expiring_certificate(self):
        found = self.ids(checks.run_checks(exchange(tls={"days_to_expiry": 4,
                                                         "self_signed": False})))
        self.assertIn("tls-expiring", found)

    def test_every_finding_cites_its_exchange(self):
        for finding in checks.run_checks(exchange(headers=[("Server", "nginx/1.2.3")])):
            self.assertEqual(finding["evidence_ids"], [1])


if __name__ == "__main__":
    unittest.main()
