"""The bug bounty report gate: platform shape, CVSS, duplicates, leaks."""
import unittest

from scopeproof import bounty as B
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.scope import ScopeGate


def public(host, port=None):
    return [(2, 1, 6, "", ("93.184.216.34", 0))]


def gate():
    entry = ScopeEntry(host="example.com", schemes=["https"], ports=[443], paths=["/"])
    return ScopeGate(Engagement.new("Client", "Engagement", "Owner", "AUTH-1", [entry]),
                     resolver=public)


def finding(**overrides):
    base = {
        "id": "fnd-1", "check_id": "bola-cross-session",
        "title": "Object read across accounts (IDOR/BOLA)",
        "severity": "medium",
        "fact": "Bob's session read alice's account object at /account/1.",
        "inference": "The endpoint does not check that the object belongs to the caller.",
        "impact": "Any signed-in user can read another customer's account record.",
        "remediation": "Authorize the object against the caller on the server.",
        "url": "https://example.com/account/1",
        "quote": "order 1041 belongs to alice",
        "evidence_ids": [4, 10],
        "conditions": [{"name": "a second account", "verified": True}],
        "steps": ["Sign in as bob.", "Request /account/1.", "Read alice's record in the response."],
        "cvss": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    }
    base.update(overrides)
    return base


class CvssTests(unittest.TestCase):
    def test_a_known_critical_vector_scores_9_8(self):
        self.assertEqual(B.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)

    def test_a_scope_changed_vector_rounds_up_to_10(self):
        self.assertEqual(B.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)

    def test_a_known_medium_vector_scores_6_1(self):
        self.assertEqual(B.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)

    def test_a_known_medium_vector_scores_6_5(self):
        self.assertEqual(B.cvss_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 6.5)

    def test_no_impact_scores_zero(self):
        self.assertEqual(B.cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)

    def test_a_bad_vector_is_refused_with_a_reason(self):
        for vector in ("", "AV:N/AC:L", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
                       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:X/C:H/I:H/A:H"):
            with self.assertRaises(ValueError):
                B.cvss_score(vector)

    def test_scores_map_to_the_five_bands(self):
        self.assertEqual(B.band_for(9.8), "critical")
        self.assertEqual(B.band_for(7.5), "high")
        self.assertEqual(B.band_for(6.5), "medium")
        self.assertEqual(B.band_for(3.1), "low")
        self.assertEqual(B.band_for(0.0), "info")


class PlatformShapeTests(unittest.TestCase):
    def test_hackerone_payload_carries_the_fields_it_asks_for(self):
        payload = B.to_hackerone(finding())
        for key in ("title", "weakness", "severity_rating", "cvss_vector", "cvss_score",
                    "asset", "summary", "description", "steps_to_reproduce", "impact",
                    "remediation", "evidence_ids"):
            self.assertIn(key, payload)
        self.assertIn("CWE-639", payload["weakness"])
        self.assertEqual(payload["severity_rating"], "medium")  # from the vector, not the claim

    def test_bugcrowd_payload_carries_the_vrt_and_a_priority(self):
        payload = B.to_bugcrowd(finding())
        self.assertEqual(payload["vrt_category"], "Broken Access Control (BAC)")
        self.assertEqual(payload["priority"], "P3")
        self.assertEqual(payload["target"], "https://example.com/account/1")

    def test_markdown_has_the_sections_a_triage_will_look_for(self):
        text = B.to_markdown(finding())
        for heading in ("# Object read", "**Weakness**", "## Steps to reproduce",
                        "## Impact", "## Remediation", "## Evidence"):
            self.assertIn(heading, text)
        self.assertIn("1. Sign in as bob.", text)

    def test_unknown_platform_is_refused(self):
        with self.assertRaises(ValueError):
            B.review(finding(), platform="yeswehack")


class GateTests(unittest.TestCase):
    def test_a_complete_finding_is_ready(self):
        result = B.review(finding(), in_scope=gate())
        self.assertEqual(result["verdict"], "ready", result["blockers"])
        self.assertEqual(result["blockers"], [])

    def test_a_missing_impact_blocks_the_report(self):
        result = B.review(finding(impact=""))
        self.assertEqual(result["verdict"], "blocked")
        self.assertTrue(any("impact" in item for item in result["blockers"]))

    def test_a_generic_impact_is_a_warning_not_a_blocker(self):
        result = B.review(finding(impact="This is a security risk that could be used by an "
                                         "attacker."))
        self.assertEqual(result["verdict"], "ready")
        self.assertTrue(any("generic" in item for item in result["warnings"]))

    def test_a_short_title_blocks(self):
        self.assertEqual(B.review(finding(title="bug"))["verdict"], "blocked")

    def test_one_reproduction_step_blocks(self):
        result = B.review(finding(steps=["Request the URL."]))
        self.assertTrue(any("reproduction" in item for item in result["blockers"]))

    def test_no_evidence_blocks(self):
        result = B.review(finding(evidence_ids=[]))
        self.assertTrue(any("evidence" in item for item in result["blockers"]))

    def test_an_asset_outside_the_scope_blocks(self):
        result = B.review(finding(url="https://elsewhere.example.net/x"), in_scope=gate())
        self.assertTrue(any("scope" in item for item in result["blockers"]))

    def test_a_severity_that_contradicts_the_vector_blocks(self):
        result = B.review(finding(severity="critical"))
        self.assertTrue(any("does not match" in item for item in result["blockers"]))

    def test_a_vector_that_does_not_parse_blocks(self):
        result = B.review(finding(cvss="CVSS:3.1/AV:X"))
        self.assertTrue(any("CVSS" in item for item in result["blockers"]))

    def test_hackerone_without_a_cwe_is_a_warning(self):
        result = B.review(finding(check_id="something-new"), platform="hackerone")
        self.assertTrue(any("CWE" in item for item in result["warnings"]))

    def test_bugcrowd_without_a_vrt_is_a_warning(self):
        result = B.review(finding(check_id="something-new"), platform="bugcrowd")
        self.assertTrue(any("VRT" in item for item in result["warnings"]))

    def test_a_duplicate_of_an_existing_finding_blocks(self):
        other = finding(id="fnd-2")
        result = B.review(finding(), others=[other])
        self.assertEqual(result["verdict"], "blocked")
        self.assertEqual(result["duplicates"][0]["id"], "fnd-2")

    def test_a_different_asset_is_not_a_duplicate(self):
        other = finding(id="fnd-2", url="https://example.com/account/2")
        self.assertEqual(B.duplicates(finding(), [other]), [])

    def test_a_leaked_cookie_blocks_until_it_is_redacted(self):
        result = B.review(finding(quote="Cookie: sid=alice-session-value"))
        self.assertEqual(result["verdict"], "blocked")
        self.assertIn("redacted", result["blockers"][0])
        self.assertEqual(result["sensitive"][0]["kind"], "cookie")

    def test_a_customer_email_in_the_evidence_blocks(self):
        result = B.review(finding(quote='"email": "alice@example.test"'))
        self.assertTrue(any(hit["kind"] == "email address" for hit in result["sensitive"]))

    def test_redact_removes_the_things_the_gate_flags(self):
        text = ('Cookie: sid=abc123 and mail alice@example.test and card 4111 1111 1111 1111 '
                'and key AKIAIOSFODNN7EXAMPLE')
        clean = B.redact(text)
        self.assertNotIn("alice@example.test", clean)
        self.assertNotIn("4111 1111 1111 1111", clean)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", clean)
        self.assertNotIn("sid=abc123", clean)

    def test_redacting_the_finding_turns_the_blocker_into_a_ready_report(self):
        dirty = finding(quote='"email": "alice@example.test"')
        self.assertEqual(B.review(dirty)["verdict"], "blocked")
        clean = B.redact_finding(dirty)
        self.assertEqual(B.review(clean, in_scope=gate())["verdict"], "ready")
        self.assertIn("[redacted-email]", clean["quote"])

    def test_a_card_like_number_that_fails_luhn_is_left_alone(self):
        self.assertEqual(B.redact("ticket 4111 1111 1111 1112"), "ticket 4111 1111 1111 1112")

    def test_assert_ready_names_every_blocked_finding(self):
        good = B.review(finding(), in_scope=gate())
        bad = B.review(finding(id="fnd-9", impact=""), in_scope=gate())
        B.assert_ready([good])
        with self.assertRaises(B.ReportRejected) as caught:
            B.assert_ready([good, bad])
        self.assertIn("fnd-9", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
