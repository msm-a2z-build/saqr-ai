"""The program intelligence center: read a policy, hold a task to it, keep the change history.

The fixture below is written for these tests in the shape real programs publish: a scope
section with bullets, an exclusion section, a rules table, and a reward table. The parser is
also run against a real fetched policy (https://hackerone.com/security, read 2026-12-10) in
`RealPolicyTest`, which keeps only assertions that do not depend on that page staying the same.
"""
import os
import tempfile
import unittest

from scopeproof import program
from scopeproof.evidence import Store

POLICY = """# Acme Security Program

## Program Scope and Assets

### In Scope

- `acme.example` and every subdomain
- `*.api.acme.example`
- https://shop.acme.example/checkout
- Android app on Google Play
- Source code in the acme/backend repository

### Out of Scope

- `status.acme.example`
- Third-party services we do not operate

Do not test the payment processor at pay.example.net.

## Program Rules

| Requirement | Policy |
| --- | --- |
| Rate | 10 requests per second per IP |
| Accounts | Use your own test account only |
| Data | Do not access other customers' data |

Automated tools, scripts, bots, and high-volume attacks are prohibited.

Testing window: Monday-Thursday, 9:00 PM UTC-6:00 AM UTC.

## Eligible Findings

- Reflected XSS with a working proof of concept is eligible
- IDOR that exposes another account's data is eligible

## Scope exclusions

Self-XSS without a demonstrable impact will not be rewarded.

Reports about missing SPF records are out of scope.

## Rewards

| Asset | Low | High |
| --- | --- | --- |
| acme.example | $100 - $200 | $1,000 |
| *.api.acme.example | $200 | $2,000 |
"""


class ParseTest(unittest.TestCase):
    def setUp(self):
        self.profile = program.parse_policy(POLICY, source="fixture", handle="acme",
                                            platform="bugcrowd")

    def test_in_scope_assets_are_extracted_with_the_line_they_came_from(self):
        assets = {row["asset"]: row for row in self.profile["in_scope"]}
        self.assertIn("acme.example", assets)
        self.assertIn("*.api.acme.example", assets)
        self.assertIn("https://shop.acme.example/checkout", assets)
        self.assertEqual(assets["*.api.acme.example"]["type"], "wildcard")
        self.assertIn("In Scope", assets["acme.example"]["section"])
        self.assertTrue(assets["acme.example"]["line"])

    def test_out_of_scope_comes_from_the_section_and_from_an_explicit_refusal(self):
        assets = {row["asset"] for row in self.profile["out_of_scope"]}
        self.assertIn("status.acme.example", assets)
        self.assertIn("pay.example.net", assets)

    def test_a_mobile_app_and_a_source_repository_are_not_scope_hosts(self):
        hosts = {row["host"] for row in self.profile["in_scope"]}
        self.assertNotIn("", hosts)

    def test_the_rate_limit_is_read_with_its_line(self):
        self.assertEqual(self.profile["rate_limit_per_minute"], 600)
        self.assertEqual(len(self.profile["constraints"]["rate"]), 1)
        self.assertIn("10 requests per second", self.profile["constraints"]["rate"][0]["line"])

    def test_a_policy_without_a_rate_limit_says_it_has_none_rather_than_assuming_one(self):
        profile = program.parse_policy("# Program\n\n## In Scope\n\n- acme.example\n",
                                       handle="acme")
        self.assertIsNone(profile["rate_limit_per_minute"])
        self.assertIn("rate limit", profile["not_stated"])

    def test_automation_prohibition_is_read(self):
        self.assertTrue(self.profile["automation_prohibited"])

    def test_account_and_data_rules_are_kept(self):
        self.assertTrue(self.profile["constraints"]["accounts"])
        self.assertTrue(self.profile["constraints"]["data"])
        self.assertTrue(self.profile["constraints"]["window"])

    def test_accepted_and_excluded_classes_keep_their_lines(self):
        accepted = " ".join(row["line"] for row in self.profile["accepted_classes"]).lower()
        excluded = " ".join(row["line"] for row in self.profile["excluded_classes"]).lower()
        self.assertIn("xss", accepted)
        self.assertIn("self-xss", excluded)
        self.assertIn("spf", excluded)

    def test_the_reward_table_names_assets_and_amounts(self):
        rows = {row["asset"]: row for row in self.profile["bounties"]}
        self.assertIn("acme.example", rows)
        self.assertEqual(rows["acme.example"]["amounts"][0], {"low": 100, "high": 200})
        self.assertEqual(rows["acme.example"]["amounts"][1], {"low": 1000, "high": 1000})

    def test_the_digest_changes_when_the_text_changes(self):
        other = program.parse_policy(POLICY + "\n- new.acme.example\n", handle="acme")
        self.assertNotEqual(self.profile["digest"], other["digest"])


class ValidateTest(unittest.TestCase):
    def setUp(self):
        self.profile = program.parse_policy(POLICY, handle="acme")

    def test_a_target_in_scope_is_accepted_and_a_subdomain_matches_the_domain(self):
        report = program.validate_task(self.profile, ["https://app.acme.example/login"])
        self.assertTrue(report["ok"])
        self.assertTrue(report["targets"][0]["in_scope"])
        self.assertEqual(report["targets"][0]["matched"], "acme.example")

    def test_a_wildcard_covers_a_subdomain_but_not_the_bare_domain(self):
        profile = program.parse_policy(
            "# P\n\n## In Scope\n\n- `*.api.only.example`\n", handle="only")
        covered = program.validate_task(profile, ["https://v1.api.only.example/x"])
        self.assertTrue(covered["targets"][0]["in_scope"])
        bare = program.validate_task(profile, ["https://api.only.example/x"])
        self.assertFalse(bare["targets"][0]["in_scope"])

    def test_a_scope_line_that_says_every_subdomain_makes_the_domain_a_wildcard(self):
        row = [asset for asset in self.profile["in_scope"]
               if asset["asset"] == "acme.example"][0]
        self.assertEqual(row["type"], "wildcard")

    def test_an_out_of_scope_target_is_refused_with_the_line_that_says_so(self):
        report = program.validate_task(self.profile, ["https://status.acme.example/"])
        self.assertFalse(report["ok"])
        row = report["refused"][0]
        self.assertEqual(row["reason"], "named out of scope")
        self.assertIn("status.acme.example", row["refused_by"])

    def test_an_unnamed_target_is_refused_as_not_named(self):
        report = program.validate_task(self.profile, ["https://elsewhere.example/"])
        self.assertFalse(report["ok"])
        self.assertIn("not named", report["refused"][0]["reason"])

    def test_automation_is_a_conflict_when_the_policy_prohibits_it(self):
        report = program.validate_task(self.profile, ["https://app.acme.example/"],
                                       automation=True)
        self.assertFalse(report["ok"])
        self.assertEqual(report["constraint_hits"][0]["constraint"], "automation")
        self.assertIn("Automated tools", report["constraint_hits"][0]["line"])

    def test_a_rate_above_the_policy_limit_is_a_conflict(self):
        found = program.conflicts(self.profile, {"targets": ["https://app.acme.example/"],
                                                 "requests_per_minute": 900})
        self.assertEqual([row["kind"] for row in found], ["rate"])
        self.assertIn("600", found[0]["detail"])

    def test_an_excluded_class_is_a_conflict(self):
        found = program.conflicts(self.profile, {"targets": ["https://app.acme.example/"],
                                                 "classes": ["self-xss"]})
        self.assertEqual([row["kind"] for row in found], ["excluded class"])
        self.assertIn("Self-XSS", found[0]["detail"])

    def test_a_clean_task_reports_no_conflict(self):
        found = program.conflicts(self.profile, {"targets": ["https://app.acme.example/"],
                                                 "requests_per_minute": 60,
                                                 "classes": ["xss"]})
        self.assertEqual(found, [])


class ChangeTest(unittest.TestCase):
    def test_a_removed_asset_is_material_and_named(self):
        old = program.parse_policy(POLICY, handle="acme")
        narrowed = POLICY.replace("- `status.acme.example`\n", "")
        new = program.parse_policy(narrowed, handle="acme")
        changes = program.diff_profiles(old, new)
        self.assertTrue(changes["material"])
        self.assertIn(("domain", "status.acme.example"), changes["removed_out_of_scope"])
        self.assertIn("changed", changes["summary"])

    def test_a_widened_scope_is_material_and_named(self):
        old = program.parse_policy(POLICY, handle="acme")
        wider = POLICY.replace("### Out of Scope\n",
                               "### Out of Scope\n\n- `admin.acme.example`\n")
        new = program.parse_policy(wider, handle="acme")
        changes = program.diff_profiles(old, new)
        self.assertTrue(changes["material"])
        self.assertIn(("domain", "admin.acme.example"), changes["added_out_of_scope"])

    def test_the_same_text_twice_is_not_a_change(self):
        old = program.parse_policy(POLICY, handle="acme")
        new = program.parse_policy(POLICY, handle="acme")
        changes = program.diff_profiles(old, new)
        self.assertFalse(changes["material"])
        self.assertEqual(changes["summary"], "policy text unchanged")


class EngagementTest(unittest.TestCase):
    def test_scope_entries_leave_out_what_the_program_excludes(self):
        profile = program.parse_policy(POLICY, handle="acme")
        entries = program.to_scope_entries(profile)
        hosts = {row["host"] for row in entries}
        self.assertIn("acme.example", hosts)
        self.assertNotIn("status.acme.example", hosts)

    def test_the_engagement_carries_the_policy_rate(self):
        profile = program.parse_policy(POLICY, handle="acme")
        engagement = program.to_engagement(profile, "eng-acme", client="acme",
                                           authorized_by="policy", authorization_ref="ref-1")
        # 600 a minute would be 100 ms between requests; the platform's own floor is 400 ms,
        # so a policy that allows more than the tool sends is honoured by sending less
        self.assertEqual(engagement["min_interval_ms"], 400)
        self.assertEqual(engagement["scan_ports"], [])
        self.assertEqual(engagement["mode"], "passive")

    def test_a_strict_policy_rate_sets_a_slower_interval(self):
        strict = program.parse_policy(
            "# P\n\n## In Scope\n\n- acme.example\n\n## Rules\n\n- 1 request per minute\n",
            handle="strict")
        engagement = program.to_engagement(strict, "eng-strict")
        self.assertEqual(engagement["min_interval_ms"], 60000)


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "evidence.db"))

    def test_a_profile_is_stored_and_the_newest_is_returned(self):
        first = program.parse_policy(POLICY, handle="acme")
        self.store.add_program_profile("acme", first)
        second = program.parse_policy(POLICY + "\n- extra.acme.example\n", handle="acme")
        self.store.add_program_profile("acme", second)
        self.assertEqual(len(self.store.program_profiles("acme")), 2)
        self.assertEqual(self.store.latest_program_profile("acme")["digest"], second["digest"])
        self.assertIsNone(self.store.latest_program_profile("nobody"))

    def test_a_change_is_recorded_with_its_summary(self):
        old = program.parse_policy(POLICY, handle="acme")
        new = program.parse_policy(POLICY.replace("- `status.acme.example`\n", ""),
                                   handle="acme")
        changes = program.diff_profiles(old, new)
        self.store.add_program_change("acme", changes)
        rows = self.store.program_changes("acme")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["material"])
        self.assertIn("removed", rows[0]["summary"])


class RealPolicyTest(unittest.TestCase):
    """The parser against a real program page, kept to assertions that survive edits."""

    REAL = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "docs", "evidence", "hackerone-security-policy.txt")

    @unittest.skipUnless(os.path.exists(REAL), "the recorded policy text is not in the repo")
    def test_the_real_policy_parses_into_a_profile_with_its_own_limits(self):
        with open(self.REAL, encoding="utf-8") as fh:
            profile = program.parse_policy(fh.read(), handle="hackerone",
                                           source="https://hackerone.com/security")
        self.assertGreater(profile["counts"]["in_scope"], 3)
        self.assertGreater(profile["counts"]["excluded_classes"], 5)
        self.assertTrue(profile["automation_prohibited"])
        report = program.validate_task(profile, ["https://hackerone.com/reports"])
        self.assertTrue(report["targets"][0]["in_scope"])


if __name__ == "__main__":
    unittest.main()
