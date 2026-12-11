"""A finding must state the impact it observed, and the exposed-path check must show its work.

The verifier refuses a high severity with no impact, and that refusal came too late: the check
had already claimed it. These tests hold the rule where it belongs, at the point the finding is
created, and check that an exposed file records what it actually gave away, including a
fingerprint of any credential-shaped value without carrying the value.
"""
import hashlib
import unittest

from scopeproof import active, checks, verify


def record(body="", status=200, url="https://acme.example/.env", headers=None):
    return {
        "evidence_id": 7,
        "url": url,
        "status": status,
        "resp_body": body,
        "resp_headers": headers or [["content-type", "text/plain"]],
    }


class RefusalAtCreationTest(unittest.TestCase):
    def test_a_high_severity_with_no_impact_is_refused_where_the_finding_is_made(self):
        with self.assertRaises(active.FindingRefused):
            active._finding("active-x", "title", "high", "fact", "inference", "fix", "quote",
                            record(), "test")

    def test_a_medium_severity_may_still_be_reported_without_an_impact(self):
        finding = active._finding("active-x", "title", "medium", "fact", "inference", "fix",
                                  "quote", record(), "test")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["impact"], "")

    def test_a_high_severity_with_an_impact_is_kept(self):
        finding = active._finding("active-x", "title", "high", "fact", "inference", "fix",
                                  "quote", record(), "test", impact="the file was returned")
        self.assertEqual(finding["impact"], "the file was returned")

    def test_the_passive_checks_hold_the_same_rule(self):
        with self.assertRaises(checks.FindingRefused):
            checks._finding("cors-wildcard-credentials", "title", "high", "fact", "inference",
                            "fix", "quote", record())

    def test_a_refused_check_is_recorded_in_the_run_rather_than_dropped(self):
        active.REFUSALS.clear()
        original = active.get("sensitive-paths").analyze

        def refuse(_pairs):
            raise active.FindingRefused("exposed-paths claims severity high with no impact")

        active.get("sensitive-paths").analyze = refuse
        try:
            found = active.analyze("sensitive-paths", [])
        finally:
            active.get("sensitive-paths").analyze = original
        self.assertEqual(found, [])
        self.assertEqual(len(active.refusals()), 1)
        self.assertIn("no impact", active.refusals()[0]["reason"])
        active.REFUSALS.clear()


class ExposedPathImpactTest(unittest.TestCase):
    def test_an_env_file_states_how_many_names_it_exposes_without_the_values(self):
        body = "DB_HOST=db.internal\nAPI_TOKEN=supersecretvalue123\nDEBUG=1\n"
        impact, exposed, secrets = active._impact_for_path("/.env", body, record(body))
        self.assertTrue(exposed)
        self.assertIn("3 variable name(s)", impact)
        self.assertIn("DB_HOST", impact)
        self.assertNotIn("supersecretvalue123", impact)
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0]["name"], "API_TOKEN")
        self.assertEqual(secrets[0]["length"], len("supersecretvalue123"))
        self.assertEqual(secrets[0]["sha256_12"],
                         hashlib.sha256(b"supersecretvalue123").hexdigest()[:12])

    def test_a_git_config_states_the_remote_and_redacts_a_credential(self):
        body = ('[core]\n\tbare = false\n[remote "origin"]\n'
                '\turl = https://deploy:hunter2@git.example/acme/site.git\n')
        impact, exposed, secrets = active._impact_for_path("/.git/config", body, record(body))
        self.assertTrue(exposed)
        self.assertIn("2 section(s)", impact)
        self.assertIn("git.example/acme/site.git", impact)
        self.assertNotIn("hunter2", impact)
        self.assertIn("embeds a credential", impact)
        self.assertEqual(secrets[0]["name"], "git remote password")
        self.assertNotIn("hunter2", str(secrets))

    def test_a_200_that_is_not_the_file_is_not_an_exposure(self):
        impact, exposed, secrets = active._impact_for_path("/.env", "<html>hello</html>",
                                                           record("<html>hello</html>"))
        self.assertFalse(exposed)
        self.assertEqual(secrets, [])
        self.assertIn("established", impact)

    def test_the_finding_carries_the_impact_and_the_fingerprints(self):
        body = "API_TOKEN=supersecretvalue123\nDB_HOST=db.internal\n"
        pair = {"request": {"meta": {"path": "/.env", "what": "an environment file",
                                     "baseline_sha": ""}},
                "record": record(body)}
        found = active.analyze("sensitive-paths", [pair])
        self.assertEqual(len(found), 1)
        finding = found[0]
        self.assertEqual(finding["severity"], "high")
        self.assertIn("2 variable name(s)", finding["impact"])
        self.assertEqual(finding["secrets_seen"][0]["name"], "API_TOKEN")
        self.assertNotIn("supersecretvalue123", str(finding))

    def test_a_200_page_that_matches_the_seed_page_is_still_skipped(self):
        body = "<html>the shell</html>"
        pair = {"request": {"meta": {"path": "/.env", "what": "an environment file",
                                     "baseline_sha": hashlib.sha256(
                                         body.encode()).hexdigest()}},
                "record": record(body)}
        self.assertEqual(active.analyze("sensitive-paths", [pair]), [])


class ReplayDecisionTest(unittest.TestCase):
    def test_the_exposed_path_check_is_replayed_by_default(self):
        self.assertIn("active-exposed-path", verify.REPLAY_BY_DEFAULT)

    def test_a_state_changing_check_is_not_in_the_default_replay_set(self):
        for check_id in verify.REPLAY_BY_DEFAULT:
            self.assertNotIn(check_id, ("active-param-reflection", "active-param-sqli-error",
                                        "active-open-redirect", "active-cors-origin"))


if __name__ == "__main__":
    unittest.main()
