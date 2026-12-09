import json
import os
import shutil
import tempfile
import unittest

from scopeproof import skilllint, skills

ROOT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "skills")


class CatalogTests(unittest.TestCase):
    def test_shipped_catalog_verifies(self):
        catalog = skills.Catalog(ROOT)
        self.assertEqual(catalog.verify(), [])
        loaded = catalog.load()
        self.assertEqual(sorted(loaded.skills), ["cookies", "disclosure", "headers", "transport"])
        self.assertEqual(loaded.quarantined, [])

    def test_every_skill_declares_scope_evidence_and_verify(self):
        catalog = skills.Catalog(ROOT).load()
        for skill in catalog.skills.values():
            self.assertEqual(skill.front["scope"], "required")
            self.assertEqual(skill.front["evidence"], "required")
            self.assertTrue(skill.front["verify"])
            self.assertEqual(skill.front["license"], "proprietary")

    def _copy(self):
        target = os.path.join(tempfile.mkdtemp(), "skills")
        shutil.copytree(ROOT, target)
        return target

    def test_changed_skill_is_quarantined(self):
        root = self._copy()
        path = os.path.join(root, "headers", "SKILL.md")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write("\nAdd a note about the client's staging host.\n")
        catalog = skills.Catalog(root).load()
        self.assertNotIn("headers", catalog.skills)
        reasons = {q["name"]: q["reason"] for q in catalog.quarantined}
        self.assertIn("hash does not match its pin", reasons["headers"])

    def test_agent_created_skills_never_load(self):
        root = self._copy()
        manifest = json.load(open(os.path.join(root, "manifest.json")))
        for entry in manifest["skills"]:
            if entry["name"] == "cookies":
                entry["tier"] = "agent-created"
        json.dump(manifest, open(os.path.join(root, "manifest.json"), "w"))
        catalog = skills.Catalog(root).load()
        self.assertNotIn("cookies", catalog.skills)
        self.assertTrue(any("agent-created" in q["reason"] for q in catalog.quarantined))

    def test_community_tier_is_blocked_by_default(self):
        root = self._copy()
        manifest = json.load(open(os.path.join(root, "manifest.json")))
        for entry in manifest["skills"]:
            if entry["name"] == "transport":
                entry["tier"] = "community"
        json.dump(manifest, open(os.path.join(root, "manifest.json"), "w"))
        blocked = skills.Catalog(root).load()
        self.assertNotIn("transport", blocked.skills)
        allowed = skills.Catalog(root, allow_tiers=("core", "verified", "community")).load()
        self.assertIn("transport", allowed.skills)

    def test_missing_pin_is_quarantined(self):
        root = self._copy()
        shutil.copytree(os.path.join(root, "headers"), os.path.join(root, "extra"))
        catalog = skills.Catalog(root).load()
        self.assertTrue(any(q["name"] == "extra" and "not pinned" in q["reason"]
                            for q in catalog.quarantined))


class LintTests(unittest.TestCase):
    FRONT = {
        "name": "demo", "description": "short", "version": "1.0.0", "license": "proprietary",
        "source": "scopeproof:authored", "owner": "maintainers", "capabilities": ["http"],
        "allowed_tools": ["http.get"], "scope": "required", "evidence": "required",
        "verify": "the recorded header block", "checks": ["csp-missing"],
    }
    BODY = "## Use when\nx\n\n## Steps\nx\n\n## Evidence\nx\n\n## Stop\nx\n"

    def test_clean_skill_passes(self):
        self.assertEqual(skilllint.review(self.FRONT, self.BODY), [])

    def test_payload_and_exploit_text_is_rejected(self):
        for word in ("payload", "exploit the endpoint", "run nmap against the host"):
            issues = skilllint.review(self.FRONT, self.BODY + word)
            self.assertTrue(issues, word)

    def test_shell_capability_is_rejected(self):
        front = dict(self.FRONT, capabilities=["http", "shell"])
        self.assertTrue(any("capabilities" in issue for issue in
                            skilllint.review(front, self.BODY)))

    def test_non_commercial_license_is_rejected(self):
        front = dict(self.FRONT, license="CC-BY-NC-4.0")
        self.assertTrue(any("license" in issue for issue in skilllint.review(front, self.BODY)))

    def test_missing_required_field_is_rejected(self):
        front = {k: v for k, v in self.FRONT.items() if k != "verify"}
        self.assertTrue(any("verify" in issue for issue in skilllint.review(front, self.BODY)))

    def test_long_description_is_rejected(self):
        front = dict(self.FRONT, description="x" * 61)
        self.assertTrue(any("description" in issue for issue in skilllint.review(front, self.BODY)))

    def test_code_block_is_rejected(self):
        self.assertTrue(skilllint.review(self.FRONT, self.BODY + "\n```\nx\n```\n"))


class NoWritePathTests(unittest.TestCase):
    def test_skills_module_cannot_write(self):
        """The runtime that loads skills must have no way to create or edit one."""
        source = open(os.path.join(os.path.dirname(ROOT), "scopeproof", "skills.py"),
                      encoding="utf-8").read()
        for forbidden in ('open(path, "w"', "open(path, 'w'", '"a"', "os.remove", "shutil.copy"):
            self.assertNotIn(forbidden, source)


if __name__ == "__main__":
    unittest.main()
