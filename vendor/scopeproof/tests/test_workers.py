"""The capability manifest a control plane registers, and pinning a call to a worker."""
import json
import os
import tempfile
import unittest

from scopeproof import tools
from scopeproof.evidence import Store


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.registry = tools.Registry()
        self.manifest = self.registry.manifest()

    def test_the_manifest_names_its_own_shape_and_when_it_was_taken(self):
        self.assertEqual(self.manifest["schema"], "scopeproof.capabilities/1")
        self.assertTrue(self.manifest["generated_at"])

    def test_the_machine_block_reports_what_the_probe_can_see(self):
        machine = self.manifest["machine"]
        for key in ("os", "arch", "root", "cpu_count", "memory_mb", "display",
                    "disk_free_gb"):
            self.assertIn(key, machine)
        self.assertIsInstance(machine["root"], bool)
        self.assertIsInstance(machine["display"], bool)

    def test_every_tool_is_one_row_with_the_probe_result_not_a_guess(self):
        rows = self.manifest["tools"]
        self.assertEqual(len(rows), len(self.registry.names()))
        for row in rows:
            for key in ("name", "present", "version", "path", "permission", "category",
                        "sends_traffic"):
                self.assertIn(key, row)
        present = [row for row in rows if row["present"]]
        self.assertEqual(len(present), self.manifest["counts"]["present"])
        # a present tool that is a real binary carries the path the probe found
        for row in present:
            if not row["builtin"]:
                self.assertTrue(row["path"].startswith("/"), row["name"])

    def test_an_absent_tool_says_why_and_does_not_invent_a_version(self):
        absent = [row for row in self.manifest["tools"] if not row["present"]]
        self.assertTrue(absent)
        for row in absent:
            self.assertEqual(row["version"], "")
            self.assertTrue(row["reason"] or row["install_hint"])

    def test_the_manifest_is_json_a_control_plane_can_read(self):
        text = json.dumps(self.manifest)
        back = json.loads(text)
        self.assertEqual(back["counts"], self.manifest["counts"])

    def test_a_worker_declaration_travels_with_the_manifest(self):
        self.registry.declare_worker("w1", ["nmap", "nuclei"])
        fresh = self.registry.manifest()
        self.assertEqual(fresh["workers"]["w1"]["tools"], ["nmap", "nuclei"])


class WorkerPinTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.dir, "evidence.db"))
        self.registry = tools.Registry()
        self.registry.declare_worker("w1", ["nmap"])
        self.runner = tools.Runner(self.registry, store=self.store)

    def test_a_worker_that_did_not_declare_the_tool_is_refused(self):
        with self.assertRaises(tools.ToolRefused) as caught:
            self.runner.run("nuclei", target="https://example.com/", worker_id="w1",
                            engagement_id="eng-1")
        self.assertIn("did not declare", str(caught.exception))
        rows = self.store.tool_runs("eng-1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["worker"], "w1")
        self.assertIn("did not declare", rows[0]["reason"])

    def test_an_unknown_worker_is_refused_rather_than_treated_as_unpinned(self):
        with self.assertRaises(tools.ToolRefused) as caught:
            self.runner.run("nmap", target="https://example.com/", worker_id="w9",
                            engagement_id="eng-1")
        self.assertIn("has not declared", str(caught.exception))
        self.assertIn("w9", self.store.tool_runs("eng-1")[0]["reason"])

    def test_a_declared_tool_gets_past_the_worker_check(self):
        self.registry.declare_worker("w1", ["nuclei"])
        # the binary is not installed here, so the next refusal is about the binary,
        # which proves the worker pin did not block it
        with self.assertRaises((tools.ToolUnavailable, tools.ToolRefused)) as caught:
            self.runner.run("nuclei", target="https://example.com/", worker_id="w1",
                            engagement_id="eng-1")
        self.assertNotIn("did not declare", str(caught.exception))
        self.assertEqual(self.store.tool_runs("eng-1")[0]["worker"], "w1")

    def test_no_worker_id_leaves_the_old_behaviour_alone(self):
        with self.assertRaises((tools.ToolUnavailable, tools.ToolRefused)):
            self.runner.run("nuclei", target="https://example.com/", engagement_id="eng-1")
        rows = self.store.tool_runs("eng-1")
        self.assertEqual(rows[0]["worker"], "")
        self.assertNotIn("worker", (rows[0]["reason"] or "").lower())

    def test_declarations_load_from_the_file_a_control_plane_writes(self):
        path = os.path.join(self.dir, "workers.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"w1": ["nmap"], "w2": {"tools": ["nuclei"]}}, fh)
        loaded = self.registry.load_workers(path)
        self.assertEqual(loaded["w1"], ["nmap"])
        self.assertEqual(loaded["w2"], ["nuclei"])
        self.assertTrue(self.registry.worker_declares("w2", "nuclei"))
        self.assertFalse(self.registry.worker_declares("w2", "nmap"))


if __name__ == "__main__":
    unittest.main()
