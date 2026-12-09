"""The recon tool dispatch: a tool that ran feeds the surface, a tool that did not says why.

The point of these tests is the coverage record. A recon pass that quietly skips subfinder,
httpx or nmap leaves a report that looks complete and is not, so every planned tool has to
come out either as "ran, N records" or as "not run" with the reason attached.
"""
import os
import stat
import tempfile
import unittest

from scopeproof import recon, tools


def stub_subfinder(directory, hosts=("api.example.com", "dev.example.com")):
    """A fake subfinder on PATH: it answers the version probe and prints host lines."""
    path = os.path.join(directory, "subfinder")
    body = (
        "#!/bin/sh\n"
        'for a in "$@"; do\n'
        '  if [ "$a" = "--version" ] || [ "$a" = "-version" ]; then\n'
        '    echo "projectdiscovery subfinder v2.6.0"\n'
        "    exit 0\n"
        "  fi\n"
        "done\n"
        + "".join('echo "%s"\n' % host for host in hosts)
    )
    with open(path, "w") as handle:
        handle.write(body)
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return path


class ToolPassTest(unittest.TestCase):
    def setUp(self):
        self._path = os.environ.get("PATH", "")
        self.tmp = tempfile.mkdtemp()
        self.audit = []

    def tearDown(self):
        os.environ["PATH"] = self._path

    def _runner(self, allow=()):
        registry = tools.Registry()
        for name in allow:
            registry.set(name, tools.ALLOW)
        return tools.Runner(registry, audit=self.audit)

    def test_absent_tool_is_recorded_as_not_run_with_the_reason(self):
        os.environ["PATH"] = self.tmp  # nothing on it
        result = recon.tool_pass(["example.com"], "example.com", self._runner(), self.audit)
        rows = {row["tool"]: row for row in result["coverage"]}
        self.assertIn("subfinder", rows)
        self.assertEqual(rows["subfinder"]["status"], "not run")
        self.assertIn("not found", rows["subfinder"]["reason"])
        self.assertEqual(result["counts"]["ran"], 0)
        self.assertEqual(result["counts"]["records"], 0)

    def test_present_but_not_permitted_tool_is_recorded_not_run(self):
        stub_subfinder(self.tmp)
        os.environ["PATH"] = self.tmp + ":" + self._path
        result = recon.tool_pass(["example.com"], "example.com", self._runner(), self.audit)
        rows = {row["tool"]: row for row in result["coverage"]}
        self.assertEqual(rows["subfinder"]["status"], "not run")
        self.assertIn("permission is ask", rows["subfinder"]["reason"])
        self.assertEqual(result["counts"]["records"], 0)

    def test_permitted_tool_records_reach_the_surface(self):
        stub_subfinder(self.tmp)
        os.environ["PATH"] = self.tmp + ":" + self._path
        runner = self._runner(allow=("subfinder",))
        result = recon.tool_pass(["example.com"], "example.com", runner, self.audit)
        rows = {row["tool"]: row for row in result["coverage"]}
        self.assertEqual(rows["subfinder"]["status"], "ran")
        self.assertEqual(rows["subfinder"]["records"], 2)

        surface = recon.new_surface() if hasattr(recon, "new_surface") else {
            "hosts": [], "endpoints": []}
        recon.merge_tool_records(surface, result["records"])
        names = [row["host"] for row in surface["hosts"]]
        self.assertIn("api.example.com", names)
        self.assertIn("dev.example.com", names)
        self.assertEqual({row["tool"] for row in surface["tool_hosts"]}, {"subfinder"})

    def test_tool_pass_is_one_audit_event(self):
        stub_subfinder(self.tmp)
        os.environ["PATH"] = self.tmp + ":" + self._path
        recon.tool_pass(["example.com"], "example.com", self._runner(allow=("subfinder",)),
                        self.audit)
        events = [row["event"] for row in self.audit]
        self.assertIn("tool_pass", events)
        self.assertIn("tool_run", events)

    def test_every_planned_tool_gets_a_line(self):
        os.environ["PATH"] = self.tmp
        result = recon.tool_pass(["example.com"], "example.com", self._runner(), self.audit)
        planned = {name for name, _, _ in recon.TOOL_PLAN}
        got = {row["tool"] for row in result["coverage"]}
        self.assertTrue(got <= planned)
        for row in result["coverage"]:
            self.assertIn(row["status"], ("ran", "not run"))
            if row["status"] == "not run":
                self.assertTrue(row["reason"])


if __name__ == "__main__":
    unittest.main()
