"""The tool registry: permissions, scope, parsing, limits and the execution history."""
import json
import os
import stat
import tempfile
import unittest

from scopeproof import tools as T
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import Store
from scopeproof.scope import ScopeGate

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <status state="up"/>
    <address addr="93.184.216.34" addrtype="ipv4"/>
    <hostnames><hostname name="example.com"/></hostnames>
    <ports>
      <port protocol="tcp" portid="443">
        <state state="open"/>
        <service name="https" product="nginx" version="1.18.0"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

NUCLEI = "\n".join([
    json.dumps({"template-id": "CVE-2021-44228", "info": {"name": "Log4j RCE",
                                                         "severity": "critical"},
                "host": "https://example.com", "matched-at": "https://example.com/login",
                "matcher-name": "dns"}),
    json.dumps({"template-id": "tech-detect", "info": {"name": "nginx", "severity": "info"},
                "host": "https://example.com", "matched-at": "https://example.com/"}),
])

HTTPX = "\n".join([
    json.dumps({"url": "https://example.com/", "status_code": 200, "title": "Example",
                "webserver": "nginx", "tech": ["Nginx", "PHP"], "host": "example.com"}),
])

SEMGREP = json.dumps({"results": [
    {"check_id": "python.lang.security.audit.exec", "path": "app.py",
     "start": {"line": 12}, "extra": {"severity": "ERROR", "message": "exec on input"}}]})

TRIVY = json.dumps({"Results": [{"Target": "img:latest", "Vulnerabilities": [
    {"VulnerabilityID": "CVE-2023-0001", "PkgName": "openssl", "InstalledVersion": "1.1.1",
     "FixedVersion": "3.0.0", "Severity": "HIGH", "Title": "openssl issue"}]}]})


def public(host, port=None):
    return [(2, 1, 6, "", ("93.184.216.34", 0))]


def engagement():
    entry = ScopeEntry(host="example.com", schemes=["https"], ports=[443], paths=["/"])
    return Engagement.new("Client", "Engagement", "Owner", "AUTH-1", [entry])


def fake_binary(tmp, body, name="fake-tool"):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("#!/bin/sh\n" + body + "\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
    return path


def registry_with(path, parser="nuclei_jsonl", permission=T.ALLOW, sends_traffic=False):
    tool = T.Tool(name="fake", category="scan", binary=path, parser=parser,
                  permission=permission, sends_traffic=sends_traffic,
                  required_args=("target",), optional_args=("flags",))
    return T.Registry(catalog={"fake": tool})


class RegistryTests(unittest.TestCase):
    def test_an_unlisted_tool_is_denied_by_default(self):
        registry = T.Registry()
        self.assertEqual(registry.permission("something-else"), T.DENY)
        with self.assertRaises(T.ToolRefused):
            registry.get("something-else")

    def test_permissions_can_be_set_and_must_be_known_words(self):
        registry = T.Registry()
        registry.set("nmap", T.ALLOW)
        self.assertTrue(registry.may_run("nmap"))
        with self.assertRaises(ValueError):
            registry.set("nmap", "maybe")

    def test_every_catalog_entry_has_a_parser_that_exists(self):
        for name, tool in T.CATALOG.items():
            self.assertIn(tool.parser, T.PARSERS, name)

    def test_external_tools_state_how_to_install_them(self):
        for name, tool in T.CATALOG.items():
            if tool.builtin:
                continue
            self.assertTrue(tool.install_hint, name)

    def test_a_tool_without_a_binary_is_not_reported_as_present(self):
        registry = T.Registry()
        self.assertFalse(registry.present("ghidra"))
        self.assertFalse(registry.present("zap"))
        probe = registry.probe("ghidra")
        self.assertFalse(probe["healthy"])
        self.assertIn("no binary configured", probe["reason"])

    def test_builtins_are_present_and_healthy(self):
        registry = T.Registry()
        self.assertTrue(registry.present("recon.map"))
        self.assertEqual(registry.probe("intel.query")["version"], "in-package")

    def test_a_binary_that_is_a_different_program_is_not_counted(self):
        # a real case: /usr/local/bin/httpx is the python http client
        registry = T.Registry()
        probe = registry.probe("httpx")
        if probe.get("path") and "projectdiscovery" not in (probe.get("version") or "").lower():
            self.assertFalse(probe["healthy"])
            self.assertIn("different program", probe["reason"])

    def test_discovery_separates_present_from_absent(self):
        found = T.Registry().discover()
        self.assertIn("recon.map", found["present"])
        self.assertIn("nmap", found["absent"])
        self.assertEqual(found["present_count"] + found["absent_count"], len(T.CATALOG))

    def test_describe_carries_permission_and_presence(self):
        payload = T.Registry().describe()
        row = [r for r in payload["tools"] if r["name"] == "recon.map"][0]
        self.assertEqual(row["permission"], T.ALLOW)
        self.assertTrue(row["present"])


class ParserTests(unittest.TestCase):
    def test_nmap_xml_becomes_host_and_port_records(self):
        records = T.parse("nmap_xml", NMAP_XML)
        kinds = [r["kind"] for r in records]
        self.assertEqual(kinds, ["host", "port"])
        port = records[1]["data"]
        self.assertEqual(port["port"], 443)
        self.assertEqual(port["service"], "https")
        self.assertEqual(port["product"], "nginx")

    def test_nuclei_jsonl_becomes_vulnerability_records(self):
        records = T.parse("nuclei_jsonl", NUCLEI)
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["data"]["severity"], "critical")
        self.assertEqual(records[0]["data"]["template"], "CVE-2021-44228")

    def test_httpx_jsonl_keeps_status_and_tech(self):
        record = T.parse("httpx_jsonl", HTTPX)[0]
        self.assertEqual(record["kind"], "endpoint")
        self.assertEqual(record["data"]["status"], 200)
        self.assertEqual(record["data"]["tech"], ["Nginx", "PHP"])

    def test_subfinder_lines_become_hosts(self):
        records = T.parse("lines_hosts", "a.example.com\nb.example.com\n")
        self.assertEqual([r["data"]["name"] for r in records],
                         ["a.example.com", "b.example.com"])

    def test_semgrep_json_becomes_findings(self):
        record = T.parse("semgrep_json", SEMGREP)[0]
        self.assertEqual(record["kind"], "finding")
        self.assertEqual(record["data"]["line"], 12)

    def test_trivy_json_becomes_vulnerabilities(self):
        record = T.parse("trivy_json", TRIVY)[0]
        self.assertEqual(record["data"]["id"], "CVE-2023-0001")

    def test_unknown_parser_is_an_input_error(self):
        with self.assertRaises(T.ToolInputError):
            T.parse("nope", "x")

    def test_unreadable_output_is_a_tool_failure_not_a_crash(self):
        with self.assertRaises(T.ToolFailed):
            T.parse("nmap_xml", "<not-xml")
        # a malformed line in jsonl is skipped, not raised: one bad line must not lose
        # the good ones around it
        self.assertEqual(T.parse("nuclei_jsonl", "{oops"), [])

    def test_every_record_carries_a_known_kind(self):
        for parser, text in (("nmap_xml", NMAP_XML), ("nuclei_jsonl", NUCLEI),
                             ("httpx_jsonl", HTTPX), ("semgrep_json", SEMGREP),
                             ("trivy_json", TRIVY), ("text", "hello")):
            for record in T.parse(parser, text):
                self.assertIn(record["kind"], T.RECORD_KINDS)


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "evidence.db"))
        self.gate = ScopeGate(engagement(), resolver=public)
        self.bin = fake_binary(self.tmp, "cat <<'EOF'\n" + NUCLEI + "\nEOF")

    def runner(self, registry=None, approver=None, timeout=10):
        return T.Runner(registry or registry_with(self.bin), gate=self.gate,
                        store=self.store, approver=approver, timeout=timeout)

    def test_a_denied_tool_never_runs_and_is_recorded(self):
        registry = registry_with(self.bin, permission=T.DENY)
        runner = self.runner(registry)
        with self.assertRaises(T.ToolRefused):
            runner.run("fake", {"target": "https://example.com"}, engagement_id="eng-1")
        rows = self.store.tool_runs("eng-1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ok"], 0)
        self.assertIn("denied", rows[0]["reason"])

    def test_ask_without_an_approver_is_refused(self):
        runner = self.runner(registry_with(self.bin, permission=T.ASK))
        with self.assertRaises(T.ToolRefused):
            runner.run("fake", {"target": "https://example.com"}, engagement_id="eng-1")

    def test_ask_with_a_refusal_is_refused(self):
        runner = self.runner(registry_with(self.bin, permission=T.ASK),
                             approver=lambda name, args: False)
        with self.assertRaises(T.ToolRefused):
            runner.run("fake", {"target": "https://example.com"}, engagement_id="eng-1")

    def test_ask_with_an_approval_runs(self):
        seen = {}

        def approver(name, args):
            seen["name"] = name
            return True

        runner = self.runner(registry_with(self.bin, permission=T.ASK), approver=approver)
        result = runner.run("fake", {"target": "https://example.com"}, engagement_id="eng-1")
        self.assertTrue(result["ok"])
        self.assertEqual(seen["name"], "fake")
        self.assertEqual(result["record_count"], 2)

    def test_missing_required_argument_is_refused_before_running(self):
        runner = self.runner()
        with self.assertRaises(T.ToolInputError):
            runner.run("fake", {}, engagement_id="eng-1")

    def test_an_argument_the_tool_does_not_take_is_refused(self):
        runner = self.runner()
        with self.assertRaises(T.ToolInputError):
            runner.run("fake", {"target": "https://example.com", "nonsense": 1},
                       engagement_id="eng-1")

    def test_a_traffic_tool_outside_the_scope_is_refused(self):
        runner = self.runner(registry_with(self.bin, sends_traffic=True))
        with self.assertRaises(T.ToolRefused) as caught:
            runner.run("fake", {"target": "https://elsewhere.example.net/"},
                       target="https://elsewhere.example.net/", engagement_id="eng-1")
        self.assertIn("scope", str(caught.exception).lower())

    def test_a_traffic_tool_inside_the_scope_runs(self):
        runner = self.runner(registry_with(self.bin, sends_traffic=True))
        result = runner.run("fake", {"target": "https://example.com/"},
                            target="https://example.com/", engagement_id="eng-1")
        self.assertTrue(result["ok"])

    def test_a_traffic_tool_without_a_gate_is_refused(self):
        runner = T.Runner(registry_with(self.bin, sends_traffic=True), gate=None,
                          store=self.store)
        with self.assertRaises(T.ToolRefused):
            runner.run("fake", {"target": "https://example.com/"},
                       target="https://example.com/", engagement_id="eng-1")

    def test_a_missing_binary_says_how_to_install_it(self):
        tool = T.Tool(name="fake", category="scan", binary="definitely-not-here",
                      permission=T.ALLOW, parser="text", required_args=("target",),
                      install_hint="apt-get install the-thing")
        runner = self.runner(T.Registry(catalog={"fake": tool}))
        with self.assertRaises(T.ToolUnavailable) as caught:
            runner.run("fake", {"target": "x"}, engagement_id="eng-1")
        self.assertIn("apt-get install the-thing", str(caught.exception))

    def test_a_failing_tool_raises_with_its_stderr_and_records_the_failure(self):
        binary = fake_binary(self.tmp, "echo 'boom' >&2\nexit 3", name="fail-tool")
        runner = self.runner(registry_with(binary))
        with self.assertRaises(T.ToolFailed) as caught:
            runner.run("fake", {"target": "x"}, engagement_id="eng-1")
        self.assertIn("3", str(caught.exception))
        rows = self.store.tool_runs("eng-1")
        self.assertEqual(rows[0]["exit_code"], 3)
        self.assertIn("boom", rows[0]["stderr_tail"])

    def test_a_tool_that_runs_too_long_is_stopped(self):
        binary = fake_binary(self.tmp, "sleep 5", name="slow-tool")
        runner = self.runner(registry_with(binary), timeout=0.4)
        with self.assertRaises(T.ToolFailed) as caught:
            runner.run("fake", {"target": "x"}, engagement_id="eng-1")
        self.assertIn("timed out", str(caught.exception))

    def test_a_successful_run_is_in_the_history_with_its_output_digest(self):
        runner = self.runner()
        runner.run("fake", {"target": "x"}, engagement_id="eng-1")
        rows = self.store.tool_runs("eng-1", tool="fake")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ok"], 1)
        self.assertEqual(rows[0]["record_count"], 2)
        self.assertEqual(len(rows[0]["output_sha256"]), 64)

    def test_normalize_runs_nothing_and_returns_one_shape(self):
        result = T.Runner(T.Registry()).normalize("nuclei", NUCLEI)
        self.assertEqual(result["record_count"], 2)
        self.assertEqual(result["by_kind"], {"vulnerability": 2})
        self.assertEqual(len(result["output_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
