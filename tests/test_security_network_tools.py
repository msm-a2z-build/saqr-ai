"""The engine's network tools, measured on what the binaries really printed.

Every file under `fixtures/real/` was produced by the release binary on this machine on
10 December 2026: nmap 7.95 built from source here, httpx v1.13.1, nuclei v3.11.1 and
subfinder v2.17.0 from their release archives. The subfinder file is the first 200 lines of a
25,108-line answer, cut so the fixture stays small; the test asserts on the lines that are here.

The point of testing against recorded real output is that a parser is only as good as the shape
it was written against, and a hand-typed sample is the shape the author had in mind rather than
the shape the tool emits.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security import installer, runner  # noqa: E402
from scopeproof import tools as module_tools  # noqa: E402

REAL = Path(__file__).resolve().parent / "fixtures" / "real"


def _parse(name, filename):
    text = (REAL / filename).read_text(encoding="utf-8")
    tool = module_tools.CATALOG[name]
    return module_tools.parse(tool.parser, text)


def test_nmap_xml_from_a_real_scan_becomes_hosts_and_ports():
    records = _parse("nmap", "nmap-127.0.0.1.xml")
    hosts = [r for r in records if r["kind"] == "host"]
    ports = [r for r in records if r["kind"] == "port"]
    assert len(hosts) == 1 and hosts[0]["data"]["state"] == "up"
    assert len(ports) == 6, "the scan asked for six ports"
    open_ports = [r["data"]["port"] for r in ports if r["data"]["state"] == "open"]
    # the fixture's own port is open, and anything else this machine happened to be listening on
    # is reported as it was found: the test asserts on what the scan saw, not on a clean box
    assert 8946 in open_ports
    assert 80 not in open_ports and 22 not in open_ports
    assert all(r["data"]["protocol"] == "tcp" for r in ports)


def test_httpx_jsonl_from_a_real_probe_becomes_an_endpoint_with_its_technology():
    records = _parse("httpx", "httpx-fixture.jsonl")
    assert len(records) == 1
    data = records[0]["data"]
    assert records[0]["kind"] == "endpoint"
    assert data["status"] == 200
    assert data["webserver"].startswith("SimpleHTTP"), data["webserver"]
    assert any("Python" in str(item) for item in data["tech"]), data["tech"]


def test_nuclei_jsonl_from_a_real_scan_names_the_templates_that_matched():
    records = _parse("nuclei", "nuclei-fixture.jsonl")
    assert len(records) == 2, "two of the three shipped templates match the fixture"
    by_template = {r["data"]["template"]: r["data"] for r in records}
    assert "saqr-missing-security-header" in by_template
    assert "saqr-exposed-env-file" in by_template
    assert by_template["saqr-exposed-env-file"]["severity"] == "high"
    assert all(r["kind"] == "vulnerability" for r in records)


def test_subfinder_lines_from_a_real_run_become_host_records():
    records = _parse("subfinder", "subfinder-example.com.txt")
    assert len(records) == 200, "one record per line the tool printed"
    assert all(r["kind"] == "host" for r in records)
    assert all(r["data"]["name"].endswith("example.com") for r in records)


def test_the_identity_check_reads_the_whole_banner_not_its_first_line():
    """A real projectdiscovery httpx prints its name seven lines into the banner.

    Reading only the first line rejected the genuine binary, which would have stopped the tool
    running and left a silent gap in the coverage record. This is that defect, pinned.
    """
    banner = ("\n    __    __  __       _  __\n   / /_  / /_/ /_____ | |/ /\n"
              "  / __ \\/ __/ __/ __ \\|   /\n / / / / /_/ /_/ /_/ /   |\n"
              "/_/ /_/\\__/\\__/ .___/_/|_|\n             /_/\n\n\t\tprojectdiscovery.io\n\n"
              "[INF] Current Version: v1.13.1\n")
    row = {"tool": "httpx", "path": "/home/sandbox/nawa-bin/httpx/httpx",
           "version_output": banner.splitlines()[0], "full_output": banner, "version": "1.13.1"}
    ok, why = installer.identity_ok("httpx", row)
    assert ok is True and why == ""

    python_client = {"tool": "httpx", "path": "/usr/local/bin/httpx",
                     "version_output": "0.27.0", "full_output": "0.27.0", "version": "0.27.0"}
    ok, why = installer.identity_ok("httpx", python_client)
    assert ok is False and "projectdiscovery" in why


def test_the_catalog_carries_the_arguments_that_make_a_tool_parseable():
    """Without these a tool runs, prints prose, and the parser reports a clean scan."""
    assert "-oX" in module_tools.CATALOG["nmap"].machine_args
    assert module_tools.CATALOG["nmap"].target_flag == ""
    assert module_tools.CATALOG["httpx"].target_flag == "-u", "a bare argument is an input list"
    assert module_tools.CATALOG["nuclei"].target_flag == "-u"
    assert module_tools.CATALOG["subfinder"].target_flag == "-d"
    assert "-json" in module_tools.CATALOG["httpx"].machine_args
    assert "-jsonl" in module_tools.CATALOG["nuclei"].machine_args


def test_the_command_a_tool_receives_is_the_shape_its_parser_reads(tmp_path):
    """A fake binary records its argv, so the argument order is checked and not assumed."""
    record = tmp_path / "argv.txt"
    script = tmp_path / "fake_tool"
    script.write_text("#!/bin/sh\nprintf '%s\\n' \"$@\" > " + str(record) + "\n", encoding="utf-8")
    script.chmod(0o755)

    tool = module_tools.Tool(name="fake", category="test", binary=str(script), parser="text",
                             required_args=("target",), optional_args=("ports",),
                             machine_args=("--json",), target_flag="-u")
    registry = module_tools.Registry(catalog={"fake": tool}, permissions={"fake": "allow"})
    result = module_tools.Runner(registry).run("fake", {"target": "http://h/",
                                                       "ports": ["-p", "80,443"]},
                                              target="http://h/")
    assert result["ok"] is True
    argv = record.read_text(encoding="utf-8").split()
    assert argv == ["--json", "-p", "80,443", "-u", "http://h/"], argv


def test_the_scope_is_asked_about_the_url_even_when_the_binary_is_handed_a_host():
    asked = []

    class Gate:
        def check(self, target):
            asked.append(target)
            return type("V", (), {"allowed": True, "reason": ""})()

    quiet = Path(__file__).resolve().parent / "fixtures" / "real" / "noop_tool.sh"
    tool = module_tools.Tool(name="fake2", category="test", binary=str(quiet),
                             parser="text", required_args=("target",), sends_traffic=True)
    registry = module_tools.Registry(catalog={"fake2": tool}, permissions={"fake2": "allow"})
    module_tools.Runner(registry, gate=Gate()).run(
        "fake2", {"target": "127.0.0.1"}, target="127.0.0.1",
        gate_target="http://127.0.0.1:8941/")
    assert asked == ["http://127.0.0.1:8941/"]


def test_what_each_tool_is_given_for_a_url_with_an_odd_port():
    args = runner._tool_args("nmap", "http://127.0.0.1:8941/")
    assert args["target"] == "127.0.0.1", "nmap will not resolve a URL"
    assert "8941" in args["ports"][1].split(","), "the port the run was signed for is scanned"
    assert runner._tool_args("httpx", "http://127.0.0.1:8941/")["target"] == "http://127.0.0.1:8941/"
    assert runner._tool_args("subfinder", "https://shop.example.com/")["target"] == "shop.example.com"
    nuclei_args = runner._tool_args("nuclei", "http://127.0.0.1:8941/")
    if runner.NUCLEI_TEMPLATES.is_dir():
        assert nuclei_args["templates"][0] == "-t"


def test_a_tool_with_nothing_to_do_says_so_instead_of_failing():
    reason = runner._skip_reason("subfinder", "http://127.0.0.1:8941/")
    assert "address, not a domain name" in reason
    assert runner._skip_reason("subfinder", "https://shop.example.com/") == ""
    assert runner._skip_reason("nmap", "http://127.0.0.1:8941/") == ""


def test_the_shipped_nuclei_templates_are_valid_yaml_with_the_ids_we_report():
    import re

    directory = runner.NUCLEI_TEMPLATES
    assert directory.is_dir(), "the templates ship with the package"
    ids = set()
    for path in sorted(directory.glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        match = re.search(r"^id:\s*(\S+)$", text, re.M)
        assert match, path.name + " has no id"
        ids.add(match.group(1))
        assert "info:" in text and "http:" in text, path.name
        assert "matchers:" in text, path.name
    assert ids == {"saqr-missing-security-header", "saqr-exposed-env-file",
                   "saqr-directory-listing"}


# ------------------------------------------------ finding the tools an operator installed

def _stub(directory, name, version_output, marker_line=""):
    """A binary that answers its version command, in a directory the operator chose."""
    path = directory / name
    body = "#!/bin/sh\necho '" + (marker_line + "\n" if marker_line else "") + version_output + "'\n"
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)
    return path


def test_a_tool_installed_off_path_is_found_when_the_operator_names_its_directory(tmp_path, monkeypatch):
    """The probe has to look where the operator put the tool, not only where PATH happens to point.

    This is the defect that made a machine with nmap in ~/nawa-bin report it absent: the probe asked
    PATH, PATH did not include the directory, and the answer read as "not installed".
    """
    stub = _stub(tmp_path, "nmap", "Nmap version 9.99 ( https://nmap.org )")
    monkeypatch.setenv("SAQR_TOOL_PATH", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    row = installer.probe("nmap")

    assert row["present"] is True, row
    assert row["path"] == str(stub), row["path"]
    assert row["version"] == "9.99", row["version"]
    identified, why = installer.identity_ok("nmap", row)
    assert identified is True, why


def test_naming_the_directory_also_lets_the_module_see_the_tool(tmp_path, monkeypatch):
    """The probe is not the only reader of PATH: the module the engine runs through asks which too.

    A probe that found the tool while the module still could not would be a worse lie than the one
    this fixes, so the directory the operator names is put on PATH for the whole process.
    """
    import shutil

    stub = _stub(tmp_path, "nuclei", "Nuclei Engine Version: v9.9.9",
                 marker_line="[INF] Nuclei Engine")
    monkeypatch.setenv("SAQR_TOOL_PATH", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    added = installer.ensure_path()
    registry = module_tools.Registry(permissions={})

    assert str(tmp_path) in added, added
    assert shutil.which("nuclei") == str(stub)
    assert registry.present("nuclei") is True, "the module cannot see a tool the probe found"


def test_a_wrong_binary_off_path_is_still_refused(tmp_path, monkeypatch):
    """Finding a binary is not believing it: the identity check decides, wherever it lives."""
    _stub(tmp_path, "httpx", "Usage: httpx [OPTIONS] URL")
    monkeypatch.setenv("SAQR_TOOL_PATH", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    row = installer.probe("httpx")
    identified, why = installer.identity_ok("httpx", row)

    assert row["present"] is True
    assert identified is False
    assert "projectdiscovery" in why, why


def test_the_operators_own_layout_is_searched_without_any_environment(tmp_path, monkeypatch):
    """~/nawa-bin/<tool>/<tool> is where this product's own install notes put the binaries."""
    home = tmp_path / "home"
    (home / "nawa-bin" / "nmap").mkdir(parents=True)
    _stub(home / "nawa-bin" / "nmap", "nmap", "Nmap version 9.98 ( https://nmap.org )")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("SAQR_TOOL_PATH", raising=False)
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    row = installer.probe("nmap")

    assert row["present"] is True, row
    assert row["path"] == str(home / "nawa-bin" / "nmap" / "nmap"), row["path"]


def test_a_coloured_version_banner_reports_the_version_and_not_a_fragment(tmp_path, monkeypatch):
    """A release binary writes colour into its own banner, between the digits of its version.

    The real nuclei banner arrives as "v3.\x1b[0m11.1" and the first number in it reads 11.1, which
    is not a version anybody shipped. The colour is stripped before the version is read.
    """
    stub = tmp_path / "nuclei"
    stub.write_text("#!/bin/sh\nprintf '[\\033[34mINF\\033[0m] Nuclei Engine Version: v3.\\033[0m11.1\\n'\n",
                    encoding="utf-8")
    stub.chmod(0o755)
    monkeypatch.setenv("SAQR_TOOL_PATH", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")

    row = installer.probe("nuclei")

    assert row["version"] == "3.11.1", row["version"]
    assert "\x1b" not in row["version_output"], row["version_output"]
