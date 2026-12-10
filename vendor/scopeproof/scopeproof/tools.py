"""The tool registry: what the platform can drive, what it may do, and one shape for results.

Spec section 23 asks for a registry with discovery, version detection, health checks, input
validation, output parsing, normalized results, execution logs, timeouts, error handling,
resource limits, per-tool permissions and an execution history. It also says a tool must not
look integrated just because its name appears in a list. So every entry here states whether
its binary is present on this machine, and a tool that is absent is refused with the reason
rather than reported as available.

Nothing in this module pretends a tool works. `probe()` actually runs the binary's version
command; `run()` actually runs the tool under a timeout and a scope gate; the parsers work on
real recorded output.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import signal
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

ALLOW, ASK, DENY = "allow", "ask", "deny"
DECISIONS = (ALLOW, ASK, DENY)

#: the record vocabulary every parser produces, so downstream code reads one shape
RECORD_KINDS = (
    "host", "port", "endpoint", "parameter", "technology", "secret",
    "vulnerability", "finding", "file", "text",
    #: a lead is something retrieved and worth testing, not something observed on the target. It has
    #: its own kind so a lead can never be counted, quoted or reported as a finding.
    "lead",
)

MAX_RECORDS = 5000
MAX_OUTPUT_BYTES = 4_000_000


class ToolError(Exception):
    pass


class ToolRefused(ToolError):
    """Permission or scope said no. Nothing was run."""


class ToolUnavailable(ToolError):
    """The binary is not on this machine. Nothing was run."""


class ToolFailed(ToolError):
    """The tool ran and did not finish cleanly."""


class ToolInputError(ToolError):
    """The arguments did not match the tool's schema. Nothing was run."""


@dataclass
class Tool:
    name: str
    category: str
    binary: str = ""
    sends_traffic: bool = False
    permission: str = ASK
    parser: str = "text"
    required_args: tuple = ()
    optional_args: tuple = ()
    install_hint: str = ""
    version_args: tuple = ("--version",)
    timeout: float = 120.0
    max_output_bytes: int = MAX_OUTPUT_BYTES
    #: arguments the runner always puts on the command line before the target, so the tool's
    #: output is the shape its parser reads. A tool whose output is meant for a person cannot be
    #: parsed, and a parser given prose reports nothing rather than reporting a clean scan.
    machine_args: tuple = ()
    #: the flag that introduces the target, when the tool does not take it as a bare argument.
    #: httpx and nuclei read a bare argument as an input *list*, and with an empty stdin they
    #: scan nothing and exit 0, which reads as a clean scan. -u makes the target explicit.
    target_flag: str = ""
    note: str = ""
    builtin: bool = False
    #: text the version output must contain, so a different program with the same name
    #: on PATH is not mistaken for the tool
    version_marker: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name, "category": self.category, "binary": self.binary,
            "builtin": self.builtin, "version_marker": self.version_marker,
            "sends_traffic": self.sends_traffic, "permission": self.permission,
            "parser": self.parser, "required_args": list(self.required_args),
            "optional_args": list(self.optional_args), "install_hint": self.install_hint,
            "timeout": self.timeout, "note": self.note,
            "machine_args": list(self.machine_args), "target_flag": self.target_flag,
        }


def _builtin(name, category, parser, permission=ALLOW, note=""):
    return Tool(name=name, category=category, binary="", sends_traffic=False,
                permission=permission, parser=parser, note=note, builtin=True)


#: What the platform knows how to drive. Absent binaries are still listed, with the honest
#: install hint, because a registry that hides them cannot answer "is this integrated?".
CATALOG = {
    # -- built in, part of this package ---------------------------------
    "http.fetch": _builtin("http.fetch", "http", "exchange", ALLOW,
                           "one gated request through scopeproof.httpclient"),
    "recon.map": _builtin("recon.map", "recon", "recon_surface", ALLOW,
                          "crawl inside the scope and map hosts, endpoints, parameters, "
                          "technologies and secrets in page source"),
    "browser.map": _builtin("browser.map", "browser", "browser_flows", ASK,
                            "drive a real browser over the scope and map flows"),
    "intel.query": _builtin("intel.query", "intel", "intel_match", ALLOW,
                            "query the local CVE index"),
    # -- external, network ---------------------------------------------
    "nmap": Tool("nmap", "network", "nmap", sends_traffic=True, permission=ASK,
                 parser="nmap_xml", required_args=("target",),
                 optional_args=("ports", "flags"),
                 machine_args=("-sT", "-Pn", "-oX", "-"), target_flag="",
                 # -sT is a connect scan: it needs no raw socket, so it runs as an ordinary
                 # user. -Pn skips host discovery, which a container or a firewall otherwise
                 # answers with "host seems down" for a host that is up.
                 install_hint="apt-get install nmap (needs root for -sS; -sT works without)",
                 note="service and port discovery"),
    "httpx": Tool("httpx", "recon", "httpx", sends_traffic=True, permission=ASK,
                  parser="httpx_jsonl", required_args=("target",),
                  optional_args=("flags",), version_marker="projectdiscovery",
                  machine_args=("-json", "-silent", "-no-color"), target_flag="-u",
                  install_hint="go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
                  note="http probing and tech detection; projectdiscovery httpx, not the "
                       "python httpx package"),
    "subfinder": Tool("subfinder", "recon", "subfinder", sends_traffic=False, permission=ASK,
                      parser="lines_hosts", required_args=("domain",),
                      optional_args=("flags",),
                      machine_args=("-silent",), target_flag="-d",
                      install_hint="go install github.com/projectdiscovery/subfinder/v2/cmd/"
                                   "subfinder@latest",
                      note="passive subdomain enumeration; it queries third-party sources, "
                           "so it is not scope gated but it is logged"),
    "nuclei": Tool("nuclei", "scan", "nuclei", sends_traffic=True, permission=ASK,
                   parser="nuclei_jsonl", required_args=("target",),
                   optional_args=("templates", "severity", "flags"),
                   machine_args=("-jsonl", "-silent", "-no-color", "-disable-update-check"),
                   target_flag="-u",
                   install_hint="go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
                   note="template scanning; templates are downloaded from the internet the "
                        "first time"),
    "semgrep": Tool("semgrep", "code", "semgrep", sends_traffic=False, permission=ALLOW,
                    parser="semgrep_json", required_args=("path",), optional_args=("config",),
                    install_hint="pip install semgrep",
                    note="static analysis of source the engagement covers"),
    "trivy": Tool("trivy", "cloud", "trivy", sends_traffic=False, permission=ALLOW,
                  parser="trivy_json", required_args=("target",), optional_args=("flags",),
                  install_hint="apt-get install trivy, or the release binary",
                  note="image and filesystem vulnerability scanning"),
    # -- external, listed by the spec, not usable on this machine --------
    "codeql": Tool("codeql", "code", "codeql", permission=DENY, parser="text",
                   required_args=("database",), install_hint="needs the CodeQL CLI bundle "
                   "plus a build step per language; not installed here",
                   note="deep code analysis"),
    "afl++": Tool("afl++", "fuzzing", "afl-fuzz", permission=DENY, parser="text",
                  required_args=("target",), install_hint="apt-get install afl++",
                  note="coverage-guided fuzzing; needs a harness per target"),
    "libfuzzer": Tool("libfuzzer", "fuzzing", "", permission=DENY, parser="text",
                      required_args=("target",), install_hint="ships with clang; no clang on "
                      "this machine", note="in-process fuzzing, compiled in"),
    "atheris": Tool("atheris", "fuzzing", "", permission=DENY, parser="text",
                    required_args=("target",), install_hint="pip install atheris (needs clang)",
                    note="python fuzzing"),
    "mobsf": Tool("mobsf", "mobile", "", permission=DENY, parser="text",
                  required_args=("target",), install_hint="docker image, or a python install "
                  "with heavy dependencies; no docker here", note="mobile app analysis"),
    "jadx": Tool("jadx", "mobile", "jadx", permission=DENY, parser="text",
                 required_args=("target",), install_hint="release zip, needs a JRE",
                 note="dex to java"),
    "apktool": Tool("apktool", "mobile", "apktool", permission=DENY, parser="text",
                    required_args=("target",), install_hint="release jar, needs a JRE",
                    note="apk unpacking"),
    "ghidra": Tool("ghidra", "binary", "", permission=DENY, parser="text",
                   required_args=("target",), install_hint="needs a JDK and about 1 GB of RAM "
                   "for the headless analyser; this machine has 2 GB total", note="decompiler"),
    "radare2": Tool("radare2", "binary", "r2", permission=DENY, parser="text",
                    required_args=("target",), install_hint="git clone and build, or a release "
                    "package", note="binary analysis"),
    "wireshark": Tool("wireshark", "network", "tshark", permission=DENY, parser="text",
                      required_args=("interface",), install_hint="apt-get install tshark",
                      note="packet capture; needs capture privileges"),
    "prowler": Tool("prowler", "cloud", "prowler", permission=DENY, parser="text",
                    required_args=("provider",), install_hint="pip install prowler",
                    note="cloud posture scanning; needs credentials for the account"),
    "scoutsuite": Tool("scoutsuite", "cloud", "scout", permission=DENY, parser="text",
                       required_args=("provider",), install_hint="pip install scoutsuite",
                       note="multi-cloud auditing"),
    "zap": Tool("zap", "scan", "", permission=DENY, parser="text",
                required_args=("target",), install_hint="needs the ZAP daemon and a JRE; "
                "not installed here", note="web app scanner"),
}


# --------------------------------------------------------------------- registry
#: the shape a control plane reads when it registers this machine
CAPABILITY_SCHEMA = "scopeproof.capabilities/1"


def machine_facts() -> dict:
    """What this machine is, as the probe sees it. Nothing here is inferred."""
    facts = {
        "os": platform.system().lower() or "",
        "release": platform.release(),
        "arch": platform.machine(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count() or 0,
        "root": (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
        "display": bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")),
    }
    memory_kb = 0
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    memory_kb = int(line.split()[1])
                    break
    except OSError:
        memory_kb = 0
    facts["memory_mb"] = int(memory_kb / 1024) if memory_kb else 0
    try:
        usage = shutil.disk_usage(os.getcwd())
        facts["disk_free_gb"] = round(usage.free / (1024 ** 3), 1)
    except OSError:
        facts["disk_free_gb"] = 0
    return facts


class Registry:
    """Per-tool permissions with a default for anything unlisted."""

    def __init__(self, catalog=None, permissions=None, default=DENY):
        if default not in DECISIONS:
            raise ValueError("default must be allow, ask or deny")
        self.catalog = dict(catalog or CATALOG)
        self.default = default
        self.overrides = {}
        #: worker id -> the tool names that worker declared it can run
        self.workers = {}
        for name, decision in (permissions or {}).items():
            self.set(name, decision)

    # -- permissions ---------------------------------------------------
    def permission(self, name: str) -> str:
        if name in self.overrides:
            return self.overrides[name]
        tool = self.catalog.get(name)
        if tool is None:
            return self.default
        return tool.permission

    def set(self, name: str, decision: str) -> None:
        if decision not in DECISIONS:
            raise ValueError("permission must be allow, ask or deny")
        self.overrides[name] = decision

    def may_run(self, name: str) -> bool:
        return self.permission(name) == ALLOW

    # -- catalog -------------------------------------------------------
    def get(self, name: str) -> Tool:
        tool = self.catalog.get(name)
        if tool is None:
            raise ToolRefused(f"tool {name!r} is not in the registry, so it is not allowed")
        return tool

    def names(self) -> list:
        return sorted(self.catalog)

    def describe(self) -> dict:
        rows = []
        for name in self.names():
            tool = self.get(name)
            row = tool.to_dict()
            row["permission"] = self.permission(name)
            row["present"] = self.present(name)
            rows.append(row)
        return {"count": len(rows), "default": self.default, "tools": rows}

    # -- discovery -----------------------------------------------------
    def present(self, name: str) -> bool:
        tool = self.catalog.get(name)
        if tool is None:
            return False
        if tool.builtin:
            return True
        if not tool.binary:
            return False
        if tool.version_marker:
            return self.probe(name).get("healthy", False)
        return shutil.which(tool.binary) is not None

    # -- workers -------------------------------------------------------
    def declare_worker(self, worker_id: str, tools) -> None:
        """Record what a named worker says it can run. An empty declaration is a claim too."""
        self.workers[str(worker_id)] = sorted({str(name) for name in (tools or [])})

    def load_workers(self, path: str) -> dict:
        """Read the declarations a control plane wrote: {"w1": ["nmap", "nuclei"], ...}."""
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
        if not isinstance(payload, dict):
            raise ValueError("worker declarations must be an object of id -> tool names")
        for worker_id, names in payload.items():
            if isinstance(names, dict):  # allow {"tools": [...]} as well as a bare list
                names = names.get("tools") or []
            self.declare_worker(worker_id, names)
        return dict(self.workers)

    def worker_declares(self, worker_id: str, name: str) -> bool:
        return name in self.workers.get(str(worker_id), [])

    # -- the capability manifest ---------------------------------------
    def manifest(self) -> dict:
        """One machine-readable payload a control plane can register without reading prose."""
        tools = []
        for name in self.names():
            probe = self.probe(name)
            tool = self.get(name)
            tools.append({
                "name": name,
                "present": bool(probe.get("present")),
                "healthy": bool(probe.get("healthy")),
                "version": probe.get("version", ""),
                "path": probe.get("path", ""),
                "reason": probe.get("reason", ""),
                "install_hint": probe.get("install_hint", ""),
                "permission": self.permission(name),
                "category": tool.category,
                "sends_traffic": tool.sends_traffic,
                "builtin": tool.builtin,
                "parser": tool.parser,
            })
        present = [row["name"] for row in tools if row["present"]]
        return {
            "schema": CAPABILITY_SCHEMA,
            "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "machine": machine_facts(),
            "tools": tools,
            "workers": {worker: {"tools": names} for worker, names in self.workers.items()},
            "counts": {"tools": len(tools), "present": len(present),
                       "absent": len(tools) - len(present)},
        }

    def discover(self) -> dict:
        found, missing = {}, {}
        for name in self.names():
            (found if self.present(name) else missing)[name] = self.permission(name)
        return {"present": found, "absent": missing,
                "present_count": len(found), "absent_count": len(missing)}

    def probe(self, name: str, timeout: float = 10.0) -> dict:
        """Run the tool's own version command. This is the health check."""
        tool = self.get(name)
        if tool.builtin:
            return {"tool": name, "kind": "builtin", "present": True, "version": "in-package",
                    "healthy": True, "note": tool.note}
        if not tool.binary:
            return {"tool": name, "present": False, "healthy": False, "version": "",
                    "reason": "no binary configured for this tool",
                    "install_hint": tool.install_hint}
        path = shutil.which(tool.binary)
        if path is None:
            return {"tool": name, "present": False, "healthy": False,
                    "version": "", "reason": "binary not found on PATH",
                    "install_hint": tool.install_hint}
        started = time.time()
        try:
            proc = subprocess.run([path, *tool.version_args], capture_output=True, text=True,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"tool": name, "present": True, "healthy": False, "version": "",
                    "reason": f"version command timed out after {timeout}s"}
        except OSError as exc:
            return {"tool": name, "present": True, "healthy": False, "version": "",
                    "reason": str(exc)}
        raw = proc.stdout or proc.stderr or ""
        lines = raw.strip().splitlines()
        version = lines[0].strip() if lines else ""
        healthy = proc.returncode == 0
        reason = ""
        if tool.version_marker and tool.version_marker.lower() not in raw.lower():
            healthy = False
            reason = (f"{path} answers to the name {tool.binary} but is not "
                      f"{tool.version_marker}; it is a different program with the same name")
        # A version string is only reported when the tool's own version command succeeded.
        # What an unhealthy binary printed is kept as raw output, never as its version: the
        # httpx name on this machine answers with a python client that is a different program.
        if not healthy and not reason:
            reason = "version command failed with exit code " + str(proc.returncode)
        return {"tool": name, "present": healthy, "healthy": healthy,
                "version": version[:120] if healthy else "",
                "raw_output": "" if healthy else version[:200],
                "exit_code": proc.returncode,
                "elapsed_ms": int((time.time() - started) * 1000), "path": path,
                "reason": reason, "install_hint": tool.install_hint if not healthy else ""}


# --------------------------------------------------------------------- parsers
def _records(kind: str, items, cap: int = MAX_RECORDS) -> list:
    out = []
    for item in items[:cap]:
        out.append({"kind": kind, "data": item})
    return out


def parse_text(text: str, cap: int = MAX_RECORDS) -> list:
    return _records("text", [{"line": line} for line in (text or "").splitlines()[:cap]], cap)


def parse_nmap_xml(text: str, cap: int = MAX_RECORDS) -> list:
    root = ET.fromstring(text)
    out = []
    for host in root.iter("host"):
        address = ""
        for addr in host.iter("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                address = addr.get("addr") or ""
                break
        names = [h.get("name") for h in host.iter("hostname") if h.get("name")]
        status = host.find("status")
        out.append({"kind": "host", "data": {
            "address": address, "names": names,
            "state": (status.get("state") if status is not None else "")}})
        for port in host.iter("port"):
            state = port.find("state")
            service = port.find("service")
            out.append({"kind": "port", "data": {
                "address": address,
                "port": int(port.get("portid") or 0),
                "protocol": port.get("protocol") or "",
                "state": (state.get("state") if state is not None else ""),
                "service": (service.get("name") if service is not None else ""),
                "product": (service.get("product") if service is not None else ""),
                "version": (service.get("version") if service is not None else ""),
            }})
    return out[:cap]


def parse_nuclei_jsonl(text: str, cap: int = MAX_RECORDS) -> list:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        out.append({"kind": "vulnerability", "data": {
            "template": item.get("template-id") or item.get("templateID") or "",
            "name": info.get("name") or "",
            "severity": (info.get("severity") or "").lower(),
            "host": item.get("host") or "",
            "matched_at": item.get("matched-at") or item.get("matched") or "",
            "matcher": item.get("matcher-name") or "",
            "type": item.get("type") or "",
        }})
    return out[:cap]


def parse_httpx_jsonl(text: str, cap: int = MAX_RECORDS) -> list:
    out = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        out.append({"kind": "endpoint", "data": {
            "url": item.get("url") or "",
            "status": item.get("status_code") or item.get("status-code"),
            "title": item.get("title") or "",
            "webserver": item.get("webserver") or "",
            "tech": item.get("tech") or item.get("technologies") or [],
            "host": item.get("host") or "",
        }})
    return out[:cap]


def parse_lines_hosts(text: str, cap: int = MAX_RECORDS) -> list:
    return _records("host", [{"name": line.strip()} for line in (text or "").splitlines()
                             if line.strip()], cap)


def parse_semgrep_json(text: str, cap: int = MAX_RECORDS) -> list:
    payload = json.loads(text or "{}")
    out = []
    for result in (payload.get("results") or [])[:cap]:
        extra = result.get("extra") or {}
        start = (result.get("start") or {}).get("line")
        out.append({"kind": "finding", "data": {
            "rule": result.get("check_id") or "",
            "path": result.get("path") or "",
            "line": start,
            "severity": (extra.get("severity") or "").lower(),
            "message": extra.get("message") or "",
        }})
    return out


def parse_trivy_json(text: str, cap: int = MAX_RECORDS) -> list:
    payload = json.loads(text or "{}")
    out = []
    for target in payload.get("Results") or []:
        for vuln in target.get("Vulnerabilities") or []:
            out.append({"kind": "vulnerability", "data": {
                "id": vuln.get("VulnerabilityID") or "",
                "package": vuln.get("PkgName") or "",
                "installed": vuln.get("InstalledVersion") or "",
                "fixed": vuln.get("FixedVersion") or "",
                "severity": (vuln.get("Severity") or "").lower(),
                "target": target.get("Target") or "",
                "title": vuln.get("Title") or "",
            }})
    return out[:cap]


def parse_exchange(text: str, cap: int = MAX_RECORDS) -> list:
    payload = json.loads(text or "{}")
    return [{"kind": "endpoint", "data": {
        "url": payload.get("url") or "", "status": payload.get("status"),
        "method": payload.get("method") or "GET",
    }}][:cap]


def parse_recon_surface(text: str, cap: int = MAX_RECORDS) -> list:
    payload = json.loads(text or "{}")
    out = []
    for host in payload.get("hosts") or []:
        out.append({"kind": "host", "data": host if isinstance(host, dict) else {"name": host}})
    for endpoint in payload.get("endpoints") or []:
        out.append({"kind": "endpoint",
                    "data": endpoint if isinstance(endpoint, dict) else {"url": endpoint}})
    for tech in payload.get("technologies") or []:
        out.append({"kind": "technology",
                    "data": tech if isinstance(tech, dict) else {"name": tech}})
    for secret in payload.get("secrets") or []:
        out.append({"kind": "secret", "data": secret if isinstance(secret, dict)
                    else {"match": secret}})
    for param in payload.get("parameters") or []:
        out.append({"kind": "parameter", "data": param if isinstance(param, dict)
                    else {"name": param}})
    return out[:cap]


def parse_browser_flows(text: str, cap: int = MAX_RECORDS) -> list:
    payload = json.loads(text or "{}")
    # the hunt report nests its map under "flows"; a bare map is also accepted
    flows = payload.get("flows") if isinstance(payload.get("flows"), dict) else payload
    out = []
    for page in flows.get("pages") or []:
        out.append({"kind": "endpoint", "data": page if isinstance(page, dict)
                    else {"url": page}})
    for endpoint in flows.get("endpoints") or []:
        out.append({"kind": "endpoint", "data": endpoint if isinstance(endpoint, dict)
                    else {"url": endpoint}})
    for form in flows.get("forms") or []:
        out.append({"kind": "parameter", "data": form if isinstance(form, dict)
                    else {"name": form}})
    return out[:cap]


def parse_intel_match(text: str, cap: int = MAX_RECORDS) -> list:
    payload = json.loads(text or "{}")
    out = []
    for row in payload.get("matches") or payload.get("rows") or []:
        out.append({"kind": "vulnerability", "data": row})
    return out[:cap]


PARSERS = {
    "text": parse_text,
    "nmap_xml": parse_nmap_xml,
    "nuclei_jsonl": parse_nuclei_jsonl,
    "httpx_jsonl": parse_httpx_jsonl,
    "lines_hosts": parse_lines_hosts,
    "semgrep_json": parse_semgrep_json,
    "trivy_json": parse_trivy_json,
    "exchange": parse_exchange,
    "recon_surface": parse_recon_surface,
    "browser_flows": parse_browser_flows,
    "intel_match": parse_intel_match,
}


def parse(parser: str, text: str, cap: int = MAX_RECORDS) -> list:
    fn = PARSERS.get(parser)
    if fn is None:
        raise ToolInputError(f"no parser named {parser!r}")
    try:
        records = fn(text, cap=cap)
    except (ValueError, ET.ParseError) as exc:
        raise ToolFailed(f"{parser} could not read the output: {exc}") from exc
    for record in records:
        if record.get("kind") not in RECORD_KINDS:
            raise ToolFailed(f"{parser} produced an unknown record kind "
                             f"{record.get('kind')!r}")
    return records


# --------------------------------------------------------------------- runner
class Runner:
    """Runs a tool only when the permission, the scope and the schema all allow it."""

    def __init__(self, registry: Registry, gate=None, audit=None, store=None,
                 approver=None, timeout: float = 120.0, max_records: int = MAX_RECORDS):
        self.registry = registry
        self.gate = gate
        self.audit = audit
        self.store = store
        self.approver = approver
        self.timeout = timeout
        self.max_records = max_records

    def _validate(self, tool: Tool, args: dict) -> None:
        missing = [key for key in tool.required_args if not args.get(key)]
        if missing:
            raise ToolInputError(tool.name + " needs " + ", ".join(missing))
        unknown = [key for key in args if key not in tool.required_args + tool.optional_args]
        if unknown:
            raise ToolInputError(tool.name + " does not take " + ", ".join(sorted(unknown)))

    def _record(self, row: dict) -> int:
        """Record a tool run and return its id, so what it produced can resolve to it.

        Local change, recorded in VENDORED.md: this used to return nothing, which left a caller
        holding a set of parsed records with no way to say which run produced them. It read the
        newest row back instead, and a read-back is a resolution that happens to work rather than a
        link. Returning the row id is the difference between the two.
        """
        if self.audit is not None:
            self.audit.append({"event": "tool_run", **row})
        if self.store is not None:
            return int(self.store.add_tool_run(row.get("engagement_id") or "", row))
        return 0

    def run(self, name: str, args: dict | None = None, target: str = "",
            engagement_id: str = "", worker_id: str = "", gate_target: str = "") -> dict:
        args = dict(args or {})

        def refuse(exc, reason):
            self._record({"tool": name, "ok": False, "reason": reason,
                          "engagement_id": engagement_id, "worker": worker_id})
            raise exc

        # A pinned call is only dispatched when that worker declared the tool. The refusal
        # is recorded with the worker's id, so a later coverage record can say the test was
        # skipped because no worker could run it rather than leaving a silent gap.
        if worker_id:
            if str(worker_id) not in self.registry.workers:
                refuse(ToolRefused(f"worker {worker_id} has not declared anything on this "
                                   "machine"), f"worker {worker_id} is not declared here")
            if not self.registry.worker_declares(worker_id, name):
                refuse(ToolRefused(f"worker {worker_id} did not declare {name}, so it is not "
                                   "dispatched there"),
                       f"worker {worker_id} did not declare {name}")

        decision = self.registry.permission(name)
        if decision == DENY:
            refuse(ToolRefused(f"{name} is denied by the registry"), "denied by the registry")
        if decision == ASK:
            if self.approver is None:
                refuse(ToolRefused(f"{name} needs a named human decision and none was given"),
                       "needs approval and no approver was given")
            if not self.approver(name, args):
                refuse(ToolRefused(f"{name} was not approved"), "approval refused")
        tool = self.registry.get(name)
        try:
            self._validate(tool, args)
        except ToolInputError as exc:
            refuse(exc, "input rejected: " + str(exc))
        if tool.sends_traffic:
            if not target:
                refuse(ToolInputError(f"{name} sends traffic and needs a target to check"),
                       "no target given")
            if self.gate is None:
                refuse(ToolRefused(f"{name} sends traffic and there is no scope gate"),
                       "no scope gate")
            # the scope is asked about the URL the engagement covers, which is not always the
            # argument the binary is given: nmap is handed a host and the scope names a URL
            asked = gate_target or target
            verdict = self.gate.check(asked)
            if not getattr(verdict, "allowed", False):
                reason = getattr(verdict, "reason", "") or "outside the scope"
                refuse(ToolRefused(f"{name} refused for {asked}: " + reason),
                       "scope refused: " + reason)

        started = time.time()
        if tool.builtin:
            raise ToolUnavailable(f"{name} is part of the package and has no binary to run; "
                                  "call it through its own command")
        if not tool.binary:
            raise ToolUnavailable(f"{name} has no binary configured: " + tool.install_hint)
        path = shutil.which(tool.binary)
        if path is None:
            row = {"tool": name, "ok": False, "reason": "binary not present",
                   "install_hint": tool.install_hint, "engagement_id": engagement_id,
                   "started_at": started, "worker": worker_id}
            self._record(row)
            raise ToolUnavailable(f"{name} is not installed: " + tool.install_hint)

        command = [path, *tool.machine_args]
        for key in tool.required_args + tool.optional_args:
            value = args.get(key)
            if value is None or value == "":
                continue
            if key == "target":
                continue
            # a flag that takes a separate value ("-p", "80,443") is two argv entries, not one
            # string with a space in it, which the tool would read as a single bad argument
            if isinstance(value, (list, tuple)):
                command.extend(str(part) for part in value)
            else:
                command.append(str(value))
        final = target or str(args.get("target") or "")
        if tool.target_flag:
            command.extend([tool.target_flag, final])
        else:
            command.append(final)
        command = [part for part in command if part]

        try:
            # its own session, so a timeout can take the whole process tree with it and
            # leave no orphan behind
            # stdin is /dev/null, not the caller's: a tool that reads its target list from stdin
            # would otherwise take the run's own input, and one that prompts would hang the run
            proc = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    stdin=subprocess.DEVNULL, text=True, start_new_session=True)
        except OSError as exc:
            raise ToolFailed(f"{name} could not start: {exc}") from exc
        try:
            stdout, stderr = proc.communicate(timeout=self.timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            proc.communicate()
            row = {"tool": name, "ok": False, "reason": "timeout",
                   "timeout": self.timeout, "engagement_id": engagement_id,
                   "started_at": started, "command": command, "worker": worker_id}
            self._record(row)
            raise ToolFailed(f"{name} timed out after {self.timeout}s")
        proc.stdout_text = stdout
        proc.stderr_text = stderr

        elapsed = int((time.time() - started) * 1000)
        out = stdout or ""
        truncated = len(out.encode("utf-8", "replace")) > tool.max_output_bytes
        if truncated:
            out = out.encode("utf-8", "replace")[:tool.max_output_bytes].decode("utf-8", "ignore")
        records = parse(tool.parser, out, cap=self.max_records) if proc.returncode == 0 else []
        row = {
            "tool": name, "ok": proc.returncode == 0, "exit_code": proc.returncode,
            "elapsed_ms": elapsed, "command": command,
            "output_sha256": hashlib.sha256((stdout or "").encode("utf-8", "replace")
                                            ).hexdigest(),
            "record_count": len(records), "truncated": truncated,
            "stderr_tail": (stderr or "")[-400:], "engagement_id": engagement_id,
            "started_at": started, "worker": worker_id,
        }
        run_id = self._record(row)
        if proc.returncode != 0:
            raise ToolFailed(f"{name} exited {proc.returncode}: " + (stderr or "")[-300:])
        return {"tool": name, "ok": True, "elapsed_ms": elapsed, "records": records,
                "record_count": len(records), "truncated": truncated,
                "tool_run_id": run_id,
                "exit_code": proc.returncode}

    def normalize(self, name: str, text: str) -> dict:
        """Parse recorded output into the normalized shape. Runs nothing."""
        tool = self.registry.get(name)
        records = parse(tool.parser, text, cap=self.max_records)
        by_kind = {}
        for record in records:
            by_kind[record["kind"]] = by_kind.get(record["kind"], 0) + 1
        return {"tool": name, "parser": tool.parser, "record_count": len(records),
                "by_kind": by_kind, "records": records,
                "output_sha256": hashlib.sha256((text or "").encode("utf-8", "replace")
                                                ).hexdigest()}
