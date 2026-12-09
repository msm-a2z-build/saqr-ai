"""Getting a tool onto this machine, on purpose.

The engine already says which binaries are absent. A run needs two things beyond that: a version probe
that reports a version only when the version command itself succeeded, and an install plan that is printed
and approved instead of run behind the operator's back.

Nothing here installs anything unless the caller hands it an approver that says yes to that exact command.
A tool with no recorded install source says so rather than guessing a download. Every attempt returns a row
the caller can record, and the probe runs again afterwards so "installed" means the version command now
answers, not that a package manager exited zero.
"""
from __future__ import annotations

import re
import shutil
import subprocess

PROBE_TIMEOUT = 20
INSTALL_TIMEOUT = 600
VERSION_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)?\b")

#: The version command each tool understands. A tool not listed is asked for `--version`.
VERSION_ARGS = {
    "nmap": ["--version"],
    "httpx": ["-version"],
    "subfinder": ["-version"],
    "nuclei": ["-version"],
    "semgrep": ["--version"],
    "trivy": ["--version"],
}

#: How each tool can be installed here. An empty command means no package manager on this machine
#: provides it, and the note is what the operator gets instead of a made-up command.
INSTALL_SOURCES = {
    "nmap": [{"manager": "apt-get", "command": ["apt-get", "install", "-y", "nmap"], "needs_root": True,
              "note": "the distribution package"}],
    "httpx": [{"manager": "go", "needs_root": False,
               "command": ["go", "install", "github.com/projectdiscovery/httpx/cmd/httpx@latest"],
               "note": "projectdiscovery httpx, not the python client of the same name"}],
    "subfinder": [{"manager": "go", "needs_root": False,
                   "command": ["go", "install", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"],
                   "note": "projectdiscovery subfinder"}],
    "nuclei": [{"manager": "go", "needs_root": False,
                "command": ["go", "install", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"],
                "note": "templates are a separate download"}],
    "semgrep": [{"manager": "pipx", "needs_root": False,
                 "command": ["pipx", "install", "semgrep"], "note": "rules come with the package"}],
    "trivy": [{"manager": "release", "command": [], "needs_root": False,
               "note": "no package manager on this machine provides it: install from the project's release "
                       "archive and put the binary on PATH"}],
}


def _version_token(text: str) -> str:
    match = VERSION_RE.search(text or "")
    return match.group(0) if match else ""


def probe(name: str, binary: str = "") -> dict:
    """What this machine actually has: path, and a version only when the version command succeeded."""
    exe = binary or name
    row = {"tool": name, "binary": exe, "path": "", "present": False, "version": "",
           "version_output": "", "full_output": "", "reason": ""}
    found = shutil.which(exe)
    if not found:
        row["reason"] = "not on PATH"
        return row
    row["path"] = found
    row["present"] = True
    try:
        done = subprocess.run([found, *VERSION_ARGS.get(name, ["--version"])],
                              capture_output=True, text=True, timeout=PROBE_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        row["reason"] = "the version command did not run: " + type(exc).__name__
        return row
    output = ((done.stdout or "") + (done.stderr or "")).strip()
    row["version_output"] = output.splitlines()[0][:200] if output else ""
    # the whole banner, because the line that names the project is not the first line: the
    # projectdiscovery tools print their name several lines into the banner, and identity is
    # decided on what the binary printed, not on its first line
    row["full_output"] = output[:4000]
    if done.returncode != 0:
        row["reason"] = ("the version command exited " + str(done.returncode) +
                         ", so no version is claimed")
        return row
    row["version"] = _version_token(output)
    if not row["version"]:
        row["reason"] = "the version command succeeded but printed nothing that reads as a version"
    return row


def catalog_rows() -> list:
    """One probe row per tool the engine catalog knows, with its category and permission."""
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[3]
    vendor = str(root / "vendor" / "scopeproof")
    if vendor not in sys.path:
        sys.path.insert(0, vendor)
    from scopeproof import tools as module_tools

    rows = []
    for name, tool in module_tools.CATALOG.items():
        row = probe(name, getattr(tool, "binary", "") or name)
        row["category"] = getattr(tool, "category", "")
        row["permission"] = str(getattr(tool, "permission", ""))
        row["sends_traffic"] = bool(getattr(tool, "sends_traffic", False))
        rows.append(row)
    return sorted(rows, key=lambda item: (not item["present"], item["tool"]))


def plan(name: str) -> dict:
    """What installing this tool would take, as commands to look at. Nothing is run."""
    steps = INSTALL_SOURCES.get(name)
    row = {"tool": name, "steps": steps or [], "note": ""}
    if not steps:
        row["note"] = "no install source is recorded for " + name + " on this platform"
    return row


def install(name: str, approver, binary: str = "", data_dir: str = "") -> dict:
    """Install one tool, but only after the approver says yes to that exact command.

    Returns a row with what was approved, what ran, and the probe afterwards. `ran` False with a reason
    means nothing was installed and the reason says why.
    """
    before = probe(name, binary)
    row = {"tool": name, "ran": False, "command": [], "returncode": None, "output": "",
           "reason": "", "before": before, "after": before, "data_dir": data_dir}
    if before["present"]:
        row["reason"] = "already present at " + before["path"] + (
            " version " + before["version"] if before["version"] else "")
        return row
    steps = INSTALL_SOURCES.get(name) or []
    if not steps:
        row["reason"] = "no install source is recorded for " + name + " on this platform"
        return row
    step = next((item for item in steps if item.get("command")), None)
    if step is None:
        row["reason"] = "; ".join(item.get("note", "") for item in steps) or "no command to run"
        return row
    allowed, why = approver(step)
    if not allowed:
        row["command"] = list(step["command"])
        row["reason"] = "not approved: " + (why or "the operator refused this command")
        return row
    row["command"] = list(step["command"])
    try:
        done = subprocess.run(step["command"], capture_output=True, text=True,
                              timeout=INSTALL_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as exc:
        row["reason"] = "the install command did not run: " + type(exc).__name__ + ": " + str(exc)[:160]
        return row
    row["returncode"] = done.returncode
    row["output"] = (((done.stdout or "") + (done.stderr or "")).strip().splitlines() or [""])[-1][:300]
    row["after"] = probe(name, binary)
    row["ran"] = True
    if not row["after"]["present"]:
        row["reason"] = ("the install command exited " + str(done.returncode) +
                         " and the tool is still not on PATH")
    elif not row["after"]["version"]:
        row["reason"] = "installed, but no version is claimed: " + row["after"]["reason"]
    else:
        row["reason"] = "installed, version " + row["after"]["version"]
    return row


#: A tool is only dispatched when its binary says it is that tool. `/usr/local/bin/httpx` is the python
#: HTTP client, not projectdiscovery httpx, and running it would produce a silent zero rather than a scan.
IDENTITY_MARKERS = {
    "nmap": "nmap",
    "httpx": "projectdiscovery",
    "subfinder": "subfinder",
    "nuclei": "nuclei",
    "semgrep": "semgrep",
    "trivy": "trivy",
}


def identity_ok(name: str, row: dict) -> tuple[bool, str]:
    """Whether the binary on PATH is really this tool, and the reason when it is not."""
    marker = IDENTITY_MARKERS.get(name)
    if marker is None:
        return True, ""
    seen = ((row.get("full_output") or row.get("version_output") or "") + " " +
            (row.get("path") or "")).lower()
    if marker in seen:
        return True, ""
    return False, ("the " + name + " on PATH does not identify itself as " + marker + ": " +
                   (row.get("version_output") or row.get("reason") or "it printed nothing")[:160])
