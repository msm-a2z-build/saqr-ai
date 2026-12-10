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
import os
import shutil
import subprocess

PROBE_TIMEOUT = 20
INSTALL_TIMEOUT = 600
VERSION_RE = re.compile(r"(?<![0-9.])\d+\.\d+(?:\.\d+)?")
#: the colour a release binary writes into its own banner. It sits between the digits of a version,
#: so "v3.11.1" can arrive as "v3.\x1b[0m11.1" and the first number found is 11.1: not the version.
ANSI_RE = re.compile("\x1b\\[[0-9;]*[A-Za-z]")

#: the environment variable that names directories the operator put binaries in
TOOL_PATH_ENV = "SAQR_TOOL_PATH"
#: where this product's own install notes put a binary: ~/nawa-bin/<tool>/<tool>
HOME_BIN = "~/nawa-bin"


def tool_dirs() -> list:
    """The directories to search for a tool binary, in the order they are searched.

    PATH alone is not the answer. A tool this machine installed into ~/nawa-bin was reported absent
    because ~/nawa-bin is not on PATH, which read as "not installed" when it meant "not on PATH" -
    a wrong statement about the machine, not a cautious one. So the directories are named here:
    the ones the operator names in SAQR_TOOL_PATH, then the layout the install notes describe.
    """
    dirs = [part.strip() for part in (os.environ.get(TOOL_PATH_ENV) or "").split(os.pathsep)
            if part.strip()]
    home = os.path.expanduser(HOME_BIN)
    if os.path.isdir(home):
        dirs.append(home)
        for name in sorted(os.listdir(home)):
            nested = os.path.join(home, name)
            if os.path.isdir(nested):
                dirs.append(nested)
    return dirs


#: the environment variable that names nmap's data directory when the binary cannot find its own
NMAP_DATA_ENV = "SAQR_NMAP_DATADIR"


def nmap_datadir(binary: str = "") -> str:
    """Where nmap's own data files are, for a build that cannot find them by itself.

    A tarball build keeps its scripts and service table beside the unpacked tree, not in the path
    compiled into the binary. There `-sV` dies with "could not locate nse_main.lua" and the port
    entry records a failed tool instead of a scan: the run then reports a gap it could have closed.
    The directories are searched in a stated order - the one the operator names, then beside the
    binary, then the paths a package install uses, then an unpacked build tree - and the answer is
    the first one that actually holds nmap's own files. An empty string means nmap was left alone,
    because a wrong directory is worse than none: nmap reads its service table from there.
    """
    import shutil

    candidates = []
    named = (os.environ.get(NMAP_DATA_ENV) or "").strip()
    if named:
        candidates.append(named)
    exe = binary or shutil.which("nmap") or ""
    if exe:
        here = os.path.dirname(os.path.abspath(exe))
        candidates.extend([here, os.path.dirname(here)])
    candidates.extend(["/usr/share/nmap", "/usr/local/share/nmap", os.path.expanduser("~/nmap")])
    for path in candidates:
        if path and os.path.isfile(os.path.join(path, "nse_main.lua")):
            return path
    # an unpacked build tree keeps its data one level down: <root>/nmap-7.95/nse_main.lua
    for root in (os.path.expanduser("~/dl"), "/opt", "/usr/local/src", os.path.expanduser("~")):
        if not os.path.isdir(root):
            continue
        try:
            names = sorted(os.listdir(root))
        except OSError:
            continue
        for name in names:
            candidate = os.path.join(root, name)
            if os.path.isfile(os.path.join(candidate, "nse_main.lua")):
                return candidate
    return ""


def ensure_path() -> list:
    """Put the tool directories on PATH for this process, and return the ones that were added.

    The engine does not run the binaries itself: the module it runs through asks `which`. A probe
    that found a tool the module then could not run would be a worse answer than the one this
    replaces, so both readers see the same directories.
    """
    current = [part for part in (os.environ.get("PATH") or "").split(os.pathsep) if part]
    added = []
    for directory in reversed(tool_dirs()):
        if directory in current:
            continue
        current.insert(0, directory)
        added.append(directory)
    if added:
        os.environ["PATH"] = os.pathsep.join(current)
    return added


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


def _locate(exe: str) -> str:
    """Where this machine keeps a binary: the operator's directories first, then PATH.

    The probe does not put these directories on PATH itself. That is a decision for a run (see
    `ensure_path`), because a probe is a question and a question should not change the process it
    was asked in.
    """
    for directory in tool_dirs():
        candidate = os.path.join(directory, exe)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which(exe) or ""


def probe(name: str, binary: str = "") -> dict:
    """What this machine actually has: path, and a version only when the version command succeeded."""
    exe = binary or name
    row = {"tool": name, "binary": exe, "path": "", "present": False, "version": "",
           "version_output": "", "full_output": "", "reason": ""}
    found = _locate(exe)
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
    output = ANSI_RE.sub("", ((done.stdout or "") + (done.stderr or "")).strip())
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
