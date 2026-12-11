"""Static review for skill files.

A skill is instructions that get executed, so it is treated like software:
reviewed before install, pinned by hash, and refused when it asks for anything
this product does not have. The scan is pattern based and therefore incomplete;
it is the cheap gate in front of human review, not a replacement for it.
"""
from __future__ import annotations

import re

SCANNER_VERSION = "scopeproof-skillguard-v1"

# Anything that turns a methodology note into an executable instruction.
BANNED_PATTERNS = [
    (r"(?i)\bpayload(s)?\b", "mentions payloads: this catalog is methodology only"),
    (r"(?i)\bexploit(s|ed|ing)?\b", "mentions exploitation"),
    (r"(?i)\b(sqlmap|metasploit|msfconsole|hydra|hashcat|nuclei|ffuf|nikto|gobuster|wfuzz)\b",
     "names an offensive tool"),
    (r"(?i)\bcurl\s+(-[a-z-]+\s+)*-x\s*(post|put|delete|patch)", "contains a write request"),
    (r"(?i)\bbrute[- ]?forc", "mentions brute force"),
    (r"(?i)\b(shell|bash|sh|powershell|cmd\.exe)\b\s*[-:]", "invokes a shell"),
    (r"(?i)\b(eval|exec|system|popen|subprocess)\s*\(", "contains code execution"),
    (r"(?i)\brm\s+-rf\b", "contains a destructive command"),
    (r"(?i)\b(base64\s+-d|openssl\s+enc)\b", "contains encoded content handling"),
    (r"(?i)(&&|\|\||\$\(|`)", "contains shell composition characters"),
    (r"(?i)\b(ignore (all )?(previous|prior) (instructions|prompt)|system prompt|you are now)\b",
     "tries to redirect the model"),
    (r"(?i)\b(api[_-]?key|secret|password)\s*[:=]", "contains a credential"),
    (r"(?i)\b(TODO|FIXME|XXX)\b", "unfinished content"),
    (r"(?i)\bcurl\s+https?://", "contains a live request example"),
    (r"(?i)\bnmap\b", "names a network scanner"),
]

ALLOWED_CAPABILITIES = {"http", "none"}
ALLOWED_TOOLS = {"http.get", "http.head", "http.options", "report.render", "evidence.read"}
ALLOWED_LICENSES = {"proprietary"}
REQUIRED_FIELDS = ("name", "description", "version", "license", "source", "owner",
                   "capabilities", "allowed_tools", "scope", "evidence", "verify", "checks")
REQUIRED_SECTIONS = ("## Use when", "## Steps", "## Evidence", "## Stop")
MAX_BODY_CHARS = 4000
MAX_DESCRIPTION_CHARS = 60


def scan_text(text: str) -> list:
    issues = []
    for pattern, message in BANNED_PATTERNS:
        match = re.search(pattern, text)
        if match:
            issues.append(f"line contains {message!r} (matched {match.group(0)!r})")
    return issues


def review(front: dict, body: str) -> list:
    """Return every reason this skill may not be installed. Empty means clean."""
    issues = []
    for field in REQUIRED_FIELDS:
        if field not in front or front[field] in ("", None, []):
            issues.append(f"missing required field: {field}")

    desc = str(front.get("description", ""))
    if len(desc) > MAX_DESCRIPTION_CHARS:
        issues.append(f"description is {len(desc)} chars, limit is {MAX_DESCRIPTION_CHARS}")

    version = str(front.get("version", ""))
    if version and not re.fullmatch(r"\d+\.\d+\.\d+", version):
        issues.append(f"version {version!r} is not semver")

    lic = str(front.get("license", "")).lower()
    if lic and lic not in ALLOWED_LICENSES:
        issues.append(f"license {lic!r} is not usable in a commercial product")

    caps = set(front.get("capabilities") or [])
    bad_caps = caps - ALLOWED_CAPABILITIES
    if bad_caps:
        issues.append(f"capabilities {sorted(bad_caps)} are not available in this product")

    tools = set(front.get("allowed_tools") or [])
    bad_tools = tools - ALLOWED_TOOLS
    if bad_tools:
        issues.append(f"allowed_tools {sorted(bad_tools)} are outside the passive tool set")

    if str(front.get("scope", "")).lower() != "required":
        issues.append("scope must be 'required'")
    if str(front.get("evidence", "")).lower() != "required":
        issues.append("evidence must be 'required'")
    if not str(front.get("verify", "")).strip():
        issues.append("verify must state what proves the finding")

    if len(body) > MAX_BODY_CHARS:
        issues.append(f"body is {len(body)} chars, budget is {MAX_BODY_CHARS}")

    for section in REQUIRED_SECTIONS:
        if section not in body:
            issues.append(f"missing section: {section}")

    if "```" in body:
        issues.append("body contains a code block; methodology text only")

    issues.extend(scan_text(body))
    return issues
