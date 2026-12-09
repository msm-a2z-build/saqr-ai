"""Bug bounty report shape and the quality gate in front of it.

Spec section 21 asks for a report a bug bounty program will accept: a clear title, a summary,
the affected asset, the preconditions, reproduction steps, the evidence, the security impact, a
severity with its justification, remediation, no unnecessary sensitive information, duplicate
detection, and a quality review before export.

This module turns a stored finding into the shape HackerOne and Bugcrowd each expect, computes
the CVSS v3.1 base score from a vector instead of trusting a number, checks that the score and
the claimed severity agree, finds duplicates among the engagement's own findings, and looks for
personal data and credentials that should not leave the machine. It refuses to hand out a
report that would be rejected or that would leak something.
"""
from __future__ import annotations

import math
import re

PLATFORMS = ("hackerone", "bugcrowd")

#: the CVSS v3.1 qualitative bands, as their upper bounds: 0.1-3.9 low, 4.0-6.9 medium,
#: 7.0-8.9 high, 9.0-10.0 critical
SEVERITY_BANDS = ((3.9, "low"), (6.9, "medium"), (8.9, "high"))

#: HackerOne asks for a CWE; the map covers the classes this platform produces
CWE_FOR_CHECK = {
    "bola-cross-session": ("CWE-639", "Authorization Bypass Through User-Controlled Key"),
    "idor": ("CWE-639", "Authorization Bypass Through User-Controlled Key"),
    "open-redirect": ("CWE-601", "URL Redirection to Untrusted Site"),
    "xss": ("CWE-79", "Improper Neutralization of Input During Web Page Generation"),
    "sqli": ("CWE-89", "SQL Injection"),
    "ssrf": ("CWE-918", "Server-Side Request Forgery"),
    "auth-bypass": ("CWE-287", "Improper Authentication"),
    "exposed-file": ("CWE-538", "Insertion of Sensitive Information into Externally-Accessible File"),
    "exposed-panel": ("CWE-306", "Missing Authentication for Critical Function"),
    "leaked-key": ("CWE-798", "Use of Hard-coded Credentials"),
    "subdomain-takeover": ("CWE-350", "Reliance on Reverse DNS Resolution"),
    "storage-misconfig": ("CWE-284", "Improper Access Control"),
    "server-version": ("CWE-200", "Exposure of Sensitive Information"),
    "security-headers": ("CWE-693", "Protection Mechanism Failure"),
    "cookie-flags": ("CWE-614", "Sensitive Cookie Without Secure Attribute"),
}

#: Bugcrowd's Vulnerability Rating Taxonomy, coarse on purpose: the hunter confirms the level
VRT_FOR_CHECK = {
    "bola-cross-session": ("Broken Access Control (BAC)", "IDOR"),
    "idor": ("Broken Access Control (BAC)", "IDOR"),
    "open-redirect": ("Unvalidated Redirects and Forwards", "Open Redirect"),
    "xss": ("Cross-Site Scripting (XSS)", "Reflected"),
    "sqli": ("SQL Injection", "Blind"),
    "ssrf": ("Server-Side Request Forgery (SSRF)", "Internal Access"),
    "auth-bypass": ("Broken Authentication and Session Management", "Authentication Bypass"),
    "exposed-file": ("Sensitive Data Exposure", "Exposed File"),
    "exposed-panel": ("Application-Level Denial of Service", "Exposed Admin Panel"),
    "leaked-key": ("Sensitive Data Exposure", "Token Leak"),
    "subdomain-takeover": ("Subdomain Takeover", ""),
    "storage-misconfig": ("Insecure Cloud Storage", ""),
    "server-version": ("Fingerprinting", "Server Version"),
    "security-headers": ("Configuration", "Security Headers"),
    "cookie-flags": ("Session Management", "Cookie Flags"),
}

SEVERITY_TO_PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}

GENERIC_IMPACT = (
    "could be used by an attacker", "may lead to", "security risk", "best practice",
    "could allow an attacker to", "should be fixed",
)


class ReportRejected(Exception):
    """The report would be rejected by the platform, or would leak something."""


# ------------------------------------------------------------------ CVSS v3.1
CVSS_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
}
CIA_WEIGHTS = {"H": 0.56, "L": 0.22, "N": 0.0}
PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def parse_vector(vector: str) -> dict:
    """CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H -> dict, or ValueError."""
    if not vector:
        raise ValueError("empty vector")
    parts = vector.strip().split("/")
    if parts[0] not in ("CVSS:3.1", "CVSS:3.0"):
        raise ValueError("not a CVSS 3.x vector: " + parts[0])
    out = {}
    for part in parts[1:]:
        key, _, value = part.partition(":")
        if not key or not value:
            raise ValueError("malformed metric " + part)
        out[key.upper()] = value.upper()
    for key in ("AV", "AC", "PR", "UI", "S", "C", "I", "A"):
        if key not in out:
            raise ValueError("missing metric " + key)
    if out["S"] not in ("U", "C"):
        raise ValueError("S must be U or C")
    for key in ("C", "I", "A"):
        if out[key] not in CIA_WEIGHTS:
            raise ValueError(key + " must be H, L or N")
    for key, table in CVSS_WEIGHTS.items():
        if out[key] not in table:
            raise ValueError(f"{key} must be one of {', '.join(sorted(table))}")
    return out


def cvss_score(vector: str) -> float:
    """The CVSS v3.1 base score, computed rather than looked up."""
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - ((1 - CIA_WEIGHTS[m["C"]]) * (1 - CIA_WEIGHTS[m["I"]]) * (1 - CIA_WEIGHTS[m["A"]]))
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    pr = (PR_CHANGED if changed else CVSS_WEIGHTS["PR"])[m["PR"]]
    exploitability = 8.22 * CVSS_WEIGHTS["AV"][m["AV"]] * CVSS_WEIGHTS["AC"][m["AC"]] * pr * \
        CVSS_WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    score = min((1.08 if changed else 1.0) * (impact + exploitability), 10.0)
    return math.ceil(score * 10) / 10


def band_for(score: float) -> str:
    if score <= 0:
        return "info"
    for ceiling, name in SEVERITY_BANDS:
        if score <= ceiling:
            return name
    return "critical"


def score_of(vector: str):
    """(score, error) so a bad vector is reported rather than raised twice."""
    if not vector:
        return None, ""
    try:
        return cvss_score(vector), ""
    except ValueError as exc:
        return None, str(exc)


# ------------------------------------------------------------------ sensitive data
SECRET_PATTERNS = (
    ("authorization header", re.compile(r"(?i)\bauthorization:\s*\S+")),
    ("cookie", re.compile(r"(?i)\bcookie:\s*\S+")),
    ("bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._-]{12,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("api key", re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token)\b\s*[:=]\s*"
                           r"[A-Za-z0-9_\-]{8,}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("password field", re.compile(r"(?i)\bpassword\b\s*[:=]\s*\S{4,}")),
)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def luhn(number: str) -> bool:
    digits = [int(ch) for ch in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    checksum = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def sensitive_hits(text: str) -> list:
    """What in this text should not leave the machine as it stands."""
    hits = []
    for name, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text or ""):
            hits.append({"kind": name, "excerpt": match.group(0)[:60]})
    for match in EMAIL.finditer(text or ""):
        hits.append({"kind": "email address", "excerpt": match.group(0)[:60]})
    for match in CARD.finditer(text or ""):
        if luhn(match.group(0)):
            hits.append({"kind": "card number", "excerpt": match.group(0)[:24]})
    return hits


# ------------------------------------------------------------------ report shape
def _steps(finding: dict) -> list:
    steps = finding.get("steps") or []
    if steps:
        return [str(step) for step in steps]
    # fall back to the record: what was requested, what came back
    out = []
    if finding.get("url"):
        out.append(f"Send {finding.get('method') or 'GET'} {finding['url']}.")
    if finding.get("quote"):
        out.append("Observe the recorded response: " + finding["quote"])
    return out


def _asset(finding: dict) -> str:
    return finding.get("url") or finding.get("affected") or ""


def _cwe(finding: dict) -> tuple:
    return CWE_FOR_CHECK.get(finding.get("check_id") or "", ("", ""))


def _vrt(finding: dict) -> tuple:
    return VRT_FOR_CHECK.get(finding.get("check_id") or "", ("", ""))


def to_hackerone(finding: dict) -> dict:
    cwe_id, cwe_name = _cwe(finding)
    vector = finding.get("cvss") or ""
    score, vector_error = score_of(vector)
    return {
        "title": finding.get("title") or "",
        "weakness": (cwe_id + " " + cwe_name).strip(),
        "severity_rating": band_for(score) if score is not None else
        (finding.get("severity") or "info"),
        "cvss_vector": vector,
        "cvss_score": score,
        "cvss_error": vector_error,
        "asset": _asset(finding),
        "summary": finding.get("fact") or finding.get("summary") or "",
        "description": finding.get("inference") or "",
        "preconditions": finding.get("conditions") or [],
        "steps_to_reproduce": _steps(finding),
        "impact": finding.get("impact") or "",
        "remediation": finding.get("remediation") or "",
        "evidence_ids": finding.get("evidence_ids") or [],
        "references": finding.get("references") or [],
    }


def to_bugcrowd(finding: dict) -> dict:
    vrt, sub = _vrt(finding)
    vector = finding.get("cvss") or ""
    score, vector_error = score_of(vector)
    band = band_for(score) if score is not None else (finding.get("severity") or "info")
    return {
        "title": finding.get("title") or "",
        "vrt_category": vrt,
        "vrt_subcategory": sub,
        "priority": SEVERITY_TO_PRIORITY.get(band, "P5"),
        "cvss_vector": vector,
        "cvss_score": score,
        "cvss_error": vector_error,
        "target": _asset(finding),
        "description": "\n\n".join(part for part in (
            finding.get("fact") or "", finding.get("inference") or "") if part),
        "steps_to_reproduce": _steps(finding),
        "impact": finding.get("impact") or "",
        "remediation": finding.get("remediation") or "",
        "evidence_ids": finding.get("evidence_ids") or [],
    }


def to_markdown(finding: dict, platform: str = "hackerone") -> str:
    payload = to_hackerone(finding) if platform == "hackerone" else to_bugcrowd(finding)
    lines = ["# " + (payload.get("title") or "Finding"), ""]
    if platform == "hackerone":
        lines += ["**Weakness**: " + (payload["weakness"] or "not set"),
                  "**Severity**: " + payload["severity_rating"] +
                  (f" (CVSS {payload['cvss_score']})" if payload["cvss_score"] else ""),
                  "**Asset**: " + payload["asset"], ""]
        body = payload["summary"]
        if payload["description"]:
            body += "\n\n" + payload["description"]
    else:
        lines += ["**VRT**: " + " / ".join(part for part in
                                          (payload["vrt_category"], payload["vrt_subcategory"])
                                          if part),
                  "**Priority**: " + payload["priority"],
                  "**Target**: " + payload["target"], ""]
        body = payload["description"]
    lines += [body or "(no description)", ""]
    if payload.get("preconditions"):
        lines += ["## Preconditions", ""]
        for item in payload["preconditions"]:
            if isinstance(item, dict):
                name = str(item.get("name") or "").strip()
                if name:
                    lines.append("- " + name + ("" if item.get("verified") else " (unverified)"))
            elif str(item).strip():
                lines.append("- " + str(item).strip())
        lines += [""]
    lines += ["## Steps to reproduce", ""]
    lines += [f"{index}. {step}" for index, step in enumerate(payload["steps_to_reproduce"], 1)]
    lines += ["", "## Impact", "", payload["impact"] or "(not stated)",
              "", "## Remediation", "", payload["remediation"] or "(not stated)", ""]
    if payload.get("evidence_ids"):
        lines += ["## Evidence", "",
                  "Evidence records " + ", ".join(str(e) for e in payload["evidence_ids"]) +
                  " in the engagement's evidence database.", ""]
    return "\n".join(lines)


# ------------------------------------------------------------------ the gate
def duplicates(finding: dict, others) -> list:
    """The same bug reported twice: same check on the same asset, or the same title."""
    out = []
    for other in others:
        if other.get("id") == finding.get("id"):
            continue
        same_check = (other.get("check_id") == finding.get("check_id")
                      and _asset(other) == _asset(finding))
        same_title = ((other.get("title") or "").strip().lower()
                      == (finding.get("title") or "").strip().lower()
                      and _asset(other) == _asset(finding))
        if same_check or same_title:
            out.append({"id": other.get("id"), "title": other.get("title"),
                        "reason": "same check and asset" if same_check else "same title and asset"})
    return out


def review(finding: dict, platform: str = "hackerone", others=None, in_scope=None) -> dict:
    """Everything a program would bounce the report for, plus everything that would leak."""
    platform = (platform or "hackerone").lower()
    if platform not in PLATFORMS:
        raise ValueError("platform must be hackerone or bugcrowd")
    blockers, warnings = [], []

    title = (finding.get("title") or "").strip()
    if len(title) < 6:
        blockers.append("title is missing or too short")
    elif len(title) > 120:
        warnings.append("title is longer than 120 characters")

    asset = _asset(finding)
    if not asset:
        blockers.append("no affected asset")
    elif in_scope is not None:
        decision = in_scope.check(asset)
        if not getattr(decision, "allowed", False):
            blockers.append("asset is outside the engagement scope: " +
                            (getattr(decision, "reason", "") or "refused"))

    if not (finding.get("fact") or "").strip():
        blockers.append("no recorded fact: the report has nothing to describe")
    if not (finding.get("impact") or "").strip():
        blockers.append("no security impact stated")
    else:
        impact = finding["impact"].lower()
        if any(phrase in impact for phrase in GENERIC_IMPACT):
            warnings.append("impact reads generic: say what an attacker gains, not what "
                            "could happen")
    if not (finding.get("remediation") or "").strip():
        blockers.append("no remediation")

    steps = _steps(finding)
    if len(steps) < 2:
        blockers.append("fewer than two reproduction steps")

    if not finding.get("evidence_ids"):
        blockers.append("no evidence attached")

    vector = finding.get("cvss") or ""
    if vector:
        score, vector_error = score_of(vector)
        if vector_error:
            blockers.append("the CVSS vector does not parse: " + vector_error)
        if score is not None:
            computed = band_for(score)
            claimed = (finding.get("severity") or "info").lower()
            if claimed in ("critical", "high", "medium", "low") and claimed != computed:
                blockers.append(f"claimed severity {claimed} does not match the vector's "
                                f"{computed} ({score})")
    elif platform == "hackerone":
        warnings.append("no CVSS vector: HackerOne will ask for one")

    cwe_id, _ = _cwe(finding)
    if platform == "hackerone" and not cwe_id:
        warnings.append("no CWE mapped for this check; pick one before submitting")
    vrt, _ = _vrt(finding)
    if platform == "bugcrowd" and not vrt:
        warnings.append("no VRT category mapped for this check; pick one before submitting")

    leak = []
    for field in ("fact", "inference", "impact", "quote", "title", "remediation"):
        for hit in sensitive_hits(str(finding.get(field) or "")):
            leak.append({"field": field, **hit})
    if leak:
        blockers.append("the report carries data that must be redacted first: " +
                        ", ".join(sorted({hit["kind"] for hit in leak})))

    dupes = duplicates(finding, others or [])
    if dupes:
        blockers.append("duplicate of " + ", ".join(d["id"] for d in dupes))

    verdict = "ready" if not blockers else "blocked"
    return {
        "finding_id": finding.get("id"),
        "platform": platform,
        "verdict": verdict,
        "blockers": blockers,
        "warnings": warnings,
        "duplicates": dupes,
        "sensitive": leak,
        "payload": to_hackerone(finding) if platform == "hackerone"
        else to_bugcrowd(finding),
    }


def assert_ready(reviews) -> None:
    problems = []
    for item in reviews:
        if item.get("verdict") == "ready":
            continue
        problems.append(f"{item.get('finding_id')}: " +
                        "; ".join(item.get("blockers") or ["blocked"]))
    if problems:
        raise ReportRejected("; ".join(problems))


REDACTABLE_FIELDS = ("title", "fact", "inference", "impact", "remediation", "quote")


def redact_finding(finding: dict) -> dict:
    """A copy safe to submit: the evidence stays, the personal data and secrets do not."""
    out = dict(finding)
    for field in REDACTABLE_FIELDS:
        if out.get(field):
            out[field] = redact(str(out[field]))
    if isinstance(out.get("steps"), list):
        out["steps"] = [redact(str(step)) for step in out["steps"]]
    return out


def redact(text: str) -> str:
    """Replace what the gate would flag, so a hunter can paste a report without leaking."""
    out = text or ""
    for _name, pattern in SECRET_PATTERNS:
        out = pattern.sub("[redacted]", out)
    out = EMAIL.sub("[redacted-email]", out)
    out = CARD.sub(lambda m: "[redacted-card]" if luhn(m.group(0)) else m.group(0), out)
    return out
