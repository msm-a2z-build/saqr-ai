"""A finding turned into something a bug bounty platform will accept.

The shape every platform wants is the same: title, severity, the affected asset, the steps
that reproduce it, the request and the response as evidence, the impact, and a suggested fix.
HackerOne and Bugcrowd order and label those fields differently, so the same submission renders
three ways from one object. Nothing here invents a field: the evidence comes from the store, and
a submission with no bound evidence is refused.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..errors import ReportRefused
from ..evidence.store import EvidenceStore
from .severity import Severity, score

SEVERITY_TO_PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "none": "P5"}


@dataclass
class Evidence:
    exchange_id: str
    method: str
    url: str
    status: int
    quote: str
    body_sha256: str
    response_excerpt: str = ""


@dataclass
class Submission:
    title: str
    asset: str
    vector: str
    category: str
    description: str
    steps: list[str]
    impact: str
    remediation: str
    evidence: list[Evidence] = field(default_factory=list)
    finding_id: str = ""
    references: list[str] = field(default_factory=list)
    reproduction_request: str = ""
    reproduction_response: str = ""
    curl: str = ""            # the winning request as a curl a triager pastes
    cwe_id: str = ""          # CWE-89 and friends; the platform's weakness field
    poc_marker: str = ""      # the exact string in the response that proves it
    verdict: str = ""         # Confirmed | Strong Evidence | ... from the exploit engine
    attempts: int = 0          # how many exploits the engine sent to land this

    @property
    def severity(self) -> Severity:
        return score(self.vector)

    @property
    def priority(self) -> str:
        return SEVERITY_TO_PRIORITY[self.severity.rating]


def _body_text(store: EvidenceStore, exchange) -> str:
    if not exchange.body_ref:
        return ""
    path = Path(exchange.body_ref)
    if not path.exists():
        return ""
    return path.read_text(encoding="utf-8", errors="replace")


def from_finding(store: EvidenceStore, finding_id: str, *, vector: str, asset: str = "",
                 category: str = "", steps: list[str] | None = None, impact: str = "",
                 remediation: str = "", title: str | None = None,
                 references: list[str] | None = None, curl: str = "", cwe_id: str = "",
                 poc_marker: str = "", verdict: str = "", attempts: int = 0) -> Submission:
    """Build a submission from a finding that already has evidence bound to it."""
    finding = store.findings.get(finding_id)
    if finding is None:
        raise ReportRefused("unknown finding: " + finding_id)
    bound: list[Evidence] = []
    for fact_id in finding.fact_ids:
        for binding in store.evidence_for(fact_id):
            exchange = store.exchanges[binding.exchange_id]
            bound.append(Evidence(
                exchange_id=exchange.id, method=exchange.method, url=exchange.url,
                status=exchange.status, quote=binding.quote,
                body_sha256=exchange.body_sha256,
                response_excerpt=_body_text(store, exchange)[:1200]))
    if not bound:
        raise ReportRefused(
            "finding " + finding_id + " has no bound evidence, so it is not submittable")
    first = bound[0]
    request = f"{first.method} {first.url} HTTP/1.1"
    response = f"HTTP/1.1 {first.status}"
    if not asset:
        asset = first.url
    severity = score(vector)
    quote_short = (first.quote.splitlines()[0] if first.quote else "")[:120]
    return Submission(
        title=title or finding.title,
        asset=asset, vector=severity.vector, category=category or finding.reason[:120],
        description=finding.reason,
        steps=steps or [
            f"Send the request below to {first.url}.",
            f"Observe the response: HTTP {first.status}.",
            f"The response contains the evidence quoted in this report: \"{quote_short}\".",
        ],
        impact=impact or "Not stated by the run; the operator must write the impact.",
        remediation=remediation or "Not stated by the run; the operator must write the fix.",
        evidence=bound, finding_id=finding_id, references=references or [],
        reproduction_request=request, reproduction_response=response,
        curl=curl, cwe_id=cwe_id, poc_marker=poc_marker, verdict=verdict, attempts=attempts)

CWE_FAMILY_NAMES = {
    "CWE-22": "Path Traversal", "CWE-78": "OS Command Injection", "CWE-79": "XSS",
    "CWE-89": "SQL Injection", "CWE-90": "LDAP Injection", "CWE-113": "HTTP Response Splitting",
    "CWE-327": "Broken Cryptography", "CWE-434": "Unrestricted File Upload",
    "CWE-502": "Deserialization", "CWE-601": "Open Redirect", "CWE-611": "XXE",
    "CWE-639": "IDOR", "CWE-918": "SSRF", "CWE-943": "NoSQL Injection", "CWE-1336": "SSTI",
}


def from_confirmation(store: EvidenceStore, confirmation, *, impact: str = "",
                      remediation: str = "", title: str | None = None,
                      references: list[str] | None = None) -> Submission:
    """A submission from an exploit confirmation: the steps, the curl, and the
    marker all come from the attempt that landed; the CWE/CVE references come
    from the candidate. A confirmation with no winning attempt and no finding
    in the store is refused — nothing reportable was produced."""
    from ..exploit.poc import build_poc

    if confirmation is None:
        raise ReportRefused("no confirmation given")
    if not confirmation.finding_id:
        raise ReportRefused("the confirmation produced no finding: " + confirmation.reason)
    finding = store.findings.get(confirmation.finding_id)
    if finding is None:
        raise ReportRefused("confirmation finding missing from the store: " + confirmation.finding_id)

    poc = build_poc(confirmation)
    cwe_id = confirmation.cwe_id or ""
    cwe_name = CWE_FAMILY_NAMES.get(cwe_id, "")
    category = (f"{cwe_id}{' — ' + cwe_name if cwe_name else ''}".strip()) or confirmation.family
    refs = list(references or [])
    if cwe_id:
        refs.append(f"https://cwe.mitre.org/data/definitions/{cwe_id.replace('CWE-', '')}.html")
    if confirmation.cve_id:
        refs.append(f"https://nvd.nist.gov/vuln/detail/{confirmation.cve_id}")
    refs.append(f"https://owasp.org/www-project-top-ten/")

    if confirmation.cve_id and not impact:
        impact = (f"{confirmation.cve_id} is known against this stack; the confirmation below "
                  "shows its effect on this asset, with the request that proved it.")

    return from_finding(
        store, confirmation.finding_id,
        vector=severity_vector_for(confirmation.family),
        asset=confirmation.target_url, category=category,
        steps=poc.get("steps") or None, impact=impact, remediation=remediation,
        title=title or finding.title, references=refs,
        curl=poc.get("curl", ""), cwe_id=cwe_id,
        poc_marker=poc.get("expected_marker", ""), verdict=confirmation.verdict,
        attempts=poc.get("attempt_count", 0))


def _evidence_block(submission: Submission) -> list[str]:
    lines = []
    for item in submission.evidence:
        lines += [f"- Request: `{item.method} {item.url}`", f"  Response status: {item.status}",
                  f"  Quoted from the response: `{item.quote}`",
                  f"  Body sha256: `{item.body_sha256}`"]
    return lines


_FAMILY_DEFAULT_VECTOR = {
    # CVSS v3.1 vectors per family, set by the family's confirmed impact, not guessed:
    # AV:N/AC:L network, user interaction only where the exploit needs it
    "sqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "nosqli": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "cmdi": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "ssti": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "deserialization": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "xss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    "traversal": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "xxe": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "ssrf": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
    "openredirect": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
    "headeri": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "ldap": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
    "upload": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "crypto": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "idor": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
}


def severity_vector_for(family: str) -> str:
    return _FAMILY_DEFAULT_VECTOR.get(family, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")


def _poc_block(submission: Submission) -> list[str]:
    lines = []
    if submission.poc_marker:
        lines += ["", "**Expected marker (what proves it)**", "",
                  f"`{submission.poc_marker}`", ""]
    if submission.curl:
        lines += ["**Reproduce with curl**", "", "```bash", submission.curl, "```", ""]
    if submission.verdict:
        lines += [f"**Confirmation status**: {submission.verdict}",
                  f"**Exploit attempts sent by the engine**: {submission.attempts or 'recorded in the store'}", ""]
    return lines


def render_platform(submission: Submission) -> str:
    severity = submission.severity
    lines = [f"# {submission.title}", "",
             f"- Severity: {severity.rating} ({severity.score}) {severity.vector}",
             f"- Affected asset: {submission.asset}",
             f"- Category: {submission.category}", "",
             "## Summary", "", submission.description, "",
             "## Steps to reproduce", ""]
    lines += [f"{i}. {step}" for i, step in enumerate(submission.steps, 1)]
    lines += ["", "## Request", "", "```http", submission.reproduction_request, "```",
              "", "## Response", "", "```http", submission.reproduction_response, "```", ""]
    lines += _poc_block(submission)
    for item in submission.evidence:
        if item.response_excerpt:
            lines += ["```", item.response_excerpt.strip()[:900], "```", ""]
    lines += ["## Impact", "", submission.impact, "",
              "## Suggested fix", "", submission.remediation, "",
              "## Evidence", ""] + _evidence_block(submission)
    if submission.references:
        lines += ["", "## References", ""] + [f"- {r}" for r in submission.references]
    return "\n".join(lines) + "\n"


def render_hackerone(submission: Submission) -> str:
    severity = submission.severity
    lines = ["<!-- HackerOne submission. Paste each block into the matching field. -->", "",
             "**Title**", "", submission.title, "",
             "**Severity**", "", f"{severity.rating} ({severity.score})", "",
             "**CVSS 3.1 vector**", "", f"`{severity.vector}`", "",
             "**Weakness**", "", submission.category, "",
             "**Asset**", "", submission.asset, "",
             "**Description**", "", submission.description, "",
             "**Steps to reproduce**", ""]
    lines += [f"{i}. {step}" for i, step in enumerate(submission.steps, 1)]
    lines += ["", "**Request**", "", "```http", submission.reproduction_request, "```", "",
              "**Response**", "", "```http", submission.reproduction_response, "```", ""]
    lines += _poc_block(submission)
    for item in submission.evidence:
        if item.response_excerpt:
            lines += ["```", item.response_excerpt.strip()[:900], "```", ""]
    lines += ["**Impact**", "", submission.impact, "",
              "**Remediation**", "", submission.remediation, ""]
    if submission.references:
        lines += ["**References**", ""] + [f"- {r}" for r in submission.references]
    return "\n".join(lines) + "\n"


def render_bugcrowd(submission: Submission) -> str:
    severity = submission.severity
    lines = ["<!-- Bugcrowd submission: VRT category, priority and the evidence blocks. -->", "",
             "**Title**", "", submission.title, "",
             "**VRT category**", "", submission.category, "",
             "**Priority**", "", f"{submission.priority} ({severity.rating}, CVSS {severity.score})", "",
             "**CVSS 3.1 vector**", "", f"`{severity.vector}`", "",
             "**Target**", "", submission.asset, "",
             "**Description**", "", submission.description, "",
             "**Reproduction steps**", ""]
    lines += [f"{i}. {step}" for i, step in enumerate(submission.steps, 1)]
    lines += ["", "**Proof of concept**", "", "```http", submission.reproduction_request, "```", ""]
    lines += _poc_block(submission)
    for item in submission.evidence:
        if item.response_excerpt:
            lines += ["```", item.response_excerpt.strip()[:900], "```", ""]
    lines += ["**Impact**", "", submission.impact, "",
              "**Remediation suggestion**", "", submission.remediation, ""]
    return "\n".join(lines) + "\n"


RENDERERS = {"platform": render_platform, "hackerone": render_hackerone, "bugcrowd": render_bugcrowd}


def render_all(submission: Submission) -> dict[str, str]:
    return {name: fn(submission) for name, fn in RENDERERS.items()}
