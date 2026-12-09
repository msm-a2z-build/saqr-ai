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
                 references: list[str] | None = None) -> Submission:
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
        reproduction_request=request, reproduction_response=response)


def _evidence_block(submission: Submission) -> list[str]:
    lines = []
    for item in submission.evidence:
        lines += [f"- Request: `{item.method} {item.url}`", f"  Response status: {item.status}",
                  f"  Quoted from the response: `{item.quote}`",
                  f"  Body sha256: `{item.body_sha256}`"]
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
    for item in submission.evidence:
        if item.response_excerpt:
            lines += ["```", item.response_excerpt.strip()[:900], "```", ""]
    lines += ["**Impact**", "", submission.impact, "",
              "**Remediation suggestion**", "", submission.remediation, ""]
    return "\n".join(lines) + "\n"


RENDERERS = {"platform": render_platform, "hackerone": render_hackerone, "bugcrowd": render_bugcrowd}


def render_all(submission: Submission) -> dict[str, str]:
    return {name: fn(submission) for name, fn in RENDERERS.items()}
