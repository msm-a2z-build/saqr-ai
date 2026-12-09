"""Independent verification of a finding (spec section 20).

A finding is produced by one agent. This module re-checks it without trusting
that agent: the evidence is re-read from the store, the quote is looked for in
the record again, the asset is put back through the scope gate, the same request
is optionally re-sent and the live response is compared with the recorded one,
and the claim is asked whether something ordinary explains it better.

Rules encoded here:

  * one agent may not approve its own discovery. The verifier refuses when the
    claim's producer and the verifier are the same identity;
  * a second agent agreeing with the first raises nothing. Confidence comes from
    checks that were actually run, and ``agreement_note`` says so out loud;
  * a finding whose own quote is not in the record it cites is a False Positive,
    not a weak finding;
  * a missing piece of core evidence keeps the finding out of a final report;
  * the five verdict classes are the spec's: Confirmed, Strong Evidence,
    Needs Manual Verification, Informational, False Positive.
"""
from __future__ import annotations

import hashlib
import json
import urllib.parse

VERDICTS = (
    "Confirmed",
    "Strong Evidence",
    "Needs Manual Verification",
    "Informational",
    "False Positive",
)

#: verdicts that may appear in a report handed to a client
REPORTABLE = ("Confirmed", "Strong Evidence", "Informational")

HIGH_SEVERITIES = ("critical", "high")

#: checks whose re-run is the same read the approval already covered: a plain GET of a
#: well-known path, no payload, no state change. These are re-sent even without --live, so the
#: reproducible check answers about the live site instead of being skipped.
REPLAY_BY_DEFAULT = ("active-exposed-path",)
QUOTE_MIN = 12


class VerificationRefused(Exception):
    """The verifier will not produce a verdict, or the set may not be reported."""


def body_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()


def agreement_note(agents) -> str:
    """What several agents agreeing is worth: nothing on its own.

    Kept as a function so no caller can pass an agent count into confidence and
    get a higher verdict out of it.
    """
    n = len({a for a in (agents or []) if a})
    if n < 2:
        return "single source"
    return (f"{n} agents asserted the same hypothesis; agreement is not evidence, "
            "confidence is unchanged")


def _as_list(value):
    """Conditions arrive as a json string from the store and as a list in code."""
    if not value:
        return []
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return [value]
    return parsed if isinstance(parsed, list) else [parsed]


def claim_from_store(store, finding_id: str) -> dict:
    """Build the claim the verifier reads: the latest version plus its links."""
    row = store._conn.execute(
        "SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if row is None:
        raise VerificationRefused(f"finding {finding_id} does not exist")
    finding = dict(row)
    versions = store.finding_versions(finding_id)
    latest = versions[-1] if versions else {}
    links = [dict(r) for r in store._conn.execute(
        "SELECT evidence_id, role FROM finding_evidence WHERE finding_id=? AND version=?",
        (finding_id, finding.get("version") or (latest.get("version") or 1))).fetchall()]
    evidence_ids = []
    try:
        evidence_ids = json.loads(finding.get("evidence_ids") or "[]")
    except (TypeError, ValueError):
        evidence_ids = []
    if not links:
        links = [{"evidence_id": eid, "role": "proof"} for eid in evidence_ids]
    return {
        "id": finding_id,
        "engagement_id": finding.get("engagement_id"),
        "check_id": finding.get("check_id"),
        "title": latest.get("title") or finding.get("title"),
        "severity": (latest.get("severity") or finding.get("severity") or "info").lower(),
        "url": latest.get("url") or finding.get("url"),
        "fact": latest.get("fact") or "",
        "inference": latest.get("inference") or finding.get("description") or "",
        "quote": latest.get("quote") or "",
        "proof_level": latest.get("proof_level") or "unverified",
        "no_traffic_reason": latest.get("no_traffic_reason") or "",
        "evidence": links,
        "version": latest.get("version") or finding.get("version") or 1,
        "impact": latest.get("impact") or "",
        "remediation": latest.get("remediation") or finding.get("remediation") or "",
        "source": latest.get("source") or "",
        "skill": latest.get("skill") or "",
        "cvss": latest.get("cvss") or "",
        "evidence_ids": sorted({link["evidence_id"] for link in links}),
        "conditions": _as_list(latest.get("conditions")),
        "producer": latest.get("producer") or finding.get("producer") or "",
    }


def _record_text(store, evidence_id: int) -> str:
    """Everything a quote may legitimately come from: request line, headers, body."""
    exchange = store.exchange(evidence_id)
    if not exchange:
        return ""
    parts = [f"{exchange.get('method') or 'GET'} {exchange.get('url') or ''}"]
    for name, value in json.loads(exchange.get("resp_headers") or "[]"):
        parts.append(f"{name}: {value}")
    parts.append(exchange.get("resp_body") or "")
    return "\n".join(parts)


class Verifier:
    """Re-evaluate one finding at a time. Never the producer of what it checks."""

    def __init__(self, engagement, gate, store, agent_id: str = "verifier",
                 seed_pages=None):
        self.engagement = engagement
        self.gate = gate
        self.store = store
        self.agent_id = agent_id
        #: path -> body hash for the pages that are the app shell. A live body that
        #: matches one of these on a different path means the shell answered an
        #: unknown path, not that a distinct file was found.
        self.seed_pages = {path: h for path, h in (seed_pages or {}).items() if h}

    # -- individual checks ------------------------------------------------
    def _check_independence(self, claim) -> dict:
        producer = (claim.get("producer") or "").strip()
        if not producer:
            return {"check": "independence", "passed": None,
                    "detail": "the claim names no producer, so independence cannot be shown"}
        if producer == self.agent_id:
            raise VerificationRefused(
                "the verifier is the producer of " + claim["id"] +
                "; one agent may not approve its own discovery")
        return {"check": "independence", "passed": True,
                "detail": f"produced by {producer}, verified by {self.agent_id}"}

    def _check_evidence(self, claim) -> list:
        links = claim.get("evidence") or []
        reason = (claim.get("no_traffic_reason") or "").strip()
        out = []
        if not links and not reason:
            out.append({"check": "evidence_present", "passed": False,
                        "detail": "no evidence and no stated reason why none exists"})
            return out
        if not links:
            out.append({"check": "evidence_present", "passed": None,
                        "detail": "no traffic by design: " + reason[:160]})
            return out
        out.append({"check": "evidence_present", "passed": True,
                    "detail": f"{len(links)} linked piece(s) of evidence"})
        missing = [str(link["evidence_id"]) for link in links
                   if not self.store.exchange(link["evidence_id"])]
        out.append({"check": "evidence_resolves", "passed": not missing,
                    "detail": ("all linked evidence is in the store" if not missing
                               else "missing evidence: " + ", ".join(missing))})
        return out

    def _check_quote(self, claim) -> dict:
        quote = claim.get("quote") or ""
        links = claim.get("evidence") or []
        if not links:
            return {"check": "quote_literal", "passed": None,
                    "detail": "no evidence is linked, so there is nothing to hold the quote against"}
        if not quote:
            return {"check": "quote_literal", "passed": False,
                    "detail": "no literal quote"}
        if len(quote) < QUOTE_MIN:
            return {"check": "quote_literal", "passed": False,
                    "detail": f"quote is shorter than {QUOTE_MIN} characters"}
        for link in links:
            if quote in _record_text(self.store, link["evidence_id"]):
                return {"check": "quote_literal", "passed": True,
                        "detail": f"quote found verbatim in evidence {link['evidence_id']}"}
        return {"check": "quote_literal", "passed": False,
                "detail": "the quote is not in any exchange the claim cites"}

    def _check_scope(self, claim) -> dict:
        if self.gate is None:
            return {"check": "scope", "passed": None, "detail": "no scope gate supplied"}
        url = claim.get("url") or ""
        if not url:
            return {"check": "scope", "passed": False, "detail": "the claim names no asset"}
        decision = self.gate.check(url)
        allowed = bool(getattr(decision, "allowed", False))
        return {"check": "scope", "passed": allowed,
                "detail": (f"{url}: " + (getattr(decision, "reason", "") or
                                         ("in scope" if allowed else "refused")))}

    def _check_reproducible(self, claim, repro) -> dict:
        if not repro:
            return {"check": "reproducible", "passed": None,
                    "detail": "the request was not re-sent, so nothing confirms it still behaves this way"}
        if (repro.get("replay_source") or "").startswith("recorded exchange"):
            return {"check": "reproducible", "passed": None,
                    "detail": ("the replay read the exchange already recorded (" +
                               str(repro.get("replay_source")) + "), so nothing new confirms "
                               "it still behaves this way")}
        if repro.get("failed"):
            return {"check": "reproducible", "passed": False,
                    "detail": "the attempt produced no response: "
                              + str(repro.get("note") or "no status was recorded")}
        recorded = None
        for link in claim.get("evidence") or []:
            exchange = self.store.exchange(link["evidence_id"]) or {}
            if (exchange.get("url") or "") == (claim.get("url") or "") or link.get("role") == "proof":
                recorded = exchange
                break
        if recorded is None:
            recorded = self.store.exchange((claim.get("evidence") or [{}])[0].get("evidence_id")) or {}
        same_status = repro.get("status") == recorded.get("status")
        recorded_hash = recorded.get("body_sha256") or body_hash(recorded.get("resp_body") or "")
        same_body = (repro.get("body_sha256") or "") == recorded_hash
        passed = same_status and same_body
        detail = (f"recorded {recorded.get('status')} {recorded_hash[:12]}, "
                  f"live {repro.get('status')} {(repro.get('body_sha256') or '')[:12]}")
        return {"check": "reproducible", "passed": passed, "detail": detail,
                "recorded_hash": recorded_hash,
                "live_hash": repro.get("body_sha256"),
                "recorded_status": recorded.get("status"),
                "live_status": repro.get("status")}

    def _check_alternative(self, claim, repro) -> dict:
        """Is there an ordinary explanation for what was seen?"""
        if not repro:
            return {"check": "alternative_explanation", "passed": None,
                    "detail": "no live response to compare, so no alternative can be ruled out"}
        live_hash = repro.get("body_sha256") or ""
        status = repro.get("status")
        claim_path = urllib.parse.urlsplit(claim.get("url") or "").path or "/"
        shell_paths = [path for path, digest in self.seed_pages.items()
                       if digest == live_hash and path != claim_path]
        if live_hash and shell_paths:
            return {"check": "alternative_explanation", "passed": False,
                    "alternative": "single-page-app shell",
                    "detail": ("the live body is byte-identical to the page served at "
                               + shell_paths[0] + ", so the shell answered an unknown path "
                               "rather than a distinct file")}
        if status in (401, 403):
            return {"check": "alternative_explanation", "passed": False,
                    "alternative": "authentication gate",
                    "detail": ("the live request is refused with " + str(status) +
                               "; the recorded body came from a session that carried credentials")}
        final_url = (repro.get("final_url") or "").lower()
        if any(word in final_url for word in ("login", "signin", "sign-in", "auth/")):
            return {"check": "alternative_explanation", "passed": False,
                    "alternative": "redirect to sign-in",
                    "detail": "the live request lands on " + final_url}
        return {"check": "alternative_explanation", "passed": True,
                "detail": "no shell, auth gate or sign-in redirect explains the recorded response"}

    def _check_conditions(self, claim) -> dict:
        conditions = claim.get("conditions") or []
        if not conditions:
            return {"check": "exploit_conditions", "passed": None,
                    "detail": "the claim lists no preconditions to check"}
        unverified = [c.get("name") or "unnamed condition" for c in conditions
                      if not (isinstance(c, dict) and c.get("verified"))]
        return {"check": "exploit_conditions", "passed": not unverified,
                "detail": ("all stated preconditions were met" if not unverified
                           else "unverified preconditions: " + "; ".join(unverified))}

    def _check_impact(self, claim) -> dict:
        impact = (claim.get("impact") or "").strip()
        severity = claim.get("severity") or "info"
        if severity in HIGH_SEVERITIES and not impact:
            return {"check": "impact", "passed": False,
                    "detail": f"severity is {severity} but no impact is stated"}
        return {"check": "impact", "passed": True,
                "detail": impact[:200] if impact else f"severity {severity} with no stated impact"}

    # -- the verdict ------------------------------------------------------
    def verify(self, claim: dict, repro=None) -> dict:
        checks = [self._check_independence(claim)]
        checks.extend(self._check_evidence(claim))
        checks.append(self._check_quote(claim))
        checks.append(self._check_scope(claim))
        checks.append(self._check_reproducible(claim, repro))
        checks.append(self._check_alternative(claim, repro))
        checks.append(self._check_conditions(claim))
        checks.append(self._check_impact(claim))

        def failed(name):
            return any(c["check"] == name and c["passed"] is False for c in checks)

        def unknown(name):
            return any(c["check"] == name and c["passed"] is None for c in checks)

        reasons = []
        requires_manual = []
        verdict = None

        if failed("evidence_present") or failed("evidence_resolves"):
            verdict = "Needs Manual Verification"
            reasons.append("core evidence is missing, so nothing can be checked against it")
        elif failed("quote_literal"):
            verdict = "False Positive"
            reasons.append("the claim's own quote is not in the record it cites")
        elif failed("scope"):
            verdict = "Needs Manual Verification"
            reasons.append("the asset is not inside the engagement scope; do not report it")
        elif any(c.get("alternative") == "single-page-app shell" for c in checks):
            verdict = "False Positive"
            reasons.append("the recorded body is the application shell, not a distinct resource")
        elif failed("alternative_explanation"):
            verdict = "Needs Manual Verification"
            reasons.append("an ordinary explanation fits the live response: " +
                           next(c.get("alternative", "see checks") for c in checks
                                if c.get("alternative")))
        elif failed("impact") or failed("exploit_conditions"):
            verdict = "Needs Manual Verification"
            reasons.append("the claim's severity or preconditions are not backed by what was recorded")
        elif failed("reproducible"):
            verdict = "Needs Manual Verification"
            reasons.append("the live response no longer matches the record; something changed "
                           "between recording and verification")
        elif (claim.get("severity") or "info") == "info" and not (claim.get("impact") or "").strip():
            verdict = "Informational"
            reasons.append("the recorded fact has no stated security consequence")
        elif repro and all(c["passed"] is not False for c in checks):
            verdict = "Confirmed"
            reasons.append("the same request produced the same observable response, and the "
                           "evidence, scope, preconditions and impact all hold")
        else:
            verdict = "Strong Evidence"
            reasons.append("the record supports the claim and nothing contradicts it, but the "
                           "request was not re-run")

        for check in checks:
            if check["passed"] is False and check["check"] not in ("quote_literal",):
                requires_manual.append(check["check"] + ": " + check["detail"])
        for check in checks:
            if check["passed"] is None and check["check"] == "reproducible":
                requires_manual.append(check["check"] + ": " + check["detail"])

        ran = [c for c in checks if c["passed"] is not None]
        passed = [c for c in ran if c["passed"]]
        if verdict in ("Confirmed", "Strong Evidence"):
            confidence = "high" if len(passed) == len(ran) and repro else "medium"
        elif verdict == "Informational":
            confidence = "medium"
        else:
            confidence = "low"

        return {
            "finding_id": claim.get("id"),
            "title": claim.get("title"),
            "severity": claim.get("severity"),
            "url": claim.get("url"),
            "verdict": verdict,
            "confidence": confidence,
            "reportable": verdict in REPORTABLE,
            "reasons": reasons,
            "requires_manual": requires_manual,
            "checks": checks,
            "repro": repro or None,
            "verifier": self.agent_id,
            "producer": claim.get("producer") or "",
            "agreement": agreement_note([claim.get("producer"), self.agent_id]),
        }


def assert_reportable(verdicts) -> None:
    """The gate in front of a final report."""
    problems = []
    for verdict in verdicts:
        if verdict.get("verdict") in REPORTABLE:
            continue
        problems.append(f"{verdict.get('finding_id')}: {verdict.get('verdict')} - " +
                        (verdict.get("reasons") or ["no reason recorded"])[0])
    if problems:
        raise VerificationRefused("; ".join(problems))


def summarize(verdicts) -> dict:
    counts = {name: 0 for name in VERDICTS}
    for verdict in verdicts:
        counts[verdict.get("verdict", "Needs Manual Verification")] = \
            counts.get(verdict.get("verdict"), 0) + 1
    return {
        "total": len(verdicts),
        "by_verdict": counts,
        "reportable": sum(1 for v in verdicts if v.get("reportable")),
        "needs_manual": sum(1 for v in verdicts if v.get("verdict") == "Needs Manual Verification"),
    }
