"""From proposals to approved traffic, and nothing else.

Two steps live here:

  * build(): read recorded pages, ask the planner what is worth testing, and
    store the result as proposals. No request is sent beyond the page fetch the
    caller asked for.
  * run_approved(): execute only the proposals a named person approved, using
    the same gated client as everything else, and only if the request list still
    hashes to what was approved.

The scope gate is untouched by this module: an approved test still has to pass
the same gate as a passive fetch, and a blocked hop is recorded as blocked.
"""
from __future__ import annotations

import json
import uuid

from . import active
from . import intel, planner
from .evidence import EvidenceError
from .httpclient import Blocked

#: where the local advisory index lives, relative to the working directory
INTEL_DB = "intel/cve.db"


def _leads_for(surface, intel_db: str) -> list:
    """Ask the index about the technology this page advertises. Leads only, never findings."""
    if not intel_db:
        return []
    raw = getattr(surface, "tech", None) or []
    tech = []
    for hint in raw:
        if isinstance(hint, dict):
            tech.append(str(hint.get("name") or hint.get("tech") or ""))
        else:
            tech.append(str(hint))
    tech = [name for name in tech if name]
    packages = [name for name in (surface.param_names or []) if name]
    if not tech and not packages:
        return []
    return intel.leads(intel_db, tech=tuple(tech), packages=tuple(packages[:5]), limit=5)


def build(engagement, store, audit, client, urls=None, intel_db: str = INTEL_DB) -> dict:
    """Propose tests for the pages already recorded, or for the URLs given."""
    surfaces, blocked = [], []
    if urls:
        for url in urls:
            try:
                record = client.fetch(url)
            except Blocked as exc:
                blocked.append({"url": url, "reason": exc.decision.reason})
                continue
            surfaces.append(planner.analyze(record))
    else:
        seen = set()
        for record in reversed(store.exchanges(engagement.id, limit=200)):
            if record.get("url") in seen or not record.get("status"):
                continue
            seen.add(record.get("url"))
            surfaces.append(planner.analyze(record))

    proposals, notes = [], []
    lead_count = 0
    for surface in surfaces:
        leads = _leads_for(surface, intel_db)
        lead_count += len(leads)
        proposals.extend(planner.plan(surface, leads=leads))
        notes.extend(planner.manual_notes(surface))

    added = store.add_plans(engagement.id, proposals)
    for note in notes:
        store.add_proposal(engagement.id, {**note, "id": f"prop-{uuid.uuid4().hex[:10]}",
                                           "status": "pending"})
    audit.append({
        "event": "plan",
        "engagement": engagement.id,
        "pages": [s.url for s in surfaces],
        "proposed": len(added),
        "proposed_total": len(proposals),
        "manual_notes": len(notes),
        "leads": lead_count,
    })
    return {
        "pages": [s.to_dict() for s in surfaces],
        "proposals": proposals,
        "added": added,
        "manual_notes": notes,
        "blocked": blocked,
        "plans": store.plans(engagement.id),
    }


def run_approved(engagement, store, audit, client, plan_ids=None) -> dict:
    """Execute approved proposals. A proposal that is not approved never runs."""
    approved = store.plans(engagement.id, status="approved")
    results = []
    for plan in approved:
        if plan_ids and plan["id"] not in plan_ids:
            continue
        if not store.plan_is_frozen(plan):
            audit.append({"event": "plan_refused", "plan": plan["id"],
                          "reason": "request list changed after approval"})
            results.append({"plan_id": plan["id"], "test_id": plan["test_id"],
                            "status": "refused",
                            "reason": "the request list changed after it was approved"})
            continue
        pairs, sent, refused, failed = [], 0, [], []
        for request in plan["requests"]:
            try:
                record = client.fetch(request["url"], request.get("method", "GET"),
                                      request.get("headers") or None)
            except Blocked as exc:
                refused.append({"url": request["url"], "reason": exc.decision.reason})
                pairs.append({"request": request, "record": None,
                              "blocked": exc.decision.reason})
                continue
            except Exception as exc:  # noqa: BLE001
                # the request left the process and nothing came back. That is a fact about
                # the attempt, so it is recorded as a failure, not as a request that went
                # through with an empty response.
                reason = type(exc).__name__ + ": " + str(exc)[:160]
                failed.append({"url": request["url"], "reason": reason})
                pairs.append({"request": request, "record": None, "failed": reason})
                continue
            if not (record.get("status") or 0):
                # the client recorded the attempt, but no response arrived. The exchange row
                # holds the transport note, so a replay can read what actually happened.
                reason = record.get("note") or "no response was recorded"
                failed.append({"url": request["url"], "reason": reason,
                               "evidence_id": record.get("evidence_id")})
                pairs.append({"request": request, "record": record, "failed": reason})
                continue
            sent += 1
            pairs.append({"request": request, "record": record})

        findings = active.analyze(plan["test_id"], pairs)
        refused_findings = []
        for finding in findings:
            finding["plan_id"] = plan["id"]
            finding["id"] = f"fnd-{uuid.uuid4().hex[:10]}"
            try:
                store.add_finding(engagement.id, finding)
            except EvidenceError as exc:
                # the store refused it; keep the rest of the plan running
                refused_findings.append({"check_id": finding.get("check_id"),
                                         "url": finding.get("url"), "reason": str(exc)})
        counts = active.summarize(plan["test_id"], pairs)
        summary = active.summary_text("en", plan["test_id"], counts)
        store.mark_plan_run(plan["id"], json.dumps(counts), len(findings))
        audit.append({
            "event": "plan_run",
            "plan": plan["id"],
            "test": plan["test_id"],
            "target": plan["target"],
            "approved_by": plan.get("decided_by"),
            "approval_ref": plan.get("decision_ref"),
            "requests_sent": sent,
            "requests_refused": len(refused),
            "requests_failed": len(failed),
            "findings": len(findings),
            "summary": summary,
        })
        results.append({
            "plan_id": plan["id"],
            "test_id": plan["test_id"],
            "target": plan["target"],
            "status": "run",
            "requests_sent": sent,
            "refused": refused,
            "failed": failed,
            "refused_findings": refused_findings,
            "findings": [{"id": f["id"], "severity": f["severity"], "title": f["title"],
                          "url": f["url"]} for f in findings],
            "summary": summary,
            "approved_by": plan.get("decided_by"),
            "approval_ref": plan.get("decision_ref"),
        })

    still_proposed = store.plans(engagement.id, status="proposed")
    return {
        "run": results,
        "approved_total": len(approved),
        "not_approved": len(still_proposed),
        "not_approved_tests": [p["test_id"] for p in still_proposed],
        "requests_sent": sum(r.get("requests_sent", 0) for r in results),
    }
