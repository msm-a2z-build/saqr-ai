"""A security run: the module's own engine, behind the platform's approvals.

Mode `security` on the execute endpoint lands here. It builds a ScopeProof engagement from the run's
signed scope, asks the module to propose tests for the scope's pages, asks a person to approve each
proposal through the platform's own approval store, and only then lets the module run the approved
ones. Every request still passes the module's scope gate, so a proposal that names a host outside the
engagement is refused there too.

After the approved tests run, every finding the run produced goes through the module's independent
verifier, and the run's report set is built from verdict rows, not from the findings themselves: a
finding the verifier will not confirm is recorded as refused, with the reason, and stays out. The module's
own gate (`verify.assert_reportable`) is the last thing before the report set is written, so a wiring
mistake raises instead of shipping an unconfirmed finding.

Nothing here re-implements the module. It calls `scopeproof.plans.build`, `Store.decide_plan`,
`scopeproof.plans.run_approved`, `scopeproof.verify.claim_from_store` and `Verifier.verify`, which is why
a re-vendor that changes the module's internals does not need this file rewritten.
"""
from __future__ import annotations

import urllib.parse
from pathlib import Path

from ..db.accounts import User
from ..db.runs import RunStore
from ..db.store import Database
from .bridge import evidence_path


def _module():
    """The vendored module, imported lazily so the platform runs without it."""
    import sys

    root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import scopeproof

    return scopeproof


def engagement_from_scope(scope, run_id: str, allow_private: bool = False):
    """A ScopeProof engagement that can never be wider than the signed scope.

    Only `host` targets become scope entries, and their ports and schemes come from the target, so a
    scope that names one host on 443 cannot produce an engagement that reaches anything else.
    """
    _module()
    from scopeproof.config import Engagement, ScopeEntry

    allow_private = bool(allow_private or getattr(scope, "allow_private", False))
    entries = []
    for target in scope.targets:
        if getattr(target, "kind", "") != "host":
            continue
        ports = tuple(target.ports or (443, 80))
        schemes = tuple(sorted({"https" if port == 443 else "http" for port in ports} | {"https"}))
        entries.append(ScopeEntry(host=target.pattern, schemes=schemes, ports=ports,
                                  allow_private_ip=bool(allow_private)))
    if not entries:
        raise ValueError("the scope names no host, so there is no engagement to build")

    return Engagement.new(
        client="platform run",
        name="run " + run_id,
        authorized_by=str(getattr(scope, "signed_by", "") or "platform"),
        authorization_ref="scope " + str(getattr(scope, "id", "")),
        scope=entries,
    )


def urls_from_scope(scope) -> list[str]:
    """Where a security run starts when the caller names no URL: the scope's own roots."""
    urls = []
    for target in scope.targets:
        if getattr(target, "kind", "") != "host":
            continue
        for port in (target.ports or (443,)):
            scheme = "https" if port == 443 else "http"
            root = f"{scheme}://{target.pattern}/"
            if port not in (443, 80):
                root = f"{scheme}://{target.pattern}:{port}/"
            if root not in urls:
                urls.append(root)
    return urls


def verify_engagement(engagement, store, audit, gate, client, run_id: str,
                      live: bool = False, verifier_id: str | None = None) -> dict:
    """Verify every finding, then build the report set from the verdicts.

    The verdict comes from the module's verifier and is read back from the store: nothing here decides
    whether a finding is good. `live` re-sends each claim's request once; it is off by default because a
    re-send is traffic the approval gate never saw, so a run records "not re-run" instead of Confirmed.
    """
    from scopeproof import verify as verify_mod

    verifier_agent = verifier_id or ("run-" + run_id + "-verifier")
    seed_pages = {}
    for exchange in store.exchanges(engagement.id, limit=200):
        if exchange.get("status") == 200:
            path = urllib.parse.urlsplit(exchange.get("url") or "").path or "/"
            seed_pages.setdefault(path, exchange.get("body_sha256")
                                  or verify_mod.body_hash(exchange.get("resp_body") or ""))
    verifier = verify_mod.Verifier(engagement, gate, store, agent_id=verifier_agent,
                                   seed_pages=seed_pages)

    verdicts, refused = [], []
    for finding in store.findings(engagement.id):
        claim = verify_mod.claim_from_store(store, finding["id"])
        repro, note = None, ""
        if live and client is not None and claim.get("url"):
            try:
                record = client.fetch(claim["url"], "GET")
                repro = {"url": claim["url"], "status": record.get("status"),
                         "body_sha256": verify_mod.body_hash(record.get("resp_body") or ""),
                         "final_url": record.get("final_url"),
                         "exchange_id": record.get("evidence_id")}
            except Exception as exc:  # noqa: BLE001 - a failed re-send is a note, not a verdict
                note = type(exc).__name__ + ": " + str(exc)[:160]
        try:
            verdict = verifier.verify(claim, repro=repro)
        except verify_mod.VerificationRefused as exc:
            # the verifier would not judge this one (it is the producer, or the claim is unusable)
            refused.append({"finding_id": claim["id"], "verdict": "Refused",
                            "reason": str(exc)[:300]})
            audit.append({"event": "verify_refused", "finding": claim["id"],
                          "reason": str(exc)[:300], "verifier": verifier_agent})
            continue
        if note:
            verdict["requires_manual"].append("re-run failed: " + note)
        store.add_verification(engagement.id, {**verdict, "finding_version": claim["version"]})
        audit.append({"event": "verify", "finding": claim["id"], "verdict": verdict["verdict"],
                      "confidence": verdict["confidence"], "verifier": verifier_agent,
                      "live": bool(repro)})
        verdicts.append(verdict)

    report_set = [verdict for verdict in verdicts if verdict.get("reportable")]
    for verdict in verdicts:
        if verdict.get("reportable"):
            continue
        refused.append({"finding_id": verdict.get("finding_id"),
                        "verdict": verdict.get("verdict"),
                        "reason": (verdict.get("reasons") or ["no reason recorded"])[0]})
    # the module's gate, on what we are about to call reportable: it raises if anything slipped in
    verify_mod.assert_reportable(report_set)

    return {
        "verifier": verifier_agent,
        "live": bool(live),
        "summary": verify_mod.summarize(verdicts),
        "verdicts": [{"finding_id": verdict.get("finding_id"), "verdict": verdict.get("verdict"),
                      "confidence": verdict.get("confidence"),
                      "reportable": bool(verdict.get("reportable")),
                      "reason": (verdict.get("reasons") or [""])[0],
                      "requires_manual": verdict.get("requires_manual") or [],
                      "producer": verdict.get("producer"),
                      "agreement": verdict.get("agreement")}
                     for verdict in verdicts],
        "report_set": [verdict.get("finding_id") for verdict in report_set],
        "refused": refused,
    }


def coverage_record(engagement, store, built, proposed, approved, declined, outcome, verification,
                    scope=None, tool_pass=None, accounts=None) -> dict:
    """What this run covered, what it skipped and why. The run's exit condition, not a severity count.

    Four inputs make it honest, and each is stated even when it is empty: which planned tools ran and
    which did not with the reason (`tool_pass`, from the module's own recon pass), ports the scope refused,
    work cut off by a spent budget, and any refusal that says no worker could run a test. A run that found
    nothing is a run that covered this much and found nothing, not a failure.
    """
    tested, skipped = [], []
    requests_sent = 0
    # the module returns its per-plan rows under "run"; "results" is accepted for older callers
    for result in (outcome.get("run") or outcome.get("results") or []):
        sent = int(result.get("requests_sent") or 0)
        requests_sent += sent
        if result.get("status") == "refused":
            skipped.append({"what": f"plan {result.get('plan_id')} ({result.get('test_id')} on "
                                     f"{result.get('target')})",
                            "why": result.get("reason") or "the module refused to run it"})
            continue
        tested.append({"plan": result.get("plan_id"), "test": result.get("test_id"),
                       "target": result.get("target"), "requests_sent": sent})
        for refused in (result.get("refused") or result.get("requests_refused") or []):
            skipped.append({"what": "request to " + str(refused.get("url")),
                            "why": refused.get("reason") or "refused by the scope gate"})

    decided = {plan["id"] for plan in proposed}
    for plan_id in declined:
        plan = next((item for item in proposed if item["id"] == plan_id), None)
        skipped.append({
            "what": (f"plan {plan_id} ({plan.get('test_id')} on {plan.get('target')})"
                     if plan else f"plan {plan_id}"),
            "why": "not approved at the run's approval gate"})
    for blocked in built.get("blocked") or []:
        skipped.append({"what": str(blocked.get("url") or blocked.get("what") or "a proposal"),
                        "why": str(blocked.get("reason") or "the module would not propose it")})

    tools = []
    if tool_pass:
        for row in tool_pass:
            tools.append({"tool": row.get("tool"), "ran": bool(row.get("ran")),
                          "records": row.get("records"),
                          "why": None if row.get("ran") else (row.get("reason") or "not run")})
        for row in tools:
            if not row["ran"]:
                skipped.append({"what": "tool " + str(row["tool"]), "why": row["why"]})
    else:
        skipped.append({
            "what": "tool-based checks (nmap, nuclei, httpx, subfinder)",
            "why": "this run does not dispatch to external tools yet: the module's recon tool pass is not "
                   "wired into the platform run, so no tool-based coverage is claimed"})

    # An account the run asked for and did not get is a coverage fact: the tests still ran, and they ran
    # against the signed-out view. Saying so here is what stops the record from reading as covered.
    accounts_out = []
    for row in accounts or []:
        supplied = bool(row.get("supplied", row.get("used")))
        accounts_out.append({
            "role": row.get("role"), "header": row.get("header"),
            "what": row.get("what") or "the proposals this run planned",
            "supplied": supplied,
            "why": None if supplied else ("declined at the terminal account request, so every test in "
                                          "this run saw the signed-out view")})
        if not supplied:
            skipped.append({"what": "account session for role " + str(row.get("role")),
                            "why": accounts_out[-1]["why"]})

    budget = {"requests_sent": requests_sent,
              "requests_budget": getattr(scope, "max_requests_total", None)}
    budget["cut_off"] = bool(budget["requests_budget"] is not None
                             and requests_sent >= budget["requests_budget"])
    if budget["cut_off"]:
        skipped.append({"what": "the rest of the planned work",
                        "why": "the request budget was spent"})

    undecided = [plan for plan in proposed if plan["id"] not in decided]
    complete = not undecided and not declined and not budget["cut_off"]
    findings_in_report = len(verification["report_set"])
    return {
        "engagement": engagement.id,
        "exit": "coverage",
        "complete": complete,
        "tested": tested,
        "skipped": skipped,
        "tools": tools,
        "budget": budget,
        "accounts": accounts_out,
        "report": {"findings": verification["summary"]["total"],
                   "reportable": findings_in_report,
                   "refused": len(verification["refused"]),
                   "by_verdict": verification["summary"]["by_verdict"]},
        "plain": ("covered: " + str(len(tested)) + " test(s) ran, " + str(len(skipped)) +
                  " item(s) skipped with a reason; " + str(findings_in_report) +
                  " finding(s) reached the report set" +
                  ("; accounts: " + ", ".join(str(row["role"]) + (" supplied" if row["supplied"]
                                                              else " declined")
                                                for row in accounts_out)
                   if accounts_out else "")),
        "nothing_found": findings_in_report == 0,
        "note": ("this run reached no reportable finding; that is a result, not a failure, and the "
                 "coverage record above is what it is measured by"
                 if findings_in_report == 0 else ""),
    }


def run_security(db: Database, user: User, run_id: str, scope, urls: list[str] | None = None,
                 approval_timeout: float = 300.0, workdir: Path | None = None) -> dict:
    """Propose, approve, then run. The run row records each step."""
    _module()
    from scopeproof import plans
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store
    from scopeproof.httpclient import Blocked, GatedClient
    from scopeproof.scope import ScopeGate

    from ..engine.executor import approval_callback
    from ..tools.base import ToolCall

    runs = RunStore(db)
    workdir = Path(workdir or (Path.home() / ".nawa" / "runs" / run_id))
    workdir.mkdir(parents=True, exist_ok=True)

    try:
        engagement = engagement_from_scope(scope, run_id)
    except ValueError as exc:
        runs.add_item(user, run_id, "security.error", {"error": str(exc)})
        runs.set_status(user, run_id, "failed")
        return {"run_id": run_id, "status": "failed", "error": str(exc)}

    path = Path(evidence_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    store = Store(str(path))
    audit = AuditLog(str(path.parent / "audit.jsonl"))
    client = GatedClient(engagement, ScopeGate(engagement), store, audit)
    runs.add_item(user, run_id, "security.engagement",
                  {"engagement": engagement.id, "authorization_ref": engagement.authorization_ref,
                   "scope": [entry.host for entry in engagement.scope],
                   "evidence_db": str(path)})

    starts = [url for url in (urls or urls_from_scope(scope)) if url]
    try:
        built = plans.build(engagement, store, audit, client, urls=starts)
    except Blocked as exc:
        runs.add_item(user, run_id, "security.error",
                      {"error": "the module's scope gate refused a starting URL: " + str(exc)[:200]})
        runs.set_status(user, run_id, "failed")
        return {"run_id": run_id, "status": "failed", "error": str(exc)[:200]}

    runs.add_item(user, run_id, "security.plan", {
        "pages": [page.get("url") for page in built.get("pages", [])],
        "proposed": len(built.get("proposals", [])),
        "added": built.get("added", []),
        "manual_notes": len(built.get("manual_notes", [])),
        "blocked": built.get("blocked", []),
    })

    ask = approval_callback(db, user, run_id, timeout=approval_timeout)
    proposed = store.plans(engagement.id, status="proposed")
    approved, declined = [], []
    for plan in proposed:
        allowed = ask(
            ToolCall(tool="security_plan",
                     args={"plan": plan["id"], "test": plan["test_id"], "target": plan["target"],
                           "requests": len(plan["requests"])},
                     id=plan["id"]),
            plan.get("why") or plan.get("title") or "run this test",
            plan.get("requests_sha256") or plan["id"],
        )
        if allowed:
            store.decide_plan(plan["id"], "approved", by=user.email, ref="run:" + run_id)
            approved.append(plan["id"])
        else:
            store.decide_plan(plan["id"], "rejected", by=user.email, ref="run:" + run_id,
                              reason="not approved in the run's approval gate")
            declined.append(plan["id"])

    outcome = {"results": [], "approved": approved, "declined": declined}
    if approved:
        outcome = plans.run_approved(engagement, store, audit, client, plan_ids=approved)
        outcome["declined"] = declined

    result_rows = outcome.get("run") or outcome.get("results") or []
    findings = [row for result in result_rows for row in result.get("findings", [])]
    runs.add_item(user, run_id, "security.outcome", {
        "engagement": engagement.id,
        "approved": len(approved),
        "declined": len(declined),
        "results": [{**{key: result.get(key) for key in
                        ("plan_id", "test_id", "target", "status", "requests_sent")},
                     "requests_refused": result.get("refused") or result.get("requests_refused") or []}
                    for result in result_rows],
        "findings": len(findings),
    })
    verification = verify_engagement(engagement, store, audit, ScopeGate(engagement), client, run_id)
    runs.add_item(user, run_id, "security.verification", verification)
    runs.add_item(user, run_id, "security.report_set", {
        "reportable": verification["report_set"],
        "refused": verification["refused"],
        "verifier": verification["verifier"],
        "live": verification["live"],
    })
    coverage = coverage_record(engagement, store, built, proposed, approved, declined, outcome,
                              verification, scope=scope)
    runs.add_item(user, run_id, "security.coverage", coverage)
    summary = {"ok": True, "engagement": engagement.id, "proposed": len(proposed),
               "approved": len(approved), "declined": len(declined), "findings": len(findings),
               "verified": verification["summary"]["total"],
               "reportable": len(verification["report_set"]),
               "refused": len(verification["refused"]),
               "verdicts": verification["summary"]["by_verdict"],
               "exit": "coverage", "coverage_complete": coverage["complete"],
               "nothing_found": coverage["nothing_found"]}
    runs.add_item(user, run_id, "security.summary", summary)
    runs.set_status(user, run_id, "done")
    db.audit("run.security", run_id,
             {"engagement": engagement.id, "approved": len(approved), "findings": len(findings),
              "reportable": len(verification["report_set"]),
              "refused": len(verification["refused"])},
             user_id=user.id)
    return {"run_id": run_id, "status": "done", "summary": summary}
