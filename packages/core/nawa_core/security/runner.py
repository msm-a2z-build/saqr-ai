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
    from scopeproof.config import PASSIVE_METHODS, Engagement, ScopeEntry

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

    engagement = Engagement.new(
        client="platform run",
        name="run " + run_id,
        authorized_by=str(getattr(scope, "signed_by", "") or "platform"),
        authorization_ref="scope " + str(getattr(scope, "id", "")),
        scope=entries,
    )
    # The module starts an engagement on its passive default, which includes OPTIONS. A scope signed
    # for GET and HEAD must not come out of here with a wider method list, so the engagement takes
    # the methods the targets name and nothing else.
    methods = []
    for target in scope.targets:
        if getattr(target, "kind", "") != "host":
            continue
        for method in (getattr(target, "methods", None) or ("GET", "HEAD")):
            name = str(method).upper()
            if name not in methods:
                methods.append(name)
    engagement.allow_methods = methods or ["GET", "HEAD"]
    if set(engagement.allow_methods) - set(PASSIVE_METHODS):
        engagement.mode = "agent"
    return engagement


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
                    scope=None, tool_pass=None, accounts=None, cross_account=None) -> dict:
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
                          "why": None if row.get("ran") else
                                 (row.get("why") or row.get("reason") or "not run, and no reason was given")})
        for row in tools:
            if not row["ran"]:
                skipped.append({"what": "tool " + str(row["tool"]), "why": row["why"]})
    else:
        skipped.append({
            "what": "tool-based checks (header_audit, exposure_probe, nmap, httpx, subfinder, nuclei)",
            "why": "no tool pass was requested for this run: --tool-pass runs the platform's recon tools "
                   "and dispatches the engine's external tools through the worker registry, so no "
                   "tool-based coverage is claimed"})

    # A platform test is coverage too: the cross-account check either ran and is listed, or it did not and
    # the reason it did not is recorded beside everything else
    for row in cross_account or []:
        if row.get("ran") and row.get("finding"):
            tested.append({"plan": None, "test": "platform-cross-account", "target": row.get("url"),
                           "requests_sent": 2})
        elif row.get("ran"):
            skipped.append({"what": "cross-account check on " + str(row.get("url")),
                            "why": str(row.get("why") or "no cross-account read was observed")})
        else:
            skipped.append({"what": "cross-account check on " + str(row.get("url")),
                            "why": str(row.get("why") or "it did not run")})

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
    client = GatedClient(engagement, ScopeGate(engagement), store, audit,
                         default_headers=dict(getattr(scope, "required_headers", None) or {}))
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


#: The engine's external binaries. Each one is dispatched through the worker registry, never run here
#: on the assumption that it exists.
ENGINE_TOOLS = ("nmap", "httpx", "subfinder", "nuclei")
#: Templates the engine's scanner is given, so it runs against the checks this product ships
#: rather than against a template set it would have to download on first use. The directory is
#: part of the package; a run with no template directory records nuclei as not run and says so.
NUCLEI_TEMPLATES = Path(__file__).resolve().parent / "nuclei_templates"
#: The platform's own read-only recon tools, run through the same funnel as every other tool.
PLATFORM_RECON = ("header_audit", "exposure_probe")


def recon_pass(scope, urls, run_id: str, workdir=None, emit=print) -> list:
    """Run the platform's read-only recon tools through the policy funnel against the run's URLs.

    Rows for coverage_record(tool_pass=...): what ran, how many records came back, and for anything that
    did not run, the reason the funnel gave. Nothing here decides a finding; it is coverage.
    """
    from pathlib import Path

    from ..egress import EgressGuard
    from ..policy import Policy
    from ..tools.base import CallContext, ToolCall
    from ..tools.recon_tool import ExposureProbeTool, HeaderAuditTool
    from ..tools.registry import ToolRegistry

    from ..errors import ApprovalRequired, PolicyDenied

    registry = ToolRegistry([HeaderAuditTool(), ExposureProbeTool()])
    # the same policy the rest of the platform uses: a private address is denied unless the scope says
    # this run was signed with --allow-private
    policy = Policy(allow_private=bool(getattr(scope, "allow_private", False)))
    ctx = CallContext(run_id=run_id, scope=scope, workdir=Path(workdir or "."),
                      egress=EgressGuard(scope, allow_private=bool(getattr(scope, "allow_private", False))))
    rows = []
    for tool_name, arg in ((name, {"url": url}) for name in PLATFORM_RECON for url in urls):
        registry.get(tool_name)   # the name must resolve before the dispatch that follows
        try:
            result = registry.dispatch(ToolCall(tool=tool_name, args=arg), ctx, policy)
        except (PolicyDenied, ApprovalRequired) as exc:
            rows.append({"tool": tool_name, "ran": False, "records": 0,
                         "why": type(exc).__name__ + ": " + str(exc)[:200]})
            continue
        if not result.ok:
            rows.append({"tool": tool_name, "ran": False, "records": 0,
                         "why": (result.error or "the tool returned no result")[:200]})
            continue
        output = result.output or {}
        # each tool names its own records: the headers that are missing, the paths that answered
        records = (output.get("missing_security_headers") or output.get("exposed")
                   or output.get("checked") or [])
        rows.append({"tool": tool_name, "ran": True,
                     "records": len(records) if isinstance(records, list) else 0, "why": None})
        emit("  " + tool_name + " on " + arg["url"] + ": " + str(records)[:300])
    return rows


def _skip_reason(name: str, target: str) -> str:
    """Why a tool has nothing to do against this target, in the tool's own terms.

    Passive subdomain enumeration answers with names under a domain. Against a bare address it
    has nothing to enumerate, so the row says that instead of running it and reporting the
    tool's own complaint as a coverage gap.
    """
    import ipaddress
    import urllib.parse

    if name != "subfinder":
        return ""
    parts = urllib.parse.urlsplit(target if "//" in target else "//" + target)
    host = parts.hostname or target
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return ""
    return ("target " + host + " is an address, not a domain name: passive subdomain enumeration "
            "has nothing to enumerate under it")


def _tool_args(name: str, target: str) -> dict:
    """What each engine tool is given, in the shape that tool reads.

    A URL is not a host: nmap refuses to resolve one and subfinder has nothing to enumerate from
    one, so the host is taken out of the URL for those two and the URL itself goes to the two that
    speak HTTP. The port in the URL is added to nmap's port list, so a fixture on an odd port is
    looked at instead of being missed by a default top-1000 sweep.
    """
    import urllib.parse

    parts = urllib.parse.urlsplit(target if "//" in target else "//" + target)
    host = parts.hostname or target
    args = {"target": target}
    if name == "nmap":
        args["target"] = host
        ports = ["80", "443", "8080", "8443", "22"]
        if parts.port and str(parts.port) not in ports:
            ports.append(str(parts.port))
        args["ports"] = ["-p", ",".join(ports)]
        # a build that keeps its scripts beside an unpacked tree cannot find them on its own, and
        # then -sV dies before it scans anything. Naming the directory is what lets the entry run.
        from . import installer

        datadir = installer.nmap_datadir()
        if datadir:
            args["flags"] = ["--datadir", datadir]
    elif name == "subfinder":
        args["target"] = host
    elif name == "nuclei" and NUCLEI_TEMPLATES.is_dir():
        args["templates"] = ["-t", str(NUCLEI_TEMPLATES)]
    return args

def engine_tool_pass(engagement, target: str, data_dir: str = "", emit=print,
                     approver=None, gate=None, store=None, audit=None) -> list:
    """Dispatch the engine's external tools through the worker registry.

    A tool no registered worker declares is recorded as not run with that reason, and a tool a worker
    declared but this machine does not have says it is not installed. Both are coverage rows, not gaps.
    """
    from ..security import workers

    from scopeproof import tools as module_tools

    registry = module_tools.Registry()
    # the module's runner pins a call to a worker that declared the tool, so it is given the same map
    # this platform registry holds rather than a second, divergent one
    registry.workers = workers.declared(data_dir)
    # a tool whose registry permission is ask is dispatched only when a person approves that call
    runner = module_tools.Runner(registry, gate=gate, audit=audit, store=store, approver=approver)
    from ..security import installer

    rows = []
    for name in ENGINE_TOOLS:
        # the binary has to be the tool it claims to be: /usr/local/bin/httpx is the python client and
        # would answer nothing, which would look like a clean scan instead of a wrong one
        found = installer.probe(name)
        identified, why_not = installer.identity_ok(name, found)
        if found["present"] and not identified:
            workers.record(name, "", data_dir, ran=False, reason=why_not)
            rows.append({"tool": name, "ran": False, "records": 0, "why": why_not})
            continue
        try:
            picked = workers.pick(name, data_dir)
        except workers.NoWorker as exc:
            workers.record(name, "", data_dir, ran=False, reason=str(exc))
            rows.append({"tool": name, "ran": False, "records": 0, "why": str(exc)})
            continue
        skipped = _skip_reason(name, target)
        if skipped:
            workers.record(name, "", data_dir, ran=False, reason=skipped)
            rows.append({"tool": name, "ran": False, "records": 0, "why": skipped})
            continue
        args = _tool_args(name, target)
        try:
            # the tool gets the argument it understands, the scope is asked about the URL this
            # run was signed for
            result = runner.run(name, args, target=args["target"], gate_target=target,
                                engagement_id=engagement.id, worker_id=picked["worker"])
        except module_tools.ToolUnavailable as exc:
            workers.record(name, picked["worker"], data_dir, ran=False, reason=str(exc))
            rows.append({"tool": name, "ran": False, "records": 0,
                         "why": "not installed on " + picked["worker"] + ": " + str(exc)[:200]})
            continue
        except module_tools.ToolError as exc:
            workers.record(name, picked["worker"], data_dir, ran=False, reason=str(exc))
            rows.append({"tool": name, "ran": False, "records": 0,
                         "why": type(exc).__name__ + ": " + str(exc)[:200]})
            continue
        records = result.get("records") or []
        workers.record(name, picked["worker"], data_dir, ran=True, reason=picked["reason"])
        rows.append({"tool": name, "ran": True, "records": len(records), "why": None})
        emit("  " + name + " on " + picked["worker"] + ": " + str(len(records)) + " record(s)")
    return rows
