"""Driving the real engine from the database.

The engine already does the work: plan, tools, scope, policy, approvals, evidence, the audit chain.
What was missing is the wiring that turns a run row into an engine run and writes the outcome back
where the console can read it. That is this module.

Two things are deliberately narrow, and the docs say so:

- the approval callback asks the approvals store and waits for a person. If nobody answers before the
  timeout the tool does not run and the run records that, which is the honest outcome.
- the engine's own audit chain is written into the run as an item. The database chain records the
  run's own transitions (`run.engine`), so the two chains are not silently merged into one.
"""
from __future__ import annotations

from pathlib import Path

from ..db.accounts import User
from ..db.approvals import ApprovalStore
from ..db.runs import RunStore
from ..db.store import Database
from .plan import Plan, Task
from .run import RunEngine


def default_registry():
    """The tools a run may use. A tool nobody registers is a tool the model cannot call.

    The recon probes (header_audit, exposure_probe) and the mobile audit are registered here
    too, so the agents that declare them (recon, mobile-research) declare tools that exist.
    The knowledge tools read the local CVE/CWE store; they carry no net capability. Every one
    of them still passes the policy funnel and the egress boundary like the rest.
    """
    from ..tools.evidence_tool import RecordFactTool, RecordFindingTool, RememberTool
    from ..tools.fs_tool import FsReadTool, FsWriteTool
    from ..tools.http_tool import HttpGetTool, HttpSendTool
    from ..tools.kb_tool import CveLookupTool, CveSearchTool
    from ..tools.mobile_tool import MobileAuditTool
    from ..tools.recon_tool import CrtshTool, ExposureProbeTool, HeaderAuditTool, JsEndpointsTool, \
        SurfaceGraphTool, TechFingerprintTool
    from ..tools.recon_expanded import DirDiscoveryTool, DnsRecordsTool, LiveProbeTool, \
        PortProbeTool, RdapTool, ReconSweepTool, WaybackUrlsTool, WellKnownTool
    from ..tools.registry import ToolRegistry
    from ..tools.research_tools import CodeScanTool, CveVariantsTool, FuzzProbeTool
    from ..tools.skill_tool import SkillRunTool
    from ..tools.attack_brain_tools import (CodeUnderstandTool, PayloadGenerateTool,
                                            WafBypassTool, WafDetectTool, ExploitConfirmTool)

    from ..security.tool import SecurityScanTool

    return ToolRegistry([HttpGetTool(), HttpSendTool(), FsReadTool(), FsWriteTool(),
                         RecordFactTool(), RecordFindingTool(), RememberTool(), SecurityScanTool(),
                         HeaderAuditTool(), ExposureProbeTool(), MobileAuditTool(),
                         CrtshTool(),
                         DnsRecordsTool(), WaybackUrlsTool(), RdapTool(), WellKnownTool(),
                         LiveProbeTool(), PortProbeTool(), DirDiscoveryTool(), ReconSweepTool(),
                         CveSearchTool(), CveLookupTool(), SkillRunTool(),
                         JsEndpointsTool(), TechFingerprintTool(), SurfaceGraphTool(),
                         CveVariantsTool(), CodeScanTool(), FuzzProbeTool(),
                         CodeUnderstandTool(), PayloadGenerateTool(),
                         WafDetectTool(), WafBypassTool(), ExploitConfirmTool()])


def approval_callback(db: Database, user: User, run_id: str, timeout: float = 300.0):
    """The callable the engine asks before a tool that needs permission runs."""
    store = ApprovalStore(db)

    def ask(call, reason: str, action_hash: str) -> bool:
        approval = store.request(user, call.tool, getattr(call, "capability", "tool:call"), reason,
                                 target=getattr(call, "target", None), run_id=run_id)
        db.audit("approval.asked", run_id,
                 {"approval": approval["id"], "tool": call.tool, "hash": action_hash[:20]}, user_id=user.id)
        try:
            decided = store.wait(user, approval["id"], timeout=timeout)
        except Exception:  # noqa: BLE001 - an unanswered approval must not crash the run
            return False
        allowed = decided.get("status") == "allowed"
        db.audit("approval.answer", run_id,
                 {"approval": approval["id"], "allowed": allowed}, user_id=user.id)
        return allowed

    return ask


def run_engine(db: Database, user: User, run_id: str, router, scope, plan: Plan | None = None,
               workdir: Path | None = None, approval_timeout: float = 300.0,
               on_event=None, brain: bool = False, max_rounds: int = 3,
               granted: list[str] | None = None, agent_id: str = "",
               orchestrator: bool = False) -> dict:
    """Execute a run on the engine and write the outcome into the run's items.

    The person's switches are wired here, where the engine is built: the kill switch and the
    run cancel flag become live checks on the policy funnel and the egress boundary, so a
    stop thrown in the API reaches this process within the flag store's cache window.
    """
    from ..audit import AuditChain
    from ..db.scopes import revocation_check
    from ..evidence.store import EvidenceStore
    from ..killswitch import cancel_check, live_checks
    from ..memory.store import LocalMemoryStore
    from ..policy import Policy

    runs = RunStore(db)
    run = runs.get(user, run_id)
    workdir = Path(workdir or (Path.home() / ".nawa" / "runs" / run_id))
    workdir.mkdir(parents=True, exist_ok=True)

    profile = None
    if agent_id:
        from ..agents.registry import UnknownAgent, agent_summary, get_agent

        try:
            profile = get_agent(agent_id)
        except UnknownAgent as exc:
            runs.add_item(user, run_id, "engine.error", {"error": str(exc)[:300]})
            runs.set_status(user, run_id, "failed")
            db.audit("run.engine", run_id, {"state": "failed", "error": "unknown agent",
                                            "agent": agent_id}, user_id=user.id)
            return {"run_id": run_id, "status": "failed", "error": str(exc)[:300]}
        runs.add_item(user, run_id, "agent.selected", agent_summary(profile))
        db.audit("agent.selected", run_id,
                 {"agent": profile.id, "status": profile.status, "tools": list(profile.tools)},
                 user_id=user.id)

    given_plan = plan
    plan = plan or Plan(goal=run["goal"],
                        tasks=[Task(id="t1", title=run["goal"],
                                    acceptance="the goal is answered with evidence", max_steps=8)])
    # the person's switches, plus the stored scope's own revocation, checked on every call
    checks = live_checks(db, run_id)
    scope_id = getattr(scope, "id", None)
    if scope_id:
        checks.append(revocation_check(db, scope_id))
    evidence = EvidenceStore(workdir / "evidence")
    audit = AuditChain()
    engine = RunEngine(
        router=router,
        registry=default_registry(),
        # an agent's tool list bounds the run twice: the spec the model sees is filtered, and
        # the policy refuses any call outside the list
        policy=Policy(max_approvals=10,
                      allowed_tools=(set(profile.tools) if profile and profile.tools else None)),
        evidence=evidence,
        audit=audit,
        # the store is persisted beside the run: memories survive the process now
        memory=LocalMemoryStore(path=workdir / "memory.json"),
        approval=approval_callback(db, user, run_id, timeout=approval_timeout),
        workdir=workdir / "work",
        on_event=on_event,
        agent=profile,
        live_checks=checks,
        cancel_check=cancel_check(db, run_id),
    )

    runs.set_status(user, run_id, "running")
    db.audit("run.engine", run_id, {"state": "started", "scope": getattr(scope, "id", None),
                                    "brain": bool(brain)}, user_id=user.id)

    if brain and given_plan is None:
        return _brain_run(db, user, run_id, runs, engine, audit, router, scope, run,
                          max_rounds=max_rounds, on_event=on_event, granted=granted)
    if orchestrator and given_plan is None:
        return _orchestrator_run(db, user, run_id, runs, engine, audit, router, scope, run,
                                 max_rounds=max_rounds, on_event=on_event, granted=granted)

    try:
        result = engine.execute(run_id, run["goal"], plan, scope)
    except Exception as exc:  # noqa: BLE001 - a failed run is recorded, not raised at the caller
        error = str(exc)[:300]
        runs.add_item(user, run_id, "engine.error", {"error": error})
        runs.set_status(user, run_id, "failed")
        db.audit("run.engine", run_id, {"state": "failed", "error": error}, user_id=user.id)
        return {"run_id": run_id, "status": "failed", "error": error}

    for task in result.tasks:
        for record in task.records:
            runs.add_item(user, run_id, "tool.call",
                          {"tool": record.tool, "decision": record.decision, "rule": record.rule,
                           "status": record.status, "error": record.error})
    summary = result.summary()
    runs.add_item(user, run_id, "engine.summary", summary)
    runs.add_item(user, run_id, "engine.audit", {"entries": audit.dump()})
    # a run whose task failed is a failed run. This used to default to success on a key the
    # summary never had, so a failed task was recorded as done.
    status = "done" if summary.get("ok") else "failed"
    runs.set_status(user, run_id, status)
    db.audit("run.engine", run_id, {"state": status, "spend_cents": summary.get("spend_cents")},
             user_id=user.id)
    return {"run_id": run_id, "status": status, "summary": summary}


def _brain_run(db: Database, user: User, run_id: str, runs: RunStore, engine, audit, router, scope,
               run: dict, max_rounds: int = 3, on_event=None,
               granted: list[str] | None = None) -> dict:
    """The brain loop on a real run: plan, act, verify, go again while something is unproven.

    The rounds and why the run stopped are items the console can read and rows in the audit chain.
    A run that needs an account is stored as `waiting` and names what it needs; it is not failed,
    because nothing went wrong: it is waiting for a person.
    """
    from .brain import BrainLoop
    from .plan import ModelPlanner

    def on_round(payload: dict) -> None:
        runs.add_item(user, run_id, "brain.round", payload)
        if on_event is not None:
            on_event({"kind": "brain.round", **payload})

    loop = BrainLoop(engine, ModelPlanner(router), max_rounds=max_rounds,
                     budget_cents=engine.budget_cents, on_round=on_round, granted=granted)
    try:
        outcome = loop.run(run_id, run["goal"], scope)
    except Exception as exc:  # noqa: BLE001 - a failed run is recorded, not raised at the caller
        error = str(exc)[:300]
        runs.add_item(user, run_id, "engine.error", {"error": error})
        runs.set_status(user, run_id, "failed")
        db.audit("run.engine", run_id, {"state": "failed", "brain": True, "error": error}, user_id=user.id)
        return {"run_id": run_id, "status": "failed", "error": error}

    for result in outcome.results:
        for task in result.tasks:
            for record in task.records:
                runs.add_item(user, run_id, "tool.call",
                              {"tool": record.tool, "decision": record.decision, "rule": record.rule,
                               "status": record.status, "error": record.error})
    runs.add_item(user, run_id, "brain.summary", outcome.summary())
    runs.add_item(user, run_id, "engine.audit", {"entries": audit.dump()})

    if outcome.stopped_because == "needs_account":
        status = "waiting"
        # the stop is only useful if a person can answer it: the request lands on the approvals
        # screen with the run id, so the run can be picked up from the same place it stopped
        approval = ApprovalStore(db).request(
            user, "account", "account:session",
            "this run needs a signed-in session it does not have: " + outcome.needs,
            target=outcome.needs, run_id=run_id)
        runs.add_item(user, run_id, "brain.needs",
                      {"needs": outcome.needs, "approval": approval["id"]})
        db.audit("brain.needs", run_id,
                 {"needs": outcome.needs, "approval": approval["id"]}, user_id=user.id)
    else:
        status = "done" if outcome.ok else "failed"
    runs.set_status(user, run_id, status)
    db.audit("run.engine", run_id,
             {"state": status, "brain": True, "stopped_because": outcome.stopped_because,
              "rounds": len(outcome.rounds), "critical": outcome.critical}, user_id=user.id)
    return {"run_id": run_id, "status": status, "brain": outcome.summary()}


def _orchestrator_run(db: Database, user: User, run_id: str, runs: RunStore, engine, audit,
                      router, scope, run: dict, max_rounds: int = 3, on_event=None,
                      granted: list[str] | None = None) -> dict:
    """The orchestrator on a real run: plan, assign agents, act, verify, go again.

    Every round carries the assignments with their reasoning, so the record shows not only
    what ran but who ran it and why that agent was chosen. The model the router holds plans;
    the registry's data assigns; nothing else decides.
    """
    from ..orchestrator.loop import OrchestratorLoop
    from .plan import ModelPlanner

    def on_round(payload: dict) -> None:
        runs.add_item(user, run_id, "orchestrator.round", payload)
        if on_event is not None:
            on_event({"kind": "orchestrator.round", **payload})

    loop = OrchestratorLoop(engine, ModelPlanner(router), max_rounds=max_rounds,
                            budget_cents=engine.budget_cents, on_round=on_round,
                            granted=granted)
    try:
        outcome = loop.run(run_id, run["goal"], scope)
    except Exception as exc:  # noqa: BLE001 - a failed run is recorded, not raised at the caller
        error = str(exc)[:300]
        runs.add_item(user, run_id, "engine.error", {"error": error})
        runs.set_status(user, run_id, "failed")
        db.audit("run.engine", run_id,
                 {"state": "failed", "orchestrator": True, "error": error}, user_id=user.id)
        return {"run_id": run_id, "status": "failed", "error": error}

    for result in outcome.results:
        items = result if isinstance(result, list) else [result]
        for single in items:
            for task in getattr(single, "tasks", []):
                for record in task.records:
                    runs.add_item(user, run_id, "tool.call",
                                  {"tool": record.tool, "decision": record.decision,
                                   "rule": record.rule, "status": record.status,
                                   "error": record.error})
    runs.add_item(user, run_id, "orchestrator.summary", outcome.summary())
    runs.add_item(user, run_id, "engine.audit", {"entries": audit.dump()})

    if outcome.stopped_because == "needs_account":
        status = "waiting"
        approval = ApprovalStore(db).request(
            user, "account", "account:session",
            "this run needs a signed-in session it does not have: " + outcome.needs,
            target=outcome.needs, run_id=run_id)
        runs.add_item(user, run_id, "orchestrator.needs",
                      {"needs": outcome.needs, "approval": approval["id"]})
        db.audit("orchestrator.needs", run_id,
                 {"needs": outcome.needs, "approval": approval["id"]}, user_id=user.id)
    else:
        status = "done" if outcome.ok else "failed"
    runs.set_status(user, run_id, status)
    db.audit("run.engine", run_id,
             {"state": status, "orchestrator": True,
              "stopped_because": outcome.stopped_because,
              "rounds": len(outcome.rounds), "critical": outcome.critical}, user_id=user.id)
    return {"run_id": run_id, "status": status, "orchestrator": outcome.summary()}
