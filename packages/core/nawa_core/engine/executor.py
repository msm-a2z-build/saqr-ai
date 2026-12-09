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
    """The tools a run may use. A tool nobody registers is a tool the model cannot call."""
    from ..tools.evidence_tool import RecordFactTool, RecordFindingTool, RememberTool
    from ..tools.fs_tool import FsReadTool, FsWriteTool
    from ..tools.http_tool import HttpGetTool, HttpSendTool
    from ..tools.registry import ToolRegistry

    from ..security.tool import SecurityScanTool

    return ToolRegistry([HttpGetTool(), HttpSendTool(), FsReadTool(), FsWriteTool(),
                         RecordFactTool(), RecordFindingTool(), RememberTool(), SecurityScanTool()])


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
               on_event=None) -> dict:
    """Execute a run on the engine and write the outcome into the run's items."""
    from ..audit import AuditChain
    from ..evidence.store import EvidenceStore
    from ..memory.store import LocalMemoryStore
    from ..policy import Policy

    runs = RunStore(db)
    run = runs.get(user, run_id)
    workdir = Path(workdir or (Path.home() / ".nawa" / "runs" / run_id))
    workdir.mkdir(parents=True, exist_ok=True)

    plan = plan or Plan(goal=run["goal"],
                        tasks=[Task(id="t1", title=run["goal"],
                                    acceptance="the goal is answered with evidence", max_steps=8)])
    evidence = EvidenceStore(workdir / "evidence")
    audit = AuditChain()
    engine = RunEngine(
        router=router,
        registry=default_registry(),
        policy=Policy(max_approvals=10),
        evidence=evidence,
        audit=audit,
        memory=LocalMemoryStore(),   # ttl_days, not a path: the store keeps memories in memory
        approval=approval_callback(db, user, run_id, timeout=approval_timeout),
        workdir=workdir / "work",
        on_event=on_event,
    )

    runs.set_status(user, run_id, "running")
    db.audit("run.engine", run_id, {"state": "started", "scope": getattr(scope, "id", None)}, user_id=user.id)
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
