"""The work a worker does.

One task, two modes, and the mode is chosen by the caller of `POST /api/runs/<id>/execute`:

- `answer` (the default) asks the configured model chain for a reply and records it. No tools, no
  network beyond the provider call.
- `engine` drives the real engine through `engine/executor.py`: plan, tools, scope, policy,
  approvals, evidence and the audit chain. It runs only when the request carried a signed, unexpired
  scope; the API refuses it otherwise, and the task checks again rather than trusting the caller.

The task carries the database DSN, the run id and the user id, so the worker needs no shared memory
with the API: it opens the same database, writes the items, moves the status, and appends to the same
audit chain. A worker that dies mid-run leaves the run in `running`, and the status is honest about
that. An approval nobody answers inside `NAWA_APPROVAL_TIMEOUT` seconds (default 300) does not run:
the tool is refused and the run records that, which is the honest outcome.
"""
from __future__ import annotations

from .app import celery_app


@celery_app.task(name="saqr.answer_run", bind=True, max_retries=0)
def answer_run(self, db_dsn: str, run_id: str, user_id: str, mode: str = "answer",
               scope: dict | str | None = None, urls: list | None = None,
               granted: list | None = None, agent: str = "") -> dict:
    """Run the goal: a plain model answer, or the tool-using engine inside a signed scope."""
    from ..db.accounts import Accounts
    from ..db.runs import NotFound, RunStore
    from ..db.store import open_database

    db = open_database(db_dsn)
    try:
        user = Accounts(db).get(user_id)
        if user is None:
            return {"run_id": run_id, "status": "failed", "error": "no such user"}
        runs = RunStore(db)
        try:
            run = runs.get(user, run_id)
        except NotFound:
            return {"run_id": run_id, "status": "failed", "error": "no such run"}

        runs.set_status(user, run_id, "running")
        db.audit("run.worker", run_id, {"task_id": self.request.id, "state": "started"}, user_id=user.id)

        router = _router()
        if router is None:
            runs.add_item(user, run_id, "chat.error", {"error": "no model router configured"})
            runs.set_status(user, run_id, "failed")
            return {"run_id": run_id, "status": "failed", "error": "no model router configured"}

        if mode == "engine":
            return _engine_mode(db, user, run_id, router, scope, task_id=self.request.id, agent=agent)
        if mode == "brain":
            return _engine_mode(db, user, run_id, router, scope, task_id=self.request.id, brain=True,
                                granted=granted, agent=agent)
        if mode == "orchestrator":
            return _engine_mode(db, user, run_id, router, scope, task_id=self.request.id,
                                orchestrator=True, granted=granted, agent=agent)
        if mode == "security":
            return _security_mode(db, user, run_id, scope, urls, task_id=self.request.id)

        from ..gateway.failover import MoveRecorder

        label = _label(router)
        runs.add_item(user, run_id, "chat.question", {"text": run["goal"], "model": label})
        text = ""
        recorder = MoveRecorder(router)
        try:
            with recorder:
                for chunk in router.stream("work", _messages(run["goal"]), []):
                    text += chunk
        except Exception as exc:  # noqa: BLE001 - a provider failure is a failed run, not a crashed worker
            error = str(exc)[:300]
            runs.add_item(user, run_id, "chat.error", {"error": error, "model": label})
            runs.set_status(user, run_id, "failed")
            db.audit("run.worker", run_id, {"task_id": self.request.id, "state": "failed", "error": error},
                     user_id=user.id)
            return {"run_id": run_id, "status": "failed", "error": error}

        moves = recorder.drain()
        for move in moves:
            runs.add_item(user, run_id, "model.failover", move)
            db.audit("model.failover", run_id, move, user_id=user.id)
        answered = str(getattr(router, "last_label", None) or label)
        runs.add_item(user, run_id, "chat.answer",
                      {"text": text, "model": answered, "asked": label, "moves": len(moves),
                       "chars": len(text)})
        runs.set_status(user, run_id, "done")
        db.audit("run.worker", run_id,
                 {"task_id": self.request.id, "state": "done", "chars": len(text),
                  "model": answered, "asked": label, "moves": len(moves)},
                 user_id=user.id)
        return {"run_id": run_id, "status": "done", "model": answered, "chars": len(text)}
    finally:
        db.close()


def _router(config: str | None = None):
    try:
        from ..gateway.factory import build_failover_router

        return build_failover_router(config)
    except Exception:  # noqa: BLE001 - no router is a state the run reports, not a crash
        return None


def _messages(goal: str):
    from ..gateway.messages import Message

    return [Message(role="user", content=goal)]


def _label(router) -> str:
    """The provider and model that will be tried first, e.g. xingchi:gpt-6.1-sol."""
    if hasattr(router, "chain_for"):
        entries = router.chain_for("work")
        if entries:
            name, brain = entries[0]
            return getattr(brain, "name", None) or name
    return "default"


def _live_scope(db, user, run_id: str, scope, task_id: str | None = None):
    """The signed scope this run acts under, loaded from its row and re-checked.

    A caller that hands over the document itself gets it recorded first and then reads it back by
    reference, so every execution after the first is checked against the stored row, not a copy that
    travelled through a queue message.
    """
    from ..db.runs import RunStore
    from ..db.scopes import ScopeNotFound, ScopeRefused, ScopeStore

    runs = RunStore(db)
    store = ScopeStore(db)
    try:
        if isinstance(scope, dict):
            stored = store.save(user, scope)
            runs.attach_scope(user, run_id, stored["id"])
            scope = stored["id"]
        if not isinstance(scope, str) or not scope:
            raise ScopeRefused("engine mode needs a signed scope")
        return store.load(user, scope), None
    except (ScopeNotFound, ScopeRefused) as exc:
        error = "scope rejected: " + str(exc)[:200]
        runs.add_item(user, run_id, "engine.error", {"error": error})
        runs.set_status(user, run_id, "failed")
        db.audit("run.worker", run_id, {"task_id": task_id, "state": "failed", "error": error},
                 user_id=user.id)
        return None, {"run_id": run_id, "status": "failed", "error": error}
    except Exception as exc:  # noqa: BLE001 - a refused scope is a failed run with the reason
        error = "scope rejected: " + str(exc)[:200]
        runs.add_item(user, run_id, "engine.error", {"error": error})
        runs.set_status(user, run_id, "failed")
        db.audit("run.worker", run_id, {"task_id": task_id, "state": "failed", "error": error},
                 user_id=user.id)
        return None, {"run_id": run_id, "status": "failed", "error": error}


def _engine_mode(db, user, run_id: str, router, scope: dict | str | None, task_id: str | None = None,
                 brain: bool = False, granted: list | None = None, agent: str = "",
                 orchestrator: bool = False) -> dict:
    """The run as a real engine execution. The scope is checked here too, not only at the API."""
    import os

    from ..engine.executor import run_engine

    live_scope, refused = _live_scope(db, user, run_id, scope, task_id=task_id)
    if refused is not None:
        return refused

    timeout = float(os.environ.get("NAWA_APPROVAL_TIMEOUT", "300"))
    db.audit("run.worker", run_id,
             {"task_id": task_id, "state": "engine", "scope": live_scope.id, "agent": agent or None},
             user_id=user.id)
    result = run_engine(db, user, run_id, router, live_scope, approval_timeout=timeout, brain=brain,
                        granted=granted, agent_id=agent, orchestrator=orchestrator)
    db.audit("run.worker", run_id,
             {"task_id": task_id, "state": result.get("status"),
              "mode": "orchestrator" if orchestrator else ("brain" if brain else "engine"),
              "scope": live_scope.id}, user_id=user.id)
    return result


def _security_mode(db, user, run_id: str, scope: dict | None, urls: list | None,
                   task_id: str | None = None) -> dict:
    """The module's engine behind the platform's approval gate. The scope is checked here too."""
    import os

    from ..db.runs import RunStore
    from ..scope import Scope
    from ..security.runner import run_security

    runs = RunStore(db)
    if not isinstance(scope, dict):
        runs.add_item(user, run_id, "security.error", {"error": "security mode needs a signed scope"})
        runs.set_status(user, run_id, "failed")
        return {"run_id": run_id, "status": "failed", "error": "security mode needs a signed scope"}
    try:
        live_scope = Scope.from_dict(scope)
        live_scope.require_active()
    except Exception as exc:  # noqa: BLE001 - a refused scope is a failed run with the reason
        error = "scope rejected: " + str(exc)[:200]
        runs.add_item(user, run_id, "security.error", {"error": error})
        runs.set_status(user, run_id, "failed")
        db.audit("run.worker", run_id, {"task_id": task_id, "state": "failed", "error": error},
                 user_id=user.id)
        return {"run_id": run_id, "status": "failed", "error": error}

    timeout = float(os.environ.get("NAWA_APPROVAL_TIMEOUT", "300"))
    db.audit("run.worker", run_id,
             {"task_id": task_id, "state": "security", "scope": live_scope.id}, user_id=user.id)
    runs.set_status(user, run_id, "running")
    result = run_security(db, user, run_id, live_scope, urls=urls, approval_timeout=timeout)
    db.audit("run.worker", run_id,
             {"task_id": task_id, "state": result.get("status"), "mode": "security",
              "scope": live_scope.id}, user_id=user.id)
    return result
