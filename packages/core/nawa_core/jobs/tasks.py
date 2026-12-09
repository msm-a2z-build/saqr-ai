"""The work a worker does.

One task today: answer a run's goal with the configured model chain and record the result. The task
carries the database DSN, the run id and the user id, so the worker needs no shared memory with the
API: it opens the same database, writes the items, moves the status, and appends to the same audit
chain. A worker that dies mid-run leaves the run in `running`, and the status is honest about that.

What is not here yet, and is not pretended: the task does not drive the tool-using engine with an
approval callback, and it does not go over HTTP to a separate engine service. Both are the next step.
"""
from __future__ import annotations

from .app import celery_app


@celery_app.task(name="saqr.answer_run", bind=True, max_retries=0)
def answer_run(self, db_dsn: str, run_id: str, user_id: str) -> dict:
    """Answer the run's goal with the model chain, and record question, answer and status."""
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

        label = _label(router)
        runs.add_item(user, run_id, "chat.question", {"text": run["goal"], "model": label})
        text = ""
        try:
            for chunk in router.stream("work", _messages(run["goal"]), []):
                text += chunk
        except Exception as exc:  # noqa: BLE001 - a provider failure is a failed run, not a crashed worker
            error = str(exc)[:300]
            runs.add_item(user, run_id, "chat.error", {"error": error, "model": label})
            runs.set_status(user, run_id, "failed")
            db.audit("run.worker", run_id, {"task_id": self.request.id, "state": "failed", "error": error},
                     user_id=user.id)
            return {"run_id": run_id, "status": "failed", "error": error}

        runs.add_item(user, run_id, "chat.answer",
                      {"text": text, "model": label, "chars": len(text)})
        runs.set_status(user, run_id, "done")
        db.audit("run.worker", run_id,
                 {"task_id": self.request.id, "state": "done", "chars": len(text), "model": label},
                 user_id=user.id)
        return {"run_id": run_id, "status": "done", "model": label, "chars": len(text)}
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
