"""The job queue: Celery over a real Redis, and a real worker process.

Two levels, on purpose. The first test runs the task eagerly so the logic is checked without a
broker. The second starts a real Redis (redislite bundles the server binary) and a real Celery worker
subprocess, hands it a job over the broker, and then reads the database to see what the worker
actually did. No model key is available to that worker, so the honest result is a failed run with the
reason recorded, which is exactly what an unconfigured machine must do.
"""
import os
import pathlib
import subprocess
import sys
import time

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pytest.importorskip("celery")

from nawa_core.db.accounts import Accounts                    # noqa: E402
from nawa_core.db.runs import RunStore                        # noqa: E402
from nawa_core.db.store import open_database                  # noqa: E402
from nawa_core.gateway.messages import Brain, Completion      # noqa: E402
from nawa_core.jobs import tasks as jobs_tasks                # noqa: E402


class EchoBrain(Brain):
    name = "echo"
    provider = "test"

    def complete(self, messages, tools, role="work"):
        return Completion(text="a real answer", model="echo", provider="test")

    def stream(self, messages, tools, role="work"):
        yield "a real "
        yield "answer"


class StubRouter:
    def chain_for(self, role):
        return [("echo:model", EchoBrain())]

    def stream(self, role, messages, tools):
        yield from EchoBrain().stream(messages, tools)


@pytest.fixture()
def seeded(tmp_path):
    db_path = tmp_path / "jobs.sqlite"
    db = open_database(str(db_path))
    accounts = Accounts(db)
    owner = accounts.create_user("owner@example.com", "owner password 1", "owner")
    run = RunStore(db).create(owner, "what does the queue do?")
    db.close()
    return str(db_path), run["id"], owner.id


def test_the_task_answers_the_run_and_records_it(seeded, monkeypatch):
    dsn, run_id, user_id = seeded
    monkeypatch.setattr(jobs_tasks, "_router", lambda config=None: StubRouter())

    result = jobs_tasks.answer_run.apply(args=[dsn, run_id, user_id]).get()

    assert result["status"] == "done"
    assert result["chars"] == len("a real answer")

    db = open_database(dsn)
    owner = Accounts(db).get(user_id)
    run = RunStore(db).get(owner, run_id)
    items = RunStore(db).items(owner, run_id)
    assert run["status"] == "done"
    assert [item["kind"] for item in items] == ["chat.question", "chat.answer"]
    assert items[1]["payload"]["text"] == "a real answer"
    actions = [row["action"] for row in db.conn.execute("SELECT action FROM audit_log")]
    assert "run.worker" in actions and "run.enqueue" not in actions
    db.close()


def test_a_worker_that_dies_leaves_the_status_honest(seeded, monkeypatch):
    dsn, run_id, user_id = seeded

    class Boom(Brain):
        name = "boom"

        def stream(self, messages, tools, role="work"):
            raise RuntimeError("provider said no")

    class BoomRouter(StubRouter):
        def stream(self, role, messages, tools):
            raise RuntimeError("provider said no")

    monkeypatch.setattr(jobs_tasks, "_router", lambda config=None: BoomRouter())
    result = jobs_tasks.answer_run.apply(args=[dsn, run_id, user_id]).get()
    assert result["status"] == "failed"
    assert "provider said no" in result["error"]

    db = open_database(dsn)
    owner = Accounts(db).get(user_id)
    assert RunStore(db).get(owner, run_id)["status"] == "failed"
    kinds = [item["kind"] for item in RunStore(db).items(owner, run_id)]
    assert "chat.error" in kinds
    db.close()


def test_a_real_redis_and_a_real_worker_process(seeded, tmp_path):
    redislite = pytest.importorskip("redislite")
    redis_server = redislite.Redis(str(tmp_path / "redis.db"))
    socket_path = redis_server.connection_pool.connection_kwargs.get("path")
    assert socket_path, "redislite did not expose a socket path"
    broker = f"redis+socket://{socket_path}?virtual_host=0"

    dsn, run_id, user_id = seeded
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "packages" / "core")
    env["NAWA_REDIS_URL"] = broker
    env["NAWA_SECRETS"] = str(tmp_path / "no-secrets.env")   # so no provider can authenticate
    worker = subprocess.Popen(
        [sys.executable, "-m", "celery", "-A", "nawa_core.jobs.app:celery_app", "worker",
         "--loglevel=warning", "--concurrency=1", "--pool=solo", "--without-gossip",
         "--without-mingle", "--without-heartbeat"],
        env=env, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        from celery import Celery

        client = Celery("probe", broker=broker)
        client.conf.broker_connection_retry_on_startup = True
        deadline = time.time() + 40
        while time.time() < deadline:                       # wait for the worker to answer pings
            replies = client.control.ping(timeout=1.0)
            if replies:
                break
            if worker.poll() is not None:
                raise AssertionError("worker exited: " + (worker.stdout.read()[-1500:] if worker.stdout else ""))
        else:
            raise AssertionError("no worker came up on the broker")

        # a sender app built on this broker: the module-level app was created at import time,
        # before the test's Redis existed
        from nawa_core.jobs.app import make_app

        sent = make_app(broker).send_task("saqr.answer_run", args=[dsn, run_id, user_id])

        db = open_database(dsn)
        owner = Accounts(db).get(user_id)
        runs = RunStore(db)
        final = None
        while time.time() < deadline:
            final = runs.get(owner, run_id)["status"]
            if final != "queued":
                break
            time.sleep(0.5)
        items = runs.items(owner, run_id)
        actions = [row["action"] for row in db.conn.execute("SELECT action FROM audit_log")]
        db.close()

        if final == "queued":
            worker.terminate()
            worker.wait(timeout=20)
            raise AssertionError("the worker never picked up task " + str(sent.id) + "\n"
                                 + (worker.stdout.read()[-2000:] if worker.stdout else ""))
        assert "chat.question" in [item["kind"] for item in items]
        assert "run.worker" in actions
    finally:
        worker.terminate()
        try:
            worker.wait(timeout=20)
        except subprocess.TimeoutExpired:
            worker.kill()
        redis_server.shutdown()
