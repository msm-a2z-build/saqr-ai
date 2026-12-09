"""End to end: the API queues an engine run, a real worker runs the real engine with a real model.

Not a test, a demonstration: it starts a real Redis (redislite), a real Celery worker subprocess, and
calls the API's own execute_run in process, which is what POST /api/runs/<id>/execute does. Then it
reads the run's rows out of the database.
"""
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path.home() / "nawa"
sys.path.insert(0, str(ROOT / "packages" / "core"))

WORK = Path("/tmp/nawa-e2e-engine")
WORK.mkdir(parents=True, exist_ok=True)
for old in WORK.glob("*"):
    if old.is_file():
        old.unlink()

import redislite  # noqa: E402

server = redislite.Redis(str(WORK / "redis.db"))
socket_path = server.connection_pool.connection_kwargs.get("path")
broker = f"redis+socket://{socket_path}?virtual_host=0"
print("redis socket:", socket_path)

os.environ["NAWA_REDIS_URL"] = broker
os.environ["NAWA_SECRETS"] = str(Path.home() / ".nawa" / "secrets.env")
os.environ["NAWA_APPROVAL_TIMEOUT"] = "25"

env = dict(os.environ)
env["PYTHONPATH"] = str(ROOT / "packages" / "core")
worker = subprocess.Popen(
    [sys.executable, "-m", "celery", "-A", "nawa_core.jobs.app:celery_app", "worker",
     "--loglevel=info", "--concurrency=1", "--pool=solo", "--without-gossip",
     "--without-mingle", "--without-heartbeat"],
    env=env, cwd=str(ROOT), stdout=open(WORK / "worker.log", "w"), stderr=subprocess.STDOUT, text=True)

from celery import Celery  # noqa: E402

probe = Celery("probe", broker=broker)
probe.conf.broker_connection_retry_on_startup = True
deadline = time.time() + 40
ready = False
while time.time() < deadline:
    try:
        if probe.control.ping(timeout=1):
            ready = True
            break
    except Exception:
        pass
    time.sleep(1)
print("worker ready:", ready)

from nawa_core.api.server import Api          # noqa: E402
from nawa_core.db.accounts import Accounts    # noqa: E402
from nawa_core.db.runs import RunStore        # noqa: E402
from nawa_core.db.store import open_database # noqa: E402
from nawa_core.scope import Scope, ScopeTarget  # noqa: E402

db = open_database(str(WORK / "engine.sqlite"))
owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
run = RunStore(db).create(owner, "Fetch https://example.com with http_get, then record one verified fact "
                                "(kind=fact) quoting at least twelve characters of that page, then "
                                "explain in two sentences why a hash chain makes an audit log "
                                "tamper-evident.")
scope = Scope(id="scope-e2e", name="documentation only", kind="web_research",
              targets=[ScopeTarget(kind="host", pattern="example.com", ports=(443,),
                                   methods=("GET",))])
scope.sign("owner:e2e", datetime.now(timezone.utc) + timedelta(hours=1))
scope_json = {
    "id": scope.id, "name": scope.name, "kind": scope.kind, "status": scope.status,
    "signed_by": scope.signed_by, "signed_at": scope.signed_at.isoformat(),
    "expires_at": scope.expires_at.isoformat(),
    "targets": [{"kind": t.kind, "pattern": t.pattern, "ports": list(t.ports),
                 "methods": list(t.methods)} for t in scope.targets],
}

api = Api(db)
status, payload = api.execute_run(owner, run["id"], {"mode": "engine", "scope": scope_json})
print("execute ->", status, json.dumps(payload))

runs = RunStore(db)
started = time.time()
last = None
while time.time() - started < 90:
    row = runs.get(owner, run["id"])
    if row["status"] != last:
        print(f"  [{time.time()-started:5.1f}s] status={row['status']}")
        last = row["status"]
    if row["status"] in ("done", "failed"):
        break
    time.sleep(2)

row = runs.get(owner, run["id"])
items = runs.items(owner, run["id"])
print("final status:", row["status"], "in", round(time.time() - started, 1), "s")
for item in items:
    body = item["payload"]
    short = {k: (v if not isinstance(v, str) or len(v) < 300 else v[:300] + "...")
             for k, v in body.items() if k != "entries"}
    print(" item", item["kind"], json.dumps(short)[:500])
summary = [i for i in items if i["kind"] == "engine.summary"]
if summary:
    s0 = summary[0]["payload"]
    print(" summary ok:", s0.get("ok"), "status:", s0.get("status"),
          "facts:", s0.get("facts"), "spend_cents:", s0.get("spend_cents"),
          "chain_head:", str(s0.get("chain_head"))[:16])
    print(" tasks:", json.dumps(s0.get("tasks"))[:700])
    for item in items:
        if item["kind"] == "tool.call":
            print("  call:", json.dumps(item["payload"])[:200])

worker.terminate()
try:
    worker.wait(timeout=10)
except Exception:
    worker.kill()
db.close()
