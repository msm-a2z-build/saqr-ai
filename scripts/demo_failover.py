"""Failover against real HTTP, with real status codes.

Four local servers stand in for four providers, and they fail the way providers actually fail:
a quota that is gone, a service that is down, a key that is rejected, and a local model that
answers. The chain walks them in order and the run finishes.

This is a demo of the gateway, not of the internet: the servers are on this machine and no
request leaves it. The adapters, the HTTP client, the error handling, the classification and the
record are the real ones.
"""
from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.audit import AuditChain                                  # noqa: E402
from nawa_core.engine.plan import Plan, Task                            # noqa: E402
from nawa_core.engine.run import RunEngine                              # noqa: E402
from nawa_core.evidence.store import EvidenceStore                       # noqa: E402
from nawa_core.gateway.failover import FailoverRouter                    # noqa: E402
from nawa_core.gateway.openai_compat import OpenAICompatBrain, Price     # noqa: E402
from nawa_core.policy import Policy                                      # noqa: E402
from nawa_core.scope import Scope, ScopeTarget                           # noqa: E402
from nawa_core.tools.base import ToolResult, ToolSpec                    # noqa: E402
from nawa_core.tools.registry import ToolRegistry                        # noqa: E402


class Provider(BaseHTTPRequestHandler):
    status = 200
    body: dict = {}
    script: list[dict] = []

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("content-length", "0"))
        self.rfile.read(length)
        if self.status != 200:
            payload = json.dumps(self.body).encode()
            self.send_response(self.status)
        else:
            step = self.script.pop(0) if self.script else {"text": "done"}
            if "tool" in step:
                payload = json.dumps({"choices": [{"message": {
                    "content": "", "tool_calls": [{"id": "c1", "type": "function", "function": {
                        "name": step["tool"], "arguments": json.dumps(step.get("args", {}))}}]}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 8}}).encode()
            else:
                payload = json.dumps({"choices": [{"message": {"content": step["text"]}}],
                                      "usage": {"prompt_tokens": 12, "completion_tokens": 6}}).encode()
            self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        return


class Quota(Provider):
    status, body = 429, {"error": {"code": "insufficient_quota",
                                   "message": "You exceeded your current quota, please check your plan"}}
    script = []


class Down(Provider):
    status, body = 503, {"error": {"message": "Service Unavailable"}}
    script = []


class BadKey(Provider):
    status, body = 401, {"error": {"message": "Invalid API key provided"}}
    script = []


class Local(Provider):
    status = 200
    script = [{"tool": "note", "args": {"text": "the local model is doing the work now"}},
              {"text": "Finished on the local model, with a tool call in the middle."}]


class Note:
    spec = ToolSpec("note", "record a note", frozenset({"fs.read"}), {})

    def run(self, call, ctx):
        return ToolResult(ok=True, output={"noted": call.args.get("text", "")})


def serve(handler) -> HTTPServer:
    server = HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def brain_for(handler, label: str) -> OpenAICompatBrain:
    server = serve(handler)
    base = f"http://127.0.0.1:{server.server_address[1]}/v1"
    brain = OpenAICompatBrain(label, base_url=base, api_key="test", price=Price(0, 0), provider=label)
    brain._server = server  # keep the socket alive for the length of the run
    return brain


def main() -> int:
    chain = [
        ("anthropic:claude-sonnet", brain_for(Quota, "anthropic")),
        ("openai:gpt-4o", brain_for(Down, "openai")),
        ("gemini:2.5-pro", brain_for(BadKey, "gemini")),
        ("local:qwen2.5-0.5b", brain_for(Local, "local")),
    ]
    moves: list[dict] = []
    router = FailoverRouter({"work": chain}, on_move=moves.append)
    run_id = "run-failover-001"
    out = Path.home() / "nawa" / "runs" / run_id
    evidence = EvidenceStore(out / "evidence")
    audit = AuditChain()
    engine = RunEngine(router=router, registry=ToolRegistry([Note()]), policy=Policy(),
                       evidence=evidence, audit=audit, workdir=out)
    scope = Scope(id="s", name="failover demo", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="example.com")])
    scope.sign("operator", datetime.now(timezone.utc) + timedelta(hours=1))
    plan = Plan(goal="Show the run continuing when models fail",
                tasks=[Task("t1", "Do the work", "answer")])
    result = engine.execute(run_id, plan.goal, plan, scope)

    transcript = {
        "run_id": run_id, "status": result.status,
        "chain": [label for label, _ in chain] + ["rules"],
        "moves": moves,
        "models_per_step": result.tasks[0].models,
        "output": result.tasks[0].output,
        "audit_events": [e["action"] for e in audit.dump()],
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "failover.json").write_text(json.dumps(transcript, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(transcript, indent=1, ensure_ascii=False))
    for label, brain in chain:
        brain._server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
