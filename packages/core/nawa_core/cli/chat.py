"""Talking to the model inside the terminal, with the gate still in front of every action.

A sentence typed here cannot run a tool. The model may propose a tool call, and that proposal goes through
the same policy, the same approval prompt and the same record as anything else a run does, so asking the
model to scan something is a proposal a person still has to approve.

Every exchange and every decision is written to the session's record with the model that answered it, so a
decision can be read back later and attributed to the model that made it. What the record cannot hold: a
hidden reasoning stream. The gateway's Completion has no separate reasoning channel, so this records the
model's text and every decision, and nothing claims to show thinking the provider did not send.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

from ..gateway.messages import Message


class ChatSession:
    """One terminal session: a model, a history, a record, and the gate the tools still sit behind."""

    def __init__(self, brain_for, model: str, record_path, registry=None, ctx=None, policy=None,
                 emit=print, system: str = "") -> None:
        self._brain_for = brain_for
        self.model = model
        self.record_path = Path(record_path)
        self.record_path.parent.mkdir(parents=True, exist_ok=True)
        self.registry = registry
        self.ctx = ctx
        self.policy = policy
        self.emit = emit
        self.brain = brain_for(model)
        self.history: list[Message] = []
        self.turns = 0
        if system:
            self.history.append(Message(role="system", content=system))

    # ---- the record ---------------------------------------------------
    def _write(self, event: str, **fields) -> dict:
        row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event,
               "model": self.model, **fields}
        with self.record_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
        return row

    def rows(self) -> list:
        if not self.record_path.exists():
            return []
        return [json.loads(line) for line in self.record_path.read_text(encoding="utf-8").splitlines()
                if line.strip()]

    # ---- model switching ----------------------------------------------
    def switch(self, model: str) -> dict:
        """Switch the model for the rest of this session, and record that it happened."""
        previous = self.model
        self.model = str(model).strip()
        self.brain = self._brain_for(self.model)
        row = self._write("model.switch", **{"from": previous, "to": self.model})
        self.emit("model: " + previous + " -> " + self.model + " (this session only)")
        return row

    # ---- the conversation ---------------------------------------------
    def tools(self) -> list:
        if self.registry is None:
            return []
        return [{"name": spec["name"], "description": spec["description"],
                 "parameters": spec["parameters"]} for spec in self.registry.specs()]

    def send(self, text: str) -> dict:
        """One turn: the model answers, and anything it asks to run goes through the gate."""
        self.turns += 1
        self._write("user", text=text)
        self.history.append(Message(role="user", content=text))
        completion = self.brain.complete(self.history, self.tools(), role="chat")
        if completion.error:
            self._write("model.error", error=str(completion.error)[:300])
            self.emit("the model did not answer: " + str(completion.error)[:300])
            return {"ok": False, "error": completion.error}
        self.history.append(Message(role="assistant", content=completion.text,
                                    tool_calls=completion.tool_calls))
        self._write("model.reply", text=completion.text, provider=completion.provider,
                    prompt_tokens=completion.prompt_tokens,
                    completion_tokens=completion.completion_tokens,
                    cost_cents=completion.cost_cents, reasoning="")
        if completion.text:
            self.emit(completion.text)
        decisions = []
        for call in completion.tool_calls:
            decisions.append(self._dispatch(call))
        return {"ok": True, "text": completion.text, "tool_calls": decisions}

    def _dispatch(self, call: dict) -> dict:
        """A tool the model asked for. The policy decides, a person approves, and both are recorded."""
        from ..tools.base import ToolCall

        name = str(call.get("tool") or call.get("name") or "")
        args = dict(call.get("args") or call.get("arguments") or {})
        self._write("tool.proposed", tool=name, args=args, call_id=call.get("id"))
        if self.registry is None or self.policy is None or self.ctx is None:
            row = self._write("tool.refused", tool=name,
                              reason="this session has no tool registry, so nothing can run from here")
            self.emit("  " + name + ": nothing can run from this session")
            return {"tool": name, "ran": False, "reason": row["reason"]}
        try:
            result = self.registry.dispatch(ToolCall(tool=name, args=args, id=call.get("id") or ""),
                                            self.ctx, self.policy)
        except Exception as exc:  # noqa: BLE001 - a refusal is a record, not a crash
            row = self._write("tool.refused", tool=name,
                              reason=type(exc).__name__ + ": " + str(exc)[:200])
            self.emit("  " + name + ": " + row["reason"])
            return {"tool": name, "ran": False, "reason": row["reason"]}
        self._write("tool.result", tool=name, ok=bool(result.ok), error=result.error)
        self.emit("  " + name + ": " + ("ran" if result.ok else "refused: " + str(result.error)[:200]))
        return {"tool": name, "ran": bool(result.ok), "error": result.error}


def _gate_for_chat(args):
    """The same funnel a run uses: a tool the model asks for is decided by the policy and a person.

    No scope is signed here, so every network tool is denied by the policy and says so; a local tool such
    as shell asks at the prompt and runs only on a yes. That is the point: a sentence in this terminal is a
    proposal, not an action.
    """
    from pathlib import Path as _Path

    from ..engine.executor import default_registry
    from ..policy import Policy
    from ..tools.base import CallContext

    def approve(call, reason, action_hash):
        print("  the model asks to run " + call.tool + " " + str(call.args)[:200])
        print("  " + str(reason)[:200])
        try:
            answer = input("  approve this call? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print("  no answer, so it does not run")
            return False
        return answer in ("y", "yes")

    workdir = _Path(args.workdir) if getattr(args, "workdir", "") else _Path.cwd()
    workdir.mkdir(parents=True, exist_ok=True)
    ctx = CallContext(run_id="chat", scope=None, workdir=workdir, approval=approve)
    return default_registry(), ctx, Policy()


def cmd_chat(args) -> int:
    """The REPL. `:model NAME` switches for this session, `:quit` ends it, anything else goes to the model."""
    from ..gateway.openai_compat import OpenAICompatBrain, Price

    def brain_for(model: str):
        if args.base_url:
            return OpenAICompatBrain(model, base_url=args.base_url, api_key="local",
                                     price=Price(0.0, 0.0), provider=args.provider)
        from ..gateway.factory import build_brain
        from ..gateway.providers import ProviderSpec, load_config

        spec = (load_config(args.config or None).get("providers") or {}).get(args.provider)
        if not spec:
            raise SystemExit("no provider " + args.provider + " in the gateway configuration, and no "
                             "--base-url given")
        return build_brain(ProviderSpec(**spec), model)

    registry, ctx, policy = _gate_for_chat(args)
    record = Path(args.record) if args.record else (
        Path.home() / ".nawa" / "chat" / ("chat-" + str(int(time.time())) + ".jsonl"))
    session = ChatSession(brain_for, args.model, record, registry=registry, ctx=ctx, policy=policy,
                          emit=print)
    print("saqr chat: model " + args.model + ", record " + str(record))
    print(":model NAME switches for this session, :record prints the record path, :quit ends it")
    try:
        while True:
            try:
                line = input("> ")
            except (EOFError, KeyboardInterrupt):
                print()
                break
            text = line.strip()
            if not text:
                continue
            if text in (":quit", ":q", ":exit"):
                break
            if text == ":record":
                print(str(record))
                continue
            if text.startswith(":model"):
                name = text.partition(" ")[2].strip()
                if not name:
                    print(":model needs a model name")
                    continue
                session.switch(name)
                continue
            session.send(text)
    finally:
        print("record: " + str(record) + " (" + str(len(session.rows())) + " row(s))")
    return 0
