"""Tools that write into the evidence store.

These are the only way a model can create a fact or a finding, and both are
checked: a fact needs an exchange id that exists, and evidence needs a quote of
at least 12 runes. A model cannot invent a source.
"""
from __future__ import annotations

from ..errors import ReportRefused
from .base import CallContext, ToolCall, ToolResult, ToolSpec


class RecordFactTool:
    spec = ToolSpec(
        name="record_fact",
        description="Record one verifiable statement. kind=fact requires an exchange_id from a previous http tool result; kind=inference is a judgement and must say so.",
        capabilities=frozenset({"report.write"}),
        parameters={
            "type": "object",
            "properties": {
                "statement": {"type": "string"},
                "kind": {"type": "string", "enum": ["fact", "inference"]},
                "exchange_id": {"type": "string"},
                "quote": {"type": "string", "description": "verbatim text from the response, at least 12 characters"},
                "confidence": {"type": "string", "enum": ["high", "medium", "low"]},
            },
            "required": ["statement", "kind"],
        },
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        if ctx.evidence is None:
            return ToolResult(ok=False, error="no evidence store in context")
        kind = call.args.get("kind", "fact")
        exchange_id = call.args.get("exchange_id") or None
        if kind == "fact":
            # Say what is missing and what would fix it. "unknown exchange: " told a model nothing,
            # and a run that needed a fact ended with no fact.
            available = list(getattr(ctx.evidence, "exchanges", {}) or {})
            if not exchange_id:
                return ToolResult(ok=False, error=(
                    "kind=fact needs exchange_id from a previous http_get/http_send result. "
                    + ("available: " + ", ".join(available[:5]) if available
                       else "no exchange exists yet: call http_get first, or use kind=inference")
                    + ". A judgement you did not observe is kind=inference."))
            if exchange_id not in available:
                return ToolResult(ok=False, error=(
                    "no such exchange: " + exchange_id + ". available: "
                    + (", ".join(available[:5]) if available else "none yet")))
        try:
            fact_id = ctx.evidence.add_fact(
                run_id=ctx.run_id,
                statement=call.args["statement"],
                kind=kind,
                confidence=call.args.get("confidence", "high"),
                proof_level="observed" if kind == "fact" else "inferred",
                source_exchange_id=exchange_id,
            )
            if kind == "fact":
                quote = call.args.get("quote") or ""
                ctx.evidence.bind_evidence(fact_id, exchange_id, "proof", quote)
        except ReportRefused as exc:
            return ToolResult(ok=False, error=str(exc))
        return ToolResult(ok=True, output={"fact_id": fact_id, "kind": kind})


class RecordFindingTool:
    spec = ToolSpec(
        name="record_finding",
        description="Record a finding. It must cite fact ids that already exist, otherwise the report will refuse to render.",
        capabilities=frozenset({"report.write"}),
        parameters={
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"]},
                "reason": {"type": "string"},
                "fact_ids": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["title", "severity", "reason", "fact_ids"],
        },
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        if ctx.evidence is None:
            return ToolResult(ok=False, error="no evidence store in context")
        try:
            finding_id = ctx.evidence.add_finding(
                run_id=ctx.run_id,
                title=call.args["title"],
                severity=call.args["severity"],
                reason=call.args["reason"],
                fact_ids=list(call.args.get("fact_ids") or []),
            )
        except ReportRefused as exc:
            return ToolResult(ok=False, error=str(exc))
        return ToolResult(ok=True, output={"finding_id": finding_id})


class RememberTool:
    spec = ToolSpec(
        name="remember",
        description="Write one durable memory for this project (a client preference, a host fact, a procedure).",
        capabilities=frozenset({"memory.write"}),
        parameters={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["episodic", "semantic", "procedural", "preference"]},
                "key": {"type": "string"},
                "content": {"type": "string"},
                "importance": {"type": "integer"},
            },
            "required": ["kind", "key", "content"],
        },
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        if ctx.memory is None:
            return ToolResult(ok=False, error="no memory store in context")
        memory_id, action = ctx.memory.write(
            kind=call.args["kind"], key=call.args["key"], content=call.args["content"],
            importance=int(call.args.get("importance", 3)), source_run_id=ctx.run_id,
        )
        return ToolResult(ok=True, output={"memory_id": memory_id, "action": action})
