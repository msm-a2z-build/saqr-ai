"""The funnel. There is exactly one way to execute a tool, and it starts with the policy."""
from __future__ import annotations

from typing import Iterable

from ..errors import ApprovalRequired, PolicyDenied
from ..policy import Policy
from .base import CallContext, CallRecord, Tool, ToolCall, ToolResult


class ToolRegistry:
    def __init__(self, tools: Iterable[Tool] = ()) -> None:
        self._tools: dict[str, Tool] = {}
        for tool in tools:
            self.register(tool)

    def register(self, tool: Tool) -> None:
        if tool.spec.name in self._tools:
            raise ValueError(f"tool already registered: {tool.spec.name}")
        self._tools[tool.spec.name] = tool

    def get(self, name: str) -> Tool:
        try:
            return self._tools[name]
        except KeyError as exc:
            raise KeyError(f"unknown tool: {name}") from exc

    def names(self) -> list[str]:
        return sorted(self._tools)

    def specs(self) -> list[dict]:
        return [
            {
                "name": t.spec.name,
                "description": t.spec.description,
                "parameters": t.spec.parameters,
                "capabilities": sorted(t.spec.capabilities),
            }
            for t in self._tools.values()
        ]

    def dispatch(self, call: ToolCall, ctx: CallContext, policy: Policy) -> ToolResult:
        """Policy first, always. A tool cannot be reached around this method."""
        tool = self._tools.get(call.tool)
        capability = ",".join(sorted(tool.spec.capabilities)) if tool else ""
        decision = policy.evaluate(call, ctx, tool.spec if tool else None)
        record = CallRecord(
            seq=len(ctx.records) + 1,
            tool=call.tool,
            args=call.args,
            args_hash=call.action_hash(),
            capability=capability,
            decision=decision.decision,
            rule=decision.rule,
            reason=decision.reason,
        )
        ctx.records.append(record)

        if decision.decision == "deny":
            record.status = "denied"
            record.error = decision.reason
            self._emit(ctx, record)
            raise PolicyDenied(decision.rule, decision.reason)

        if decision.decision == "ask":
            approval_id = f"ap-{len(ctx.records):03d}"
            record.approval_id = approval_id
            approved = False
            if ctx.approval is not None and ctx.approvals_used < ctx.max_approvals:
                approved = bool(ctx.approval(call, decision.reason, call.action_hash()))
            ctx.approvals_used += 1
            if not approved:
                record.status = "denied"
                record.error = f"approval not granted: {decision.reason}"
                self._emit(ctx, record)
                raise ApprovalRequired(decision.rule, decision.reason)
            record.meta["approved_by"] = "operator"

        if tool is None:  # pragma: no cover - policy already denied unknown tools
            record.status = "error"
            self._emit(ctx, record)
            raise KeyError(call.tool)

        try:
            result = tool.run(call, ctx)
            record.status = "ok" if result.ok else "error"
            record.error = result.error
            record.meta.update({k: v for k, v in result.meta.items() if k != "body"})
        except Exception as exc:  # a tool crash is a recorded failure, never a silent pass
            record.status = "error"
            record.error = f"{type(exc).__name__}: {exc}"
            result = ToolResult(ok=False, error=record.error)
        self._emit(ctx, record)
        return result

    @staticmethod
    def _emit(ctx: CallContext, record: CallRecord) -> None:
        if ctx.on_record is not None:
            ctx.on_record(record)
