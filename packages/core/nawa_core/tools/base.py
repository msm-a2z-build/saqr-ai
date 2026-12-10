"""Tool primitives. A tool declares what it can do; it never decides whether it may."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    capabilities: frozenset[str]
    parameters: dict
    destructive: bool = False


@dataclass(frozen=True)
class ToolCall:
    tool: str
    args: dict
    id: str = ""

    def action_hash(self) -> str:
        """Hash of the exact resolved action. An approval is bound to this value."""
        canonical = json.dumps(
            {"tool": self.tool, "args": self.args}, sort_keys=True, separators=(",", ":"), default=str
        )
        return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


@dataclass
class ToolResult:
    ok: bool
    output: Any = None
    error: str | None = None
    meta: dict = field(default_factory=dict)


@dataclass
class CallRecord:
    """One row per tool call. This is the shape that becomes run.tool_calls."""

    seq: int
    tool: str
    args: dict
    args_hash: str
    capability: str
    decision: str
    rule: str
    reason: str
    status: str = "pending"
    error: str | None = None
    approval_id: str | None = None
    meta: dict = field(default_factory=dict)


@dataclass
class CallContext:
    """Everything the policy needs, passed explicitly. No ambient state."""

    run_id: str
    scope: Any                      # Scope
    workdir: Any                    # pathlib.Path
    approval: Callable[[ToolCall, str, str], bool] | None = None
    max_approvals: int = 10
    approvals_used: int = 0
    budget_cents: int = 100
    spent_cents: int = 0
    records: list[CallRecord] = field(default_factory=list)
    egress: Any = None              # EgressGuard
    memory: Any = None
    evidence: Any = None
    #: zero-arg callables that return (rule, reason) to refuse a call, or None to pass. The
    #: kill switch and the run cancel flag live here: a person's stop outranks every rule.
    live_checks: list = field(default_factory=list)
    on_record: Callable[[CallRecord], None] | None = None


class Tool(Protocol):
    spec: ToolSpec

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult: ...
