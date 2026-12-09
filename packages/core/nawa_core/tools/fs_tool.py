"""Filesystem tools, jailed to the run's work directory."""
from __future__ import annotations

from pathlib import Path

from .base import CallContext, ToolCall, ToolResult, ToolSpec


def _safe_path(ctx: CallContext, raw: str) -> Path:
    root = Path(ctx.workdir).resolve()
    target = Path(raw).resolve() if Path(raw).is_absolute() else (root / raw).resolve()
    if root not in target.parents and target != root:
        raise ValueError(f"path escapes the run workdir: {raw}")
    return target


class FsReadTool:
    spec = ToolSpec(
        name="fs_read",
        description="Read a UTF-8 text file inside the run work directory.",
        capabilities=frozenset({"fs.read"}),
        parameters={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        path = _safe_path(ctx, call.args["path"])
        if not path.exists():
            return ToolResult(ok=False, error=f"not found: {call.args['path']}")
        text = path.read_text(encoding="utf-8", errors="replace")
        return ToolResult(
            ok=True,
            output={"path": str(path.relative_to(Path(ctx.workdir).resolve())), "text": text[:20000]},
        )


class FsWriteTool:
    spec = ToolSpec(
        name="fs_write",
        description="Write a UTF-8 text file inside the run work directory. Requires approval.",
        capabilities=frozenset({"fs.write"}),
        parameters={
            "type": "object",
            "properties": {"path": {"type": "string"}, "text": {"type": "string"}},
            "required": ["path", "text"],
        },
        destructive=True,
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        path = _safe_path(ctx, call.args["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(call.args["text"], encoding="utf-8")
        return ToolResult(ok=True, output={"written": str(path)}, meta={"bytes": len(call.args["text"])})
