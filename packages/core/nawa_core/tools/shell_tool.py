"""Shell tool. Runs in the run work directory with a timeout; never with shell=True."""
from __future__ import annotations

import shlex
import subprocess

from .base import CallContext, ToolCall, ToolResult, ToolSpec


class ShellTool:
    spec = ToolSpec(
        name="shell",
        description="Run one command (argv list, no shell expansion) in the run work directory. Requires approval.",
        capabilities=frozenset({"shell.exec"}),
        parameters={
            "type": "object",
            "properties": {"argv": {"type": "array", "items": {"type": "string"}}, "timeout_s": {"type": "integer"}},
            "required": ["argv"],
        },
        destructive=True,
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        argv = call.args.get("argv")
        if isinstance(argv, str):
            argv = shlex.split(argv)
        if not isinstance(argv, list) or not argv:
            return ToolResult(ok=False, error="argv must be a non-empty list")
        timeout = int(call.args.get("timeout_s", 20))
        try:
            proc = subprocess.run(
                argv,
                cwd=str(ctx.workdir),
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            return ToolResult(ok=False, error=f"timeout after {timeout}s")
        except FileNotFoundError as exc:
            return ToolResult(ok=False, error=f"command not found: {exc}")
        out = {"exit_code": proc.returncode, "stdout": proc.stdout[-8000:], "stderr": proc.stderr[-4000:]}
        return ToolResult(
            ok=proc.returncode == 0,
            output=out,
            error=None if proc.returncode == 0 else f"exit {proc.returncode}",
        )
