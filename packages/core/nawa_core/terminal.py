"""The dashboard terminal: the product's own command line, run and streamed to the page.

This is not a shell. It runs the same entry point the terminal user runs (`nawa_core.cli.saqr`), with
the same commands, the same scope checks and the same approval prompts, as a child process of the
dashboard. That is the whole design: if a command is missing here it is because it is missing from
the CLI, and if it behaves differently it is a bug in one place, not two.

What it deliberately does not do: a system shell (`/bin/sh`), pipes, redirection or globbing. The
argument list is passed as a list, never through a shell, so nothing typed here can become a second
command. A command that needs a person's approval still needs it: stdin is closed, so a prompt fails
fast instead of waiting forever on a page nobody is watching.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from .db.store import new_id, now

# Commands that start an interactive session or a server are not terminal commands: the dashboard is
# already the session, and a server inside a server is not something a page should start.
NOT_TERMINAL = {"chat", "dashboard", "serve"}
HELP = {"--help", "-h", "help"}          # the CLI answers these, so the terminal does too

MAX_ARGV = 64
MAX_ARG_LENGTH = 4000


class TerminalError(Exception):
    """A command the terminal refuses, with the status the API answers with."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def commands() -> list:
    """Every command the CLI has, read from the CLI's own parser so the two cannot drift."""
    from .cli.saqr import build_parser

    parser = build_parser()
    out = []
    for action in parser._subparsers._group_actions:      # noqa: SLF001 - the CLI's own parser
        for name, child in sorted(action.choices.items()):
            if name in NOT_TERMINAL:
                continue
            out.append({"name": name, "help": str(child.description or child.format_help()
                                                 .splitlines()[0] if child else "")})
    return out


def _allowed() -> set:
    return {item["name"] for item in commands()}


def check(argv) -> list:
    """The argument list, checked against what the CLI actually offers."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise TerminalError("a command is required")
    argv = [str(item) for item in argv]
    if len(argv) > MAX_ARGV:
        raise TerminalError("too many arguments")
    for item in argv:
        if "\x00" in item:
            raise TerminalError("an argument carries a null byte")
        if len(item) > MAX_ARG_LENGTH:
            raise TerminalError("an argument is too long")
    if argv[0] not in _allowed() and argv[0] not in HELP:
        raise TerminalError("not a command this terminal runs: " + argv[0])
    return argv


def _pythonpath() -> str:
    here = Path(__file__).resolve().parents[1]        # packages/core
    parts = [str(here)]
    existing = os.environ.get("PYTHONPATH", "")
    if existing:
        parts.append(existing)
    return os.pathsep.join(parts)


def run(argv, cwd: str | None = None, timeout: float = 900.0):
    """Run one command, yielding its output as it arrives. Yields (event, payload) tuples."""
    argv = check(argv)
    command_id = new_id("tm")
    started = now()
    yield ("start", {"id": command_id, "command": argv, "started_at": started})
    env = dict(os.environ)
    env["PYTHONPATH"] = _pythonpath()
    env["PYTHONUNBUFFERED"] = "1"
    process = subprocess.Popen(                      # noqa: S603 - a fixed entry point, no shell
        [sys.executable, "-m", "nawa_core.cli.saqr"] + argv,
        cwd=str(cwd) if cwd else None, env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
    collected = []
    try:
        assert process.stdout is not None
        for line in process.stdout:
            collected.append(line)
            yield ("output", {"text": line})
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        yield ("output", {"text": "the command ran past its time limit and was stopped\n"})
        code = 124
    yield ("exit", {"id": command_id, "code": int(code), "ended_at": now()})
    return_code = int(code)
    yield ("done", {"id": command_id, "code": return_code, "output": "".join(collected)})


class Terminal:
    """Command history for one user, kept in the product's database."""

    def __init__(self, db) -> None:
        self.db = db

    def record(self, user, command_id: str, argv: list, code: int, output: str,
               started_at: str, ended_at: str) -> None:
        # a stored position, because two commands in one second are still two commands in order
        row = self.db.conn.execute(
            "SELECT COALESCE(MAX(ordinal), 0) AS n FROM terminal_runs WHERE user_id=?",
            (user.id,)).fetchone()
        ordinal = int(row["n"] if row else 0) + 1
        self.db.conn.execute(
            "INSERT INTO terminal_runs (id, user_id, command, argv, exit_code, output, ordinal,"
            " started_at, ended_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (command_id, user.id, " ".join(argv), json.dumps(argv), int(code),
             output[-20000:], ordinal, started_at, ended_at))
        self.db.conn.commit()
        self.db.audit("terminal.run", command_id,
                      {"command": " ".join(argv), "exit_code": int(code)}, user.id)

    def history(self, user, limit: int = 50) -> list:
        rows = self.db.conn.execute(
            "SELECT id, command, argv, exit_code, started_at, ended_at FROM terminal_runs"
            " WHERE user_id=? ORDER BY ordinal DESC LIMIT ?",
            (user.id, int(limit))).fetchall()
        return [dict(row) for row in rows]
