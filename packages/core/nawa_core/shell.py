"""A real system shell inside the dashboard, with the conditions that make that acceptable.

A shell in a web page is the most dangerous thing in this product: whoever reaches it has the full
privileges of the user running the server. So the rules are in this module, in code, not in a page
description:

* loopback only. The server knows where it was told to bind, and the shell refuses to run unless
  that address is a loopback address. Binding to 0.0.0.0 turns the shell off, it does not widen it.
* the owner's session. The one-time link opens the dashboard; the shell asks for the owner login on
  top of that, and a non-owner is refused even with a valid session.
* every command is recorded before it is answered for: timestamp, working directory, the command,
  its exit status and its output, in the product's own store.
* one switch turns it off (`SAQR_NO_SHELL`), and the page is told it is off instead of offering a
  prompt that fails.

What it is not: a terminal emulator. There is no pty, so a full-screen program (an editor, a pager)
does not run here. Each command runs in its own child shell with the session's working directory, so
`cd` and exported variables persist between commands while nothing shares a process with the chat.
"""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from .db.store import new_id, now

SWITCH = "SAQR_NO_SHELL"          # set to 1/true/yes and the shell does not run at all
LOOPBACK = {"127.0.0.1", "::1", "localhost", ""}
MAX_COMMAND = 8000
MAX_OUTPUT = 40000


class ShellRefused(Exception):
    """A shell request the product refuses, with the status the API answers with."""

    def __init__(self, message: str, status: int = 403) -> None:
        super().__init__(message)
        self.status = status


def enabled() -> bool:
    value = os.environ.get(SWITCH, "").strip().lower()
    return value not in ("1", "true", "yes", "on")


def bind_host() -> str:
    """The address the server was told to bind, which is what the shell checks itself against."""
    return os.environ.get("SAQR_BIND_HOST", "127.0.0.1").strip()


def state() -> dict:
    """What the page must say before it shows a prompt."""
    host = bind_host()
    return {
        "enabled": enabled(),
        "bind_host": host,
        "loopback": host in LOOPBACK,
        "switch": SWITCH,
        "privileges": ("every command runs with the full privileges of the user running this "
                       "server (" + _whoami() + ")"),
    }


def _whoami() -> str:
    try:
        import getpass

        return getpass.getuser()
    except Exception:  # noqa: BLE001 - a name we cannot read is not a reason to fail the page
        return "the server's user"


def require(user, session_kind: str = "password") -> None:
    """Every check the shell makes, in one place, before anything runs."""
    if not enabled():
        raise ShellRefused("the shell is switched off on this machine (" + SWITCH + ")", 409)
    host = bind_host()
    if host not in LOOPBACK:
        raise ShellRefused("the shell runs only when the server is bound to a loopback address; "
                           "this server is bound to " + host, 403)
    if getattr(user, "role", "") != "owner":
        raise ShellRefused("the shell needs the owner account", 403)
    if session_kind != "password":
        raise ShellRefused("the shell needs the owner password. The one-time link opens the "
                           "dashboard; sign in to use the shell.", 403)


def _command_text(command) -> str:
    text = str(command or "")
    if not text.strip():
        raise ShellRefused("a command is required", 400)
    if len(text) > MAX_COMMAND:
        raise ShellRefused("the command is too long", 400)
    if "\x00" in text:
        raise ShellRefused("the command carries a null byte", 400)
    return text


def run(command, cwd: str) -> tuple:
    """Run one command in a child shell at `cwd`. Yields (event, payload) tuples."""
    text = _command_text(command)
    shell = os.environ.get("SHELL") or "/bin/bash"
    if not Path(shell).exists():
        shell = "/bin/sh"
    started = now()
    # the wrapper reports the directory the command ended in, so `cd` survives to the next command
    wrapper = ('cd "$1" || exit 111\n'
               'eval "$2"\n'
               'code=$?\n'
               'printf "\\000CWD:%s" "$PWD"\n'
               'exit $code\n')
    process = subprocess.Popen(                       # noqa: S603 - a shell is the feature here
        [shell, "-c", wrapper, "_", str(cwd), text],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
        text=True, bufsize=1, cwd=str(cwd))
    return process, started


def split_directory(output: str, cwd: str) -> tuple:
    """Separate the command's output from the directory marker the wrapper appends."""
    marker = "\x00CWD:"
    if marker in output:
        body, _, tail = output.rpartition(marker)
        directory = tail.strip() or cwd
        return body, directory
    return output, cwd


class Shell:
    """The session's working directory and the record of what was run, in the product's store."""

    def __init__(self, db) -> None:
        self.db = db

    def session(self, user) -> dict:
        row = self.db.conn.execute(
            "SELECT id, cwd, created_at FROM shell_sessions WHERE user_id=? ORDER BY created_at DESC"
            " LIMIT 1", (user.id,)).fetchone()
        if row is None:
            session_id = new_id("sh")
            stamp = now()
            cwd = str(Path.home())
            self.db.conn.execute(
                "INSERT INTO shell_sessions (id, user_id, cwd, created_at) VALUES (?,?,?,?)",
                (session_id, user.id, cwd, stamp))
            self.db.conn.commit()
            return {"id": session_id, "cwd": cwd, "created_at": stamp}
        return dict(row)

    def set_directory(self, user, session_id: str, cwd: str) -> None:
        self.db.conn.execute("UPDATE shell_sessions SET cwd=? WHERE id=? AND user_id=?",
                             (cwd, session_id, user.id))
        self.db.conn.commit()

    def record(self, user, session_id: str, command: str, cwd: str, code: int, output: str,
               started_at: str, ended_at: str) -> str:
        command_id = new_id("sc")
        row = self.db.conn.execute(
            "SELECT COALESCE(MAX(ordinal), 0) AS n FROM shell_commands WHERE user_id=?",
            (user.id,)).fetchone()
        ordinal = int(row["n"] if row else 0) + 1
        self.db.conn.execute(
            "INSERT INTO shell_commands (id, user_id, session_id, command, cwd, exit_code, output,"
            " ordinal, started_at, ended_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (command_id, user.id, session_id, command, cwd, int(code), output[-MAX_OUTPUT:],
             ordinal, started_at, ended_at))
        self.db.conn.commit()
        self.db.audit("shell.command", command_id,
                      {"command": command, "cwd": cwd, "exit_code": int(code)}, user.id)
        return command_id

    def history(self, user, limit: int = 50) -> list:
        rows = self.db.conn.execute(
            "SELECT id, command, cwd, exit_code, started_at, ended_at FROM shell_commands"
            " WHERE user_id=? ORDER BY ordinal DESC LIMIT ?",
            (user.id, int(limit))).fetchall()
        return [dict(row) for row in rows]


def events(command, cwd: str):
    """Stream one command's output. Every payload is JSON-ready."""
    process, started = run(command, cwd)
    collected = []
    try:
        assert process.stdout is not None
        for line in process.stdout:
            collected.append(line)
            # the wrapper's directory marker is ours, not the command's output: it never reaches
            # the page, or a reader would see the machinery instead of their answer
            if "\x00CWD:" in line:
                visible = line.split("\x00CWD:", 1)[0]
                if visible:
                    yield ("output", {"text": visible})
                continue
            yield ("output", {"text": line})
        code = process.wait(timeout=600)
    except subprocess.TimeoutExpired:
        process.kill()
        yield ("output", {"text": "the command ran past its time limit and was stopped\n"})
        code = 124
    body, directory = split_directory("".join(collected), cwd)
    yield ("exit", {"code": int(code), "cwd": directory, "started_at": started,
                    "ended_at": now(), "output": body})


def dumps(payload: dict) -> str:
    return json.dumps(payload, ensure_ascii=False)
