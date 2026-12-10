"""The run registry: every run this machine started, what it was aimed at, and how it ended.

The console used to show only what happened to be in an evidence store, which is not the same thing
as the history of runs: a run that found nothing, a run the gate refused, and a run that crashed all
leave almost nothing in a store, and those are exactly the runs a person needs to see. So every run
writes one row here at the start and updates it at the end, and the row says where its evidence went.

A row is a record of what this machine did, not a claim about a target: `status` is the run's own
outcome, and the evidence it points at is the proof.
"""
from __future__ import annotations

import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

#: The machine's run history. The API keeps its own `runs` table with a different lifecycle; the
#: two answer different questions, so they do not share a name.
TABLE = "run_history"

SCHEMA = """CREATE TABLE IF NOT EXISTS run_history (
    id TEXT PRIMARY KEY,
    kind TEXT,
    name TEXT,
    target TEXT,
    status TEXT,
    started_at TEXT,
    finished_at TEXT,
    steps INTEGER,
    steps_ran INTEGER,
    findings INTEGER,
    proof_met INTEGER,
    engagement_id TEXT,
    scope_id TEXT,
    data_dir TEXT,
    store TEXT,
    audit TEXT,
    note TEXT,
    sensitive INTEGER,
    sensitive_why TEXT
)"""

#: the statuses a run can end in. A run that never finished keeps `running`.
STATUSES = ("running", "completed", "unproven", "refused", "failed")


def default_path():
    """Where the registry lives: a file path, or a postgres:// URL when one is configured."""
    override = os.environ.get("SAQR_RUNS_DB", "").strip()
    if override.startswith(POSTGRES_SCHEMES):
        return override
    if override:
        return Path(override).expanduser()
    platform_url = os.environ.get("SAQR_DB_URL", "").strip()
    if platform_url.startswith(POSTGRES_SCHEMES):
        return platform_url
    return Path("~/.nawa/runs.db").expanduser()


POSTGRES_SCHEMES = ("postgres://", "postgresql://")


#: columns added after the first release, so a registry written by an older build still opens
LATER_COLUMNS = (("sensitive", "INTEGER"), ("sensitive_why", "TEXT"))


def _connect(path=None):
    """The registry, on whichever engine the target names. Schema and columns are the same."""
    chosen = path if path is not None else default_path()
    if str(chosen).startswith(POSTGRES_SCHEMES):
        import psycopg2

        from .db.postgres import _Connection

        conn = _Connection(psycopg2.connect(str(chosen)))
    else:
        target = Path(chosen)
        target.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(target))
        conn.row_factory = sqlite3.Row
    _move_old_table(conn)
    conn.execute(SCHEMA)
    if not isinstance(conn, sqlite3.Connection):
        # Postgres has no rowid, so the registry gets an insertion-order column of its own, the
        # same way the audit log does.
        conn.execute("ALTER TABLE run_history ADD COLUMN IF NOT EXISTS seq BIGSERIAL")
    have = {row["name"] for row in conn.execute("PRAGMA table_info(run_history)").fetchall()}
    for name, kind in LATER_COLUMNS:
        if name not in have:
            conn.execute("ALTER TABLE run_history ADD COLUMN " + name + " " + kind)
    conn.commit()
    return conn


def _move_old_table(conn) -> None:
    """An older build wrote its history to `runs`; move those rows rather than start empty."""
    def tables() -> set:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'" if isinstance(conn, sqlite3.Connection)
            else "SELECT table_name AS name FROM information_schema.tables").fetchall()
        return {row["name"] for row in rows}

    present = tables()
    if TABLE not in present and "runs" in present:
        conn.execute("ALTER TABLE runs RENAME TO " + TABLE)
        conn.commit()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def start(kind: str, name: str, target: str, data_dir: str = "", engagement_id: str = "",
          scope_id: str = "", store: str = "", audit: str = "", path=None) -> str:
    """Write the row before the run does anything, so a crash still leaves a run on the record."""
    run_id = "run-" + uuid.uuid4().hex[:12]
    conn = _connect(path)
    try:
        conn.execute(
            "INSERT INTO run_history (id, kind, name, target, status, started_at, steps, steps_ran,"
            " findings, proof_met, engagement_id, scope_id, data_dir, store, audit, note)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, kind, name, target, "running", _now(), 0, 0, 0, None, engagement_id,
             scope_id, data_dir, store, audit, ""))
        conn.commit()
    finally:
        conn.close()
    return run_id


def finish(run_id: str, status: str, steps: int = 0, steps_ran: int = 0, findings: int = 0,
           proof_met=None, note: str = "", sensitive: bool = False, sensitive_why: str = "",
           path=None) -> dict:
    if status not in STATUSES:
        raise ValueError("unknown run status " + repr(status) + ": " + ", ".join(STATUSES))
    conn = _connect(path)
    try:
        conn.execute(
            "UPDATE run_history SET status=?, finished_at=?, steps=?, steps_ran=?, findings=?,"
            " proof_met=?, note=?, sensitive=?, sensitive_why=? WHERE id=?",
            (status, _now(), int(steps), int(steps_ran), int(findings),
             None if proof_met is None else int(bool(proof_met)), str(note)[:400],
             int(bool(sensitive)), str(sensitive_why)[:300], run_id))
        conn.commit()
    finally:
        conn.close()
    return get(run_id, path) or {}


def get(run_id: str, path=None):
    conn = _connect(path)
    try:
        row = conn.execute("SELECT * FROM run_history WHERE id=?", (run_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def recent(limit: int = 50, path=None) -> list:
    """Newest first. A registry that cannot be read is reported, never treated as an empty history."""
    conn = _connect(path)
    order = "rowid" if isinstance(conn, sqlite3.Connection) else "seq"
    try:
        rows = conn.execute(
            "SELECT * FROM run_history ORDER BY started_at DESC, " + order + " DESC LIMIT ?",
            (int(limit),)).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
