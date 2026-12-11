"""The database handle: connect, migrate, and the small helpers everything else uses.

Two backends, one shape. SQLite is the default because it runs anywhere with no server; Postgres is
the same schema, the same migrations and the same audit chain, reached by passing a postgres:// DSN.
The queries in accounts.py, runs.py and approvals.py are written once, with `?` placeholders, and the
Postgres connection translates them, so there is no second copy of the SQL to drift.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
import uuid
from pathlib import Path

from .schema import MIGRATIONS


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:24]}"


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


class _Base:
    """Everything the two backends share: migration bookkeeping and the audit chain."""

    row_order = "rowid"   # SQLite numbers its rows; Postgres uses the audit_log.seq column
    # Queries are written once, with `?`; the Postgres connection translates them to `%s`.

    def applied(self) -> list[int]:
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
        return [row["version"] for row in self.conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version")]

    def audit(self, action: str, subject: str, detail: dict | str, user_id: str | None = None) -> str:
        """Append-only, hash-chained. A row cannot be edited without breaking the chain."""
        row = self.conn.execute(
            f"SELECT hash FROM audit_log ORDER BY {self.row_order} DESC LIMIT 1").fetchone()
        prev = row["hash"] if row else "genesis"
        body = json.dumps(detail, sort_keys=True, ensure_ascii=False) if not isinstance(detail, str) else detail
        digest = "sha256:" + hashlib.sha256(
            (prev + action + subject + body + (user_id or "")).encode("utf-8")).hexdigest()
        self.conn.execute(
            "INSERT INTO audit_log (id, user_id, action, subject, detail, ts, prev_hash, hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id("au"), user_id, action, subject, body, now(), prev, digest))
        self.conn.commit()
        return digest

    def audit_ok(self) -> tuple[bool, int | None]:
        prev = "genesis"
        for index, row in enumerate(self.conn.execute(
                f"SELECT * FROM audit_log ORDER BY {self.row_order}")):
            expected = "sha256:" + hashlib.sha256(
                (prev + row["action"] + row["subject"] + row["detail"] + (row["user_id"] or ""))
                .encode("utf-8")).hexdigest()
            if row["prev_hash"] != prev or row["hash"] != expected:
                return False, index
            prev = row["hash"]
        return True, None

    def close(self) -> None:
        self.conn.close()


class Database(_Base):
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self.dsn = self.path      # what a worker needs to open the same database
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")

    def migrate(self) -> list[int]:
        done = self.applied()
        for version, sql in MIGRATIONS:
            if version in done:
                continue
            self.conn.executescript(sql)
            self.conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                              (version, now()))
            self.conn.commit()
            done.append(version)
        return done


def open_database(path: str | None = None):
    """SQLite by default; a postgres:// DSN gets the Postgres backend, same schema and queries.

    With no explicit target, `SAQR_DB_URL` decides, so one setting moves every store together.
    """
    from nawa_core import settings

    target = path or os.environ.get("NAWA_DB") or settings.database_url() \
        or str(Path.home() / "nawa" / "nawa.db")
    if str(target).startswith(("postgres://", "postgresql://")):
        from .postgres import PostgresDatabase

        db = PostgresDatabase(str(target))
    else:
        db = Database(target)
    db.dsn = str(target)   # the worker gets the same database handle from this one string
    db.migrate()
    return db
