"""The database handle: connect, migrate, and the small helpers everything else uses."""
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


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")

    # ---- migrations ---------------------------------------------------
    def applied(self) -> list[int]:
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
        return [row["version"] for row in self.conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version")]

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

    # ---- audit chain --------------------------------------------------
    def audit(self, action: str, subject: str, detail: dict | str, user_id: str | None = None) -> str:
        """Append-only, hash-chained. A row cannot be edited without breaking the chain."""
        row = self.conn.execute("SELECT hash FROM audit_log ORDER BY rowid DESC LIMIT 1").fetchone()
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
        for index, row in enumerate(self.conn.execute("SELECT * FROM audit_log ORDER BY rowid")):
            expected = "sha256:" + hashlib.sha256(
                (prev + row["action"] + row["subject"] + row["detail"] + (row["user_id"] or ""))
                .encode("utf-8")).hexdigest()
            if row["prev_hash"] != prev or row["hash"] != expected:
                return False, index
            prev = row["hash"]
        return True, None

    def close(self) -> None:
        self.conn.close()


def open_database(path: str | None = None) -> Database:
    db = Database(path or os.environ.get("NAWA_DB", str(Path.home() / "nawa" / "nawa.db")))
    db.migrate()
    return db
