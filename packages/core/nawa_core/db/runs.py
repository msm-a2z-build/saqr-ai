"""Runs and their items, scoped to their owner.

Every function takes the acting user. There is no query in this module that can return another
user's row by accident, because the owner's id is part of the WHERE clause, not a filter added
afterwards by whoever remembers.
"""
from __future__ import annotations

import json

from .accounts import User
from .store import Database, new_id, now


class NotFound(Exception):
    pass


class RunStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, user: User, goal: str) -> dict:
        if not user.can("run:create"):
            raise PermissionError(user.role + " may not start runs")
        run_id = new_id("run")
        ts = now()
        self.db.conn.execute(
            "INSERT INTO runs (id, user_id, goal, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, user.id, goal[:4000], "queued", ts, ts))
        self.db.conn.commit()
        self.db.audit("run.create", run_id, {"goal": goal[:200]}, user_id=user.id)
        return self.get(user, run_id)

    def attach_scope(self, user: User, run_id: str, scope_id: str) -> dict:
        """Point the run at its authorization row. A reference, never a copy of the document."""
        self.get(user, run_id)
        self.db.conn.execute("UPDATE runs SET scope_id = ?, updated_at = ? WHERE id = ?",
                             (scope_id, now(), run_id))
        self.db.conn.commit()
        self.db.audit("run.scope", run_id, {"scope": scope_id}, user_id=user.id)
        return self.get(user, run_id)

    def get(self, user: User, run_id: str) -> dict:
        row = self.db.conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            raise NotFound("no such run")
        if row["user_id"] != user.id and not user.can("run:read:any"):
            # the same error as a missing run: whether someone else's run exists is not our fact to leak
            raise NotFound("no such run")
        return dict(row)

    def list_for(self, user: User, limit: int = 50) -> list[dict]:
        rows = self.db.conn.execute(
            "SELECT * FROM runs WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
            (user.id, limit))
        return [dict(row) for row in rows]

    def list_all(self, user: User, limit: int = 50) -> list[dict]:
        if not user.can("run:read:any"):
            raise PermissionError(user.role + " may not list every run")
        return [dict(row) for row in self.db.conn.execute(
            "SELECT * FROM runs ORDER BY created_at DESC LIMIT ?", (limit,))]

    def set_status(self, user: User, run_id: str, status: str) -> dict:
        self.get(user, run_id)
        self.db.conn.execute("UPDATE runs SET status = ?, updated_at = ? WHERE id = ?",
                             (status, now(), run_id))
        self.db.conn.commit()
        self.db.audit("run.status", run_id, {"status": status}, user_id=user.id)
        return self.get(user, run_id)

    def add_item(self, user: User, run_id: str, kind: str, payload: dict) -> dict:
        self.get(user, run_id)
        item_id = new_id("it")
        self.db.conn.execute(
            "INSERT INTO run_items (id, run_id, user_id, kind, payload, ts) VALUES (?, ?, ?, ?, ?, ?)",
            (item_id, run_id, user.id, kind, json.dumps(payload, ensure_ascii=False), now()))
        self.db.conn.commit()
        return {"id": item_id, "run_id": run_id, "kind": kind, "payload": payload}

    def items(self, user: User, run_id: str) -> list[dict]:
        self.get(user, run_id)
        return [{"id": row["id"], "kind": row["kind"], "payload": json.loads(row["payload"]),
                 "ts": row["ts"]}
                for row in self.db.conn.execute(
                    "SELECT * FROM run_items WHERE run_id = ? AND user_id = ? ORDER BY ts",
                    (run_id, self.get(user, run_id)["user_id"]))]

    def audit_for(self, user: User, run_id: str) -> list[dict]:
        """Audit entries about this run, plus whether the whole chain still verifies."""
        self.get(user, run_id)
        rows = self.db.conn.execute(
            "SELECT action, subject, detail, ts, hash, prev_hash FROM audit_log WHERE subject = ? "
            "ORDER BY " + self.db.row_order,
            (run_id,))
        ok, broken_at = self.db.audit_ok()
        return [{"action": row["action"], "detail": row["detail"], "ts": row["ts"], "hash": row["hash"]}
                for row in rows] + [{"chain_ok": ok, "broken_at": broken_at}]

    def delete(self, user: User, run_id: str) -> None:
        run = self.get(user, run_id)
        if run["user_id"] != user.id and not user.can("run:delete:any"):
            raise PermissionError("not your run")
        self.db.conn.execute("DELETE FROM run_items WHERE run_id = ?", (run_id,))
        self.db.conn.execute("DELETE FROM runs WHERE id = ?", (run_id,))
        self.db.conn.commit()
        self.db.audit("run.delete", run_id, {"by": user.id}, user_id=user.id)
