"""Approvals: the place where a run stops and waits for a person.

A capability rule of "ask" does not fail a run. The engine calls back here, a row is written with
status pending, and the engine waits. Somebody signs in and decides. Every decision is audited, so
"who let this happen" is a fact in the chain, not a recollection.
"""
from __future__ import annotations

import time

from .accounts import User
from .store import Database, new_id, now

PENDING, ALLOWED, DENIED, EXPIRED = "pending", "allowed", "denied", "expired"


class ApprovalNotFound(Exception):
    pass


class ApprovalStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    def request(self, user: User, tool: str, capability: str, reason: str,
                target: str | None = None, run_id: str | None = None) -> dict:
        approval_id = new_id("ap")
        self.db.conn.execute(
            "INSERT INTO approvals (id, user_id, run_id, tool, capability, target, reason, status, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (approval_id, user.id, run_id, tool, capability, target, reason[:500], PENDING, now()))
        self.db.conn.commit()
        self.db.audit("approval.request", approval_id, {"tool": tool, "capability": capability,
                                                        "run": run_id or ""}, user_id=user.id)
        return self.get(user, approval_id)

    def get(self, user: User, approval_id: str) -> dict:
        row = self.db.conn.execute("SELECT * FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is None or (row["user_id"] != user.id and not user.can("run:read:any")):
            raise ApprovalNotFound("no such approval")
        return dict(row)

    def pending(self, user: User, limit: int = 100) -> list[dict]:
        rows = self.db.conn.execute(
            "SELECT * FROM approvals WHERE user_id = ? AND status = ? ORDER BY created_at DESC LIMIT ?",
            (user.id, PENDING, limit))
        return [dict(row) for row in rows]

    def recent(self, user: User, limit: int = 20) -> list[dict]:
        rows = self.db.conn.execute(
            "SELECT * FROM approvals WHERE user_id = ? ORDER BY created_at DESC LIMIT ?",
            (user.id, limit))
        return [dict(row) for row in rows]

    def decide(self, user: User, approval_id: str, allow: bool, note: str = "") -> dict:
        approval = self.get(user, approval_id)
        if approval["status"] != PENDING:
            raise ValueError("this approval was already " + approval["status"])
        status = ALLOWED if allow else DENIED
        self.db.conn.execute(
            "UPDATE approvals SET status = ?, decided_at = ?, decided_by = ?, note = ? WHERE id = ?",
            (status, now(), user.id, note[:500], approval_id))
        self.db.conn.commit()
        self.db.audit("approval." + status, approval_id, {"by": user.id, "note": note[:200],
                                                          "tool": approval["tool"]}, user_id=user.id)
        return self.get(user, approval_id)

    def wait(self, approval_id: str, timeout: float = 120.0, poll: float = 0.2) -> str:
        """Block until somebody decides or the time runs out. Returns the final status."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            row = self.db.conn.execute("SELECT status FROM approvals WHERE id = ?", (approval_id,)).fetchone()
            if row is None:
                return EXPIRED
            if row["status"] != PENDING:
                return row["status"]
            time.sleep(poll)
        row = self.db.conn.execute("SELECT status FROM approvals WHERE id = ?", (approval_id,)).fetchone()
        if row is not None and row["status"] == PENDING:
            self.db.conn.execute("UPDATE approvals SET status = ?, decided_at = ? WHERE id = ?",
                                 (EXPIRED, now(), approval_id))
            self.db.conn.commit()
            self.db.audit("approval.expired", approval_id, {}, user_id=None)
            return EXPIRED
        return row["status"] if row else EXPIRED

    def as_callback(self, user: User, run_id: str | None = None, timeout: float = 120.0):
        """The callable the engine asks. Returns True only when a person allowed it."""
        def ask(tool, capability, reason) -> bool:  # noqa: ANN001 - matches the engine's contract
            name = getattr(tool, "name", str(tool))
            target = getattr(tool, "target", None)
            approval = self.request(user, name, str(capability), str(reason),
                                    target=str(target) if target else None, run_id=run_id)
            return self.wait(approval["id"], timeout=timeout) == ALLOWED
        return ask
