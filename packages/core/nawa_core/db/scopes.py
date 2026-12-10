"""The scope registry: the authorization a run acts under, kept as a row.

PART 9 of the requirements makes the scope a first-class entity, and PART 14 lists it as a table. This
is that table. A run holds a reference to a scope row, never a copy: when a run resumes, the engine
reloads the row, recomputes the hash of the document it stored, and re-checks the expiry. A scope
whose text changed under us, or whose window closed, blocks the run and says which of the two it was.

The signature is the owner's, made before the row existed. This store does not create authority; it
keeps the record of authority that was already given, and refuses to hand it back if it no longer
matches what was signed.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone

from .accounts import User
from .store import Database, new_id, now


class ScopeNotFound(Exception):
    pass


class ScopeRefused(Exception):
    """The stored authorization cannot be used, and the reason is part of the message."""


def _iso(value) -> str | None:
    """A timestamp that may arrive as a datetime or as text, written as text either way."""
    if value is None:
        return None
    return value.isoformat() if hasattr(value, "isoformat") else str(value)


def content_hash(document: str) -> str:
    return "sha256:" + hashlib.sha256(document.encode("utf-8")).hexdigest()


class ScopeStore:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ---- writes ---------------------------------------------------------
    def save(self, user: User, document: dict) -> dict:
        """Record a signed authorization. Refuses anything that is not signed and active now."""
        from ..scope import Scope

        scope = Scope.from_dict(document)
        scope.require_active()                       # a scope that is not signed is not authority
        # the row's id is the store's own, never one a caller picked: a document arrives from a caller
        # and its own id is kept inside the document, but the row identity is generated here
        scope_id = new_id("scp")
        text = json.dumps(document, sort_keys=True, ensure_ascii=False)
        ts = now()
        self.db.conn.execute(
            "INSERT INTO scopes (id, user_id, name, kind, document, content_hash, signed_by,"
            " signed_at, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (scope_id, user.id, scope.name, scope.kind, text, content_hash(text),
             scope.signed_by, _iso(scope.signed_at), _iso(scope.expires_at) or "", ts))
        self.db.conn.commit()
        self.db.audit("scope.record", scope_id,
                      {"name": scope.name, "kind": scope.kind, "targets": len(scope.targets),
                       "expires_at": _iso(scope.expires_at) or ""},
                      user_id=user.id)
        return self.get(user, scope_id)

    # ---- reads ----------------------------------------------------------
    def get(self, user: User, scope_id: str) -> dict:
        row = self.db.conn.execute("SELECT * FROM scopes WHERE id = ?", (scope_id,)).fetchone()
        if row is None or (row["user_id"] != user.id and not user.can("run:read:any")):
            raise ScopeNotFound("no such scope")
        return dict(row)

    def for_run(self, user: User, run_id: str) -> dict:
        row = self.db.conn.execute("SELECT scope_id FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None or not row["scope_id"]:
            raise ScopeNotFound("this run has no recorded scope")
        return self.get(user, row["scope_id"])

    def list_all(self, user: User) -> list[dict]:
        """Every row this person may read. The screen shows this list and nothing else."""
        rows = self.db.conn.execute(
            "SELECT s.*, u.email AS recorded_by FROM scopes s"
            " LEFT JOIN users u ON u.id = s.user_id ORDER BY s.created_at DESC").fetchall()
        return [dict(row) for row in rows
                if row["user_id"] == user.id or user.can("run:read:any")]

    def registry(self, user: User) -> list[dict]:
        """The rows as the registry screen reads them: the row's own facts, the document, and whether
        the hash stored with the row still matches the document stored with it.

        That last check is the point of keeping the hash: if a row's document were edited in place, the
        screen says so instead of showing a signed authorization that is no longer the signed one.
        """
        out = []
        for row in self.list_all(user):
            document = json.loads(row["document"])
            out.append({
                "id": row["id"], "name": row["name"], "kind": row["kind"],
                "content_hash": row["content_hash"],
                "hash_matches": content_hash(row["document"]) == row["content_hash"],
                "signed_by": row["signed_by"], "signed_at": row["signed_at"],
                "recorded_by": row.get("recorded_by") or row["user_id"],
                "expires_at": row["expires_at"], "created_at": row["created_at"],
                "document": document,
            })
        return out

    def load(self, user: User, scope_id: str):
        """The scope object, after the two checks that make a reference safe to trust again.

        The hash catches a document that was edited after it was signed. The expiry catches a window
        that closed while the run was waiting for a person. Either one blocks, and says which.
        """
        from ..scope import Scope

        row = self.get(user, scope_id)
        expected = content_hash(row["document"])
        if expected != row["content_hash"]:
            self.db.audit("scope.refused", scope_id, {"reason": "content hash changed"},
                          user_id=user.id)
            raise ScopeRefused("the stored scope document no longer matches what was signed")
        scope = Scope.from_dict(json.loads(row["document"]))
        if scope.status != "signed":
            raise ScopeRefused("the stored scope is not signed")
        # both clocks are checked: the document is what was signed, and the row can end a run early
        # (a revoked authorization), but the row can never extend a window past what was signed
        for label, value in (("signed document", scope.expires_at), ("registry row", row["expires_at"])):
            expires = value
            if isinstance(expires, str):
                expires = datetime.fromisoformat(expires)
            if expires is None:
                raise ScopeRefused("the stored scope has no expiry")
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires <= datetime.now(expires.tzinfo):
                self.db.audit("scope.refused", scope_id, {"reason": "expired", "source": label},
                              user_id=user.id)
                raise ScopeRefused("the scope expired at " + expires.isoformat())
        scope.require_active()
        return scope
