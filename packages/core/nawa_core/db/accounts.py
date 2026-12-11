"""Users, passwords, sessions and roles.

Passwords: scrypt from the standard library, per-user salt, parameters stored with the hash so
they can be raised later without invalidating anyone. Sessions are stored as sha256 of the token,
never the token itself, so a copy of the database cannot be replayed.

Roles are a fixed matrix, checked in one place. Isolation is enforced by every query taking the
owner's id, and by tests that try to read another user's row.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass

from .store import Database, new_id, now

ROLES = ("owner", "admin", "member", "viewer")

PERMISSIONS: dict[str, set[str]] = {
    "owner": {"run:create", "run:read:own", "run:read:any", "run:delete:any",
              "user:manage", "settings:manage", "skill:manage", "audit:read"},
    "admin": {"run:create", "run:read:own", "run:read:any", "user:manage", "audit:read"},
    "member": {"run:create", "run:read:own", "skill:manage"},
    "viewer": {"run:read:own"},
}
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}
SESSION_TTL_SECONDS = 12 * 3600


class AuthError(Exception):
    """Login or session failed. The message is the same for every cause, on purpose."""


@dataclass
class User:
    id: str
    email: str
    role: str
    created_at: str
    disabled: bool = False

    def can(self, permission: str) -> bool:
        return permission in PERMISSIONS.get(self.role, set())


def hash_password(password: str, salt: bytes | None = None, params: dict | None = None) -> tuple[str, str, str]:
    params = params or SCRYPT
    salt = salt or os.urandom(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=params["n"], r=params["r"],
                             p=params["p"], dklen=params["dklen"])
    kdf = f"scrypt$n={params['n']},r={params['r']},p={params['p']},dklen={params['dklen']}"
    return derived.hex(), salt.hex(), kdf


def verify_password(password: str, password_hash: str, salt_hex: str, kdf: str) -> bool:
    try:
        parts = dict(pair.split("=") for pair in kdf.split("$", 1)[1].split(","))
        params = {k: int(v) for k, v in parts.items()}
    except Exception:
        return False
    derived, _, _ = hash_password(password, bytes.fromhex(salt_hex), params)
    return hmac.compare_digest(derived, password_hash)


class Accounts:
    def __init__(self, db: Database) -> None:
        self.db = db

    # ---- users --------------------------------------------------------
    def create_user(self, email: str, password: str, role: str = "member") -> User:
        email = email.strip().lower()
        if role not in ROLES:
            raise ValueError("unknown role: " + role)
        if "@" not in email or len(email) < 5:
            raise ValueError("not an email address: " + email)
        if len(password) < 10:
            raise ValueError("password must be at least 10 characters")
        digest, salt, kdf = hash_password(password)
        user_id = new_id("us")
        try:
            self.db.conn.execute(
                "INSERT INTO users (id, email, password_hash, password_salt, kdf, role, created_at, disabled) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                (user_id, email, digest, salt, kdf, role, now()))
        except Exception as exc:
            raise ValueError("an account with that email already exists") from exc
        self.db.conn.commit()
        self.db.audit("user.create", user_id, {"email": email, "role": role}, user_id=user_id)
        return self.get(user_id)

    def all(self) -> list[User]:
        """Every account on this machine, oldest first. The screen that manages them reads this."""
        rows = self.db.conn.execute(
            "SELECT * FROM users ORDER BY created_at, email").fetchall()
        return [self._user(row) for row in rows]

    def enabled_owners(self) -> int:
        row = self.db.conn.execute(
            "SELECT COUNT(*) AS n FROM users WHERE role = 'owner' AND disabled = 0").fetchone()
        return int(row["n"] if row else 0)

    def get(self, user_id: str) -> User | None:
        row = self.db.conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return self._user(row) if row else None

    def by_email(self, email: str) -> User | None:
        row = self.db.conn.execute("SELECT * FROM users WHERE email = ?",
                                   (email.strip().lower(),)).fetchone()
        return self._user(row) if row else None

    def set_role(self, actor: User, user_id: str, role: str) -> User:
        if not actor.can("user:manage"):
            raise PermissionError(actor.role + " may not change roles")
        if role not in ROLES:
            raise ValueError("unknown role: " + role)
        target = self.get(user_id)
        if target is None:
            raise ValueError("no such user")
        if target.role == "owner" and actor.role != "owner":
            raise PermissionError("only an owner may change an owner")
        if target.role == "owner" and role != "owner" and not target.disabled:
            # an installation with no enabled owner can never be administered again: nobody left has
            # user:manage over an owner. This is a lockout, not a permission question, so it is
            # refused even for the owner asking to demote themselves.
            if self.enabled_owners() <= 1:
                raise PermissionError("this is the last enabled owner; make another owner first")
        self.db.conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        self.db.conn.commit()
        self.db.audit("user.role", user_id, {"from": target.role, "to": role, "by": actor.id},
                      user_id=actor.id)
        return self.get(user_id)

    def disable(self, actor: User, user_id: str) -> None:
        if not actor.can("user:manage"):
            raise PermissionError(actor.role + " may not disable accounts")
        target = self.get(user_id)
        if target is None:
            raise ValueError("no such user")
        if target.id == actor.id:
            raise PermissionError("an account cannot disable itself")
        if target.role == "owner" and not target.disabled and self.enabled_owners() <= 1:
            raise PermissionError("this is the last enabled owner; make another owner first")
        self.db.conn.execute("UPDATE users SET disabled = 1 WHERE id = ?", (user_id,))
        self.db.conn.execute("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
                             (now(), user_id))
        self.db.conn.commit()
        self.db.audit("user.disable", user_id, {"by": actor.id}, user_id=actor.id)

    @staticmethod
    def _user(row) -> User:
        return User(id=row["id"], email=row["email"], role=row["role"],
                    created_at=row["created_at"], disabled=bool(row["disabled"]))

    # ---- sessions -----------------------------------------------------
    def login(self, email: str, password: str, user_agent: str = "", kind: str = "password"
              ) -> tuple[str, User]:
        user = self.by_email(email)
        row = self.db.conn.execute("SELECT * FROM users WHERE email = ?",
                                   (email.strip().lower(),)).fetchone()
        stored = row["password_hash"] if row else "0" * 64
        salt = row["password_salt"] if row else "0" * 32
        kdf = row["kdf"] if row else "scrypt$n=16384,r=8,p=1,dklen=32"
        ok = verify_password(password, stored, salt, kdf)
        if not (ok and user and not user.disabled):
            self.db.audit("auth.login.failed", email.strip().lower(), {"user_agent": user_agent[:120]})
            raise AuthError("email or password is not correct")
        token = secrets.token_urlsafe(32)
        self.db.conn.execute(
            "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, user_agent, kind)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (new_id("se"), user.id, self._token_hash(token), now(),
             time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() + SESSION_TTL_SECONDS)),
             user_agent[:200], kind))
        self.db.conn.commit()
        self.db.audit("auth.login", user.id, {"user_agent": user_agent[:120]}, user_id=user.id)
        return token, user

    def session_kind(self, token: str) -> str:
        """How the session was opened: a password login, or the one-time link."""
        if not token:
            return ""
        row = self.db.conn.execute(
            "SELECT kind FROM sessions WHERE token_hash = ?", (self._token_hash(token),)).fetchone()
        return str(row["kind"] or "") if row else ""

    # ---- the one-time link the launcher prints
    def login_link(self, user, ttl_seconds: int = 600) -> str:
        """A link that opens the dashboard once. It is a single use, and it expires."""
        token = secrets.token_urlsafe(32)
        self.db.conn.execute(
            "INSERT INTO login_links (id, user_id, token_hash, created_at, expires_at)"
            " VALUES (?,?,?,?,?)",
            (new_id("ll"), user.id, self._token_hash(token), now(),
             time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() + ttl_seconds))))
        self.db.conn.commit()
        self.db.audit("auth.link.created", user.id, {"ttl_seconds": ttl_seconds}, user.id)
        return token

    def use_login_link(self, token: str, user_agent: str = "") -> tuple[str, User]:
        """Consume the link: one use, then it is spent. A second open asks for the login."""
        row = self.db.conn.execute(
            "SELECT * FROM login_links WHERE token_hash = ?", (self._token_hash(token),)).fetchone()
        if row is None:
            raise AuthError("this link is not valid")
        if row["used_at"]:
            raise AuthError("this link has already been used")
        if row["expires_at"] < now():
            raise AuthError("this link has expired")
        user = self.by_email(str(self._email_for(row["user_id"]) or ""))
        if user is None or user.disabled:
            raise AuthError("this link is not valid")
        self.db.conn.execute("UPDATE login_links SET used_at = ? WHERE id = ? AND used_at IS NULL",
                             (now(), row["id"]))
        self.db.conn.commit()
        session, _user = self.login_as(user, user_agent, kind="token")
        return session, _user

    def _email_for(self, user_id: str):
        row = self.db.conn.execute("SELECT email FROM users WHERE id = ?", (user_id,)).fetchone()
        return row["email"] if row else None

    def login_as(self, user, user_agent: str = "", kind: str = "password") -> tuple[str, User]:
        """Open a session for a user already verified (the link, not a password)."""
        token = secrets.token_urlsafe(32)
        self.db.conn.execute(
            "INSERT INTO sessions (id, user_id, token_hash, created_at, expires_at, user_agent, kind)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (new_id("se"), user.id, self._token_hash(token), now(),
             time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(time.time() + SESSION_TTL_SECONDS)),
             user_agent[:200], kind))
        self.db.conn.commit()
        self.db.audit("auth.session", user.id, {"kind": kind}, user_id=user.id)
        return token, user

    def resolve(self, token: str) -> User | None:
        if not token:
            return None
        row = self.db.conn.execute(
            "SELECT s.revoked_at AS s_revoked, s.expires_at AS s_expires, u.* FROM sessions s "
            "JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (self._token_hash(token),)).fetchone()
        if row is None or row["s_revoked"] is not None or row["s_expires"] < now() or row["disabled"]:
            return None
        return self._user(row)

    def logout(self, token: str) -> None:
        self.db.conn.execute("UPDATE sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL",
                             (now(), self._token_hash(token)))
        self.db.conn.commit()

    def sessions_for(self, user_id: str) -> list[dict]:
        return [dict(row) for row in self.db.conn.execute(
            "SELECT id, created_at, expires_at, revoked_at FROM sessions WHERE user_id = ? "
            "ORDER BY created_at DESC", (user_id,))]

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()
