"""The same schema for Postgres, with one deliberate difference.

Postgres has no `rowid`, so `audit_log` carries a `seq BIGSERIAL` column and the audit chain reads
rows in that order. Everything else is the same tables, the same text ids and the same ISO-8601
timestamps as the SQLite migrations, which is what makes the move a driver change and not a rewrite.
"""
from __future__ import annotations

MIGRATIONS_PG: list[tuple[int, str]] = [
    (1, """
    CREATE TABLE IF NOT EXISTS users (
        id            TEXT PRIMARY KEY,
        email         TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        password_salt TEXT NOT NULL,
        kdf           TEXT NOT NULL,
        role          TEXT NOT NULL,
        created_at    TEXT NOT NULL,
        disabled      INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS sessions (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        user_agent TEXT
    );
    CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
    CREATE TABLE IF NOT EXISTS runs (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        goal       TEXT NOT NULL,
        status     TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS runs_user ON runs(user_id);
    CREATE TABLE IF NOT EXISTS run_items (
        id      TEXT PRIMARY KEY,
        run_id  TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
        user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        kind    TEXT NOT NULL,
        payload TEXT NOT NULL,
        ts      TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS run_items_run ON run_items(run_id);
    CREATE TABLE IF NOT EXISTS audit_log (
        id        TEXT PRIMARY KEY,
        user_id   TEXT,
        action    TEXT NOT NULL,
        subject   TEXT NOT NULL,
        detail    TEXT NOT NULL,
        ts        TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        hash      TEXT NOT NULL,
        seq       BIGSERIAL UNIQUE
    );
    """),
    (2, """
    CREATE TABLE IF NOT EXISTS api_tokens (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name       TEXT NOT NULL,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        revoked_at TEXT
    );
    CREATE INDEX IF NOT EXISTS api_tokens_user ON api_tokens(user_id);
    """),
    (3, """
    CREATE TABLE IF NOT EXISTS approvals (
        id          TEXT PRIMARY KEY,
        user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        run_id      TEXT,
        tool        TEXT NOT NULL,
        capability  TEXT NOT NULL,
        target      TEXT,
        reason      TEXT NOT NULL,
        status      TEXT NOT NULL,
        created_at  TEXT NOT NULL,
        decided_at  TEXT,
        decided_by  TEXT,
        note        TEXT
    );
    CREATE INDEX IF NOT EXISTS approvals_user ON approvals(user_id, status);
    CREATE INDEX IF NOT EXISTS approvals_run ON approvals(run_id);
    """),
    (4, """
    CREATE TABLE IF NOT EXISTS chat_threads (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        title      TEXT NOT NULL DEFAULT '',
        model      TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS chat_threads_user ON chat_threads(user_id, updated_at);
    CREATE TABLE IF NOT EXISTS chat_messages (
        id        TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL REFERENCES chat_threads(id) ON DELETE CASCADE,
        user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        role      TEXT NOT NULL,
        content   TEXT NOT NULL,
        model     TEXT NOT NULL DEFAULT '',
        seq       INTEGER NOT NULL DEFAULT 0,
        ts        TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS chat_messages_thread ON chat_messages(thread_id, ts);
    """),
    (5, """
    CREATE TABLE IF NOT EXISTS terminal_runs (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        command    TEXT NOT NULL,
        argv       TEXT NOT NULL,
        exit_code  INTEGER NOT NULL DEFAULT 0,
        output     TEXT NOT NULL DEFAULT '',
        ordinal    INTEGER NOT NULL DEFAULT 0,
        started_at TEXT NOT NULL,
        ended_at   TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS terminal_runs_user ON terminal_runs(user_id, started_at);
    """),
    (6, """
    CREATE TABLE IF NOT EXISTS shell_sessions (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        cwd        TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS shell_sessions_user ON shell_sessions(user_id, created_at);
    CREATE TABLE IF NOT EXISTS shell_commands (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        session_id TEXT NOT NULL REFERENCES shell_sessions(id) ON DELETE CASCADE,
        command    TEXT NOT NULL,
        cwd        TEXT NOT NULL,
        exit_code  INTEGER NOT NULL DEFAULT 0,
        output     TEXT NOT NULL DEFAULT '',
        ordinal    INTEGER NOT NULL DEFAULT 0,
        started_at TEXT NOT NULL,
        ended_at   TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS shell_commands_user ON shell_commands(user_id, started_at);
    """),
    (7, """
    ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'password';
    CREATE TABLE IF NOT EXISTS login_links (
        id         TEXT PRIMARY KEY,
        user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        used_at    TEXT
    );
    """),

    (8, """
    CREATE TABLE scopes (
        id           TEXT PRIMARY KEY,
        user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name         TEXT NOT NULL,
        kind         TEXT NOT NULL,
        document     TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        signed_by    TEXT,
        signed_at    TEXT,
        expires_at   TEXT NOT NULL,
        created_at   TEXT NOT NULL
    );
    CREATE INDEX scopes_user ON scopes(user_id);
    ALTER TABLE runs ADD COLUMN scope_id TEXT;
    """),

    (9, """
    CREATE TABLE system_flags (
        key        TEXT PRIMARY KEY,
        value      TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    ALTER TABLE scopes ADD COLUMN status TEXT NOT NULL DEFAULT 'signed';
    ALTER TABLE scopes ADD COLUMN revoked_at TEXT;
    ALTER TABLE scopes ADD COLUMN revoked_by TEXT;
    ALTER TABLE scopes ADD COLUMN revoked_reason TEXT;
    """),
]
