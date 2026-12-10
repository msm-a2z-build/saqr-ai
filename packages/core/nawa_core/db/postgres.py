"""Postgres backend: the same queries, a different driver.

The rest of the code writes `conn.execute("... WHERE id = ?", (id,))` and reads `row["column"]`.
This module gives Postgres that same surface. Beyond `?` -> `%s`, it translates the SQLite
constructions the stores actually contain, so a store written against SQLite runs unchanged:

  * `INTEGER PRIMARY KEY AUTOINCREMENT` -> `BIGSERIAL PRIMARY KEY`
  * `INSERT OR REPLACE INTO t (...)`    -> `INSERT ... ON CONFLICT (<pk>) DO UPDATE SET ...`
  * `INSERT OR IGNORE INTO t (...)`     -> `INSERT ... ON CONFLICT DO NOTHING`
  * `PRAGMA table_info(t)`              -> a read of `information_schema.columns`
  * `cursor.lastrowid`                  -> the INSERT gets `RETURNING <pk>` and reads it back
"""
from __future__ import annotations

import re

import psycopg2
import psycopg2.extras

from .schema_pg import MIGRATIONS_PG
from .store import _Base, now


def translate(sql: str) -> str:
    """`?` placeholders to `%s` and literal `%` to `%%`, leaving quoted text alone."""
    out, in_literal = [], False
    for character in sql:
        if character == "'":
            in_literal = not in_literal
            out.append(character)
        elif character == "%":
            out.append("%%")
        elif character == "?" and not in_literal:
            out.append("%s")
        else:
            out.append(character)
    return "".join(out)


def translate_autoincrement(sql: str) -> str:
    """SQLite spells an auto-numbered key its own way; Postgres uses a sequence."""
    return re.sub(r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b", "BIGSERIAL PRIMARY KEY", sql,
                  flags=re.IGNORECASE)


def translate_pragma(sql: str) -> str | None:
    """`PRAGMA table_info(t)` answers "which columns exist", which Postgres keeps in a catalogue."""
    match = re.match(r"\s*PRAGMA\s+table_info\(\s*(\w+)\s*\)\s*;?\s*$", sql, re.IGNORECASE)
    if not match:
        return None
    return ("SELECT column_name AS name FROM information_schema.columns"
            " WHERE table_name = '%s' ORDER BY ordinal_position" % match.group(1))


class _Cursor:
    def __init__(self, cursor) -> None:
        self._cursor = cursor
        self.lastrowid = None

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    def __iter__(self):
        return iter(self._cursor.fetchall())

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount

    @property
    def description(self):
        return self._cursor.description


class _Connection:
    """The slice of the sqlite3 connection the rest of the code uses."""

    def __init__(self, connection) -> None:
        self._connection = connection
        self.row_factory = None  # accepted and ignored: rows are always dicts here
        self._primary_keys: dict[str, list[str]] = {}

    def primary_key(self, table: str) -> list[str]:
        """Which columns identify a row, read from the catalogue rather than assumed."""
        if table not in self._primary_keys:
            cursor = self._connection.cursor()
            cursor.execute(
                "SELECT a.attname FROM pg_index i"
                " JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)"
                " WHERE i.indrelid = %s::regclass AND i.indisprimary ORDER BY a.attnum", (table,))
            self._primary_keys[table] = [row[0] for row in cursor.fetchall()]
            cursor.close()
        return self._primary_keys[table]

    def _translate_upsert(self, sql: str) -> str:
        """`INSERT OR REPLACE` and `INSERT OR IGNORE` in Postgres terms."""
        match = re.match(r"(\s*)INSERT\s+OR\s+(REPLACE|IGNORE)\s+INTO\s+(\w+)\s*\(([^)]*)\)",
                         sql, re.IGNORECASE)
        if not match:
            return sql
        indent, mode, table, columns = (match.group(1), match.group(2).upper(),
                                        match.group(3), match.group(4))
        body = ("INSERT INTO " + table + " (" + columns + ")" + sql[match.end():])
        body = body.rstrip().rstrip(";")
        if mode == "IGNORE":
            return indent + body + " ON CONFLICT DO NOTHING"
        keys = self.primary_key(table)
        names = [part.strip() for part in columns.split(",")]
        updates = [name for name in names if name not in keys]
        if not updates:
            return indent + body + " ON CONFLICT DO NOTHING"
        assignments = ", ".join("%s = EXCLUDED.%s" % (name, name) for name in updates)
        return (indent + body + " ON CONFLICT (" + ", ".join(keys) + ") DO UPDATE SET "
                + assignments)

    def execute(self, sql: str, params: tuple = ()):
        pragma = translate_pragma(sql)
        wants_id = False
        if pragma is not None:
            sql = pragma
        else:
            sql = self._translate_upsert(translate_autoincrement(sql))
            wants_id = (re.match(r"\s*INSERT\s", sql, re.IGNORECASE) is not None
                        and "RETURNING" not in sql.upper())
        statement = translate(sql)
        if wants_id:
            statement = statement.rstrip().rstrip(";") + " RETURNING *"
        # DictCursor rows answer both `row["name"]` and `row[0]`, the way sqlite3.Row does, so a
        # store that reads a row by position does not have to change to run here.
        cursor = self._connection.cursor(cursor_factory=psycopg2.extras.DictCursor)
        try:
            cursor.execute(statement, params)
        except Exception:
            # a failed statement leaves the transaction unusable, and the caller may have a
            # fallback to try (a search with no full-text index, for one)
            self._connection.rollback()
            raise
        if wants_id:
            row = cursor.fetchone() if cursor.rowcount else None
            wrapped = _Cursor(cursor)
            wrapped.lastrowid = row.get("id") if row else None
            return wrapped
        return _Cursor(cursor)

    def executescript(self, script: str) -> None:
        for statement in [part.strip() for part in script.split(";")]:
            if statement:
                self.execute(statement)

    def commit(self) -> None:
        self._connection.commit()

    def rollback(self) -> None:
        self._connection.rollback()

    def close(self) -> None:
        self._connection.close()


class PostgresDatabase(_Base):
    row_order = "seq"

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self.path = dsn
        self.conn = _Connection(psycopg2.connect(dsn))
        self.conn.commit()

    def migrate(self) -> list[int]:
        done = self.applied()
        self.conn.commit()
        for version, sql in MIGRATIONS_PG:
            if version in done:
                continue
            self.conn.executescript(sql)
            self.conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                              (version, now()))
            self.conn.commit()
            done.append(version)
        return done
