"""Postgres backend: the same queries, a different driver.

The rest of the code writes `conn.execute("... WHERE id = ?", (id,))` and reads `row["column"]`.
This module gives Postgres that same surface: `?` becomes `%s`, rows come back as dicts, and a
statement that SQLite would run in one script is split and run statement by statement.
"""
from __future__ import annotations

import psycopg2
import psycopg2.extras

from .schema_pg import MIGRATIONS_PG
from .store import _Base, now


def translate(sql: str) -> str:
    """`?` placeholders to `%s`, leaving any literal `%` in the text alone."""
    return sql.replace("%", "%%").replace("?", "%s")


class _Cursor:
    def __init__(self, cursor) -> None:
        self._cursor = cursor

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    def __iter__(self):
        return iter(self._cursor.fetchall())

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount


class _Connection:
    """The slice of the sqlite3 connection the rest of the code uses."""

    def __init__(self, connection) -> None:
        self._connection = connection

    def execute(self, sql: str, params: tuple = ()):
        cursor = self._connection.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        cursor.execute(translate(sql), params)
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
