"""One place decides which engine holds the stores.

Every store in the platform asks this module where to keep its rows. With no setting it keeps them
in SQLite, exactly where it always did, so a machine with no server behaves as before. With
`SAQR_DB_URL` set to a postgres:// URL, every store moves to that database together.

The variable is deliberately one and not one-per-store: a run whose evidence sits in SQLite while
its registry sits in Postgres is a run whose report cannot be checked against its history.
"""
from __future__ import annotations

import os

VARIABLE = "SAQR_DB_URL"
POSTGRES_SCHEMES = ("postgres://", "postgresql://")


def database_url() -> str:
    """The configured PostgreSQL URL, or an empty string when the stores stay on SQLite."""
    value = os.environ.get(VARIABLE, "").strip()
    return value if is_postgres(value) else ""


def is_postgres(value: str) -> bool:
    return str(value).startswith(POSTGRES_SCHEMES)


def describe() -> dict:
    """What the settings surface chose, for a run to record and a person to read."""
    url = database_url()
    if url:
        return {"engine": "postgres", "variable": VARIABLE, "configured": True}
    return {"engine": "sqlite", "variable": VARIABLE, "configured": False,
            "why": VARIABLE + " is not set, so every store keeps its rows in SQLite"}
