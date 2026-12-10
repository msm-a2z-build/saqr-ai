"""The parsed records a tool returned, kept so a later step can resolve them.

A tool run row already holds the command, the record count and the hash of what the tool printed.
What it never held was the records themselves: the ports, the versions, the template matches. Those
existed in the run's result and then were gone, which left the CVE lookup with nothing it could read
back and every "we store the version" claim one step from being false.

This table is the other half. Each row is one parsed record, keyed to the tool run that produced it,
so a version in a report resolves to a run, and that run resolves to the command and the binary that
answered. A step that wants to reason about a version can then ask whether the store can back it, and
refuse when it cannot: a lead built on a version nothing recorded is exactly the finding this product
must never raise.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

TABLE = "tool_records"


def _stamp() -> str:
    """The timestamp is written here, not by the engine: SQLite and Postgres spell it differently."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

SCHEMA = """
CREATE TABLE IF NOT EXISTS tool_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL DEFAULT '',
    tool_run_id INTEGER NOT NULL,
    tool TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT '',
    position INTEGER NOT NULL DEFAULT 0,
    data TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL DEFAULT ''
)
"""


def _connection(store):
    """The store's own connection, so records live in the same file as the runs and exchanges."""
    connection = getattr(store, "_conn", None)
    if connection is None:
        raise RuntimeError("this store does not expose a connection to keep records in")
    return connection


def ensure(store) -> None:
    connection = _connection(store)
    connection.execute(SCHEMA)
    connection.execute(
        "CREATE INDEX IF NOT EXISTS tool_records_run ON tool_records (tool_run_id)")
    connection.commit()


def latest_run(store, engagement_id: str, tool: str) -> dict:
    """The newest tool run for this tool in this engagement, which is the one just made."""
    rows = store.tool_runs(engagement_id, tool=tool, limit=1)
    return rows[0] if rows else {}


def record_run(store, engagement_id: str, tool: str, records: list, tool_run_id: int = 0) -> dict:
    """Keep every parsed record against the tool run that produced it.

    The run id comes from the module, which now returns it (see VENDORED.md). It used to be read
    back as the newest row for this tool, which is a resolution that happens to work rather than a
    link: two runs of the same tool in one engagement, or a retry, and the records would attach to
    the wrong run. The read-back stays only as a fallback for a result that carries no id.
    """
    if not records:
        return {"tool_run_id": 0, "kept": 0, "why": "the tool returned no records"}
    run = {"id": int(tool_run_id)} if tool_run_id else latest_run(store, engagement_id, tool)
    if not run:
        return {"tool_run_id": 0, "kept": 0,
                "why": "no tool run row for " + tool + " in this engagement, so a record would have "
                                                       "nothing to resolve to"}
    ensure(store)
    connection = _connection(store)
    kept = 0
    for position, record in enumerate(records):
        connection.execute(
            "INSERT INTO tool_records (engagement_id, tool_run_id, tool, kind, position, data, "
            "created_at) VALUES (?,?,?,?,?,?,?)",
            (engagement_id, int(run["id"]), tool, str((record or {}).get("kind") or ""), position,
             json.dumps((record or {}).get("data") or {}, sort_keys=True), _stamp()))
        kept += 1
    connection.commit()
    return {"tool_run_id": int(run["id"]), "kept": kept, "why": ""}


def run_for_template(store, template: str) -> int:
    """The tool run whose kept records carry this template, or 0 when none does.

    This is how a finding produced by a scanner resolves to its run: the record the scanner emitted
    names the template, and the record names the run it belongs to. Nothing is guessed from order.
    """
    if not template:
        return 0
    ensure(store)
    rows = _connection(store).execute(
        "SELECT tool_run_id, data FROM tool_records WHERE kind='vulnerability' "
        "ORDER BY tool_run_id DESC").fetchall()
    for run_id, data in rows:
        try:
            payload = json.loads(data or "{}")
        except ValueError:
            continue
        if str(payload.get("template") or "") == str(template):
            return int(run_id)
    return 0


def for_run(store, tool_run_id: int) -> list:
    """Every record a tool run produced, in the order the tool emitted them."""
    ensure(store)
    rows = _connection(store).execute(
        "SELECT id, tool, kind, position, data FROM tool_records WHERE tool_run_id=? "
        "ORDER BY position", (int(tool_run_id),)).fetchall()
    out = []
    for row in rows:
        out.append({"id": int(row[0]), "tool": row[1], "kind": row[2], "position": int(row[3]),
                    "data": json.loads(row[4] or "{}")})
    return out


def versions_backed(store, engagement_id: str, pairs: list) -> tuple[list, list]:
    """Split (product, version) pairs into the ones the store can back and the ones it cannot.

    A pair is backed when a kept record carries that product and that version. Nothing is inferred
    from the command line: the record itself has to say it. The store is one engagement's file, so
    the lookup does not narrow by engagement id; a record kept in this file was kept for this
    engagement.
    """
    ensure(store)
    rows = _connection(store).execute(
        "SELECT data FROM tool_records WHERE kind='port'").fetchall()
    seen = set()
    for row in rows:
        try:
            data = json.loads(row[0] or "{}")
        except ValueError:
            continue
        product, version = data.get("product"), data.get("version")
        if product and version:
            seen.add((str(product), str(version)))
    backed, unbacked = [], []
    for product, version in pairs:
        (backed if (str(product), str(version)) in seen else unbacked).append((product, version))
    return backed, unbacked
