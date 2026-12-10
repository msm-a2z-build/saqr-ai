"""The kill switch and the run cancel flag.

Two switches, one mechanism:

- The global kill switch (`engage`/`clear`) is one row in the `system_flags` table. Every
  gate re-reads it behind a two-second cache, so a switch thrown through the API reaches a
  running worker within that window, and both processes read the same truth. Writing it
  invalidates the cache in this process immediately: the writer never sees a stale calm.
- The run cancel flag (`cancel`) is a row keyed `cancel:<run_id>`. The engine checks it
  between tasks, and the policy checks it on every tool call.

Both checks run at the top of the policy funnel and at the top of the egress boundary,
before any scope, rate or capability rule. A refusal carries the rule `R-KILL-SWITCH` or
`R-RUN-CANCELED`, so the audit chain and the run items name the switch that stopped the
call, and nothing else can be blamed for it.
"""
from __future__ import annotations

import json
import time
from typing import Callable

from .db.store import Database, now

_TTL_SECONDS = 2.0
_KILL_KEY = "killswitch"
_CANCEL_PREFIX = "cancel:"

# (monotonic ts, value) per key, keyed by the database object so two databases in one
# process (two :memory: handles in tests, for instance) never share a cache entry.
_CACHE: dict[tuple[int, str], tuple[float, str | None]] = {}


def _read_flag(db: Database, key: str) -> str | None:
    cache_key = (id(db), key)
    hit = _CACHE.get(cache_key)
    if hit is not None and (time.monotonic() - hit[0]) < _TTL_SECONDS:
        return hit[1]
    try:
        row = db.conn.execute("SELECT value FROM system_flags WHERE key = ?", (key,)).fetchone()
    except Exception:  # noqa: BLE001 - a table that does not exist yet is not an engagement
        return hit[1] if hit else None
    value = row["value"] if row is not None else None
    _CACHE[cache_key] = (time.monotonic(), value)
    return value


def _write_flag(db: Database, key: str, value: str | None) -> None:
    db.conn.execute("DELETE FROM system_flags WHERE key = ?", (key,))
    if value is not None:
        db.conn.execute("INSERT INTO system_flags (key, value, updated_at) VALUES (?, ?, ?)",
                        (key, value, now()))
    db.conn.commit()
    _CACHE.pop((id(db), key), None)   # this process reads the truth it just wrote


def _invalidate_all() -> None:
    """Called by nothing today; kept so a caller with many handles can drop stale calm."""
    _CACHE.clear()


# ---- the global switch -------------------------------------------------------

def engage(db: Database, reason: str, user_id: str | None = None) -> dict:
    """Stop every run on this installation, now. The reason becomes part of the record."""
    payload = json.dumps({"reason": str(reason or "no reason given")[:500],
                          "by": user_id or "", "at": now()}, ensure_ascii=False)
    _write_flag(db, _KILL_KEY, payload)
    db.audit("killswitch.engage", "system", {"reason": str(reason)[:200]}, user_id=user_id)
    return status(db)


def clear(db: Database, user_id: str | None = None) -> dict:
    _write_flag(db, _KILL_KEY, None)
    db.audit("killswitch.clear", "system", {}, user_id=user_id)
    return status(db)


def status(db: Database) -> dict:
    raw = _read_flag(db, _KILL_KEY)
    if not raw:
        return {"engaged": False}
    try:
        payload = json.loads(raw)
    except ValueError:
        payload = {"reason": raw, "by": "", "at": ""}
    return {"engaged": True, **payload}


def kill_check(db: Database) -> Callable[[], tuple[str, str] | None]:
    """A live check: `(rule, reason)` while the switch is engaged, else None."""

    def check() -> tuple[str, str] | None:
        state = status(db)
        if state.get("engaged"):
            return ("R-KILL-SWITCH",
                    "the kill switch is engaged: " + str(state.get("reason", ""))[:160])
        return None

    return check


# ---- the per-run switch ------------------------------------------------------

def cancel(db: Database, run_id: str, user_id: str | None = None) -> dict:
    _write_flag(db, _CANCEL_PREFIX + run_id, now())
    db.audit("run.cancel", run_id, {"by": user_id or ""}, user_id=user_id)
    return {"run_id": run_id, "canceled": True}


def canceled(db: Database, run_id: str) -> bool:
    return bool(_read_flag(db, _CANCEL_PREFIX + run_id))


def cancel_check(db: Database, run_id: str) -> Callable[[], tuple[str, str] | None]:
    def check() -> tuple[str, str] | None:
        if canceled(db, run_id):
            return ("R-RUN-CANCELED", "this run was canceled by a person")
        return None

    return check


# ---- what the gates get ------------------------------------------------------

def live_checks(db: Database, run_id: str | None = None) -> list[Callable[[], tuple[str, str] | None]]:
    """The checks the policy funnel and the egress boundary run before anything else."""
    checks = [kill_check(db)]
    if run_id:
        checks.append(cancel_check(db, run_id))
    return checks
