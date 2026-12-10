"""The console: what this machine's evidence stores hold, and whether each line is backed.

Two lists, and the only distinction that matters on the screen: a line is either backed by something
in the evidence store or it is not. An asset is backed when the store holds a request to it, and a
lead is backed when it links an exchange whose bytes are still there. A lead that was recorded with a
stated reason instead of traffic is shown as unbacked, with the reason, because that is exactly what
it is: a reading of a file or a registry that no request can corroborate.

Nothing here invents a row. A store that is missing, unreadable or from an older schema is reported
as a store that could not be read, with the error, rather than dropped from the totals.
"""
from __future__ import annotations

import glob
import os
from pathlib import Path

DEFAULT_GLOBS = ("~/.nawa/security/evidence.db", "~/.nawa/payload/evidence.db",
                 "~/.nawa/web3/evidence.db", "~/.nawa/skills/evidence.db",
                 "~/.nawa/intel/evidence.db")


def default_paths() -> list:
    """Where this machine keeps evidence stores. An override keeps deployments and tests honest."""
    override = os.environ.get("SAQR_CONSOLE_STORES", "").strip()
    if override:
        return [item for item in override.split(os.pathsep) if item.strip()]
    found = []
    for pattern in DEFAULT_GLOBS:
        found.extend(sorted(glob.glob(str(Path(pattern).expanduser()))))
    return found


def _store(path: str):
    import sys

    root = Path(__file__).resolve().parents[3] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scopeproof.evidence import Store

    return Store(path)


def build(paths=None, run_limit: int = 50) -> dict:
    """The run history first, then what each store holds, every line marked backed or not."""
    paths = list(paths if paths is not None else default_paths())
    # the run history comes first, and it decides which stores must not show their quotes: a finding
    # from a run that stored a credential-shaped value is listed without the quote
    runs, runs_why = _runs(run_limit)
    sensitive = {(row["store"], row["engagement"]) for row in runs if row.get("sensitive")}
    assets, leads, stores = [], [], []
    for path in paths:
        if not _evidence_present(path):
            stores.append({"path": path, "read": False, "why": "no store at this path",
                           "exchanges": 0, "findings": 0, "assets": 0})
            continue
        try:
            store = _store(path)
        except Exception as exc:  # an unreadable store is reported, never silently skipped
            stores.append({"path": path, "read": False,
                           "why": type(exc).__name__ + ": " + str(exc)[:200],
                           "exchanges": 0, "findings": 0, "assets": 0})
            continue
        engagements = sorted({row["engagement_id"] for row in _all_exchanges(store)} |
                             {row["engagement_id"] for row in _all_findings(store)})
        for engagement in engagements:
            exchanges = store.exchanges(engagement)
            urls = {str(row.get("url") or "") for row in exchanges}
            inventory = _inventory(store, engagement)
            for item in inventory:
                url = str(item.get("url") or "")
                backed = url in urls
                assets.append({
                    "store": path, "engagement": engagement, "url": url,
                    "method": str(item.get("method") or "GET"),
                    "source": str(item.get("source") or ""),
                    "created_at": str(item.get("created_at") or ""),
                    "backed": backed,
                    "why": ("the store holds a request to this URL" if backed else
                            "recorded as an asset, with no request to it in this store"),
                })
            for finding in store.findings(engagement):
                versions = store.finding_versions(finding["id"])
                latest = versions[-1] if versions else {}
                evidence_ids = finding.get("evidence_ids") or []
                reason = str(latest.get("no_traffic_reason") or "")
                source = str(latest.get("source") or "")
                tool_backed = source.startswith("tool_run:")
                backed = bool(evidence_ids) or tool_backed
                quote = str(latest.get("quote") or "")[:240]
                hidden = ""
                if (path, engagement) in sensitive:
                    hidden = ("the run that recorded this finding stored a credential-shaped "
                              "value, so its quote stays in the store on this machine")
                elif quote and _looks_like_secret(quote):
                    hidden = ("this quote itself looks like a credential, so it stays in the store "
                              "on this machine")
                leads.append({
                    "store": path, "engagement": engagement, "id": finding["id"],
                    "check_id": str(finding.get("check_id") or ""),
                    "title": str(finding.get("title") or ""),
                    "severity": str(finding.get("severity") or "info"),
                    "proof_level": str(latest.get("proof_level") or ""),
                    "url": str(finding.get("url") or ""),
                    "backed": backed,
                    "evidence_count": len(evidence_ids),
                    "quote": "" if hidden else quote,
                    "quote_hidden": bool(hidden), "quote_why": hidden,
                    "why": ("linked to " + str(len(evidence_ids)) + " exchange(s) in this store"
                            if evidence_ids else
                            ("backed by the " + source.split(":", 1)[1] + " tool run in this store"
                             if tool_backed else
                             ("recorded without traffic: " + reason if reason else
                              "no evidence and no stated reason"))),
                })
        stores.append({"path": path, "read": True, "why": "",
                       "exchanges": len(_all_exchanges(store)),
                       "findings": len(_all_findings(store)),
                       "assets": len([row for row in assets if row["store"] == path])})
    totals = {
        "runs": len(runs), "runs_completed": len([row for row in runs
                                                 if row["status"] == "completed"]),
        "stores": len(stores), "stores_read": len([row for row in stores if row["read"]]),
        "assets": len(assets), "assets_backed": len([row for row in assets if row["backed"]]),
        "leads": len(leads), "leads_backed": len([row for row in leads if row["backed"]]),
    }
    return {"runs": runs, "runs_why": runs_why, "assets": assets, "leads": leads,
            "stores": stores, "totals": totals, "paths": paths}


def _evidence_present(store_path: str) -> bool:
    """Whether a run's evidence can still be read, asked of the layer that holds it."""
    from nawa_core.security.bridge import evidence_present

    return evidence_present(store_path)


def _kept_records(store_path: str, engagement: str) -> int:
    """How many tool records this run kept, read from the store the run named.

    A run row that says what it found but not what it kept leaves a reader to trust the count. The
    console shows the kept records beside the run, read from the same store the report is built from.
    """
    if not store_path or not engagement or not _evidence_present(store_path):
        return 0
    try:
        import sys

        root = str(Path(__file__).resolve().parents[3] / "vendor" / "scopeproof")
        if root not in sys.path:
            sys.path.insert(0, root)
        from scopeproof.evidence import Store

        from nawa_core.security import tool_records

        store = Store(store_path)
        tool_records.ensure(store)
        row = store._conn.execute(  # noqa: SLF001
            "SELECT count(*) FROM tool_records WHERE engagement_id=?", (engagement,)).fetchone()
        return int(row[0] or 0)
    except Exception:  # a store that cannot be read says nothing about the run
        return 0


def _runs(limit: int) -> tuple:
    """The runs this machine recorded, newest first, and whether its evidence is still there."""
    try:
        from nawa_core.runs import recent

        rows = recent(limit)
    except Exception as exc:  # a registry that cannot be read is said out loud
        return [], type(exc).__name__ + ": " + str(exc)[:200]
    out = []
    for row in rows:
        store = str(row.get("store") or "")
        out.append({
            "id": row.get("id"), "kind": str(row.get("kind") or ""),
            "name": str(row.get("name") or ""), "target": str(row.get("target") or ""),
            "status": str(row.get("status") or ""),
            "started_at": str(row.get("started_at") or ""),
            "finished_at": str(row.get("finished_at") or ""),
            "steps": int(row.get("steps") or 0), "steps_ran": int(row.get("steps_ran") or 0),
            "findings": int(row.get("findings") or 0),
            "proof_met": bool(row.get("proof_met")) if row.get("proof_met") is not None else None,
            "sensitive": bool(row.get("sensitive")),
            "sensitive_why": str(row.get("sensitive_why") or ""),
            "store": store, "store_present": _evidence_present(store),
            "records": _kept_records(store, str(row.get("engagement_id") or "")),
            "engagement": str(row.get("engagement_id") or ""),
            "note": str(row.get("note") or ""),
        })
    return out, ""


def _looks_like_secret(text: str) -> bool:
    from nawa_core.security.sensitive import quote_looks_like_secret

    return quote_looks_like_secret(text)


def _all_exchanges(store) -> list:
    rows = []
    for row in store._conn.execute("SELECT engagement_id FROM exchanges").fetchall():  # noqa: SLF001
        rows.append(dict(row))
    return rows


def _all_findings(store) -> list:
    rows = []
    for row in store._conn.execute(
            "SELECT engagement_id FROM findings").fetchall():  # noqa: SLF001
        rows.append(dict(row))
    return rows


def _inventory(store, engagement: str) -> list:
    """The assets recorded for an engagement, straight from the inventory table."""
    try:
        rows = store._conn.execute(  # noqa: SLF001
            "SELECT method, url, source, notes, created_at FROM inventory"
            " WHERE engagement_id=? ORDER BY id", (engagement,)).fetchall()
    except Exception:  # an older store without the table has no assets to show
        return []
    return [dict(row) for row in rows]
