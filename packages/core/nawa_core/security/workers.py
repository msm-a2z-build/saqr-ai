"""Which worker may run which tool, and what a run does when none may.

A run does not quietly run a tool itself and then call that coverage. A worker declares the tools it
probed present; a dispatch picks a worker that declared the tool; when none did, the run records the
refusal with the reason instead of pretending the test ran.

The registry is one JSON file in the data directory, 0600, because a worker row names a machine and the
tools on it. Dispatches are appended to a jsonl file beside it, so a run can show who ran what.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path


class NoWorker(Exception):
    """No registered worker may run this tool. The message is the reason a report carries."""


def _dir(data_dir: str = "") -> Path:
    path = Path(data_dir) if data_dir else Path.home() / ".nawa"
    path.mkdir(parents=True, exist_ok=True)
    return path


def registry_path(data_dir: str = "") -> Path:
    return _dir(data_dir) / "workers.json"


def dispatch_log_path(data_dir: str = "") -> Path:
    return _dir(data_dir) / "worker-dispatches.jsonl"


def _read(data_dir: str = "") -> dict:
    file = registry_path(data_dir)
    if not file.exists():
        return {}
    try:
        loaded = json.loads(file.read_text(encoding="utf-8") or "{}")
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _write(rows: dict, data_dir: str = "") -> None:
    file = registry_path(data_dir)
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(rows, indent=2, sort_keys=True), encoding="utf-8")
    os.chmod(file, 0o600)


def register(worker_id: str, tools, data_dir: str = "", note: str = "") -> dict:
    """Record what one worker can run. An empty list is a real declaration: it can run nothing."""
    worker_id = (worker_id or "").strip()
    if not worker_id:
        raise ValueError("a worker needs an id")
    names = sorted({str(name).strip() for name in (tools or []) if str(name).strip()})
    rows = _read(data_dir)
    rows[worker_id] = {"worker": worker_id, "tools": names,
                       "registered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "note": note}
    _write(rows, data_dir)
    return rows[worker_id]


def unregister(worker_id: str, data_dir: str = "") -> bool:
    rows = _read(data_dir)
    gone = rows.pop(str(worker_id), None) is not None
    if gone:
        _write(rows, data_dir)
    return gone


def list_workers(data_dir: str = "") -> list:
    return [row for _key, row in sorted(_read(data_dir).items())]


def declared(data_dir: str = "") -> dict:
    return {row["worker"]: list(row["tools"]) for row in list_workers(data_dir)}


def pick(tool: str, data_dir: str = "") -> dict:
    """The worker that declared this tool, or a refusal that names why nobody did."""
    tool = str(tool)
    workers = list_workers(data_dir)
    if not workers:
        raise NoWorker("no worker is registered, so " + tool + " has nowhere to run")
    for row in workers:
        if tool in (row.get("tools") or []):
            return {"tool": tool, "worker": row["worker"], "tools": list(row["tools"]),
                    "reason": "worker " + row["worker"] + " declared " + tool}
    summary = ", ".join(row["worker"] + " declares " + (", ".join(row["tools"]) or "nothing")
                        for row in workers)
    raise NoWorker("no registered worker declares " + tool + " (" + str(len(workers)) +
                   " registered: " + summary + ")")


def record(tool: str, worker_id: str, data_dir: str = "", ran: bool = True, reason: str = "") -> dict:
    """Append one dispatch. Written even when it was refused, so a refusal is a record and not a gap."""
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tool": str(tool),
           "worker": str(worker_id), "ran": bool(ran), "reason": str(reason)[:300]}
    file = dispatch_log_path(data_dir)
    with file.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, sort_keys=True) + "\n")
    os.chmod(file, 0o600)
    return row


def dispatches(data_dir: str = "") -> list:
    file = dispatch_log_path(data_dir)
    if not file.exists():
        return []
    out = []
    for line in file.read_text(encoding="utf-8").splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out
