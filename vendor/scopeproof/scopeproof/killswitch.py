"""The stop switch.

One file, read on every outbound request, that outranks every other setting:
no scope entry, approval or agent decision can override it. It exists because
"stop now" has to work even when the thing being stopped is mid-run and wrong.

The file lives next to the evidence database (``<data-dir>/STOP``) so it travels
with the engagement and is visible to a human looking at the run directory.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone

FILENAME = "STOP"


def path_for(data_dir: str) -> str:
    return os.path.join(data_dir, FILENAME)


def engaged(data_dir: str) -> bool:
    return os.path.exists(path_for(data_dir))


def reason(data_dir: str) -> str:
    path = path_for(data_dir)
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read().strip()
        return text or "engaged"
    except OSError:
        return "engaged"


def engage(data_dir: str, note: str = "") -> str:
    os.makedirs(data_dir, exist_ok=True)
    path = path_for(data_dir)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write((note.strip() or "stopped by an operator") + " · " + stamp + "\n")
    return path


def release(data_dir: str) -> bool:
    path = path_for(data_dir)
    if os.path.exists(path):
        os.remove(path)
        return True
    return False


def data_dir_for_store(store) -> str:
    """The run directory that owns this evidence store."""
    return os.path.dirname(os.path.abspath(getattr(store, "path", ".")))
