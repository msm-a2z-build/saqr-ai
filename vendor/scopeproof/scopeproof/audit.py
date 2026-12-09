"""Append-only audit log with a hash chain.

Every gate decision (allowed or denied) and every request lands here. Each line
carries the hash of the line before it, so removing or editing an entry breaks
the chain and `verify()` says so. The report ships the chain head as the
tamper-evidence anchor.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone


def _canonical(payload: dict) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class AuditLog:
    GENESIS = "0" * 64

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        if not os.path.exists(path):
            open(path, "a", encoding="utf-8").close()
        self._seq, self._head = self._read_head()

    def _read_head(self):
        seq, head = 0, self.GENESIS
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue
                seq = row.get("seq", seq)
                head = row.get("hash", head)
        return seq, head

    def append(self, event: dict) -> dict:
        with self._lock:
            self._seq += 1
            row = dict(event)
            row["seq"] = self._seq
            row["ts"] = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
            row["prev"] = self._head
            row["hash"] = hashlib.sha256(
                (self._head + _canonical({k: v for k, v in row.items() if k != "hash"})).encode()
            ).hexdigest()
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(row, ensure_ascii=False) + "\n")
            self._head = row["hash"]
            return row

    def verify(self) -> tuple:
        prev = self.GENESIS
        count = 0
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                body = {k: v for k, v in row.items() if k != "hash"}
                expect = hashlib.sha256((prev + _canonical(body)).encode()).hexdigest()
                if row.get("hash") != expect or row.get("prev") != prev:
                    return False, count, f"chain broken at seq {row.get('seq')}"
                prev = row["hash"]
                count += 1
        return True, count, "ok"

    def read(self, limit: int = 5000) -> list:
        rows = []
        with open(self.path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return rows[-limit:]

    @property
    def head(self) -> str:
        return self._head
