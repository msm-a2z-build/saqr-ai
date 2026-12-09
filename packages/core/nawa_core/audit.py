"""Append-only audit chain. Insert and read only; the chain is what makes tampering visible."""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass


def _canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()


@dataclass
class AuditEvent:
    seq: int
    ts: str
    action: str
    subject_type: str
    subject_id: str
    payload: dict
    prev_hash: str
    hash: str


class AuditChain:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    @property
    def head(self) -> str:
        return self.events[-1].hash if self.events else "genesis"

    def append(self, action: str, subject_type: str, subject_id: str, payload: dict | None = None) -> AuditEvent:
        payload = payload or {}
        ts = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        prev = self.head
        body = {"seq": len(self.events) + 1, "ts": ts, "action": action, "subject_type": subject_type,
                "subject_id": subject_id, "payload": payload, "prev_hash": prev}
        digest = "sha256:" + hashlib.sha256(_canonical(body)).hexdigest()
        event = AuditEvent(seq=body["seq"], ts=ts, action=action, subject_type=subject_type,
                           subject_id=subject_id, payload=payload, prev_hash=prev, hash=digest)
        self.events.append(event)
        return event

    def verify(self) -> tuple[bool, int | None]:
        prev = "genesis"
        for event in self.events:
            body = {"seq": event.seq, "ts": event.ts, "action": event.action, "subject_type": event.subject_type,
                    "subject_id": event.subject_id, "payload": event.payload, "prev_hash": prev}
            expected = "sha256:" + hashlib.sha256(_canonical(body)).hexdigest()
            if event.prev_hash != prev or event.hash != expected:
                return False, event.seq
            prev = event.hash
        return True, None

    def dump(self) -> list[dict]:
        return [
            {"seq": e.seq, "ts": e.ts, "action": e.action, "subject": e.subject_type + ":" + e.subject_id,
             "hash": e.hash, "prev_hash": e.prev_hash}
            for e in self.events
        ]
