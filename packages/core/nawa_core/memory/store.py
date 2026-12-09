"""Memory: four classes, hybrid recall, dedupe and conflicts.

LocalMemoryStore is the tested implementation. PgMemoryStore is the production
shape and is untested here: there is no database server on this machine.
"""
from __future__ import annotations

import hashlib
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Literal

import numpy as np

MemoryKind = Literal["episodic", "semantic", "procedural", "preference"]
DIM = 256
DEDUPE_THRESHOLD = 0.95
_TOKEN = re.compile(r"[\w\-\.]+", re.UNICODE)


def embed(text: str, dim: int = DIM) -> np.ndarray:
    """Deterministic hashing embedder: a stand-in, not a semantic model.

    It makes recall, dedupe and storage testable offline. A real embedder plugs
    in behind the same function without changing any caller.
    """
    vec = np.zeros(dim, dtype=np.float32)
    for token in _TOKEN.findall(text.lower()):
        digest = hashlib.sha256(token.encode()).digest()
        index = int.from_bytes(digest[:4], "big") % dim
        vec[index] += 1.0 if digest[4] % 2 == 0 else -1.0
    norm = float(np.linalg.norm(vec))
    return vec / norm if norm else vec


def cosine(a: np.ndarray, b: np.ndarray) -> float:
    return float(np.dot(a, b))


@dataclass
class Memory:
    id: str
    kind: MemoryKind
    key: str
    content: str
    embedding: np.ndarray
    importance: int = 3
    source_run_id: str | None = None
    source_ref: str | None = None
    created_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    expires_at: str | None = None
    deleted_at: str | None = None
    provenance: list[str] = field(default_factory=list)


class LocalMemoryStore:
    def __init__(self, ttl_days: int | None = None) -> None:
        self.items: list[Memory] = []
        self.conflicts: list[dict] = []
        self.ttl_days = ttl_days
        self._counter = 0

    def _expiry(self) -> str | None:
        if not self.ttl_days:
            return None
        return (datetime.now() + timedelta(days=self.ttl_days)).isoformat()

    def write(self, kind: MemoryKind, key: str, content: str, importance: int = 3,
              source_run_id: str | None = None, source_ref: str | None = None) -> tuple[str, str]:
        """Returns (memory_id, action) where action is added, merged or conflict."""
        vec = embed(key + " " + content)
        for existing in self.items:
            if existing.deleted_at or existing.kind != kind or existing.key != key:
                continue
            score = cosine(vec, existing.embedding)
            if score >= DEDUPE_THRESHOLD:
                existing.provenance.append(source_ref or source_run_id or "unknown")
                return existing.id, "merged"
            if existing.content.strip() != content.strip():
                self._counter += 1
                new_id = "mem-" + str(self._counter).zfill(4)
                self.items.append(Memory(id=new_id, kind=kind, key=key, content=content, embedding=vec,
                                         importance=importance, source_run_id=source_run_id,
                                         source_ref=source_ref, expires_at=self._expiry(),
                                         provenance=[source_ref or source_run_id or "unknown"]))
                self.conflicts.append({"memory_id": new_id, "conflicting_id": existing.id,
                                       "resolution": "open", "score": round(score, 4)})
                return new_id, "conflict"
        self._counter += 1
        new_id = "mem-" + str(self._counter).zfill(4)
        self.items.append(Memory(id=new_id, kind=kind, key=key, content=content, embedding=vec,
                                 importance=importance, source_run_id=source_run_id, source_ref=source_ref,
                                 expires_at=self._expiry(),
                                 provenance=[source_ref or source_run_id or "unknown"]))
        return new_id, "added"

    def recall(self, query: str, k: int = 5, kind: MemoryKind | None = None) -> list[tuple[Memory, float]]:
        qvec = embed(query)
        now = datetime.now().isoformat()
        query_tokens = set(_TOKEN.findall(query.lower()))
        scored = []
        for item in self.items:
            if item.deleted_at:
                continue
            if item.expires_at and item.expires_at < now:
                continue
            if kind and item.kind != kind:
                continue
            lexical = len(query_tokens & set(_TOKEN.findall(item.content.lower())))
            score = cosine(qvec, item.embedding) + 0.05 * lexical + 0.01 * item.importance
            scored.append((item, round(score, 4)))
        scored.sort(key=lambda pair: pair[1], reverse=True)
        return scored[:k]

    def delete(self, memory_id: str) -> bool:
        for item in self.items:
            if item.id == memory_id and not item.deleted_at:
                item.deleted_at = time.strftime("%Y-%m-%dT%H:%M:%S%z")
                return True
        return False

    def counts(self) -> dict:
        live = [m for m in self.items if not m.deleted_at]
        by_kind: dict[str, int] = {}
        for item in live:
            by_kind[item.kind] = by_kind.get(item.kind, 0) + 1
        return {"total": len(live), "by_kind": by_kind,
                "conflicts_open": len([c for c in self.conflicts if c["resolution"] == "open"])}
