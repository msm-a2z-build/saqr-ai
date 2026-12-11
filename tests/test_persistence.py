"""Persistence: the evidence chain and the memory survive the process that wrote them.

A worker that dies mid-run used to take the run's whole evidence chain with it, and the
memory died with every process. These tests prove the writes land on disk, that they come
back whole, and that a tampered file is found instead of trusted.
"""
import json
from pathlib import Path

import pytest

from nawa_core.evidence.store import EvidenceStore
from nawa_core.memory.store import LocalMemoryStore


def _full_store(root: Path) -> EvidenceStore:
    store = EvidenceStore(root)
    exchange = store.record_exchange("r1", "GET", "https://example.com/", 200,
                                     {"server": "test"}, "the page body that was observed")
    fact = store.add_fact("r1", "the endpoint answered 200 with a server header",
                          source_exchange_id=exchange)
    store.bind_evidence(fact, exchange, "proof", "the page body that was observed")
    store.add_finding("r1", "an exposed endpoint", "medium", "observed by exchange", [fact])
    return store


def test_flush_writes_the_whole_chain_beside_the_run(tmp_path):
    store = _full_store(tmp_path / "ev")
    target = store.flush()
    assert target.exists()
    data = json.loads(target.read_text(encoding="utf-8"))
    assert data["chain_length"] > 0
    assert data["chain_head"] == store.to_dict()["chain_head"]
    assert len(data["exchanges"]) == 1 and len(data["findings"]) == 1


def test_a_restored_store_verifies_and_renders(tmp_path):
    store = _full_store(tmp_path / "ev")
    head = store.to_dict()["chain_head"]
    store.flush()
    restored = EvidenceStore.restore(tmp_path / "ev")
    ok, broken_at = restored.verify_chain()
    assert ok and broken_at is None
    assert restored.to_dict()["chain_head"] == head
    restored.check_renderable()          # a finding needs a fact, a fact needs its quote bound
    assert len(restored.findings) == 1


def test_a_tampered_flush_is_found_not_trusted(tmp_path):
    store = _full_store(tmp_path / "ev")
    store.flush()
    target = tmp_path / "ev" / "engine-evidence.json"
    data = json.loads(target.read_text(encoding="utf-8"))
    data["chain"][0]["hash"] = "sha256:" + "0" * 64
    target.write_text(json.dumps(data), encoding="utf-8")
    restored = EvidenceStore.restore(tmp_path / "ev")
    ok, broken_at = restored.verify_chain()
    assert not ok and broken_at == 0


def test_the_engine_flushes_even_when_a_task_fails(tmp_path):
    from nawa_core.audit import AuditChain
    from nawa_core.engine.plan import Plan, Task
    from nawa_core.engine.run import RunEngine
    from nawa_core.gateway.fake import ScriptedBrain
    from nawa_core.gateway.router import ModelRouter
    from nawa_core.policy import Policy

    evidence = EvidenceStore(tmp_path / "ev")
    engine = RunEngine(
        router=ModelRouter({"default": ScriptedBrain([{"final": ""}])}),   # empty answer: failed
        registry=_EmptyRegistry(), policy=Policy(), evidence=evidence, audit=AuditChain(),
        workdir=tmp_path / "work")
    plan = Plan(goal="g", tasks=[Task("t1", "t", "a", max_steps=2)])
    from conftest import make_scope

    result = engine.execute("r1", "g", plan, make_scope())
    assert result.status == "failed"
    flushed = tmp_path / "ev" / "engine-evidence.json"
    assert flushed.exists()              # the failure did not take the record with it


class _EmptyRegistry:
    def specs(self):
        return []

    def dispatch(self, call, ctx, policy):
        raise AssertionError("no tool was scripted")


# ---- memory --------------------------------------------------------------------------------

def test_memory_persists_and_restores_without_the_vectors(tmp_path):
    path = tmp_path / "memory.json"
    store = LocalMemoryStore(path=path)
    memory_id, action = store.write("episodic", "run:r1:host", "api.example.com answered 403 on /admin")
    assert action == "added"
    store.write("semantic", "policy", "the programme forbids automated scanning; every send asks")
    assert path.exists()

    restored = LocalMemoryStore(path=path)
    assert len(restored.items) == 2
    hits = restored.recall("403 on /admin", k=1)
    assert hits and hits[0][0].id == memory_id
    # the embedding was recomputed, not read: it matches the content the file carries
    assert hits[0][0].content.endswith("/admin")


def test_the_counter_continues_after_a_restore(tmp_path):
    path = tmp_path / "memory.json"
    store = LocalMemoryStore(path=path)
    store.write("episodic", "a", "first memory content")
    store.write("episodic", "b", "second memory content")
    restored = LocalMemoryStore(path=path)
    memory_id, action = restored.write("episodic", "c", "third memory content")
    assert action == "added"
    assert memory_id == "mem-0003"       # a restore never reuses an id


def test_a_conflict_survives_the_process(tmp_path):
    path = tmp_path / "memory.json"
    store = LocalMemoryStore(path=path)
    store.write("episodic", "host", "the first version of the fact")
    store.write("episodic", "host", "a conflicting version of the fact")
    assert store.counts()["conflicts_open"] == 1
    restored = LocalMemoryStore(path=path)
    assert restored.counts()["conflicts_open"] == 1
