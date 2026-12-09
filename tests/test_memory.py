from nawa_core.memory.store import LocalMemoryStore


def test_write_and_recall():
    store = LocalMemoryStore()
    memory_id, action = store.write("semantic", "client:acme", "Acme staging has no HSTS header")
    assert action == "added"
    hits = store.recall("HSTS acme staging")
    assert hits and hits[0][0].id == memory_id


def test_duplicate_merges_instead_of_copying():
    store = LocalMemoryStore()
    first, _ = store.write("semantic", "client:acme", "Acme staging has no HSTS header")
    second, action = store.write("semantic", "client:acme", "Acme staging has no HSTS header")
    assert first == second and action == "merged"
    assert store.counts()["total"] == 1


def test_same_key_different_content_opens_a_conflict():
    store = LocalMemoryStore()
    store.write("semantic", "client:acme", "Acme staging has no HSTS header")
    _, action = store.write("semantic", "client:acme", "Acme production now sends HSTS for one year")
    assert action == "conflict"
    assert store.counts()["conflicts_open"] == 1


def test_delete_removes_from_recall():
    store = LocalMemoryStore()
    memory_id, _ = store.write("preference", "client:acme", "wants Arabic reports only")
    assert store.delete(memory_id)
    assert store.recall("Arabic reports") == []
