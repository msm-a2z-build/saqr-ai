"""Web3 intel: the chain's own answers and the verified source, with no API key.

Every test here runs against a response recorded from the real endpoint (tests/fixtures/web3), so
what is asserted is what those two services actually returned for a real contract, not a shape
somebody imagined. The fixtures name the contract they came from.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.security import playbook_run, web3  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "web3"
WETH = "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
USDC = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48"
USDC_IMPL = "0x43506849D7C04F9138D1A2050bbF3A0c054402dd"
USDC_OWNER = "0xfcb19e6a322b27c06842a71e8c725399f049ae3a"


def _fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _fixture_answer(url, payload=None):
    """The two endpoints, answered from the recorded responses."""
    if payload is None:  # Sourcify
        lower = url.lower()
        if "fields=sources" in url:
            return {"status": 200, "body": _fixture("weth_sources.json"), "sha256": "sources",
                    "url": url}
        if WETH.lower() in lower:
            return {"status": 200, "body": _fixture("weth_contract.json"), "sha256": "weth",
                    "url": url}
        if USDC.lower() in lower:
            return {"status": 200, "body": _fixture("usdc_contract.json"), "sha256": "usdc",
                    "url": url}
        if USDC_IMPL.lower() in lower:
            return {"status": 200, "body": _fixture("usdc_contract.json"), "sha256": "impl",
                    "url": url}
        return {"status": 404, "body": _fixture("not_verified_404.json"), "sha256": "none",
                "url": url}
    method = payload.get("method")
    params = payload.get("params") or []
    if method == "eth_call":
        to = str((params[0] or {}).get("to") or "").lower()
        name = {USDC.lower(): "usdc_owner.json", "0x6982508145454ce325ddbe47a25d4ec3d2311933":
                "pepe_owner.json", WETH.lower(): "weth_owner.json",
                "0x95ad61b0a150d79219dcf64e1e6cc01f0b64c4ce": "shib_owner.json"}.get(to)
        if not name:
            return {"status": 200, "body": {"jsonrpc": "2.0", "id": 1, "result": "0x"},
                    "sha256": "empty", "url": url}
        return {"status": 200, "body": _fixture(name), "sha256": name, "url": url}
    if method == "eth_getCode":
        address = str(params[0] or "").lower()
        body = _fixture("weth_code.json") if address == WETH.lower() else _fixture("eoa_code.json")
        return {"status": 200, "body": body, "sha256": "code", "url": url}
    if method == "eth_getStorageAt":
        return {"status": 200, "body": _fixture("usdc_admin_slot.json"), "sha256": "slot",
                "url": url}
    raise AssertionError("the test double does not answer " + str(method))


def _fake_http(url, payload=None):
    """The fixture answer, with the same evidence bookkeeping the real read does."""
    answer = _fixture_answer(url, payload)
    answer.setdefault("raw_text", json.dumps(answer["body"]))
    answer.setdefault("sha256", "fixture")
    answer.setdefault("method", "POST" if payload else "GET")
    if web3.RECORDER is not None:
        answer["exchange_id"] = web3.RECORDER({
            "method": answer["method"], "url": url, "status": answer["status"],
            "req_headers": [], "req_body": None, "resp_headers": [],
            "resp_body": answer["raw_text"], "body_bytes": len(answer["raw_text"]),
            "final_url": url, "tls": {}, "note": "web3 intel read",
        })
    return answer


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(web3, "_http", _fake_http)
    yield web3
    web3.RECORDER = None


def test_a_target_is_an_address_and_a_chain():
    assert web3.parse_target("1:" + WETH) == (1, WETH)
    assert web3.parse_target("base:" + WETH) == (8453, WETH)
    assert web3.parse_target(WETH) == (1, WETH)
    with pytest.raises(web3.Web3Error):
        web3.parse_target("0x1234")
    with pytest.raises(web3.Web3Error):
        web3.parse_target("nowhere:" + WETH)


def test_the_playbook_loads_and_every_entry_is_a_technique():
    from scopeproof import playbook as engine

    entries = engine.load(ROOT / "playbooks" / "web3.yaml")
    assert [entry.id for entry in entries] == [
        "web3-verify-001", "web3-proxy-001", "web3-owner-001", "web3-admin-001",
        "web3-source-001", "web3-bytecode-001"]
    facts = playbook_run.facts_for("1:" + WETH)
    assert facts["target_kind"] == ["address"]
    assert all(row["applicable"] for row in engine.select(entries, facts))
    # an address playbook does not apply to a URL
    assert not engine.select(entries, playbook_run.facts_for("https://example.com"))[0]["applicable"]


def test_verified_source_is_read_from_the_registry(offline):
    out = offline.check_verified(1, WETH)
    record = out["records"][0]["data"]
    assert record["verified"] is True
    assert record["contract_name"] == "WETH9"
    assert record["is_proxy"] is False
    assert out["findings"] == []


def test_a_contract_with_no_verified_source_is_recorded_as_that_and_not_as_a_failure(offline):
    out = offline.check_verified(1, "0x" + "1" * 40)
    record = out["records"][0]["data"]
    assert out["ok"] is True, "a 404 from one registry is an answer, not a tool failure"
    assert record["verified"] is False
    assert "absence of one registry's record" in record["note"]
    assert [finding["check_id"] for finding in out["findings"]] == ["web3-unverified-source"]


def test_a_proxy_names_its_implementation_and_that_is_checked_too(offline):
    out = offline.check_proxy(1, USDC)
    record = out["records"][0]["data"]
    assert record["proxy_type"] == "ZeppelinOSProxy"
    assert record["implementation"] == USDC_IMPL
    assert record["verified"] is True


def test_a_non_proxy_records_that_it_is_not_a_proxy(offline):
    out = offline.check_proxy(1, WETH)
    assert out["records"][0]["data"]["state"] == "not_a_proxy"
    assert out["records"][0]["data"]["is_proxy"] is False


def test_owner_states_are_each_their_own_fact(offline):
    eoa = offline.check_owner(1, USDC)["records"][0]["data"]
    assert eoa["state"] == "eoa" and eoa["owner"] == USDC_OWNER
    assert [f["check_id"] for f in offline.check_owner(1, USDC)["findings"]] == [
        "web3-owner-is-eoa"]

    empty = offline.check_owner(1, WETH)["records"][0]["data"]
    assert empty["state"] == "empty", "WETH answers 0x: it has no owner() function"

    renounced = offline.check_owner(1, "0x6982508145454Ce325dDbE47a25d4ec3d2311933")
    assert renounced["records"][0]["data"]["state"] == "renounced"

    reverted = offline.check_owner(1, "0x95aD61b0a150d79219dCF64E1E6Cc01f0B64C4cE")
    assert reverted["records"][0]["data"]["state"] == "no_answer"
    assert "reverted" in reverted["records"][0]["data"]["why"]


def test_the_admin_slot_is_read_and_an_empty_slot_says_so(offline):
    out = offline.check_admin(1, USDC)
    record = out["records"][0]["data"]
    assert record["state"] == "empty"
    assert record["admin"] is None
    assert "keeps its admin elsewhere" in record["why"]


def test_source_patterns_are_counted_from_the_real_source(offline):
    out = offline.check_source_patterns(1, WETH)
    record = out["records"][0]["data"]
    assert record["state"] == "searched"
    assert record["files"] == 1 and record["names"] == ["WETH9.sol"]
    # WETH9 is a plain wrapped-ether contract: no selfdestruct, delegatecall or tx.origin in it,
    # and one msg.sender.transfer(wad), which is a call a reader would look at, nothing more
    assert [hit["pattern"] for hit in record["hits"]] == ["low_level_call"]
    assert record["hits"][0]["count"] == 1
    assert "whether its result is checked" in record["hits"][0]["meaning"]
    assert out["findings"] == []


def test_the_opcode_walk_skips_push_data_and_does_not_invent_a_selfdestruct():
    # PUSH1 0xff pushes the byte 0xff; it is not a SELFDESTRUCT instruction
    assert web3.opcode_counts("0x60ff") == {}
    assert web3.opcode_counts("0xff") == {"SELFDESTRUCT": 1}
    assert web3.opcode_counts("0x60ff" + "ff") == {"SELFDESTRUCT": 1}
    real = _fixture("weth_code.json")["result"]
    counts = web3.opcode_counts(real)
    assert counts.get("SELFDESTRUCT", 0) == 0, "WETH9 cannot delete itself and its bytecode agrees"
    assert counts.get("CALL", 0) >= 1


def test_a_contract_with_no_code_is_recorded_rather_than_disassembled(offline):
    out = offline.check_bytecode(1, USDC_OWNER)
    assert out["records"][0]["data"]["state"] == "no_code"
    assert out["findings"] == []


def test_the_whole_playbook_runs_end_to_end_against_the_recorded_responses(offline, tmp_path):
    from scopeproof import playbook as engine

    entries = engine.load(ROOT / "playbooks" / "web3.yaml")
    result = playbook_run.run_playbook(ROOT / "playbooks" / "web3.yaml", "1:" + USDC,
                                       data_dir=str(tmp_path), approver=None, emit=lambda *_: None)
    assert result["entries"] == len(entries)
    assert result["ran"] == len(entries)
    assert result["not_run"] == 0
    assert all(row["proof_met"] for row in result["rows"]), result["rows"]
    findings = [finding["check_id"] for row in result["rows"] for finding in row["findings"]]
    assert findings == ["web3-owner-is-eoa"], findings


def test_a_finding_carries_the_url_and_the_hash_it_was_read_from(offline):
    out = offline.check_owner(1, USDC)
    finding = out["findings"][0]
    assert finding["evidence"]["rpc_url"].startswith("https://")
    assert finding["evidence"]["response_sha256"]
    assert finding["matched_at"] == "1:" + USDC


def test_a_read_becomes_evidence_and_a_finding_quotes_it(offline, tmp_path):
    """The chain read is stored as an exchange, and the finding that cites it quotes it verbatim."""
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store

    store = Store(str(tmp_path / "evidence.db"))
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    engagement = "eng-web3-test"

    def record(rec):
        exchange_id = store.add_exchange(engagement, rec)
        audit.append({"event": "web3_read", "url": rec["url"], "exchange": exchange_id})
        return exchange_id

    offline.RECORDER = record
    try:
        out = offline.check_owner(1, USDC)
    finally:
        offline.RECORDER = None

    finding = dict(out["findings"][0])
    finding["evidence_detail"] = finding.pop("evidence")
    finding.setdefault("proof_level", "recorded_activity")
    finding.setdefault("description", finding["title"])
    finding_id = store.add_finding(engagement, finding)

    stored = [row for row in store.findings(engagement) if row["id"] == finding_id]
    assert stored, "the finding was stored"
    assert store.exchanges(engagement), "the read behind it was stored"
    versions = store.finding_versions(finding_id)
    assert versions and USDC_OWNER[2:] in versions[0]["quote"], versions
    assert audit.verify()[0] is True, "the audit chain verifies"
