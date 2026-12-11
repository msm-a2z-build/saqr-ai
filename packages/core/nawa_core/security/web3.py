"""Web3 intel: read the chain and the verified source, then say what the reading shows.

Two sources, both public and neither of them needing a key, which is the constraint the product
runs under:

  * a public JSON-RPC endpoint per chain, for facts only the chain can answer: is there code at this
    address, what does `owner()` answer, what sits in the EIP-1967 admin slot, what opcodes are in
    the runtime bytecode;
  * Sourcify, for the verified source and the proxy resolution it recorded.

Nothing here is a claim about whether a contract is safe. Every function returns records that say
what was read and where it was read from, with the URL and the hash of the response, and findings
are named for the pattern that was observed, not for a conclusion: "owner() answered with an address
that holds no code" is a fact; "the contract is centralised" is not something a record can say.

Absence is reported as absence of evidence in one registry, never as proof: Sourcify not having a
contract does not mean no source is published anywhere, and the record says so in its own words.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter

ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
SOURCIFY = "https://sourcify.dev/server/v2/contract/{chain}/{address}"

#: public endpoints, no key, no account. A deployment can point these at its own node instead.
RPC = {
    1: "https://ethereum-rpc.publicnode.com",
    8453: "https://base-rpc.publicnode.com",
    137: "https://polygon-bor-rpc.publicnode.com",
    42161: "https://arbitrum-one-rpc.publicnode.com",
    10: "https://optimism-rpc.publicnode.com",
}
CHAIN_NAMES = {"ethereum": 1, "mainnet": 1, "base": 8453, "polygon": 137,
               "arbitrum": 42161, "optimism": 10}
DEFAULT_CHAIN = 1

EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
OWNER_SELECTOR = "0x8da5cb5b"  # owner()

ZERO_ADDRESS = "0x" + "0" * 40
TIMEOUT = 25


class Web3Error(Exception):
    pass


# ---------------------------------------------------------------- reading the target


def parse_target(text: str) -> tuple:
    """`1:0xabc…`, `base:0xabc…`, or a bare address, which means chain 1."""
    raw = str(text or "").strip()
    chain, _, address = raw.rpartition(":")
    if not chain:
        address, chain = raw, str(DEFAULT_CHAIN)
    if chain.lower() in CHAIN_NAMES:
        chain = str(CHAIN_NAMES[chain.lower()])
    if not chain.isdigit():
        raise Web3Error("the chain in " + repr(raw) + " is not a chain id or a name this knows")
    if not ADDRESS.match(address):
        raise Web3Error(repr(address) + " is not a 20-byte hex address")
    return int(chain), address


def is_address_target(text: str) -> bool:
    try:
        parse_target(text)
    except Web3Error:
        return False
    return True


#: set by a caller that keeps evidence: called with the record of each read, returns an exchange id
RECORDER = None
#: the run's gate, set by the caller that owns it. Web3 intel sends traffic; a
#: module that opens sockets on its own authority is a hole, not a tool — so
#: `_http` refuses when no gate has been handed over, and every byte it sends
#: goes out through the gate the run signed.
EGRESS = None


class _GateAdapter:
    """Both gate shapes the platform has, one interface web3 uses.

    `EgressGuard.fetch(method, url, headers, content)` answers an EgressResponse;
    the vendored `GatedClient.fetch(url, method, extra_headers)` answers a record
    dict and raises Blocked on refusal. The adapter reads the callee's own
    signature to tell them apart, and normalizes both to one dict."""

    def __init__(self, guard) -> None:
        self._guard = guard

    def send(self, method: str, url: str, headers: dict, content: bytes | None) -> dict:
        import inspect

        fetch = self._guard.fetch
        params = list(inspect.signature(fetch).parameters)
        if params and params[0] == "method":
            resp = fetch(method, url, headers=headers, content=content)
            return {"ok": bool(getattr(resp, "ok", True)),
                    "status": int(getattr(resp, "status", 0) or 0),
                    "text": getattr(resp, "text", "") or "",
                    "sha256": getattr(resp, "body_sha256", "") or "",
                    "refused_reason": getattr(resp, "refused_reason", None)}
        rec = fetch(url, method=method, extra_headers=headers or None)
        text = str(rec.get("resp_body", "") or "")
        return {"ok": True, "status": int(rec.get("status", 0) or 0),
                "text": text,
                "sha256": hashlib.sha256(text.encode("utf-8", "replace")).hexdigest(),
                "refused_reason": None}


def _http(url: str, payload: dict | None = None) -> dict:
    """One gated GET, or one gated POST when a payload is given.

    Every byte leaves through the run's gate — scope re-verified, private space
    refused, exchanges recorded — and a run without a gate sends nothing: the
    refusal is the answer, not a crash and not a silent fallthrough to a raw
    socket."""
    if EGRESS is None:
        raise Web3Error("no egress guard: web3 intel sends traffic, and this run has not "
                        "handed the module a gate — the refusal is the answer")
    method = "POST" if payload is not None else "GET"
    headers = {"accept": "application/json", "user-agent": "saqr-ai/web3-intel"}
    content = json.dumps(payload).encode("utf-8") if payload is not None else None
    try:
        r = _GateAdapter(EGRESS).send(method, url, headers, content)
    except Web3Error:
        raise
    except Exception as exc:  # noqa: BLE001 - Blocked and its friends: the gate's answer
        why = getattr(exc, "reason", None) or getattr(getattr(exc, "decision", None),
                                                      "reason", None) or str(exc)
        raise Web3Error("the gate refused " + method + " " + url + ": " +
                        type(exc).__name__ + ": " + str(why)[:200])
    if not r["ok"]:
        raise Web3Error("the gate refused " + method + " " + url + ": " +
                        str(r.get("refused_reason") or "no response"))
    text = r["text"]
    status = r["status"]
    try:
        body = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        body = {"_raw": text[:2000]}
    sha = r["sha256"] or hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()
    answer = {"status": status, "body": body, "sha256": sha,
              "url": url, "method": method, "raw_text": text}
    if RECORDER is not None:
        answer["exchange_id"] = RECORDER({
            "method": method, "url": url, "status": status,
            "req_headers": sorted(headers.items()),
            "req_body": content.decode("utf-8") if content else None,
            "resp_headers": [], "resp_body": text,
            "body_bytes": len(text), "final_url": url,
            "tls": {}, "note": "web3 intel read",
        })
    return answer


def rpc(chain: int, method: str, params: list) -> dict:
    url = RPC.get(int(chain))
    if not url:
        raise Web3Error("no public endpoint is configured for chain " + str(chain) +
                        "; add one to RPC in nawa_core/security/web3.py")
    answer = _http(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
    body = answer["body"] or {}
    if body.get("error"):
        return {"ok": False, "error": str(body["error"].get("message") or body["error"]),
                "error_data": str(body["error"].get("data") or ""),
                "url": url, "sha256": answer["sha256"], "status": answer["status"],
                "raw_text": answer.get("raw_text", ""),
                "exchange_id": answer.get("exchange_id")}
    return {"ok": True, "result": body.get("result"), "url": url,
            "sha256": answer["sha256"], "status": answer["status"],
            "raw_text": answer.get("raw_text", ""), "exchange_id": answer.get("exchange_id")}


def sourcify(chain: int, address: str, fields: str = "compilation,proxyResolution") -> dict:
    url = SOURCIFY.format(chain=int(chain), address=address) + "?fields=" + fields
    answer = _http(url)
    verified = answer["status"] == 200 and isinstance(answer["body"], dict) and \
        bool(answer["body"].get("match") or answer["body"].get("sources"))
    return {"verified": verified, "status": answer["status"], "url": url,
            "sha256": answer["sha256"], "raw_text": answer.get("raw_text", ""),
            "exchange_id": answer.get("exchange_id"),
            "body": answer["body"] if verified else {}}


def code_at(chain: int, address: str) -> dict:
    answer = rpc(chain, "eth_getCode", [address, "latest"])
    if not answer["ok"]:
        return {"ok": False, "why": answer["error"], "url": answer["url"],
                "exchange_id": answer.get("exchange_id")}
    code = str(answer["result"] or "")
    return {"ok": True, "code": code, "has_code": len(code) > 2,
            "bytes": max(0, (len(code) - 2) // 2), "url": answer["url"],
            "sha256": answer["sha256"], "raw_text": answer.get("raw_text", ""),
            "exchange_id": answer.get("exchange_id")}


def owner_state(chain: int, address: str) -> dict:
    """What `owner()` answers, and whether the address it names holds any code."""
    answer = rpc(chain, "eth_call", [{"to": address, "data": OWNER_SELECTOR}, "latest"])
    base = {"url": answer["url"], "sha256": answer.get("sha256", ""), "raw": "",
            "raw_text": answer.get("raw_text", ""), "exchange_id": answer.get("exchange_id")}
    if not answer["ok"]:
        return dict(base, state="no_answer", owner=None,
                    why="owner() reverted: " + answer["error"])
    raw = str(answer["result"] or "")
    base["raw"] = raw
    if raw in ("", "0x"):
        return dict(base, state="empty", owner=None,
                    why="owner() returned nothing, so this contract does not expose one")
    if len(raw) != 66:
        return dict(base, state="unreadable", owner=None,
                    why="owner() returned " + str(len(raw)) + " hex characters, not a 32-byte word")
    owner = "0x" + raw[-40:]
    if owner.lower() == ZERO_ADDRESS:
        return dict(base, state="renounced", owner=owner,
                    why="owner() answers the zero address, which is the usual renouncement")
    held = code_at(chain, owner)
    if not held["ok"]:
        return dict(base, state="unknown", owner=owner,
                    why="owner() answers " + owner + ", and its code could not be read: " + held["why"])
    if held["has_code"]:
        return dict(base, state="contract", owner=owner, owner_bytes=held["bytes"],
                    why="owner() answers " + owner + ", which holds " + str(held["bytes"]) +
                        " bytes of code, so a contract controls it")
    return dict(base, state="eoa", owner=owner, owner_bytes=0,
                why="owner() answers " + owner + ", which holds no code, so a single key controls it")


def eip1967_admin(chain: int, address: str) -> dict:
    answer = rpc(chain, "eth_getStorageAt", [address, EIP1967_ADMIN_SLOT, "latest"])
    if not answer["ok"]:
        return {"ok": False, "why": answer["error"], "url": answer["url"],
                "exchange_id": answer.get("exchange_id")}
    raw = str(answer["result"] or "")
    if raw in ("", "0x") or set(raw[2:]) == {"0"}:
        return {"ok": True, "state": "empty", "admin": None, "slot": EIP1967_ADMIN_SLOT,
                "url": answer["url"], "sha256": answer["sha256"],
                "raw_text": answer.get("raw_text", ""),
                "exchange_id": answer.get("exchange_id"),
                "why": "the EIP-1967 admin slot is empty, so this proxy keeps its admin elsewhere "
                       "or has none"}
    admin = "0x" + raw[-40:]
    held = code_at(chain, admin)
    if not held["ok"]:
        return {"ok": True, "state": "unknown", "admin": admin, "slot": EIP1967_ADMIN_SLOT,
                "url": answer["url"], "sha256": answer["sha256"],
                "raw_text": answer.get("raw_text", ""),
                "exchange_id": answer.get("exchange_id"),
                "why": "the admin slot names " + admin + " and its code could not be read"}
    state = "contract" if held["has_code"] else "eoa"
    return {"ok": True, "state": state, "admin": admin, "slot": EIP1967_ADMIN_SLOT,
            "admin_bytes": held["bytes"], "url": answer["url"], "sha256": answer["sha256"],
            "raw_text": answer.get("raw_text", ""),
            "exchange_id": answer.get("exchange_id"),
            "why": ("the admin slot names " + admin + ", which holds " +
                    (str(held["bytes"]) + " bytes of code" if held["has_code"] else
                     "no code, so a single key can upgrade this proxy"))}


# ---------------------------------------------------------------- reading the source


#: patterns a reviewer looks for first, each with the sentence that says what seeing it means
SOURCE_PATTERNS = {
    "selfdestruct": (re.compile(r"\b(selfdestruct|suicide)\s*\("),
                     "the source can delete the contract's code, which ends every function on it"),
    "delegatecall": (re.compile(r"\bdelegatecall\s*\("),
                     "the contract runs another address's code in its own storage"),
    "tx_origin": (re.compile(r"\btx\.origin\b"),
                  "tx.origin appears, which is an authentication anti-pattern when it gates a call"),
    "low_level_call": (re.compile(r"\.(call|send|transfer)\s*[({]"),
                       "a call, send or transfer appears; whether its result is checked is for a "
                       "reader to confirm, because a pattern cannot tell a checked call from an "
                       "unchecked one"),
}


def source_scan(body: dict) -> dict:
    """Every source file Sourcify holds, searched for the patterns above."""
    sources = (body or {}).get("sources") or {}
    text = "\n".join(str((value or {}).get("content") or "") for value in sources.values())
    hits = []
    for name, (pattern, meaning) in SOURCE_PATTERNS.items():
        count = len(pattern.findall(text))
        if count:
            hits.append({"pattern": name, "count": count, "meaning": meaning})
    return {"files": len(sources), "names": sorted(sources)[:20], "bytes": len(text), "hits": hits}


#: opcodes worth counting in runtime bytecode. The walk below skips PUSH data, so a 0xff byte
#: inside a constant is not counted as a SELFDESTRUCT.
OPCODES = {0xFF: "SELFDESTRUCT", 0xF4: "DELEGATECALL", 0xF2: "CALLCODE", 0x32: "ORIGIN",
           0x55: "SSTORE", 0xF1: "CALL"}
PUSHES = range(0x60, 0x80)


def opcode_counts(code_hex: str) -> dict:
    raw = bytes.fromhex(code_hex[2:] if code_hex.startswith("0x") else code_hex)
    counts, index = Counter(), 0
    while index < len(raw):
        op = raw[index]
        if op in OPCODES:
            counts[OPCODES[op]] += 1
        if op in PUSHES:
            index += 1 + (op - 0x5F)
        else:
            index += 1
    return dict(counts)


# ---------------------------------------------------------------- the checks


def _quote_near(raw_text: str, anchor: str, span: int = 40) -> str:
    """A verbatim slice of the response around an anchor, so a stored finding can quote its evidence.

    The evidence store refuses a finding whose quote does not appear character for character in the
    exchange it cites, so the quote is cut out of the response rather than written from memory.
    """
    text = str(raw_text or "")
    if not text:
        return ""
    index = text.find(anchor) if anchor else -1
    if index < 0:
        return text[:60]
    start = max(0, index - span)
    end = min(len(text), index + len(anchor) + span)
    quote = text[start:end]
    return quote if len(quote) >= 12 else text[:60]


def _finding(check_id: str, title: str, severity: str, matched_at: str, evidence: dict) -> dict:
    row = {"check_id": check_id, "title": title, "severity": severity,
           "matched_at": matched_at, "evidence": evidence}
    if evidence.get("exchange_id"):
        row["evidence_ids"] = [int(evidence["exchange_id"])]
    return row


def check_verified(chain: int, address: str, entry=None, context=None) -> dict:
    """Is there verified source for this address, and does Sourcify call it a proxy?"""
    answer = sourcify(chain, address)
    body = answer["body"] or {}
    proxy = body.get("proxyResolution") or {}
    implementations = [{"address": str(item.get("address") or ""), "name": str(item.get("name") or "")}
                       for item in proxy.get("implementations") or []]
    record = {"kind": "contract", "data": {
        "chain": chain, "address": address, "verified": answer["verified"],
        "match": body.get("match") or "", "creation_match": body.get("creationMatch") or "",
        "runtime_match": body.get("runtimeMatch") or "",
        "verified_at": body.get("verifiedAt") or "",
        "compiler": ((body.get("compilation") or {}).get("compilerVersion") or ""),
        "contract_name": ((body.get("compilation") or {}).get("name") or ""),
        "is_proxy": bool(proxy.get("isProxy")), "proxy_type": proxy.get("proxyType") or "",
        "implementations": implementations,
        "sourcify_url": answer["url"], "http_status": answer["status"],
        "response_sha256": answer["sha256"], "exchange_id": answer.get("exchange_id"),
        "note": ("Sourcify holds verified source for this address on chain " + str(chain) if
                 answer["verified"] else
                 "Sourcify holds no verified source for this address on chain " + str(chain) +
                 "; another explorer may, so this is the absence of one registry's record, not "
                 "proof that no source is published"),
    }}
    findings = []
    if not answer["verified"]:
        findings.append(_finding(
            "web3-unverified-source", "No verified source on Sourcify for this address", "info",
            str(chain) + ":" + address,
            {"sourcify_url": answer["url"], "http_status": answer["status"],
             "response_sha256": answer["sha256"],
             "exchange_id": answer.get("exchange_id")}))
        findings[-1]["quote"] = _quote_near(answer.get("raw_text"), "Sourcify")
    return {"ok": True, "exit_code": 0, "records": [record], "findings": findings,
            "why": record["data"]["note"]}


def check_proxy(chain: int, address: str, entry=None, context=None) -> dict:
    """Resolve the proxy, then ask the same registry about each implementation it names."""
    answer = sourcify(chain, address)
    body = answer["body"] or {}
    proxy = body.get("proxyResolution") or {}
    implementations = proxy.get("implementations") or []
    if not implementations:
        return {"ok": True, "exit_code": 0, "records": [{"kind": "implementation", "data": {
            "chain": chain, "proxy": address, "state": "not_a_proxy",
            "is_proxy": bool(proxy.get("isProxy")), "proxy_type": proxy.get("proxyType") or "",
            "sourcify_url": answer["url"], "response_sha256": answer["sha256"],
            "note": ("Sourcify reads this address as a " + str(proxy.get("proxyType")) + " proxy but "
                     "names no implementation" if proxy.get("isProxy") else
                     "Sourcify does not read this address as a proxy")}}],
            "findings": [], "why": "no implementation to check"}
    records, findings = [], []
    for item in implementations:
        impl = str(item.get("address") or "")
        held = sourcify(chain, impl) if ADDRESS.match(impl) else {"verified": False, "status": 0,
                                                                 "url": "", "sha256": ""}
        records.append({"kind": "implementation", "data": {
            "chain": chain, "proxy": address, "implementation": impl,
            "name": str(item.get("name") or ""), "verified": held["verified"],
            "http_status": held["status"], "sourcify_url": held["url"],
            "response_sha256": held["sha256"], "exchange_id": held.get("exchange_id"),
            "proxy_type": proxy.get("proxyType") or "",
            "note": ("the implementation this proxy delegates to has verified source" if
                     held["verified"] else
                     "the implementation this proxy delegates to has no verified source on "
                     "Sourcify, so what the proxy actually runs cannot be reviewed from source")}})
        if not held["verified"]:
            findings.append(_finding(
                "web3-unverified-implementation",
                "The proxy's implementation has no verified source", "medium",
                str(chain) + ":" + impl,
                {"proxy": address, "sourcify_url": held["url"], "http_status": held["status"],
                 "response_sha256": held["sha256"],
                 "exchange_id": held.get("exchange_id")}))
            findings[-1]["quote"] = _quote_near(held.get("raw_text"), "Sourcify")
    return {"ok": True, "exit_code": 0, "records": records, "findings": findings,
            "why": str(len(records)) + " implementation(s) checked"}


def check_owner(chain: int, address: str, entry=None, context=None) -> dict:
    """Who does `owner()` name, and is that a key or a contract?"""
    state = owner_state(chain, address)
    record = {"kind": "owner", "data": {
        "chain": chain, "address": address, "state": state["state"], "owner": state["owner"],
        "owner_bytes": state.get("owner_bytes"), "why": state["why"],
        "rpc_url": state["url"], "response_sha256": state["sha256"], "raw": state["raw"],
        "exchange_id": state.get("exchange_id"),
    }}
    findings = []
    if state["state"] == "eoa":
        findings.append(_finding(
            "web3-owner-is-eoa", "owner() answers an address with no code", "medium",
            str(chain) + ":" + address,
            {"owner": state["owner"], "rpc_url": state["url"],
             "response_sha256": state["sha256"], "exchange_id": state.get("exchange_id")}))
        findings[-1]["quote"] = _quote_near(state.get("raw_text"), state["owner"][2:])
    return {"ok": True, "exit_code": 0, "records": [record], "findings": findings,
            "why": state["why"]}


def check_admin(chain: int, address: str, entry=None, context=None) -> dict:
    """The EIP-1967 admin slot: who can upgrade this proxy?"""
    answer = eip1967_admin(chain, address)
    if not answer.get("ok"):
        return {"ok": False, "why": answer.get("why") or "the admin slot could not be read"}
    record = {"kind": "admin", "data": {
        "chain": chain, "address": address, "state": answer["state"], "admin": answer["admin"],
        "admin_bytes": answer.get("admin_bytes"), "slot": answer["slot"], "why": answer["why"],
        "rpc_url": answer["url"], "response_sha256": answer["sha256"],
        "exchange_id": answer.get("exchange_id")}}
    findings = []
    if answer["state"] == "eoa":
        findings.append(_finding(
            "web3-admin-is-eoa", "The proxy admin slot names an address with no code", "medium",
            str(chain) + ":" + address,
            {"admin": answer["admin"], "slot": answer["slot"], "rpc_url": answer["url"],
             "response_sha256": answer["sha256"], "exchange_id": answer.get("exchange_id")}))
        findings[-1]["quote"] = _quote_near(answer.get("raw_text"), answer["admin"][2:])
    return {"ok": True, "exit_code": 0, "records": [record], "findings": findings,
            "why": answer["why"]}


def check_source_patterns(chain: int, address: str, entry=None, context=None) -> dict:
    """Search the verified source for the patterns a reviewer looks at first."""
    answer = sourcify(chain, address, fields="sources")
    if not answer["verified"]:
        return {"ok": True, "exit_code": 0, "records": [{"kind": "source_scan", "data": {
            "chain": chain, "address": address, "state": "no_source",
            "sourcify_url": answer["url"], "http_status": answer["status"],
            "note": "there is no verified source to search on Sourcify, so this check has nothing "
                    "to read"}}], "findings": [],
            "why": "no verified source to search"}
    scan = source_scan(answer["body"])
    record = {"kind": "source_scan", "data": {
        "chain": chain, "address": address, "state": "searched", "files": scan["files"],
        "names": scan["names"], "bytes": scan["bytes"], "hits": scan["hits"],
        "sourcify_url": answer["url"], "response_sha256": answer["sha256"],
        "exchange_id": answer.get("exchange_id"),
        "note": "each hit is a pattern present in the source; whether it is reachable or gated is "
                "for a reader to confirm"}}
    findings = []
    for hit in scan["hits"]:
        if hit["pattern"] in ("selfdestruct", "tx_origin"):
            findings.append(_finding(
                "web3-source-" + hit["pattern"].replace("_", "-"),
                "The verified source contains " + hit["pattern"].replace("_", " ") + " (" +
                str(hit["count"]) + " occurrence(s))", "info", str(chain) + ":" + address,
                {"sourcify_url": answer["url"], "response_sha256": answer["sha256"],
                 "meaning": hit["meaning"], "exchange_id": answer.get("exchange_id")}))
            findings[-1]["quote"] = _quote_near(answer.get("raw_text"),
                                                hit["pattern"].replace("_", "."))
    return {"ok": True, "exit_code": 0, "records": [record], "findings": findings,
            "why": str(len(scan["hits"])) + " pattern(s) present in " + str(scan["files"]) +
                   " file(s)"}


def check_bytecode(chain: int, address: str, entry=None, context=None) -> dict:
    """Count the opcodes that matter in the runtime bytecode, skipping PUSH data."""
    held = code_at(chain, address)
    if not held["ok"]:
        return {"ok": False, "why": held["why"]}
    if not held["has_code"]:
        return {"ok": True, "exit_code": 0, "records": [{"kind": "bytecode", "data": {
            "chain": chain, "address": address, "state": "no_code", "bytes": 0,
            "rpc_url": held["url"], "response_sha256": held["sha256"],
            "note": "there is no code at this address, so there is nothing to disassemble"}}],
            "findings": [], "why": "no code at this address"}
    counts = opcode_counts(held["code"])
    record = {"kind": "bytecode", "data": {
        "chain": chain, "address": address, "state": "read", "bytes": held["bytes"],
        "opcodes": counts, "rpc_url": held["url"], "response_sha256": held["sha256"],
        "exchange_id": held.get("exchange_id"),
        "note": "counted by walking the bytecode and skipping PUSH data, so a constant that "
                "contains 0xff is not counted as a SELFDESTRUCT"}}
    findings = []
    if counts.get("SELFDESTRUCT"):
        findings.append(_finding(
            "web3-bytecode-selfdestruct", "The runtime bytecode contains SELFDESTRUCT", "medium",
            str(chain) + ":" + address,
            {"count": counts["SELFDESTRUCT"], "rpc_url": held["url"],
             "response_sha256": held["sha256"], "exchange_id": held.get("exchange_id")}))
        findings[-1]["quote"] = _quote_near(held.get("raw_text"), "0x")
    return {"ok": True, "exit_code": 0, "records": [record], "findings": findings,
            "why": ", ".join(name + "=" + str(count) for name, count in sorted(counts.items())) or
                   "no interesting opcode"}


CHECKS = {
    "verified": check_verified,
    "proxy": check_proxy,
    "owner": check_owner,
    "admin": check_admin,
    "source_patterns": check_source_patterns,
    "bytecode": check_bytecode,
}


def run_step(step: dict, target: str, context: dict | None = None) -> dict:
    """Run one `web3_intel` step against the target address."""
    name = str((step or {}).get("args", {}).get("check") or "")
    if name not in CHECKS:
        return {"ok": False, "why": "this step asks for check " + repr(name) +
                                    ", which is not one of " + ", ".join(sorted(CHECKS))}
    try:
        chain, address = parse_target(target)
    except Web3Error as exc:
        return {"ok": False, "why": str(exc)}
    try:
        return CHECKS[name](chain, address, context=context)
    except Web3Error as exc:
        return {"ok": False, "why": str(exc)}
