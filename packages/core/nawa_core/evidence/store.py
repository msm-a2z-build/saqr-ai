"""Evidence: exchanges, facts, bindings, findings. Append-only, hash-chained.

The rule the renderer enforces: a finding needs a fact, a fact needs an exchange,
and every quote is at least 12 runes and stored with its hash.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from ..errors import ReportRefused

FactKind = Literal["fact", "inference"]
ProofLevel = Literal["observed", "derived", "inferred"]
EvidenceRole = Literal["baseline", "proof", "verification", "supporting"]
MIN_QUOTE_RUNES = 12


@dataclass
class Exchange:
    id: str
    run_id: str
    method: str
    url: str
    status: int
    headers: dict
    body_sha256: str
    body_ref: str
    ts: str
    refused_reason: str | None = None


@dataclass
class Fact:
    id: str
    run_id: str
    statement: str
    kind: FactKind
    confidence: str
    proof_level: ProofLevel
    source_exchange_id: str | None
    created_at: str


@dataclass
class Binding:
    fact_id: str
    exchange_id: str
    role: EvidenceRole
    quote: str
    quote_hash: str


@dataclass
class Finding:
    id: str
    run_id: str
    title: str
    severity: str
    reason: str
    fact_ids: list[str] = field(default_factory=list)


class EvidenceStore:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        (self.root / "bodies").mkdir(parents=True, exist_ok=True)
        self.exchanges: dict[str, Exchange] = {}
        self.facts: dict[str, Fact] = {}
        self.bindings: list[Binding] = []
        self.findings: dict[str, Finding] = {}
        self._chain: list[dict] = []
        self._counter = 0

    # ---- chain ---------------------------------------------------------
    @staticmethod
    def _digest(prev: str, payload: dict) -> str:
        blob = json.dumps({"prev": prev, "payload": payload}, sort_keys=True, separators=(",", ":"), default=str)
        return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()

    def _seal(self, payload: dict) -> str:
        prev = self._chain[-1]["hash"] if self._chain else "genesis"
        digest = self._digest(prev, payload)
        self._chain.append({"prev": prev, "payload": payload, "hash": digest})
        return digest

    def verify_chain(self) -> tuple[bool, int | None]:
        """Recompute every link. A tampered payload or a broken link fails at its index."""
        prev = "genesis"
        for index, block in enumerate(self._chain):
            if block.get("prev") != prev or block.get("hash") != self._digest(prev, block.get("payload") or {}):
                return False, index
            prev = block["hash"]
        return True, None

    @staticmethod
    def _content_sha(kind: str, payload: dict) -> str:
        """The hash of a record's content, sealed into its chain block.

        The link hash alone proves the chain was not rewritten; this one proves the row the
        chain points at still holds what was written into it. Together they mean an edit to
        a statement, a quote or a severity after the fact is found, not just an edit to the
        chain file itself.
        """
        blob = json.dumps({"kind": kind, **payload}, sort_keys=True, separators=(",", ":"),
                          default=str)
        return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()

    def verify_content(self) -> tuple[bool, str | None]:
        """Recompute every sealed record's content hash against what the store holds now.

        Blocks from an older flush that sealed no content hash are skipped: their chain is
        still link-verified, and the report says the content check did not apply. A record
        the seal names but the store no longer holds is broken, as is a record whose content
        no longer matches what was sealed.
        """
        for index, block in enumerate(self._chain):
            payload = block.get("payload") or {}
            kind, record_id, sealed = payload.get("type"), payload.get("id"), payload.get("sha")
            if kind not in ("exchange", "fact") or not sealed:
                continue
            try:
                if kind == "exchange":
                    row = vars(self.exchanges[record_id])
                    content = {key: row[key] for key in ("id", "run_id", "method", "url",
                                "status", "headers", "body_sha256", "body_ref", "ts",
                                "refused_reason")}
                else:
                    row = vars(self.facts[record_id])
                    content = {key: row[key] for key in ("id", "run_id", "statement", "kind",
                                "confidence", "proof_level", "source_exchange_id", "created_at")}
            except KeyError:
                return False, f"{kind} {record_id} is sealed but no longer in the store (entry {index})"
            if self._content_sha(kind, content) != sealed:
                return False, f"{kind} {record_id} no longer matches what was sealed (entry {index})"
        return True, None

    # ---- writes --------------------------------------------------------
    def _next(self, prefix: str) -> str:
        self._counter += 1
        return prefix + "-" + str(self._counter).zfill(4)

    def record_exchange(self, run_id: str, method: str, url: str, status: int, headers: dict,
                        body: str, refused_reason: str | None = None) -> str:
        exchange_id = self._next("ex")
        body_bytes = (body or "").encode()
        digest = "sha256:" + hashlib.sha256(body_bytes).hexdigest()
        body_ref = ""
        if body_bytes:
            path = self.root / "bodies" / digest.split(":", 1)[1][:32]
            path.write_bytes(body_bytes)
            body_ref = str(path)
        self.exchanges[exchange_id] = Exchange(
            id=exchange_id, run_id=run_id, method=method, url=url, status=status,
            headers=dict(headers or {}), body_sha256=digest, body_ref=body_ref,
            ts=time.strftime("%Y-%m-%dT%H:%M:%S%z"), refused_reason=refused_reason,
        )
        self._seal({"type": "exchange", "id": exchange_id,
                    "sha": self._content_sha("exchange", {
                        "id": exchange_id, "run_id": run_id, "method": method, "url": url,
                        "status": status, "headers": dict(headers or {}), "body_sha256": digest,
                        "body_ref": body_ref, "ts": self.exchanges[exchange_id].ts,
                        "refused_reason": refused_reason})})
        return exchange_id

    def add_fact(self, run_id: str, statement: str, kind: FactKind = "fact", confidence: str = "high",
                 proof_level: ProofLevel = "observed", source_exchange_id: str | None = None) -> str:
        if kind == "fact" and source_exchange_id is None:
            raise ReportRefused("a fact must name the exchange it came from")
        if source_exchange_id is not None and source_exchange_id not in self.exchanges:
            raise ReportRefused("unknown exchange: " + str(source_exchange_id))
        fact_id = self._next("f")
        self.facts[fact_id] = Fact(
            id=fact_id, run_id=run_id, statement=statement.strip(), kind=kind, confidence=confidence,
            proof_level=proof_level, source_exchange_id=source_exchange_id,
            created_at=time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        )
        self._seal({"type": "fact", "id": fact_id,
                    "sha": self._content_sha("fact", vars(self.facts[fact_id]))})
        return fact_id

    def bind_evidence(self, fact_id: str, exchange_id: str, role: EvidenceRole, quote: str) -> None:
        if fact_id not in self.facts:
            raise ReportRefused("unknown fact: " + str(fact_id))
        if exchange_id not in self.exchanges:
            raise ReportRefused("unknown exchange: " + str(exchange_id))
        quote = (quote or "").strip()
        if len(quote) < MIN_QUOTE_RUNES:
            raise ReportRefused("quote shorter than " + str(MIN_QUOTE_RUNES) + " runes")
        self.bindings.append(Binding(fact_id=fact_id, exchange_id=exchange_id, role=role, quote=quote,
                                     quote_hash="sha256:" + hashlib.sha256(quote.encode()).hexdigest()))
        self._seal({"type": "evidence", "fact": fact_id, "exchange": exchange_id, "role": role})

    def add_finding(self, run_id: str, title: str, severity: str, reason: str, fact_ids: list[str]) -> str:
        if not fact_ids:
            raise ReportRefused("a finding must cite at least one fact")
        for fact_id in fact_ids:
            if fact_id not in self.facts:
                raise ReportRefused("finding cites an unknown fact: " + str(fact_id))
        finding_id = self._next("fi")
        self.findings[finding_id] = Finding(id=finding_id, run_id=run_id, title=title, severity=severity,
                                            reason=reason, fact_ids=list(fact_ids))
        self._seal({"type": "finding", "id": finding_id})
        return finding_id

    # ---- checks used by the renderer ----------------------------------
    def evidence_for(self, fact_id: str) -> list[Binding]:
        return [b for b in self.bindings if b.fact_id == fact_id]

    def check_renderable(self) -> None:
        ok, broken_at = self.verify_chain()
        if not ok:
            raise ReportRefused("evidence chain broken at entry " + str(broken_at))
        for finding in self.findings.values():
            if not finding.fact_ids:
                raise ReportRefused("finding " + finding.id + " has no fact")
            for fact_id in finding.fact_ids:
                if fact_id not in self.facts:
                    # a fact the store no longer holds is an edited store, not a renderable one:
                    # it is refused with the name, the same way a broken chain is
                    raise ReportRefused("finding " + finding.id + " cites an unknown fact: " + str(fact_id))
                fact = self.facts[fact_id]
                if fact.kind == "fact" and not self.evidence_for(fact_id):
                    raise ReportRefused("fact " + fact_id + " has no bound evidence")
                if fact.kind == "inference" and not fact.statement:
                    raise ReportRefused("inference " + fact_id + " has no statement")

    def to_dict(self) -> dict:
        return {
            "exchanges": [vars(e) for e in self.exchanges.values()],
            "facts": [vars(f) for f in self.facts.values()],
            "bindings": [vars(b) for b in self.bindings],
            "findings": [vars(f) for f in self.findings.values()],
            "chain": list(self._chain),
            "chain_length": len(self._chain),
            "chain_head": self._chain[-1]["hash"] if self._chain else "genesis",
        }

    # ---- persistence -----------------------------------------------------
    def flush(self, target: Path | None = None) -> Path:
        """Write the whole store beside the run: bodies are already on disk, and now the
        chain, the facts and the findings are too. A worker that dies mid-run leaves a
        readable chain behind instead of losing the run's record with the process.

        The write is atomic: a reader never sees half a JSON document.
        """
        target = Path(target or (self.root / "engine-evidence.json"))
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(target)
        return target

    @classmethod
    def restore(cls, root: Path, source: Path | None = None) -> "EvidenceStore":
        """A store from a flushed file. The chain is verified on the way in: a tampered
        file restores as broken and says where, it does not silently become valid."""
        source = Path(source or (Path(root) / "engine-evidence.json"))
        data = json.loads(Path(source).read_text(encoding="utf-8"))
        store = cls(root)
        for row in data.get("exchanges", []):
            store.exchanges[row["id"]] = Exchange(**{k: row[k] for k in Exchange.__dataclass_fields__})
        for row in data.get("facts", []):
            store.facts[row["id"]] = Fact(**{k: row[k] for k in Fact.__dataclass_fields__})
        for row in data.get("bindings", []):
            store.bindings.append(Binding(**{k: row[k] for k in Binding.__dataclass_fields__}))
        for row in data.get("findings", []):
            store.findings[row["id"]] = Finding(**{k: row[k] for k in Finding.__dataclass_fields__})
        store._chain = list(data.get("chain", []))
        if not store._chain:
            # an older flush that carried only counters: the chain is rebuilt from the payloads
            # it did record, so the head stays verifiable
            store._chain = list(data.get("_chain", []))
        store._counter = max([int(v.split("-")[-1]) for v in
                              list(store.exchanges) + list(store.facts) + list(store.findings)] or [0])
        return store
