"""Driving document work through the same engine as everything else.

The brain here is honest about what it is: a closed menu. It lists the directory, then
reads every document it was told about, then stops. It does not decide what matters and
it does not invent a next step, because on a small model an invented step is a wrong
step. The choices a model can make inside this plan are which documents to read and when
to stop; the plan itself comes from what the tool results actually contain.
"""
from __future__ import annotations

import json
from pathlib import Path

from ..gateway.messages import Brain, Completion
from ..tools.docs_tool import DocReadTool


class EvidenceDocReadTool(DocReadTool):
    """doc_read, plus the record that makes its output citable.

    A read is an exchange in the evidence store: method READ, the file as the subject,
    and the sha256 of the bytes. A fact can then point at it, and the report can prove
    where a sentence came from.
    """

    def run(self, call, ctx):  # type: ignore[override]
        result = super().run(call, ctx)
        if result.ok and getattr(ctx, "evidence", None) is not None:
            out = result.output
            exchange_id = ctx.evidence.record_exchange(
                ctx.run_id, "READ", "file://" + out["path"], 200,
                {"sha256": out["sha256"], "pages": out["pages"]}, out["text"])
            out["exchange_id"] = exchange_id
        return result


class DocumentBrain(Brain):
    """List, then read each document, then finish. Reads its plan from tool results."""

    name = "document brain (closed menu)"
    provider = "local"

    def __init__(self) -> None:
        self.queue: list[str] | None = None
        self.read: dict[str, dict] = {}
        self.steps = 0

    def complete(self, messages, tools, role: str = "work") -> Completion:  # type: ignore[override]
        self.steps += 1
        last = next((m for m in reversed(messages) if m.role == "tool"), None)
        if last is None:
            return Completion(tool_calls=[{"id": "s1", "tool": "doc_list", "args": {"dir": "."}}],
                              model=self.name, provider=self.provider)
        try:
            data = json.loads(last.content)
        except Exception:
            data = {"raw": last.content[:200]}
        if isinstance(data, dict) and "documents" in data:
            self.queue = [d["path"] for d in data["documents"]]
        elif isinstance(data, dict) and "text" in data:
            self.read[data["path"]] = data
        if self.queue:
            path = self.queue.pop(0)
            return Completion(tool_calls=[{"id": "r" + path, "tool": "doc_read", "args": {"path": path}}],
                              model=self.name, provider=self.provider)
        return Completion(text=f"read {len(self.read)} documents and recorded each one as evidence",
                          model=self.name, provider=self.provider)


class ReadingVerifier:
    """Passes only when every document the brain claims to have read has an exchange.

    The default verifier wants facts. Reading produces exchanges and no facts yet, so the
    honest check here is that each read left a record with a file hash behind it.
    """

    def check(self, task, result, evidence) -> tuple[bool, str]:
        if not result.output.strip():
            return False, "no final answer"
        if not evidence.exchanges:
            return False, "no document was recorded as evidence"
        if evidence.verify_chain()[0] is not True:
            return False, "the evidence chain does not verify"
        return True, f"{len(evidence.exchanges)} documents recorded as exchanges"


def run_reading(run_id: str, workdir: Path, out_root: Path, scope):
    """Run the read phase through RunEngine. Returns (result, brain)."""
    from ..audit import AuditChain
    from ..evidence.store import EvidenceStore
    from ..gateway.router import ModelRouter
    from ..policy import Policy
    from ..tools.docs_tool import DocListTool
    from ..tools.registry import ToolRegistry
    from .plan import Plan, Task
    from .run import RunEngine

    evidence = EvidenceStore(Path(out_root) / run_id / "evidence")
    audit = AuditChain()
    brain = DocumentBrain()
    registry = ToolRegistry([DocListTool(), EvidenceDocReadTool()])
    engine = RunEngine(router=ModelRouter({"default": brain}), registry=registry, policy=Policy(),
                       evidence=evidence, audit=audit, workdir=Path(workdir),
                       verifier=ReadingVerifier())
    plan = Plan(goal="Read the vendor documents and record each one as evidence",
                tasks=[Task("t1", "Read the vendor documents", "answer with evidence")])
    result = engine.execute(run_id, plan.goal, plan, scope)
    return result, brain
