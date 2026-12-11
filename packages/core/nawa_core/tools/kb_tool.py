"""Knowledge tools: what the run knows about published vulnerabilities, read-only.

The knowledge base is a local store the operator refreshes (`scripts/kb_refresh.py` pulls the
official CWE catalog and the NVD CVE corpus). These tools read it; they never touch the
network, so they carry no net capability and pass the policy funnel like any file read.

What a tool refuses to do is decide for the agent: a CVE that mentions a product is context,
not a verdict. The output carries the record's own words and links, and the store's coverage
(date, counts) travels with every answer, so a stale base cannot pass as a fresh one.
"""
from __future__ import annotations

import os
from pathlib import Path

from .base import CallContext, ToolCall, ToolResult, ToolSpec


def _kb_path() -> Path:
    override = os.environ.get("SAQR_KB_PATH", "").strip()
    if override:
        return Path(override)
    root = Path(__file__).resolve().parents[4]
    return root / "data" / "knowledge" / "kb.sqlite"


_SEARCH_PARAMS = {
    "type": "object",
    "properties": {
        "query": {"type": "string", "description": "what to look for, e.g. product, weakness, error signature"},
        "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]},
        "cwe": {"type": "string", "description": "narrow the search to one CWE id, e.g. CWE-79"},
        "exploited": {"type": "boolean",
                      "description": "only records in CISA's KEV catalog (exploited in the wild)"},
        "limit": {"type": "integer", "description": "how many results (1-100, default 10)"},
    },
    "required": ["query"],
}

_ID_PARAMS = {
    "type": "object",
    "properties": {
        "cve_id": {"type": "string", "description": "the CVE id, e.g. CVE-2024-1234"},
    },
    "required": ["cve_id"],
}


class CveSearchTool:
    """Full-text search over the local CVE corpus, with severity and CWE filters."""

    spec = ToolSpec(
        name="cve_search",
        description="Search the local NVD CVE knowledge base. Returns records with their own "
                    "words, scores and CWE mappings, plus the store's coverage date.",
        capabilities=frozenset({"memory.read"}),
        parameters=_SEARCH_PARAMS,
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..knowledge.store import KnowledgeStore

        path = _kb_path()
        if not path.is_file():
            return ToolResult(ok=False, error="no knowledge base at " + str(path) +
                                              "; the operator runs scripts/kb_refresh.py")
        store = KnowledgeStore(path)
        try:
            status = store.status()
            rows = store.search_cve(str(call.args.get("query") or ""),
                                    severity=str(call.args.get("severity") or ""),
                                    cwe_id=str(call.args.get("cwe") or ""),
                                    exploited_only=bool(call.args.get("exploited")),
                                    limit=int(call.args.get("limit") or 10))
        finally:
            store.close()
        if not rows:
            return ToolResult(ok=True, output={"results": [], "coverage": {
                "cve_count": status["cve_count"], "kev_count": status.get("kev_count", 0),
                "last_page_at": status["last_page_at"]},
                "note": "no record matched; this is an empty answer, not a clean bill of health"})
        return ToolResult(ok=True, output={"results": rows, "coverage": {
            "cve_count": status["cve_count"], "kev_count": status.get("kev_count", 0),
            "last_page_at": status["last_page_at"], "complete": status["complete"]}})


class CveLookupTool:
    """One CVE by id, with its own description, vector, CWE ids and references."""

    spec = ToolSpec(
        name="cve_lookup",
        description="Read one CVE record from the local knowledge base by its id.",
        capabilities=frozenset({"memory.read"}),
        parameters=_ID_PARAMS,
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..knowledge.store import KnowledgeStore

        cve_id = str(call.args.get("cve_id") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            return ToolResult(ok=False, error="the id must look like CVE-YYYY-NNNN")
        path = _kb_path()
        if not path.is_file():
            return ToolResult(ok=False, error="no knowledge base at " + str(path) +
                                              "; the operator runs scripts/kb_refresh.py")
        store = KnowledgeStore(path)
        try:
            record = store.get_cve(cve_id)
            cves_for = [store.get_cwe(c) for c in (record or {}).get("cwe_ids", [])[:6]] \
                if record else []
        finally:
            store.close()
        if record is None:
            return ToolResult(ok=False, error=cve_id + " is not in the local corpus; absence "
                              "in the store is not evidence of absence in the world")
        weaknesses = [{"id": c["id"], "name": c["name"], "cve_count": c["cve_count"]}
                      for c in cves_for if c]
        return ToolResult(ok=True, output={"cve": record, "weaknesses": weaknesses})
