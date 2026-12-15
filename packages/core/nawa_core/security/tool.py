"""The security module's engine, as a platform tool.

A security run is not a second execution path. It is a tool call inside the same engine, so it goes
through `ToolRegistry.dispatch()`, the policy decides, an approval is asked for when the policy says
ask, and the call is recorded in the run's items and the audit chain like every other call.

What the tool does: it builds a ScopeProof engagement from the platform's signed scope (so the
security module keeps its own deny-by-default scope check), fetches the URL through ScopeProof's gated
client, runs its check table over the recorded exchange, and stores the exchanges and findings in the
security evidence database the console reads.

Capability: `security:scan`. The policy decides what that means; the tool never decides for itself.
"""
from __future__ import annotations

import os
from pathlib import Path

from ..tools.base import ToolResult, ToolSpec
from .bridge import evidence_path

CAPABILITY = "security:scan"


def _scopeproof():
    """The vendored module, imported lazily so the platform runs without it."""
    import sys

    root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    import scopeproof  # noqa: F401

    return scopeproof


class SecurityScanTool:
    spec = ToolSpec(
        name="security_scan",
        description=("Fetch one URL inside the engagement and run the security module's check table "
                     "over the recorded exchange. Findings are stored with the exchange they cite."),
        capabilities=frozenset({CAPABILITY}),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "the URL to fetch and check"},
                "method": {"type": "string", "enum": ["GET", "HEAD", "OPTIONS"], "default": "GET"},
            },
            "required": ["url"],
        },
    )

    def run(self, call, ctx):
        url = str(call.args.get("url") or "").strip()
        if not url:
            return ToolResult(ok=False, error="a security_scan needs a url")
        method = str(call.args.get("method") or "GET").upper()

        _scopeproof()
        from scopeproof import checks
        from scopeproof.audit import AuditLog
        from scopeproof.config import Engagement, ScopeEntry
        from scopeproof.evidence import Store
        from scopeproof.httpclient import Blocked, GatedClient
        from scopeproof.scope import ScopeGate

        scope = getattr(ctx, "scope", None)
        if scope is None or not hasattr(scope, "targets"):
            return ToolResult(ok=False, error="a security_scan needs the run's scope")

        entries = []
        for target in scope.targets:
            if getattr(target, "kind", "") == "host":
                entries.append(ScopeEntry(host=target.pattern, schemes=("https", "http"),
                                          ports=tuple(target.ports or (443, 80))))
        if not entries:
            return ToolResult(ok=False, error="the scope names no host, so there is nothing to test")

        engagement = Engagement.new(
            client="platform run",
            name="run " + str(getattr(ctx, "run_id", "")),
            authorized_by=str(getattr(scope, "signed_by", "") or "platform"),
            authorization_ref="scope " + str(getattr(scope, "id", "")),
            scope=entries,
        )

        path = Path(evidence_path())
        path.parent.mkdir(parents=True, exist_ok=True)
        store = Store(str(path))
        audit = AuditLog(str(path.parent / "audit.jsonl"))
        client = GatedClient(engagement, ScopeGate(engagement), store, audit,
                             default_headers=dict(getattr(scope, "required_headers", None) or {}))

        try:
            record = client.fetch(url, method=method)
        except Blocked as exc:
            return ToolResult(ok=False, error="refused by the security module's scope gate: "
                                              + str(exc)[:200])
        except Exception as exc:  # noqa: BLE001 - a failed fetch is a failed call, not a crash
            return ToolResult(ok=False, error="fetch failed: " + str(exc)[:200])

        findings = checks.run_checks(record)
        stored = []
        for finding in findings:
            finding = {**finding, "id": None}
            finding_id = store.add_finding(engagement.id, finding)
            stored.append({"id": finding_id, "title": finding["title"],
                           "severity": finding["severity"]})

        return ToolResult(ok=True, output={
            "engagement": engagement.id,
            "url": record.get("url") or url,
            "status": record.get("status"),
            "exchange_id": record.get("evidence_id"),
            "findings": stored,
            "evidence_db": str(path),
        })
