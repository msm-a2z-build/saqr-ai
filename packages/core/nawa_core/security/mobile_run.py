"""One mobile package, audited through the funnel, with its findings in the engine's store.

The finding is about a file, not about a request, so it is stored with the proof level that says
so (`operator_input`) and a stated reason why there is no traffic to cite: the package is the
evidence, its sha256 is what a later reader can check, and the decoded text a finding quotes is
this platform's rendering of a binary structure rather than a line of a text file.

Nothing here decides that a finding is true. It is stored the way the engine stores any finding,
so the ordinary verifier judges it and the ordinary coverage record counts it.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from ..errors import ApprovalRequired, PolicyDenied
from ..policy import Policy
from ..tools.base import CallContext, ToolCall
from ..tools.mobile_tool import MobileAuditTool
from ..tools.registry import ToolRegistry


def audit_app(path: str, data_dir: str, store=None, audit=None, run_id: str = "",
              approval=None, emit=print) -> dict:
    """Run the mobile audit as a tool call and return what it found, stored when a store is given."""
    package = Path(path).expanduser()
    registry = ToolRegistry([MobileAuditTool()])
    policy = Policy()
    workdir = Path(data_dir or ".").expanduser()
    workdir.mkdir(parents=True, exist_ok=True)
    ctx = CallContext(run_id=run_id or "app-audit", scope=None, workdir=workdir, approval=approval)
    try:
        result = registry.dispatch(ToolCall(tool="mobile_audit", args={"path": str(package)}), ctx,
                                   policy)
    except (PolicyDenied, ApprovalRequired) as exc:
        return {"ran": False, "why": type(exc).__name__ + ": " + str(exc)[:300],
                "package": "", "findings": [], "stored": []}
    if not result.ok:
        return {"ran": False, "why": (result.error or "the audit returned nothing")[:300],
                "package": "", "findings": [], "stored": []}

    report = result.output or {}
    digest = result.meta.get("sha256") or ""
    stored = []
    for finding in report.get("findings") or []:
        row = {
            "check_id": finding["check_id"],
            "title": finding["title"],
            "severity": finding["severity"],
            "fact": finding["fact"],
            "inference": finding["inference"],
            "remediation": finding["remediation"],
            "quote": finding["quote"],
            "impact": finding["impact"],
            "proof_level": "operator_input",
            "source": "platform:mobile",
            "url": "",
            "skill": "",
            "no_traffic_reason": ("read from the package " + package.name + " (sha256 " + digest +
                                  "); this finding is about the package's own bytes, so there is "
                                  "no request to re-send"),
        }
        if finding.get("cwe"):
            row["cwe"] = finding["cwe"]
        if store is None:
            stored.append({"id": "", "check_id": finding["check_id"]})
            continue
        try:
            finding_id = store.add_finding(run_id or ("app-" + digest[:12]), row)
        except Exception as exc:  # a store that refuses the row is reported, not hidden
            stored.append({"id": "", "check_id": finding["check_id"],
                           "refused": type(exc).__name__ + ": " + str(exc)[:200]})
            continue
        stored.append({"id": finding_id, "check_id": finding["check_id"]})
        if audit is not None:
            audit.append({"event": "mobile_finding", "finding": finding_id,
                          "check_id": finding["check_id"], "package_sha256": digest})
    if emit:
        emit("  " + str(len(report.get("findings") or [])) + " finding(s) from " +
             str(report.get("package") or package.name) + ", " + str(len(stored)) + " stored")
    return {"ran": True, "why": "", "package": report.get("package", ""), "sha256": digest,
            "report": report, "findings": report.get("findings") or [], "stored": stored}
