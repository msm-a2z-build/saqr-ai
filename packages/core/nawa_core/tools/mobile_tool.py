"""Auditing a mobile package: read the package, say what it ships, store the findings.

This is a tool like any other. It declares the capability `security:mobile`, the policy decides
whether it may run, an approval names the exact file, and the call is recorded in the run's items.
What it does not do is pretend: every fact it reports was read out of the package's own bytes by
`scopeproof.mobile`, and a structure it could not read comes back as an error rather than a pass.
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from ..tools.base import ToolResult, ToolSpec

CAPABILITY = "security:mobile"


def _module():
    import sys

    root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scopeproof import mobile

    return mobile


class MobileAuditTool:
    spec = ToolSpec(
        name="mobile_audit",
        description=("Read an Android package (.apk) and report what it ships: the decoded manifest, "
                     "its permissions and exported components, the package's network and backup "
                     "configs, its dex strings and the credential-shaped strings among them."),
        capabilities=frozenset({CAPABILITY}),
        parameters={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "the .apk to read"},
            },
            "required": ["path"],
        },
    )

    def run(self, call, ctx):
        raw = str(call.args.get("path") or "").strip()
        if not raw:
            return ToolResult(ok=False, error="a mobile audit needs the path of a package")
        path = Path(raw).expanduser()
        if not path.exists():
            return ToolResult(ok=False, error="not found: " + str(path))
        if not path.is_file():
            return ToolResult(ok=False, error="not a file: " + str(path))
        mobile = _module()
        try:
            report = mobile.audit(str(path))
        except mobile.ManifestError as exc:
            return ToolResult(ok=False, error="this package cannot be read as an APK: " + str(exc))
        except Exception as exc:  # a zip that is not a package, a truncated file
            return ToolResult(ok=False, error=type(exc).__name__ + ": " + str(exc)[:200])

        with open(path, "rb") as fh:
            digest = hashlib.sha256(fh.read()).hexdigest()
        return ToolResult(ok=True, output=report, meta={
            "package": report.get("package", ""),
            "sha256": digest,
            "findings": len(report.get("findings") or []),
            "bytes": report.get("bytes", 0),
        })
