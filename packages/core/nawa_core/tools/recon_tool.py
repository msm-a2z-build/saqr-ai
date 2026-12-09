"""The work a hunter does before testing anything: what is this asset, and what is it telling
the internet that it should not.

Three tools, all read-only, all through the egress guard so the boundary holds:
  * header_audit     the response headers that should be there and are not
  * exposure_probe   a short fixed list of paths that should never be public
  * crtsh_subdomains passive subdomain discovery from certificate transparency
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlparse

from .base import CallContext, ToolCall, ToolResult, ToolSpec

SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
# path -> a marker that proves the file is real and not a soft 404 page
EXPOSURE_PATHS = {
    "/.git/config": "[core]",
    "/.env": "APP_KEY=",
    "/.DS_Store": "Bud1",
    "/server-status": "Apache Server Status",
    "/backup.zip": "PK\x03\x04",
    "/.svn/entries": "dir",
}
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _fetch(ctx: CallContext, url: str) -> ToolResult:
    if ctx.egress is None:
        return ToolResult(ok=False, error="no egress guard in context")
    resp = ctx.egress.fetch("GET", url)
    exchange_id = None
    if ctx.evidence is not None:
        exchange_id = ctx.evidence.record_exchange(
            run_id=ctx.run_id, method="GET", url=url, status=resp.status if resp.ok else 0,
            headers=resp.headers, body=resp.text, refused_reason=resp.refused_reason)
    if not resp.ok:
        return ToolResult(ok=False, error=resp.refused_reason, meta={"exchange_id": exchange_id})
    return ToolResult(ok=True, meta={"exchange_id": exchange_id}, output={
        "status": resp.status, "headers": resp.headers, "body": resp.text,
        "final_url": resp.final_url, "sha256": resp.body_sha256})


class HeaderAuditTool:
    spec = ToolSpec(
        name="header_audit",
        description="Fetch a URL and report which security response headers are missing.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        result = _fetch(ctx, call.args["url"])
        if not result.ok:
            return result
        out = result.output
        lowered = {k.lower(): v for k, v in (out["headers"] or {}).items()}
        missing = [name for key, name in SECURITY_HEADERS.items() if key not in lowered]
        cookies = []
        raw_cookie = lowered.get("set-cookie", "")
        for part in raw_cookie.split(","):
            lowered_part = part.lower()
            flags = [f for f in ("secure", "httponly", "samesite") if f in lowered_part]
            if part.strip():
                cookies.append({"raw": part.strip()[:160], "flags_present": flags})
        title = TITLE_RE.search(out["body"] or "")
        return ToolResult(ok=True, meta=result.meta, output={
            "url": call.args["url"], "status": out["status"],
            "server": lowered.get("server", ""),
            "powered_by": lowered.get("x-powered-by", ""),
            "title": (title.group(1).strip()[:120] if title else ""),
            "missing_security_headers": missing,
            "present_security_headers": [n for k, n in SECURITY_HEADERS.items() if k in lowered],
            "cookies": cookies,
            "exchange_id": result.meta.get("exchange_id"),
        })


class ExposureProbeTool:
    spec = ToolSpec(
        name="exposure_probe",
        description="Check a short fixed list of paths that should never be public (git config, env, backups).",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"url": {"type": "string"}},
                    "required": ["url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        base = call.args["url"].rstrip("/")
        exposed, checked = [], []
        for path, marker in EXPOSURE_PATHS.items():
            url = base + path
            result = _fetch(ctx, url)
            checked.append(path)
            if not result.ok:
                continue
            body = result.output["body"] or ""
            if result.output["status"] == 200 and marker in body:
                exposed.append({"path": path, "status": result.output["status"],
                                "marker": marker, "exchange_id": result.meta.get("exchange_id"),
                                "preview": body[:200]})
        return ToolResult(ok=True, output={"base_url": base, "checked": checked, "exposed": exposed})


class CrtshTool:
    spec = ToolSpec(
        name="crtsh_subdomains",
        description="Passive subdomain discovery from certificate transparency (crt.sh). Needs "
                    "crt.sh itself inside the scope as a tool host.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        domain = call.args["domain"].strip().lower().lstrip(".")
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        result = _fetch(ctx, url)
        if not result.ok:
            return ToolResult(ok=False, error=(
                f"{result.error}. crt.sh has to be added to the scope as a tool host for passive "
                "subdomain discovery; that is a separate authorization from the target itself."),
                meta=result.meta)
        try:
            rows = json.loads(result.output["body"])
        except Exception:
            return ToolResult(ok=False, error="crt.sh did not return JSON")
        names = set()
        for row in rows:
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    names.add(name)
        return ToolResult(ok=True, output={"domain": domain, "count": len(names),
                                           "subdomains": sorted(names),
                                           "exchange_id": result.meta.get("exchange_id")})
