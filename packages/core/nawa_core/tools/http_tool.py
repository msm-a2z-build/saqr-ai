"""Network tools. They cannot reach the network except through the egress guard."""
from __future__ import annotations

from .base import CallContext, ToolCall, ToolResult, ToolSpec

_URL_PARAMS = {
    "type": "object",
    "properties": {
        "url": {"type": "string", "description": "absolute http(s) url, must be inside the scope"},
        "headers": {"type": "object"},
    },
    "required": ["url"],
}


class HttpGetTool:
    spec = ToolSpec(
        name="http_get",
        description="Fetch a URL with GET. Only hosts inside the signed scope are reachable.",
        capabilities=frozenset({"net.http.read"}),
        parameters=_URL_PARAMS,
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        if ctx.egress is None:
            return ToolResult(ok=False, error="no egress guard in context")
        resp = ctx.egress.fetch("GET", call.args["url"], headers=call.args.get("headers"))
        exchange_id = None
        if ctx.evidence is not None:
            exchange_id = ctx.evidence.record_exchange(
                run_id=ctx.run_id,
                method="GET",
                url=call.args["url"],
                status=resp.status if resp.ok else 0,
                headers=resp.headers,
                body=resp.text,
                refused_reason=resp.refused_reason,
            )
        if not resp.ok:
            return ToolResult(ok=False, error=resp.refused_reason, meta={"exchange_id": exchange_id})
        return ToolResult(
            ok=True,
            output={"status": resp.status, "headers": resp.headers, "body": resp.text[:20000]},
            meta={
                "exchange_id": exchange_id,
                "status": resp.status,
                "bytes": len(resp.text),
                "sha256": resp.body_sha256,
                "final_url": resp.final_url,
            },
        )


class HttpSendTool:
    spec = ToolSpec(
        name="http_send",
        description="Send a non-GET request. Requires operator approval for every call.",
        capabilities=frozenset({"net.http.write"}),
        parameters={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {"type": "string", "enum": ["POST", "PUT", "PATCH", "DELETE"]},
                "body": {"type": "string"},
                "headers": {"type": "object"},
            },
            "required": ["url", "method"],
        },
        destructive=True,
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        if ctx.egress is None:
            return ToolResult(ok=False, error="no egress guard in context")
        method = str(call.args.get("method", "POST")).upper()
        body = (call.args.get("body") or "").encode()
        resp = ctx.egress.fetch(method, call.args["url"], headers=call.args.get("headers"), content=body)
        exchange_id = None
        if ctx.evidence is not None:
            exchange_id = ctx.evidence.record_exchange(
                run_id=ctx.run_id,
                method=method,
                url=call.args["url"],
                status=resp.status if resp.ok else 0,
                headers=resp.headers,
                body=resp.text,
                refused_reason=resp.refused_reason,
            )
        if not resp.ok:
            return ToolResult(ok=False, error=resp.refused_reason, meta={"exchange_id": exchange_id})
        return ToolResult(
            ok=True,
            output={"status": resp.status, "body": resp.text[:20000]},
            meta={"exchange_id": exchange_id, "status": resp.status, "sha256": resp.body_sha256},
        )
