"""Burp Suite as a tool provider, through the MCP client.

Burp is reached through PortSwigger's MCP Server extension, which speaks MCP over
Streamable HTTP at /mcp (legacy SSE at /) and ships a stdio proxy jar. The tool
names below are the extension's own, derived from the parameter classes in its
Tools.kt (extension version 1.4.0).

The rule that matters: Burp never sends anything SAQR AI would not send itself.
Every request that would go out through Burp passes the scope gate and the stop
switch first, and is recorded as an exchange with the tool and the server version
that produced it. Burp's own approval prompts are a second gate, not a
replacement for ours.

Not verified here: this machine has no Burp installation, so the provider has
never been driven against the real extension. The client it sits on has been
driven against the reference MCP server over both stdio and Streamable HTTP. The
provider is marked untested in docs/BURP.md, which also says what a person would
have to install and do to verify it, and in docs/SPEC_STATUS.md.
"""
from __future__ import annotations

import urllib.parse
from datetime import datetime, timezone

from . import killswitch
from .httpclient import Blocked
from .mcp import ALLOW, ASK, DENY, MCPClient, Registry

# Reading and encoding change nothing outside Burp: allowed.
READ_TOOLS = (
    "get_proxy_http_history", "get_proxy_http_history_regex",
    "get_proxy_websocket_history", "get_proxy_websocket_history_regex",
    "get_organizer_items", "get_organizer_items_regex",
    "get_active_editor_contents", "output_project_options", "output_user_options",
    "url_encode", "url_decode", "base64_encode", "base64_decode", "generate_random_string",
)
# These change Burp's state or the operator's view: a named human decision.
ASK_TOOLS = (
    "set_proxy_intercept_state", "set_task_execution_engine_state",
    "set_project_options", "set_user_options", "set_active_editor_contents",
    "create_repeater_tab", "create_repeater_tab_http2", "send_to_intruder",
)
# These send traffic to the target, so they are gated here rather than allowed.
SEND_TOOLS = ("send_http1_request", "send_http2_request")
# Burp Professional only: the extension exposes them, Burp Community does not serve them.
PRO_ONLY = ("generate_collaborator_payload", "get_collaborator_interactions",
            "get_scanner_issues")

BURP_REGISTRY = Registry(
    {name: ALLOW for name in READ_TOOLS}
    | {name: ASK for name in ASK_TOOLS}
    | {name: ALLOW for name in SEND_TOOLS}
    | {name: ASK for name in PRO_ONLY},
    default=DENY,
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_http1_request(method: str, url: str, headers=None, body: str = "") -> str:
    parts = urllib.parse.urlsplit(url)
    target = parts.path or "/"
    if parts.query:
        target += "?" + parts.query
    host = parts.hostname or ""
    if parts.port and parts.port not in (80, 443):
        host += ":" + str(parts.port)
    lines = [method.upper() + " " + target + " HTTP/1.1", "Host: " + host]
    for name, value in (headers or {}).items():
        if name.lower() in ("host", "content-length"):
            continue
        lines.append(name + ": " + str(value))
    if body:
        lines.append("Content-Length: " + str(len(body.encode("utf-8"))))
    return "\r\n".join(lines) + "\r\n\r\n" + body


def parse_http1_response(raw: str) -> dict:
    """Split a raw response into status, headers and body, as far as it is readable."""
    text = raw or ""
    head, _, body = text.partition("\r\n\r\n")
    if not body and "\n\n" in text:
        head, _, body = text.partition("\n\n")
    lines = head.splitlines()
    status = 0
    if lines:
        parts = lines[0].split()
        for token in parts[1:2]:
            try:
                status = int(token)
            except ValueError:
                status = 0
    headers = []
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if name and value:
            headers.append((name.strip(), value.strip()))
    return {"status": status, "headers": headers, "body": body}


class BurpProvider:
    def __init__(self, client: MCPClient, engagement, gate, store, audit, approver=None):
        self.client = client
        self.engagement = engagement
        self.gate = gate
        self.store = store
        self.audit = audit
        self.client.registry = BURP_REGISTRY
        if approver is not None:
            self.client.approver = approver

    # ---- introspection ----------------------------------------------
    def describe(self) -> dict:
        info = self.client.server_info or {}
        return {
            "server": info,
            "version": info.get("version", ""),
            "protocol": self.client.protocol_version,
            "tools": [t.get("name") for t in self.client.tools],
            "permissions": {name: BURP_REGISTRY.permission(name)
                            for name in [t.get("name") for t in self.client.tools]},
            "pro_only": list(PRO_ONLY),
            "verified_against_real_burp": False,
        }

    def _record(self, method: str, url: str, status: int, headers, body: str, tool: str,
                elapsed_ms: int = 0, note: str = "") -> int:
        rec = {
            "ts": _now(), "method": method, "url": url, "req_headers": [], "req_body": None,
            "status": status, "resp_headers": headers, "resp_body": body,
            "body_bytes": len(body.encode("utf-8", "replace")), "elapsed_ms": elapsed_ms,
            "tls": {},
            "note": ("via Burp MCP tool " + tool + " · server " +
                     (self.client.server_info or {}).get("name", "?") + " " +
                     (self.client.server_info or {}).get("version", "?") + " " + note).strip(),
        }
        evidence_id = self.store.add_exchange(self.engagement.id, rec)
        self.audit.append({"event": "burp_tool", "tool": tool, "url": url, "status": status,
                           "evidence_id": evidence_id})
        return evidence_id

    # ---- the one path that sends traffic -----------------------------
    def send(self, method: str, url: str, headers=None, body: str = "",
             http2: bool = False) -> dict:
        method = method.upper()
        run_dir = killswitch.data_dir_for_store(self.store)
        if killswitch.engaged(run_dir):
            self.audit.append({"event": "kill_switch", "url": url, "method": method,
                               "source": "burp"})
            raise Blocked(_Stop(killswitch.reason(run_dir)), url)
        decision = self.gate.check(url, method)
        if not decision.allowed:
            self.audit.append({"event": "burp_refused", "url": url, "method": method,
                               "reason": decision.reason})
            raise Blocked(decision, url)
        parts = urllib.parse.urlsplit(url)
        tool = "send_http2_request" if http2 else "send_http1_request"
        if http2:
            arguments = {
                "pseudoHeaders": {"method": method, "path": (parts.path or "/")
                                  + ("?" + parts.query if parts.query else ""),
                                  "scheme": parts.scheme, "authority": parts.netloc},
                "headers": {str(k): str(v) for k, v in (headers or {}).items()},
                "requestBody": body,
                "targetHostname": parts.hostname or "",
                "targetPort": parts.port or (443 if parts.scheme == "https" else 80),
                "usesHttps": parts.scheme == "https",
            }
        else:
            arguments = {
                "content": build_http1_request(method, url, headers, body),
                "targetHostname": parts.hostname or "",
                "targetPort": parts.port or (443 if parts.scheme == "https" else 80),
                "usesHttps": parts.scheme == "https",
            }
        call = self.client.call(tool, arguments)
        text = "\n".join(block.get("text", "") for block in
                         (call["result"].get("content") or []) if isinstance(block, dict))
        parsed = parse_http1_response(text)
        evidence_id = self._record(method, url, parsed["status"], parsed["headers"],
                                   parsed["body"], tool)
        return {"status": parsed["status"], "headers": parsed["headers"],
                "body": parsed["body"], "evidence_id": evidence_id, "tool": tool,
                "server": self.client.server_info}

    # ---- reads ------------------------------------------------------
    def proxy_history(self, regex: str = "", count: int = 50, offset: int = 0) -> dict:
        tool = "get_proxy_http_history_regex" if regex else "get_proxy_http_history"
        arguments = {"count": count, "offset": offset}
        if regex:
            arguments["regex"] = regex
        call = self.client.call(tool, arguments)
        self.audit.append({"event": "burp_tool", "tool": tool, "count": count,
                           "offset": offset})
        return {"tool": tool, "result": call["result"], "server": self.client.server_info}

    def scanner_issues(self, count: int = 50, offset: int = 0) -> dict:
        call = self.client.call("get_scanner_issues", {"count": count, "offset": offset})
        return {"tool": "get_scanner_issues", "result": call["result"],
                "server": self.client.server_info, "requires": "Burp Professional"}

    def repeater_tab(self, name: str, method: str, url: str, headers=None, body: str = "",
                     http2: bool = False) -> dict:
        parts = urllib.parse.urlsplit(url)
        tool = "create_repeater_tab_http2" if http2 else "create_repeater_tab"
        arguments = {"tabName": name, "content": build_http1_request(method, url, headers, body),
                     "targetHostname": parts.hostname or "",
                     "targetPort": parts.port or (443 if parts.scheme == "https" else 80),
                     "usesHttps": parts.scheme == "https"}
        call = self.client.call(tool, arguments)
        self.audit.append({"event": "burp_tool", "tool": tool, "url": url})
        return {"tool": tool, "result": call["result"], "server": self.client.server_info}


class _Stop:
    def __init__(self, note: str):
        self.allowed = False
        self.reason = "kill switch engaged: " + note


def connect(url: str = "http://127.0.0.1:9876", engagement=None, gate=None, store=None,
            audit=None, approver=None, timeout: float = 30.0) -> BurpProvider:
    """Connect to a running Burp MCP Server extension over Streamable HTTP."""
    from .mcp import HTTPTransport

    client = MCPClient(HTTPTransport(url, timeout=timeout), BURP_REGISTRY, approver, timeout)
    client.start()
    return BurpProvider(client, engagement, gate, store, audit, approver)
