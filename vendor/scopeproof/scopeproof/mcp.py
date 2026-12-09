"""A Model Context Protocol client, and the permission gate in front of it.

MCP is how SAQR AI reaches tools it did not write, Burp Suite first among them.
The client speaks the protocol directly (JSON-RPC 2.0) over three transports:

  * Streamable HTTP, the current transport: POST to /mcp, JSON or SSE in reply,
    with the Mcp-Session-Id header carried forward;
  * legacy SSE: a GET stream that announces its POST endpoint in the first event;
  * stdio: a child process, one JSON message per line.

Two rules hold for every tool call:
  * a tool the registry does not allow is never called, whatever the model asks
    for; "ask" means a named human decision, not a default yes;
  * a call is recorded with the tool name, the server it came from and the
    server's reported version, so a result can always be traced to the thing that
    produced it.
"""
from __future__ import annotations

import json
import queue
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PROTOCOL_VERSION = "2025-06-18"
ALLOW, ASK, DENY = "allow", "ask", "deny"


class MCPError(Exception):
    pass


class PermissionRequired(MCPError):
    def __init__(self, tool: str, reason: str = ""):
        super().__init__("tool " + tool + " needs a human decision" + (": " + reason if reason else ""))
        self.tool = tool


class PermissionDenied(MCPError):
    def __init__(self, tool: str):
        super().__init__("tool " + tool + " is denied by the registry")
        self.tool = tool


class Registry:
    """Per-tool permissions, with a default for anything unlisted.

    An unknown tool on an unknown server is denied, because a tool nobody
    reviewed is exactly the one that should not run on its own.
    """

    def __init__(self, entries: dict | None = None, default: str = DENY):
        self.entries = dict(entries or {})
        self.default = default

    def permission(self, tool: str) -> str:
        if tool in self.entries:
            return self.entries[tool]
        for pattern, decision in self.entries.items():
            if pattern.endswith("*") and tool.startswith(pattern[:-1]):
                return decision
        return self.default

    def set(self, tool: str, decision: str) -> None:
        if decision not in (ALLOW, ASK, DENY):
            raise ValueError("permission must be allow, ask or deny")
        self.entries[tool] = decision


# ---------------------------------------------------------------- transports

class StdioTransport:
    name = "stdio"

    def __init__(self, command: list, timeout: float = 30.0):
        self.command = command
        self.timeout = timeout
        self.proc = None
        self._id = 0

    def start(self):
        self.proc = subprocess.Popen(self.command, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, bufsize=1)
        return self

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def _write(self, payload: dict):
        self.proc.stdin.write(json.dumps(payload) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
        self._id += 1
        self._write({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}})
        deadline = time.time() + (timeout or self.timeout)
        while time.time() < deadline:
            line = self.proc.stdout.readline()
            if not line:
                raise MCPError("stdio server closed the stream")
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("id") == self._id:
                if "error" in message:
                    raise MCPError(str(message["error"].get("message") or message["error"]))
                return message.get("result", {})
        raise MCPError("timeout waiting for " + method)

    def notify(self, method: str, params: dict | None = None) -> None:
        self._write({"jsonrpc": "2.0", "method": method, "params": params or {}})


def _parse_sse(text: str) -> list:
    """Turn an SSE body into the list of data payloads it carried."""
    events, data = [], []
    for line in text.splitlines():
        if line.startswith("data:"):
            data.append(line[5:].strip())
        elif line.strip() == "":
            if data:
                events.append("\n".join(data))
                data = []
    if data:
        events.append("\n".join(data))
    out = []
    for event in events:
        try:
            out.append(json.loads(event))
        except ValueError:
            continue
    return out


class HTTPTransport:
    """Streamable HTTP first, legacy SSE when the server answers that way."""

    name = "streamable-http"

    def __init__(self, base_url: str, timeout: float = 30.0, headers: dict | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.headers = dict(headers or {})
        self.session_id = ""
        self._id = 0

    def start(self):
        return self

    def stop(self):
        return None

    def _post(self, url: str, payload: dict, timeout: float | None = None) -> dict:
        body = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        headers.update(self.headers)
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=timeout or self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                raw = resp.read().decode("utf-8", "replace")
                ctype = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            raise MCPError("HTTP " + str(exc.code) + " from " + url + ": " + detail)
        except OSError as exc:
            raise MCPError("cannot reach " + url + ": " + type(exc).__name__)
        if "text/event-stream" in ctype:
            for message in _parse_sse(raw):
                if message.get("id") == payload.get("id"):
                    if "error" in message:
                        raise MCPError(str(message["error"]))
                    return message.get("result", {})
            raise MCPError("no response event for id " + str(payload.get("id")))
        try:
            message = json.loads(raw)
        except ValueError:
            raise MCPError("server returned something that is not json: " + raw[:120])
        if "error" in message:
            raise MCPError(str(message["error"].get("message") or message["error"]))
        return message.get("result", {})

    def request(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        url = self.base_url + ("/mcp" if not self.base_url.endswith("/mcp") else "")
        return self._post(url, payload, timeout)

    def notify(self, method: str, params: dict | None = None) -> None:
        payload = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        url = self.base_url + ("/mcp" if not self.base_url.endswith("/mcp") else "")
        try:
            self._post(url, payload)
        except MCPError:
            pass  # notifications have no reply; a closed stream is not a failure


class SSETransport:
    """Legacy transport: a GET stream, then POST to the endpoint it announces."""

    name = "sse"

    def __init__(self, base_url: str, timeout: float = 30.0):
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout
        self.endpoint = ""
        self._id = 0
        self._inbox = queue.Queue()
        self._thread = None

    def start(self):
        request = urllib.request.Request(self.base_url, headers={"Accept": "text/event-stream"})
        self._stream = urllib.request.urlopen(request, timeout=self.timeout)

        def pump():
            event_name = ""
            data = []
            try:
                for raw in self._stream:
                    line = raw.decode("utf-8", "replace").rstrip("\r\n")
                    if line.startswith("event:"):
                        event_name = line[6:].strip()
                    elif line.startswith("data:"):
                        data.append(line[5:].strip())
                    elif line == "":
                        payload = "\n".join(data)
                        data = []
                        if event_name == "endpoint" and payload:
                            self.endpoint = payload
                            self._inbox.put({"__endpoint__": payload})
                        elif payload:
                            try:
                                self._inbox.put(json.loads(payload))
                            except ValueError:
                                pass
                        event_name = ""
            except Exception:  # noqa: BLE001
                return

        self._thread = threading.Thread(target=pump, daemon=True)
        self._thread.start()
        try:
            first = self._inbox.get(timeout=10)
        except queue.Empty:
            raise MCPError("the sse stream did not announce an endpoint")
        if "__endpoint__" in first:
            self.endpoint = first["__endpoint__"]
        return self

    def stop(self):
        try:
            self._stream.close()
        except Exception:  # noqa: BLE001
            pass

    def _post_url(self) -> str:
        if not self.endpoint:
            raise MCPError("no endpoint announced by the sse server")
        return urllib.parse.urljoin(self.base_url, self.endpoint)

    def request(self, method: str, params: dict | None = None, timeout: float | None = None) -> dict:
        self._id += 1
        payload = {"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}
        body = json.dumps(payload).encode()
        request = urllib.request.Request(self._post_url(), data=body,
                                         headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(request, timeout=timeout or self.timeout) as resp:
            resp.read()
        deadline = time.time() + (timeout or self.timeout)
        while time.time() < deadline:
            try:
                message = self._inbox.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                break
            if message.get("id") == self._id:
                if "error" in message:
                    raise MCPError(str(message["error"]))
                return message.get("result", {})
        raise MCPError("timeout waiting for " + method)

    def notify(self, method: str, params: dict | None = None) -> None:
        payload = {"jsonrpc": "2.0", "method": method, "params": params or {}}
        body = json.dumps(payload).encode()
        try:
            request = urllib.request.Request(self._post_url(), data=body,
                                             headers={"Content-Type": "application/json"},
                                             method="POST")
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                resp.read()
        except (OSError, MCPError):
            pass


# ---------------------------------------------------------------- client

class MCPClient:
    def __init__(self, transport, registry: Registry | None = None, approver=None,
                 timeout: float = 30.0):
        self.transport = transport
        self.registry = registry or Registry()
        self.approver = approver
        self.timeout = timeout
        self.server_info = {}
        self.protocol_version = ""
        self.tools = []

    def start(self) -> "MCPClient":
        self.transport.start()
        result = self.transport.request("initialize", {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {}},
            "clientInfo": {"name": "SAQR AI", "version": "0.1"},
        }, timeout=self.timeout)
        self.server_info = result.get("serverInfo", {}) or {}
        self.protocol_version = result.get("protocolVersion", "")
        self.transport.notify("notifications/initialized")
        self.tools = self.list_tools()
        return self

    def stop(self) -> None:
        self.transport.stop()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def list_tools(self) -> list:
        result = self.transport.request("tools/list", {}, timeout=self.timeout)
        return result.get("tools", []) or []

    def describe(self) -> dict:
        return {"server": self.server_info, "protocol": self.protocol_version,
                "transport": getattr(self.transport, "name", ""),
                "tools": [t.get("name") for t in self.tools]}

    def _check(self, name: str, arguments: dict) -> None:
        decision = self.registry.permission(name)
        if decision == DENY:
            raise PermissionDenied(name)
        if decision == ASK:
            if self.approver is None or not self.approver(name, arguments):
                raise PermissionRequired(name, "no approver answered yes")
        schema = None
        for tool in self.tools:
            if tool.get("name") == name:
                schema = tool.get("inputSchema") or {}
                break
        if schema is None:
            raise MCPError("tool " + name + " is not in this server's tool list")
        required = schema.get("required") or []
        missing = [key for key in required if key not in (arguments or {})]
        if missing:
            raise MCPError("tool " + name + " is missing required arguments: " + ", ".join(missing))

    def call(self, name: str, arguments: dict | None = None, timeout: float | None = None) -> dict:
        arguments = arguments or {}
        self._check(name, arguments)
        result = self.transport.request("tools/call", {"name": name, "arguments": arguments},
                                        timeout=timeout or self.timeout)
        return {"tool": name, "result": result, "server": self.server_info,
                "protocol": self.protocol_version}
