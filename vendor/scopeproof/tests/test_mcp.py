"""MCP client and the Burp provider's gating, without needing Burp installed.

The transport is faked here on purpose: these tests are about our rules (scope,
stop switch, evidence, per-tool permission), not about Burp's behaviour. The
client itself is exercised against the reference MCP server in
tests/test_mcp_live.py, which runs only when npx is available.
"""
import json
import os
import tempfile
import unittest

from scopeproof import killswitch
from scopeproof.burp import BurpProvider, build_http1_request, parse_http1_response
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import Store
from scopeproof.httpclient import Blocked
from scopeproof.mcp import (ALLOW, ASK, DENY, MCPClient, MCPError, PermissionDenied,
                            PermissionRequired, Registry, _parse_sse)
from scopeproof.scope import ScopeGate

BURP_TOOLS = [
    {"name": "send_http1_request",
     "inputSchema": {"type": "object",
                     "required": ["content", "targetHostname", "targetPort", "usesHttps"]}},
    {"name": "get_proxy_http_history",
     "inputSchema": {"type": "object", "required": ["count", "offset"]}},
    {"name": "set_proxy_intercept_state", "inputSchema": {"type": "object"}},
]


class FakeTransport:
    name = "fake"

    def __init__(self, response_text="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nhi"):
        self.response_text = response_text
        self.calls = []

    def start(self):
        return self

    def stop(self):
        return None

    def notify(self, method, params=None):
        self.calls.append(("notify", method))

    def request(self, method, params=None, timeout=None):
        self.calls.append((method, params))
        if method == "initialize":
            return {"protocolVersion": "2025-06-18",
                    "serverInfo": {"name": "burp", "version": "1.4.0"}}
        if method == "tools/list":
            return {"tools": BURP_TOOLS}
        if method == "tools/call":
            name = (params or {}).get("name")
            if name == "send_http1_request":
                return {"content": [{"type": "text", "text": self.response_text}]}
            return {"content": [{"type": "text", "text": "ok"}]}
        return {}


class AuditStub:
    def __init__(self):
        self.rows = []

    def append(self, row):
        self.rows.append(row)


class RegistryTest(unittest.TestCase):
    def test_unknown_tool_is_denied_by_default(self):
        self.assertEqual(Registry().permission("anything"), DENY)

    def test_wildcard_and_exact(self):
        reg = Registry({"get_*": ALLOW, "set_project_options": ASK}, default=DENY)
        self.assertEqual(reg.permission("get_proxy_http_history"), ALLOW)
        self.assertEqual(reg.permission("set_project_options"), ASK)
        self.assertEqual(reg.permission("send_http1_request"), DENY)


class ClientTest(unittest.TestCase):
    def _client(self, registry=None, approver=None):
        return MCPClient(FakeTransport(), registry or Registry({"get_proxy_http_history": ALLOW}),
                         approver=approver).start()

    def test_initialize_records_server_and_version(self):
        client = self._client()
        self.assertEqual(client.server_info["version"], "1.4.0")
        self.assertEqual(client.protocol_version, "2025-06-18")
        self.assertEqual(len(client.tools), 3)

    def test_denied_tool_never_reaches_the_transport(self):
        client = self._client()
        with self.assertRaises(PermissionDenied):
            client.call("send_http1_request", {"content": "x"})
        self.assertNotIn(("tools/call", {"name": "send_http1_request",
                                         "arguments": {"content": "x"}}),
                         client.transport.calls)

    def test_ask_without_approver_is_refused(self):
        client = self._client(Registry({"set_proxy_intercept_state": ASK}))
        with self.assertRaises(PermissionRequired):
            client.call("set_proxy_intercept_state", {})

    def test_ask_with_approver_runs(self):
        client = self._client(Registry({"set_proxy_intercept_state": ASK}),
                              approver=lambda name, args: True)
        self.assertEqual(client.call("set_proxy_intercept_state", {})["tool"],
                         "set_proxy_intercept_state")

    def test_missing_required_argument_is_caught_before_the_call(self):
        client = self._client(Registry({"send_http1_request": ALLOW}))
        with self.assertRaises(MCPError) as caught:
            client.call("send_http1_request", {"content": "x"})
        self.assertIn("targetHostname", str(caught.exception))

    def test_sse_body_parsing(self):
        body = 'event: message\ndata: {"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n\n'
        self.assertEqual(_parse_sse(body)[0]["result"], {"ok": True})


class HttpTextTest(unittest.TestCase):
    def test_request_line_and_host(self):
        raw = build_http1_request("GET", "https://demos.tolvix.xyz/a?b=1",
                                  {"User-Agent": "x", "Host": "ignored"})
        self.assertTrue(raw.startswith("GET /a?b=1 HTTP/1.1\r\nHost: demos.tolvix.xyz"))
        self.assertNotIn("Host: ignored", raw)

    def test_response_parsing(self):
        parsed = parse_http1_response("HTTP/1.1 403 Forbidden\r\nX-A: 1\r\n\r\nnope")
        self.assertEqual(parsed["status"], 403)
        self.assertEqual(parsed["headers"], [("X-A", "1")])
        self.assertEqual(parsed["body"], "nope")


class BurpProviderTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.engagement = Engagement(
            id="eng-burp", client="t", name="burp", authorized_by="t",
            authorization_ref="test only",
            scope=[ScopeEntry(host="demos.tolvix.xyz", schemes=["https"], ports=[443],
                              paths=["/"])],
            allow_methods=["GET", "HEAD", "OPTIONS"], mode="passive", min_interval_ms=0)
        self.store = Store(os.path.join(self.dir, "evidence.db"))
        self.audit = AuditStub()
        self.gate = ScopeGate(self.engagement)
        self.transport = FakeTransport()
        self.client = MCPClient(self.transport, Registry({}, default=DENY)).start()
        self.provider = BurpProvider(self.client, self.engagement, self.gate, self.store,
                                     self.audit)

    def test_send_inside_scope_is_gated_recorded_and_carries_provenance(self):
        result = self.provider.send("GET", "https://demos.tolvix.xyz/")
        self.assertEqual(result["status"], 200)
        row = self.store.exchange(result["evidence_id"])
        self.assertEqual(row["status"], 200)
        self.assertEqual(row["method"], "GET")
        burp_rows = [r for r in self.audit.rows if r.get("event") == "burp_tool"]
        self.assertEqual(burp_rows[-1]["tool"], "send_http1_request")
        self.assertEqual(burp_rows[-1]["evidence_id"], result["evidence_id"])
        self.assertEqual(result["server"]["version"], "1.4.0")
        tool_call = [c for c in self.transport.calls if c[0] == "tools/call"][0]
        self.assertEqual(tool_call[1]["arguments"]["targetHostname"], "demos.tolvix.xyz")
        self.assertTrue(tool_call[1]["arguments"]["usesHttps"])

    def test_send_outside_scope_is_refused_and_nothing_is_called(self):
        with self.assertRaises(Blocked):
            self.provider.send("GET", "https://example.org/")
        self.assertFalse([c for c in self.transport.calls if c[0] == "tools/call"])
        self.assertEqual(self.audit.rows[-1]["event"], "burp_refused")

    def test_method_outside_the_engagement_is_refused(self):
        with self.assertRaises(Blocked):
            self.provider.send("POST", "https://demos.tolvix.xyz/")
        self.assertFalse([c for c in self.transport.calls if c[0] == "tools/call"])

    def test_stop_switch_beats_burp(self):
        killswitch.engage(self.dir, "operator stop")
        with self.assertRaises(Blocked) as caught:
            self.provider.send("GET", "https://demos.tolvix.xyz/")
        self.assertIn("kill switch", str(caught.exception))
        self.assertFalse([c for c in self.transport.calls if c[0] == "tools/call"])

    def test_describe_reports_permissions_and_the_untested_flag(self):
        info = self.provider.describe()
        self.assertEqual(info["version"], "1.4.0")
        self.assertEqual(info["permissions"]["send_http1_request"], ALLOW)
        self.assertEqual(info["permissions"]["set_proxy_intercept_state"], ASK)
        self.assertFalse(info["verified_against_real_burp"])


if __name__ == "__main__":
    unittest.main()
