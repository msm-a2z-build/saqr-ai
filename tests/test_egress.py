import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import make_scope
from nawa_core.egress import EgressGuard
from nawa_core.scope import Scope, ScopeTarget


def signed_scope(host, port):
    scope = Scope(id="s", name="t", kind="internal",
                  targets=[ScopeTarget(kind="host", pattern=host, ports=(port,))])
    return scope.sign("op", datetime.now(timezone.utc) + timedelta(hours=1))


def signed_lab_scope(host, port):
    """A scope that itself declares private space: the dual consent the egress boundary now
    requires. A runtime flag alone no longer opens the lab; the authorization says so too."""
    scope = signed_scope(host, port)
    scope.allow_private = True
    return scope


def test_in_scope_host_allowed():
    guard = EgressGuard(make_scope(), resolver=lambda host: ["93.184.216.34"])
    decision = guard.check("GET", "https://example.com/")
    assert decision.allowed and decision.resolved == ("93.184.216.34",)


def test_out_of_scope_host_refused():
    guard = EgressGuard(make_scope(), resolver=lambda host: ["93.184.216.34"])
    decision = guard.check("GET", "https://evil.test/")
    assert not decision.allowed and "no target" in decision.reason


def test_private_address_refused_by_default():
    guard = EgressGuard(make_scope(), resolver=lambda host: ["127.0.0.1"])
    decision = guard.check("GET", "https://example.com/")
    assert not decision.allowed and "private or loopback" in decision.reason


def test_rebinding_second_answer_is_refused():
    guard = EgressGuard(make_scope(), resolver=lambda host: ["93.184.216.34", "127.0.0.1"])
    assert not guard.check("GET", "https://example.com/").allowed


def test_metadata_address_refused_even_in_demo_mode():
    guard = EgressGuard(signed_scope("example.com", 80), resolver=lambda host: ["169.254.169.254"],
                        allow_private=True)
    decision = guard.check("GET", "http://example.com/")
    assert not decision.allowed and "metadata" in decision.reason


class _Handler(BaseHTTPRequestHandler):
    seen_host = None

    def do_GET(self):
        _Handler.seen_host = self.headers.get("Host")
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
            return
        body = b"pinned transport works"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture
def server():
    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()


def test_connection_goes_to_the_validated_address(server):
    port = server.server_address[1]
    guard = EgressGuard(signed_lab_scope("pinned.test", port), resolver=lambda host: ["127.0.0.1"],
                        allow_private=True)
    response = guard.fetch("GET", "http://pinned.test:" + str(port) + "/")
    assert response.ok and response.text == "pinned transport works"
    assert _Handler.seen_host == "pinned.test:" + str(port)


def test_redirect_to_metadata_is_refused_at_the_hop(server):
    port = server.server_address[1]
    guard = EgressGuard(signed_lab_scope("pinned.test", port), resolver=lambda host: ["127.0.0.1"],
                        allow_private=True)
    response = guard.fetch("GET", "http://pinned.test:" + str(port) + "/redirect")
    assert not response.ok and "metadata" in (response.refused_reason or "")
