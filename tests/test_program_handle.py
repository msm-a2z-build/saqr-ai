"""The program handle: the researcher's name on every request, because the policy says so.

Corporate Tools' policy requires X-HackerOne-Handle on all HTTP traffic, and a
run without it is not a run the policy covers. These tests hold the line: the
engagement carries the header, the client sends it on every request, the
policy file parses into the scope it advertises, and a program run without a
handle stops before any traffic.
"""
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.cli import saqr  # noqa: E402
from scopeproof import program as program_mod  # noqa: E402
from scopeproof.audit import AuditLog  # noqa: E402
from scopeproof.config import Engagement, ScopeEntry  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402
from scopeproof.httpclient import GatedClient  # noqa: E402
from scopeproof.scope import ScopeGate  # noqa: E402

POLICY = ROOT / "programs" / "corporatetools-hackerone.md"


class _EchoHeaders(BaseHTTPRequestHandler):
    """Answers with the handle header it received, so a test can see what travelled."""

    def log_message(self, *args):
        return

    def do_GET(self):
        seen = self.headers.get("X-HackerOne-Handle", "")
        payload = ("handle=" + seen).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def site():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _EchoHeaders)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield "http://127.0.0.1:" + str(server.server_address[1])
    finally:
        server.shutdown()
        threading.Thread(target=server.server_close, daemon=True).start()


def _client(site, tmp_path, default_headers):
    engagement = Engagement.new(
        client="handle-test",
        name="handle test",
        authorized_by="test",
        authorization_ref="test",
        scope=[ScopeEntry(host="127.0.0.1", schemes=("http",),
                          ports=(int(site.rsplit(":", 1)[1]),), allow_private_ip=True)],
    )
    store = Store(str(tmp_path / "evidence.db"))
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    return GatedClient(engagement, ScopeGate(engagement), store, audit,
                       default_headers=default_headers)


def test_the_handle_header_travels_on_every_request(site, tmp_path):
    client = _client(site, tmp_path, {"X-HackerOne-Handle": "h1user"})
    record = client.fetch(site + "/", "GET")
    assert "handle=h1user" in record.get("resp_body", ""), record
    sent = {name.lower(): value for name, value in record.get("req_headers", [])}
    assert sent.get("x-hackerone-handle") == "h1user", sent


def test_a_call_without_the_header_still_carries_the_default(site, tmp_path):
    client = _client(site, tmp_path, {"X-HackerOne-Handle": "h1user"})
    record = client.fetch(site + "/", "GET")
    assert record.get("status") == 200
    assert "handle=h1user" in record.get("resp_body", "")


def test_an_empty_default_header_set_sends_nothing_extra(site, tmp_path):
    client = _client(site, tmp_path, None)
    record = client.fetch(site + "/", "GET")
    assert "handle=" in record.get("resp_body", "")
    sent = {name.lower(): value for name, value in record.get("req_headers", [])}
    assert "x-hackerone-handle" not in sent, sent


def test_extra_headers_win_over_the_defaults(site, tmp_path):
    client = _client(site, tmp_path, {"X-HackerOne-Handle": "default-handle"})
    record = client.fetch(site + "/", "GET", extra_headers={"X-HackerOne-Handle": "call-handle"})
    assert "handle=call-handle" in record.get("resp_body", "")


def test_the_engagement_from_a_profile_carries_the_handle_header():
    profile = {"handle": "h1user", "rate_limit_per_minute": None, "in_scope": [],
               "out_of_scope": [], "handle": "h1user"}
    engagement = program_mod.to_engagement(profile, "eng-1")
    assert engagement["handle_header"] == {"X-HackerOne-Handle": "h1user"}

    profile["handle"] = ""
    engagement = program_mod.to_engagement(profile, "eng-2")
    assert engagement["handle_header"] == {}


def test_the_corporatetools_policy_parses_into_the_scope_it_advertises():
    profile = program_mod.parse_policy(POLICY.read_text(encoding="utf-8"),
                                       source=str(POLICY), handle="h1user")
    hosts = {(row["asset"] or "").lower() for row in profile["in_scope"]}
    assert len(hosts) >= 90, len(hosts)
    assert "www.corporatetools.com" in hosts
    assert "epik.com" in hosts
    assert "tokenizertest.corporatetools.com" in hosts

    excluded = {(row["asset"] or "").lower() for row in profile["out_of_scope"]}
    assert excluded == {"bitmitigate.epik.com", "tp-nl.epik.com"}, excluded

    verdict = program_mod._host_covered(profile, "www.corporatetools.com")
    assert verdict["covered"] is True
    assert program_mod._host_covered(profile, "bitmitigate.epik.com")["covered"] is False
    assert program_mod._host_covered(profile, "epik.com")["covered"] is True

    entries = program_mod.to_scope_entries(profile)
    entry_hosts = {row["host"] for row in entries}
    assert "bitmitigate.epik.com" not in entry_hosts
    assert "tp-nl.epik.com" not in entry_hosts
    assert "www.onlineaccount.net" in entry_hosts
    assert engagement_names_handle(profile)


def engagement_names_handle(profile):
    engagement = program_mod.to_engagement(profile, "eng-policy")
    return engagement["handle_header"] == {"X-HackerOne-Handle": "h1user"}


def test_a_program_run_without_a_handle_stops_before_any_traffic():
    args = SimpleNamespace(program="programs/corporatetools-hackerone.md", handle="")
    assert saqr._require_handle(args, emit=lambda row: None) is False

    args = SimpleNamespace(program="programs/corporatetools-hackerone.md", handle="h1user")
    assert saqr._require_handle(args, emit=lambda row: None) is True

    args = SimpleNamespace(program="", handle="")
    assert saqr._require_handle(args, emit=lambda row: None) is True


def test_the_handle_is_bound_into_the_scope_required_headers():
    scope = SimpleNamespace(required_headers={})
    saqr._bind_handle(scope, "h1user", emit=lambda row: None)
    assert scope.required_headers == {"X-HackerOne-Handle": "h1user"}

    scope = SimpleNamespace(required_headers={"X-Existing": "1"})
    saqr._bind_handle(scope, " h1user ", emit=lambda row: None)
    assert scope.required_headers == {"X-Existing": "1", "X-HackerOne-Handle": "h1user"}

    scope = SimpleNamespace(required_headers=None)
    saqr._bind_handle(scope, "", emit=lambda row: None)
    assert scope.required_headers is None


def test_the_pattern_exclusions_file_drops_the_hosts_the_policy_names():
    import yaml

    exclusions = yaml.safe_load((ROOT / "programs" / "corporatetools-exclusions.yaml")
                                .read_text(encoding="utf-8"))
    patterns = [item if isinstance(item, str) else str(item)
                for item in exclusions["patterns"]]
    named = set(exclusions["named_out_of_scope"])
    exceptions = set(exclusions.get("pattern_exceptions") or [])

    def refused(host):
        if host.lower() in named or host.lower() in exceptions:
            return host.lower() in named
        import re
        return any(re.search(pattern, host) for pattern in patterns)

    for host in ("staging-api.corporatetools.com", "vtest.corporatetools.com",
                 "api-v3.corporatetools.com", "staging.epik.com",
                 "test.nameliquidate.com", "dev-test.onlineaccount.net",
                 "m1.at.corporatetools.com", "x.at.two.one.corporatetools.com"):
        assert refused(host), host

    for host in ("tokenizertest.corporatetools.com", "www.corporatetools.com",
                 "my.epik.com", "static.onlineaccount.net", "v2.corporatetools.com"):
        assert not refused(host), host
