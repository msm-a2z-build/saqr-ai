"""The rest of the recon, proved the way the first half was: parsers checked against
bytes crafted by hand, tools run against the fixture server on the loopback inside a
signed scope, and every refusal recorded as the refusal it is.

No test here touches the outside internet: the DNS client is tested against
hand-built messages and a fake socket, the archive and RDAP parsers against canned
rows, and the HTTP tools against the local fixture server.
"""
import json
import socket
import struct
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "web"))

from nawa_core.cli import saqr                                       # noqa: E402
from nawa_core.evidence.store import EvidenceStore                   # noqa: E402
from nawa_core.egress import EgressGuard                             # noqa: E402
from nawa_core.tools.base import CallContext, ToolCall               # noqa: E402
import nawa_core.tools.recon_expanded as rx                          # noqa: E402
from nawa_core.tools.recon_expanded import (                         # noqa: E402
    DirDiscoveryTool, DnsRecordsTool, LiveProbeTool, PortProbeTool, RdapTool,
    ReconSweepTool, WaybackUrlsTool, WellKnownTool,
    attempt_axfr, build_dns_query, parse_cdx, parse_dns_message, parse_rdap,
    parse_robots, parse_sitemap, parse_securitytxt)

import server as web_fixture                                         # noqa: E402


@pytest.fixture
def site():
    srv, base = web_fixture.serve()
    try:
        yield base
    finally:
        srv.shutdown()
        threading.Thread(target=srv.server_close, daemon=True).start()


@pytest.fixture
def ctx(site, tmp_path):
    scope, _host = saqr._scope_for(site + "/", (int(site.rsplit(":", 1)[1]),), 30)
    scope.allow_private = True
    return CallContext(run_id="run-recon-expanded", scope=scope, workdir=tmp_path,
                       egress=EgressGuard(scope, allow_private=True),
                       evidence=EvidenceStore(tmp_path / "evidence"))


# ---- the DNS bytes, built and parsed by hand ---------------------------------------------

def _name_bytes(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode()
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _response(qid: int, answers: list[bytes], an: int | None = None,
              rcode: int = 0, question: bytes = b"") -> bytes:
    header = struct.pack("!HHHHHH", qid, rcode, 1, an if an is not None else len(answers), 0, 0)
    return header + question + b"".join(answers)


def _a_answer(name: str, ip: bytes) -> bytes:
    return _name_bytes(name) + struct.pack("!HHIH", 1, 1, 300, 4) + ip


def _cname_answer(name: str, target: str) -> bytes:
    return _name_bytes(name) + struct.pack("!HHIH", 5, 1, 300, len(target) + 2) + \
        _name_bytes(target)


def test_build_query_is_a_real_udp_payload():
    packet = build_dns_query("example.com", 1, 0x4142)
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", packet[:12])
    assert qid == 0x4142 and flags == 0x0100 and (qd, an, ns, ar) == (1, 0, 0, 0)
    assert packet.endswith(b"\x00" + struct.pack("!HH", 1, 1))
    assert b"\x07example\x03com" in packet


def test_parse_a_and_cname_with_compression():
    qid = 0x1234
    question = _name_bytes("example.com") + struct.pack("!HH", 1, 1)
    # CNAME first, its rdata compressed to a pointer back at the question name
    ptr_name = b"\xc0\x0c"
    cname = _name_bytes("cname.example.com") + struct.pack("!HHIH", 5, 1, 60, 2) + ptr_name
    a_record = _a_answer("example.com", bytes([93, 184, 216, 34]))
    data = _response(qid, [cname, a_record], question=question)
    message = parse_dns_message(data, qid)
    assert message["rcode"] == "NOERROR"
    kinds = [a["type"] for a in message["answers"]]
    assert kinds == ["CNAME", "A"]
    assert message["answers"][1]["value"] == "93.184.216.34"


def test_parse_txt_mx_and_caa():
    qid = 0x2222
    question = _name_bytes("example.com") + struct.pack("!HH", 16, 1)
    txt_body = bytes([5]) + b"hello" + bytes([5]) + b"world"
    txt = _name_bytes("example.com") + struct.pack("!HHIH", 16, 1, 30, len(txt_body)) + txt_body
    mx_body = struct.pack("!H", 10) + _name_bytes("mail.example.com")
    mx = _name_bytes("example.com") + struct.pack("!HHIH", 15, 1, 30, len(mx_body)) + mx_body
    caa_body = bytes([0, 5]) + b"issue" + b"letsencrypt.org"
    caa = _name_bytes("example.com") + struct.pack("!HHIH", 257, 1, 30, len(caa_body)) + caa_body
    message = parse_dns_message(_response(qid, [txt, mx, caa], question=question), qid)
    values = {a["type"]: a["value"] for a in message["answers"]}
    assert values["TXT"] == "helloworld"
    assert values["MX"] == "10 mail.example.com"
    assert values["CAA"] == "0 issue letsencrypt.org"


def test_parse_refuses_garbage_and_honours_ids():
    with pytest.raises(ValueError):
        parse_dns_message(b"\x00" * 5)
    message = parse_dns_message(_response(0x9999, [], question=b""), 0x1234)
    assert message.get("mismatched_id") is True


class _FakeUdp:
    """A fake resolver socket: answers every sendto with the canned bytes."""

    def __init__(self, replies: list[bytes]) -> None:
        self._replies = list(replies)
        self.sent: list[bytes] = []

    def settimeout(self, value):  # noqa: ANN001
        pass

    def sendto(self, data, addr):  # noqa: ANN001
        self.sent.append(data)

    def recvfrom(self, size):  # noqa: ANN001
        return self._replies.pop(0), ("1.1.1.1", 53)

    def close(self):  # noqa: ANN001
        pass


def _canned_a(qid: int, ip: bytes) -> bytes:
    question = _name_bytes("zone.test") + struct.pack("!HH", 1, 1)
    return _response(qid, [_a_answer("zone.test", ip)], question=question)


def test_dns_records_reads_what_the_resolver_said(monkeypatch):
    qids = iter(range(1, 100))
    def fake_query(name, qtype, resolver, timeout=3.0):
        qid = next(qids)
        if "saqr-" in name:
            return {"id": qid, "rcode": "NXDOMAIN", "truncated": False, "answers": []}
        if qtype == 1:
            return {"id": qid, "rcode": "NOERROR", "truncated": False, "answers": [
                {"name": "zone.test", "type": "A", "ttl": 300, "value": "203.0.113.10"}]}
        if qtype == 2:
            return {"id": qid, "rcode": "NOERROR", "truncated": False, "answers": [
                {"name": "zone.test", "type": "NS", "ttl": 300, "value": "ns1.zone.test"}]}
        if qtype == 6:
            # the resolver itself failing on one type: the tool must say so, not stay quiet
            return {"id": qid, "rcode": "SERVFAIL", "truncated": False, "answers": []}
        return {"id": qid, "rcode": "NOERROR", "truncated": False, "answers": []}

    monkeypatch.setattr(rx, "dns_query", fake_query)
    monkeypatch.setattr(rx, "attempt_axfr",
                        lambda zone, ns, timeout=4.0: {"ns": ns, "attempted": True,
                                                       "transferred": False, "records": [],
                                                       "rcode": "REFUSED",
                                                       "note": "stubbed in test"})
    result = DnsRecordsTool().run(ToolCall("dns_records", {"domain": "zone.test"}), ctx)
    assert result.ok, result.error
    out = result.output
    assert out["records"]["A"] == ["203.0.113.10"]
    assert out["records"]["NS"] == ["ns1.zone.test"]
    assert out["wildcard"] is False          # both random probes said NXDOMAIN
    assert out["axfr_attempts"][0]["note"] == "stubbed in test"
    # the types the resolver never answered are named as unanswered, not empty
    assert "SOA" in out["errors"]


def test_dns_records_names_a_wildcard(monkeypatch):
    qids = iter(range(1, 100))
    def fake_query(name, qtype, resolver, timeout=3.0):
        qid = next(qids)
        return {"id": qid, "rcode": "NOERROR", "truncated": False, "answers": [
            {"name": name, "type": "A", "ttl": 300, "value": "203.0.113.66"}]}

    monkeypatch.setattr(rx, "dns_query", fake_query)
    monkeypatch.setattr(rx, "attempt_axfr",
                        lambda zone, ns, timeout=4.0: {"ns": ns, "attempted": True,
                                                       "transferred": False, "records": [],
                                                       "rcode": None, "note": "stubbed"})
    result = DnsRecordsTool().run(ToolCall("dns_records", {"domain": "wild.test"}), ctx)
    assert result.ok and result.output["wildcard"] is True


def test_dns_records_reports_nxdomain_as_a_failure(monkeypatch):
    qids = iter(range(1, 100))
    def fake_query(name, qtype, resolver, timeout=3.0):
        qid = next(qids)
        return {"id": qid, "rcode": "NXDOMAIN", "truncated": False, "answers": []}

    monkeypatch.setattr(rx, "dns_query", fake_query)
    result = DnsRecordsTool().run(ToolCall("dns_records", {"domain": "ghost.test"}), ctx)
    assert result.ok is False
    assert "NXDOMAIN" in (result.error or "")


class _FakeNameserver:
    """A fake nameserver over TCP: it answers the qid the query actually carried,
    which is what a real one does."""

    def __init__(self, builder) -> None:
        self._builder = builder
        self._stream = b""
        self._read = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):  # noqa: ANN002
        return False

    def settimeout(self, value):  # noqa: ANN001
        pass

    def sendall(self, data):  # noqa: ANN001
        # data is a 2-byte length prefix, then the DNS message itself: the qid
        # lives at bytes 2..4, exactly where a real server would read it
        qid = struct.unpack("!H", data[2:4])[0]
        message = self._builder(qid)
        self._stream = struct.pack("!H", len(message)) + message
        self._read = 0

    def recv(self, size):  # noqa: ANN001
        if self._read >= len(self._stream):
            return b""
        chunk = self._stream[self._read:self._read + size]
        self._read += len(chunk)
        return chunk


def test_axfr_refusal_is_recorded_as_a_refusal(monkeypatch):
    question = _name_bytes("zone.test") + struct.pack("!HH", 252, 1)
    def refused(qid):
        return _response(qid, [], an=0, rcode=5, question=question)
    monkeypatch.setattr(socket, "create_connection",
                        lambda addr, timeout=None: _FakeNameserver(refused))
    result = attempt_axfr("zone.test", "ns1.zone.test")
    assert result["attempted"] and result["transferred"] is False
    assert result["rcode"] == "REFUSED" and "no transfer" in result["note"]


def test_axfr_leak_is_named_when_it_happens(monkeypatch):
    question = _name_bytes("zone.test") + struct.pack("!HH", 252, 1)
    records = [_a_answer("zone.test", bytes([10, 0, 0, 1])),
               _a_answer("secret.zone.test", bytes([10, 0, 0, 2]))]
    def leaked(qid):
        return _response(qid, records, question=question)
    monkeypatch.setattr(socket, "create_connection",
                        lambda addr, timeout=None: _FakeNameserver(leaked))
    result = attempt_axfr("zone.test", "ns1.zone.test")
    assert result["transferred"] is True
    assert "SUCCEEDED" in result["note"]
    assert {r["name"] for r in result["records"]} == {"zone.test", "secret.zone.test"}


# ---- the parsers for the published files and archives -------------------------------------

def test_parse_robots_keeps_groups_and_sitemaps():
    parsed = parse_robots("User-agent: *\nDisallow: /admin\n\n"
                          "User-agent: Googlebot\nDisallow: /staging\n"
                          "Sitemap: https://x.test/s.xml\n")
    assert len(parsed["groups"]) == 2
    assert parsed["groups"][0]["disallow"] == ["/admin"]
    assert parsed["groups"][1]["agents"] == ["Googlebot"]
    assert parsed["sitemaps"] == ["https://x.test/s.xml"]


def test_parse_sitemap_and_security_txt():
    sitemap = parse_sitemap('<?xml version="1.0"?><urlset>'
                            '<url><loc>https://x.test/a</loc></url>'
                            '<url><loc>https://x.test/b</loc></url></urlset>')
    assert sitemap["kind"] == "urlset" and sitemap["urls"] == ["https://x.test/a",
                                                               "https://x.test/b"]
    index = parse_sitemap("<sitemapindex><sitemap><loc>https://x.test/s.xml</loc></sitemap>"
                          "</sitemapindex>")
    assert index["kind"] == "sitemapindex"
    sec = parse_securitytxt("# comment\nContact: mailto:s@x.test\nNoise line\n")
    assert sec["has_contact"] and sec["fields"]["contact"] == ["mailto:s@x.test"]


def test_parse_cdx_filters_to_the_domain_and_reads_params():
    rows = [["urlkey", "timestamp", "original", "mimetype", "statuscode", "digest", "length"],
            ["x,test/", "20190102", "http://x.test/", "text/html", "200", "d1", "100"],
            ["x,test/api", "20200304", "http://x.test/api?verbose=1&x=2", "application/json",
             "200", "d2", "50"],
            ["other,site", "20200304", "http://other.site/page", "text/html", "200", "d3", "9"],
            ["x,test/old", "20180101", "http://x.test/old.php", "application/x-php",
             "404", "d4", "7"]]
    parsed = parse_cdx(json.dumps(rows), "x.test")
    assert parsed["url_count"] == 3
    assert {u for u in parsed["urls"]} == {"http://x.test/", "http://x.test/api?verbose=1&x=2",
                                           "http://x.test/old.php"}
    assert sorted(parsed["param_names"]) == ["verbose", "x"]
    assert parsed["years"] == ["2018", "2019", "2020"]
    assert parsed["status_codes"]["404"] == 1
    assert "php" in parsed["extensions"]
    empty = parse_cdx(json.dumps([rows[0]]), "x.test")
    assert empty["url_count"] == 0
    with pytest.raises(ValueError):
        parse_cdx("<html>no</html>", "x.test")


def test_parse_rdap_reads_registrar_dates_and_nameservers():
    data = {"handle": "D1-TEST", "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "2015-01-01T00:00:00Z"},
                       {"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}],
            "nameservers": [{"ldhName": "NS1.x.test"}],
            "entities": [{"roles": ["registrar"], "vcardArray": [
                "vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]]}]}
    parsed = parse_rdap(data)
    assert parsed["registrar"] == "Example Registrar"
    assert parsed["created"] == "2015-01-01T00:00:00Z"
    assert parsed["expires"] == "2027-01-01T00:00:00Z"
    assert parsed["nameservers"] == ["ns1.x.test"]
    assert "client transfer prohibited" in parsed["statuses"]


# ---- the tools against the fixture server --------------------------------------------------

def test_well_known_reads_the_files_a_server_publishes(ctx, site):
    result = WellKnownTool().run(ToolCall("well_known", {"base_url": site}), ctx)
    assert result.ok, result.error
    out = result.output
    files = out["files"]
    assert files["/robots.txt"]["ok"] and files["/sitemap.xml"]["ok"]
    assert files["/.well-known/security.txt"]["parsed"]["has_contact"]
    assert files["/humans.txt"]["ok"]
    robots = files["/robots.txt"]["parsed"]
    disallowed = {d for g in robots["groups"] for d in g["disallow"]}
    assert {"/admin", "/hidden", "/staging"} <= disallowed
    # every lead the server's own files handed over is in the run's record
    assert "/admin" in out["leads"] and "/hidden" in out["leads"] and "/staging" in out["leads"]
    assert site + "/account" in out["leads"]


def test_dir_discovery_hits_and_refusals_with_a_baseline(ctx, site):
    result = DirDiscoveryTool().run(ToolCall("dir_discovery", {"base_url": site}), ctx)
    assert result.ok, result.error
    out = result.output
    assert out["baseline"]["path"].startswith("/saqr-")
    hit_paths = {h["path"] for h in out["hits"]}
    assert "/.env" in hit_paths and "/.git/config" in hit_paths
    refused_paths = {r["path"] for r in out["refused"]}
    assert "/admin" in refused_paths            # a 403 is a refusal, not a hit
    assert "/backup/" not in hit_paths          # a 200 that matches the baseline is noise? no:
    # /backup/ returns different content, so if it was checked it belongs in hits
    assert all(h["status"] == 200 for h in out["hits"])
    assert all("exchange_id" in h for h in out["hits"])


def test_dir_discovery_honours_a_custom_wordlist(ctx, site):
    result = DirDiscoveryTool().run(ToolCall("dir_discovery", {
        "base_url": site, "wordlist": ["/swagger.json", "/no-such-thing"]}), ctx)
    assert result.ok
    assert {h["path"] for h in result.output["hits"]} == {"/swagger.json"}


def test_live_probe_reports_alive_and_refused(ctx, site):
    host = "127.0.0.1:" + site.rsplit(":", 1)[1]
    result = LiveProbeTool().run(ToolCall("live_probe", {
        "hosts": [host, "out-of-scope.example"], "schemes": ["http"]}), ctx)
    assert result.ok, result.error
    rows = result.output["rows"]
    alive = [r for r in rows if r["ok"]]
    refused = [r for r in rows if not r["ok"]]
    assert len(alive) == 1 and alive[0]["status"] == 200
    assert len(refused) == 1 and refused[0]["reason"]
    assert result.output["alive"] == 1


def test_port_probe_reports_open_and_names_refusals(ctx, site):
    port = int(site.rsplit(":", 1)[1])
    result = PortProbeTool().run(ToolCall("port_probe", {
        "host": "127.0.0.1", "ports": [port], "timeout": 1.0}), ctx)
    assert result.ok, result.error
    rows = result.output["rows"]
    assert rows[0]["state"] == "open"
    assert result.output["open"] == [port]
    # a port the scope never signed is a refusal, not a scan
    other = PortProbeTool().run(ToolCall("port_probe", {
        "host": "127.0.0.1", "ports": [port + 100], "timeout": 1.0}), ctx)
    assert other.ok
    assert other.output["rows"] == [] and other.output["open"] == []
    assert any("no target in scope" in r["reason"] for r in other.output["refusals"])


def test_port_probe_refuses_a_private_target_when_the_scope_says_no(site, tmp_path):
    scope, _host = saqr._scope_for(site + "/", (int(site.rsplit(":", 1)[1]),), 30)
    scope.allow_private = False
    strict = CallContext(run_id="run-strict", scope=scope, workdir=tmp_path,
                         egress=EgressGuard(scope), evidence=None)
    result = PortProbeTool().run(ToolCall("port_probe", {
        "host": "127.0.0.1", "ports": [int(site.rsplit(":", 1)[1])]}), strict)
    assert result.ok is False
    assert "forbids" in (result.error or "")


def test_wayback_and_rdap_refuse_without_their_tool_hosts(ctx):
    wayback = WaybackUrlsTool().run(ToolCall("wayback_urls", {"domain": "x.test"}), ctx)
    assert wayback.ok is False and "web.archive.org" in (wayback.error or "")
    rdap = RdapTool().run(ToolCall("rdap_lookup", {"domain": "x.test"}), ctx)
    assert rdap.ok is False and "rdap.org" in (rdap.error or "")


# ---- the sweep: the whole first hour, every step recorded ----------------------------------

def test_recon_sweep_records_every_step_and_aggregates(ctx, site, monkeypatch):
    qids = iter(range(1, 100))
    def fake_query(name, qtype, resolver, timeout=3.0):
        qid = next(qids)
        if "saqr-" in name:
            return {"id": qid, "rcode": "NXDOMAIN", "truncated": False, "answers": []}
        if qtype == 1:
            return {"id": qid, "rcode": "NOERROR", "truncated": False, "answers": [
                {"name": name, "type": "A", "ttl": 300, "value": "127.0.0.1"}]}
        if qtype == 2:
            return {"id": qid, "rcode": "NOERROR", "truncated": False, "answers": [
                {"name": name, "type": "NS", "ttl": 300, "value": "ns1." + name}]}
        return {"id": qid, "rcode": "NOERROR", "truncated": False, "answers": []}

    monkeypatch.setattr(rx, "dns_query", fake_query)
    monkeypatch.setattr(rx, "attempt_axfr",
                        lambda zone, ns, timeout=4.0: {"ns": ns, "attempted": True,
                                                       "transferred": False, "records": [],
                                                       "rcode": None, "note": "stubbed"})
    result = ReconSweepTool().run(ToolCall("recon_sweep", {"domain": "127.0.0.1",
                                                           "base_url": site}), ctx)
    assert result.ok, result.error
    summary = result.output["summary"]
    steps = result.output["steps"]

    # the passive HTTP steps ran for real against the fixture
    for name in ("well_known", "tech_fingerprint", "header_audit", "exposure_probe",
                 "live_probe"):
        assert steps[name]["ok"], name
    assert summary["alive_hosts"] == 1
    assert summary["exposed_paths"] == 2           # /.env and /.git/config
    # the archive and the registry never became tool hosts here, and the sweep says so
    assert steps["crtsh_subdomains"]["ok"] is False
    assert steps["wayback_urls"]["ok"] is False
    assert steps["rdap_lookup"]["ok"] is False
    for name in ("crtsh_subdomains", "wayback_urls", "rdap_lookup"):
        assert name in summary["failed_steps"] and summary["failed_steps"][name]
    # DNS ran through the canned resolver and the sweep reports what it learned
    assert steps["dns_records"]["ok"] and summary["subdomains_found"] == 0

    # the sweep wrote its record into the run's evidence chain: HTTP-backed steps as
    # observed facts bound to their exchange, DNS as a derived inference
    facts = list(ctx.evidence.facts.values())
    statements = [f.statement for f in facts]
    assert any("missing" in s and "headers" in s for s in statements)
    assert any("exposed paths" in s for s in statements)
    assert any("resolves to" in s for s in statements)
    kinds = {f.kind for f in facts}
    assert "fact" in kinds and "inference" in kinds


def test_sweep_policy_holds_the_dns_capability():
    """The funnel knows the new capability: passive DNS reads are baseline-allowed."""
    from nawa_core.policy import Policy
    assert Policy().capability_rules.get("net.dns.read") == "allow"
