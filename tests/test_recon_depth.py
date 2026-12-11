"""The recon that maps a surface before touching it: the client's own code, the stack a
response declares, and the run's record as a graph.

Nothing here is inferred from outside the run: the endpoints are strings real responses carried,
the technologies are markers real responses declared, and the graph is built only from what the
run's own evidence holds. The fixture server answers the way a real one would, on the loopback,
inside a signed scope.
"""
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
from nawa_core.tools.recon_tool import (                             # noqa: E402
    JsEndpointsTool, SurfaceGraphTool, TechFingerprintTool)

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
    return CallContext(run_id="run-recon-depth", scope=scope, workdir=tmp_path,
                       egress=EgressGuard(scope, allow_private=True),
                       evidence=EvidenceStore(tmp_path / "evidence"))


def test_js_endpoints_read_what_the_scripts_name(ctx, site):
    result = JsEndpointsTool().run(ToolCall("js_endpoints", {"url": site + "/"}), ctx)
    assert result.ok, result.error
    out = result.output
    scripts = out["scripts"]
    assert [s["src"] for s in scripts] == ["/js/app.js"]
    assert scripts[0]["status"] == 200 and scripts[0]["ok"]

    paths = [row["path"] for row in out["endpoints"]]
    assert "/api/v2/users" in paths
    # the query string is part of what the script names, so it is part of the record
    assert "/api/internal/debug?verbose=1" in paths
    # the absolute URL in the script names the same origin, so it is on the graph with its source
    assert any(row["path"].endswith("/api/v2/export") for row in out["endpoints"])
    users = next(row for row in out["endpoints"] if row["path"] == "/api/v2/users")
    assert users["source"].endswith("/js/app.js")
    assert users["exchange_id"], "the endpoint names the exchange that carried it"

    # credential-shaped strings are signals for a person, never verdicts of their own
    kinds = {row["kind"] for row in out["signals"]}
    assert "aws_access_key_id" in kinds and "jwt" in kinds
    aws = next(row for row in out["signals"] if row["kind"] == "aws_access_key_id")
    assert aws["match_head"] == "AKIAIOSFODNN"
    assert out["signal_count"] == len(out["signals"])

    # the page and the script are exchanges in the run's own evidence store
    assert ctx.evidence.exchanges
    assert all(exchange.run_id == "run-recon-depth" for exchange in ctx.evidence.exchanges.values())


def test_tech_fingerprint_reads_only_what_the_response_declares(ctx, site):
    result = TechFingerprintTool().run(ToolCall("tech_fingerprint", {"url": site + "/session"}), ctx)
    assert result.ok, result.error
    rows = result.output["technologies"]
    names = {row["technology"] for row in rows}
    # PHP comes from two independent places (the header and the cookie), WordPress from the body
    assert "PHP" in names and "WordPress" in names
    php = [row for row in rows if row["technology"] == "PHP"]
    assert {row["evidence"].split()[0] for row in php} == {"header", "cookie"}
    assert all(row["exchange_id"] for row in rows)

    # a response that declares nothing yields no technology: silence is not a verdict
    empty = TechFingerprintTool().run(ToolCall("tech_fingerprint", {"url": site + "/admin"}), ctx)
    assert empty.ok
    assert empty.output["technologies"] == [] or all(
        row["evidence"].startswith(("header", "cookie", "body")) for row in empty.output["technologies"])


def test_surface_graph_is_built_only_from_what_the_run_recorded(ctx, site):
    # the run does its work: two fetches on the record, a fact citing one exchange, a finding on it
    first = JsEndpointsTool().run(ToolCall("js_endpoints", {"url": site + "/"}), ctx)
    assert first.ok
    second = TechFingerprintTool().run(ToolCall("tech_fingerprint", {"url": site + "/session"}), ctx)
    assert second.ok
    exchange_id = first.output["scripts"][0]["exchange_id"]
    fact_id = ctx.evidence.add_fact("run-recon-depth", "the script /js/app.js names /api/v2/users",
                                    source_exchange_id=exchange_id)
    finding_id = ctx.evidence.add_finding("run-recon-depth", "a client script names an internal "
                                          "debug endpoint", severity="medium",
                                          reason="the string is on the record in the exchange",
                                          fact_ids=[fact_id])

    result = SurfaceGraphTool().run(ToolCall("surface_graph", {}), ctx)
    assert result.ok, result.error
    out = result.output
    kinds = {node["kind"] for node in out["nodes"]}
    assert kinds == {"host", "path", "fact", "finding"}
    assert out["node_count"] == len(out["nodes"]) and out["edge_count"] == len(out["edges"])

    host_node = next(node for node in out["nodes"] if node["kind"] == "host")
    assert host_node["label"].startswith("127.0.0.1:")
    paths = [node["label"] for node in out["nodes"] if node["kind"] == "path"]
    assert "/js/app.js" in paths and "/session" in paths and "/" in paths

    edge_kinds = {edge["kind"] for edge in out["edges"]}
    assert edge_kinds == {"exchange", "fact", "finding"}
    fact_edge = next(edge for edge in out["edges"] if edge["kind"] == "fact")
    assert fact_edge["fact_id"] == fact_id
    finding_edge = next(edge for edge in out["edges"] if edge["kind"] == "finding")
    assert finding_edge["finding_id"] == finding_id
    exchange_edge = next(edge for edge in out["edges"]
                         if edge["kind"] == "exchange" and edge["exchange_id"] == exchange_id)
    assert exchange_edge["url"].endswith("/js/app.js")

    # a graph for a run that recorded nothing is an honest empty answer, not a crash
    empty = CallContext(run_id="run-empty", scope=ctx.scope, workdir=ctx.workdir,
                        egress=ctx.egress, evidence=ctx.evidence)
    blank = SurfaceGraphTool().run(ToolCall("surface_graph", {}), empty)
    assert blank.ok and blank.output["nodes"] == [] and blank.output["edges"] == []
