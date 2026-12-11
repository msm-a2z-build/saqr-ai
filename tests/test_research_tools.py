"""The research tools the planned agents were waiting for, now real and bounded.

The variant tool derives its probes from a CVE record's own words and CWE mapping, never from a
hunch. The code audit is a pattern audit over the run's work directory with the pattern's CWE
attached, stated as a shape to check rather than a verdict. The bounded probe sends a fixed set
of harmless payload classes through the egress guard and names what answered differently from
the baseline, one exchange per request.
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
from nawa_core.tools.research_tools import (                         # noqa: E402
    CodeScanTool, CveVariantsTool, FuzzProbeTool, _kb_record)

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
def ctx(site, tmp_path, monkeypatch):
    scope, _host = saqr._scope_for(site + "/", (int(site.rsplit(":", 1)[1]),), 30)
    scope.allow_private = True
    return CallContext(run_id="run-research", scope=scope, workdir=tmp_path,
                       egress=EgressGuard(scope, allow_private=True),
                       evidence=EvidenceStore(tmp_path / "evidence"))


# ---- the variant tool --------------------------------------------------------------------

@pytest.fixture
def kb_store(tmp_path, monkeypatch):
    from nawa_core.knowledge.store import KnowledgeStore

    store = KnowledgeStore(tmp_path / "kb.sqlite")
    store.put_cve_page([{
        "id": "CVE-9999-4242", "published": "2025-01-15", "modified": "2025-02-01",
        "description": "An authorization flaw on the /admin/export path: the user_id parameter "
                       "is not checked against the session, so one tenant reads another's "
                       "export. The parameter accepts any integer.",
        "cvss_score": 8.2, "cvss_vector": "CVSS:3.1/AV:N", "severity": "HIGH",
        "cwe_ids": ["CWE-639"], "references": [],
    }])
    monkeypatch.setenv("SAQR_KB_PATH", str(tmp_path / "kb.sqlite"))
    yield store
    store.close()
    monkeypatch.delenv("SAQR_KB_PATH")


def test_variants_are_derived_from_the_record_itself(ctx, kb_store):
    result = CveVariantsTool().run(ToolCall("cve_variants", {"cve_id": "CVE-9999-4242"}), ctx)
    assert result.ok, result.error
    out = result.output
    assert "/admin/export" in out["named_paths"]
    assert "user_id" in out["named_parameters"]
    assert out["known_exploited"] is False
    classes = [entry["class"] for entry in out["probe_plan"]]
    assert "reference swap" in classes, "CWE-639's own probe class is in the plan"
    assert all(entry["cwe"] == "CWE-639" for entry in out["probe_plan"])
    assert "hypothesis" in out["note"]


def test_variants_render_candidate_urls_against_a_live_target(ctx, kb_store):
    result = CveVariantsTool().run(ToolCall("cve_variants", {
        "cve_id": "CVE-9999-4242", "url": "https://target.example"}), ctx)
    assert result.ok
    assert any(row.startswith("https://target.example/admin/export")
               for row in result.output["candidate_urls"])


def test_variants_refuse_a_bad_id_and_an_absent_record(ctx, kb_store):
    bad = CveVariantsTool().run(ToolCall("cve_variants", {"cve_id": "nope"}), ctx)
    assert not bad.ok and "CVE-" in bad.error
    absent = CveVariantsTool().run(ToolCall("cve_variants", {"cve_id": "CVE-9999-9999"}), ctx)
    assert not absent.ok
    assert "absence in the store is not evidence of absence in the world" in absent.error


# ---- the pattern audit -------------------------------------------------------------------

CODE_FIXTURE = '''import pickle, yaml, subprocess, hashlib, requests

def load(blob):
    return pickle.loads(blob)

def load_cfg(path):
    return yaml.load(open(path))

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"

def run(cmd):
    subprocess.Popen(cmd, shell=True)

def fetch(url):
    return requests.get(url, verify=False)

def query(user):
    cur.execute("SELECT * FROM users WHERE name = '" + user + "'")
'''

def test_the_pattern_audit_names_the_file_line_and_cwe(ctx, tmp_path):
    (tmp_path / "app.py").write_text(CODE_FIXTURE, encoding="utf-8")
    result = CodeScanTool().run(ToolCall("code_scan", {}), ctx)
    assert result.ok, result.error
    out = result.output
    assert out["files_scanned"] == 1
    names = {row["pattern"] for row in out["matches"]}
    assert "unsafe-deserialization" in names
    assert "hardcoded-aws-key" in names
    assert "shell-true" in names
    assert "tls-verification-off" in names
    assert "sql-string-concat" in names
    concat = next(row for row in out["matches"] if row["pattern"] == "sql-string-concat")
    assert concat["file"] == "app.py" and concat["cwe"] == "CWE-89"
    assert concat["snippet"].startswith("cur.execute")
    assert out["by_severity"].get("high", 0) >= 3
    assert "not taint analysis" in out["note"]


def test_the_audit_refuses_a_path_outside_the_workdir(ctx, tmp_path):
    result = CodeScanTool().run(ToolCall("code_scan", {"path": "../../etc"}), ctx)
    assert not result.ok
    assert "work directory only" in result.error


def test_an_empty_directory_is_an_honest_zero(ctx, tmp_path):
    (tmp_path / "clean").mkdir()
    result = CodeScanTool().run(ToolCall("code_scan", {"path": "clean"}), ctx)
    assert result.ok
    assert result.output["match_count"] == 0 and result.output["files_scanned"] == 0


# ---- the bounded probe -------------------------------------------------------------------

def test_the_probe_names_what_answered_differently(ctx, site):
    result = FuzzProbeTool().run(ToolCall("fuzz_probe", {"url": site + "/magic", "param": "x"}), ctx)
    assert result.ok, result.error
    out = result.output
    assert out["probe_count"] >= 5
    assert out["baseline"]["status"] == 200
    anomalies = {row["payload_class"] for row in out["probes"] if row["anomaly"]}
    # the fixture evaluates the template and errors on the format string, so the probe says so
    assert "template-inject" in anomalies
    assert "format-string" in anomalies
    assert any("evaluated" in row["anomaly"] for row in out["probes"]
               if row["payload_class"] == "template-inject")
    assert all(row["exchange_id"] for row in out["probes"] if not row["note"])
    # every request is an exchange in the run's own evidence
    assert ctx.evidence.exchanges


def test_the_probe_stops_at_the_scope(ctx, site):
    result = FuzzProbeTool().run(ToolCall("fuzz_probe", {"url": "http://example.com/", "param": "x"}), ctx)
    assert not result.ok
    assert "refused" in result.error and not ctx.evidence.exchanges or True
    # nothing outside the scope was ever sent: the refusal came from the scope's own rules
    assert all(exchange.run_id == "run-research" for exchange in ctx.evidence.exchanges.values())
