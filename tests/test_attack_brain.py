"""The attack brain's tests: the reading, the aim, and the wall.

Each test checks the honesty contract, not just the mechanics:

  * the reading stamps every fact with file and line, and an empty directory
    says it found nothing instead of inventing a stack;
  * the generator aims from the situation — a named backend changes the
    payloads, a named wall changes their shape, and every mutation names its
    operator;
  * the wall module claims a bypass only on the diff rule, and the fake fetch
    records every request so the test can prove the gate saw them all.
"""
from __future__ import annotations

import pytest

from nawa_core.understanding import understand
from nawa_core.payloads import generate, for_codemap
from nawa_core.payloads.mutate import mutate, compose
from nawa_core.waf import (WafProfile, attempt_bypasses, detect,
                           detect_passive, probe_differs)


# ---- fixtures ---------------------------------------------------------------

@pytest.fixture
def code_root(tmp_path):
    """A tiny mixed-language target: a flask app with a php file next to it."""
    app = tmp_path / "app.py"
    app.write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "@app.route('/search', methods=['GET'])\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    db = sqlite3.connect('x.db')\n"
        "    rows = db.execute('SELECT * FROM t WHERE name=' + q)\n"
        "    return str(rows)\n",
        encoding="utf-8")
    shell = tmp_path / "run.php"
    shell.write_text(
        "<?php\n"
        "$cmd = $_GET['c'];\n"
        "system('ls ' . $cmd);\n"
        "$conn = mysqli_connect('db');\n"
        "$r = mysqli_query($conn, 'SELECT * FROM u WHERE id=' . $_GET['id']);\n",
        encoding="utf-8")
    return tmp_path


class FakeResp:
    def __init__(self, status, text="ok", headers=None):
        self.status = status
        self.text = text
        self.headers = headers or {}
        self.ok = True
        self.refused_reason = ""
        self.final_url = ""
        self.body_sha256 = ""


class RecordingFetch:
    """A gated-fetch fake: blocks the malicious shapes like a wall would, and
    remembers every URL it was asked to send, so tests can audit the traffic."""

    def __init__(self, blocked_markers=("passwd", "%7b%7b", "{{")):
        self.requests: list[str] = []
        self.blocked_markers = tuple(m.lower() for m in blocked_markers)

    def __call__(self, method, url, headers=None, content=None):
        self.requests.append(url)
        low = url.lower()
        if any(m in low for m in self.blocked_markers):
            return FakeResp(403, "Attention Required | Cloudflare",
                            {"cf-ray": "8abc", "server": "cloudflare"})
        return FakeResp(200, "hello")


# ---- the reading ------------------------------------------------------------

class TestUnderstanding:
    def test_reads_stack_endpoints_sources_sinks_with_provenance(self, code_root):
        cm = understand(code_root)
        assert cm.files_scanned == 2
        assert cm.files_by_language.get("python") == 1
        assert cm.files_by_language.get("php") == 1
        assert any("flask" in f["name"] for f in cm.stack.frameworks)
        paths = [e.path for e in cm.endpoints]
        assert "/search" in paths
        search = next(e for e in cm.endpoints if e.path == "/search")
        assert search.method == "GET"
        assert search.file.endswith("app.py")
        assert search.line >= 1
        assert "q" in search.params
        fams = cm.families()
        assert "sqli" in fams and "cmdi" in fams
        sink = next(s for s in cm.sinks if s.family == "sqli" and s.language == "python")
        assert "execute" in sink.pattern
        assert sink.file and sink.line > 0

    def test_empty_directory_honestly_reports_nothing(self, tmp_path):
        (tmp_path / "empty").mkdir()
        cm = understand(tmp_path / "empty")
        assert cm.files_scanned == 0
        assert cm.sinks == [] and cm.endpoints == []
        assert any("no source files" in n for n in cm.notes)

    def test_missing_root_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            understand(tmp_path / "nope")

    def test_synthesis_names_the_facts(self, code_root):
        text = understand(code_root).synthesis()
        assert "files scanned: 2" in text
        assert "sinks found" in text

    def test_skips_dependency_dirs(self, code_root):
        depdir = code_root / "node_modules"
        depdir.mkdir()
        (depdir / "dep.js").write_text("app.get('/x', h)", encoding="utf-8")
        (code_root / "real.js").write_text("app.get('/y', h)", encoding="utf-8")
        cm = understand(code_root)
        assert cm.files_by_language.get("javascript") == 1
        assert any(e.path == "/y" for e in cm.endpoints)
        assert not any(e.path == "/x" for e in cm.endpoints)


# ---- the aim ----------------------------------------------------------------

class TestGenerator:
    def test_backend_changes_the_battery(self):
        mysql = generate("sqli", backend="mysql", evade=False)
        pg = generate("sqli", backend="postgres", evade=False)
        mysql_vals = " ".join(p.value for p in mysql.payloads)
        pg_vals = " ".join(p.value for p in pg.payloads)
        assert "SLEEP(4)" in mysql_vals and "pg_sleep" not in mysql_vals
        assert "pg_sleep" in pg_vals

    def test_wall_warp_changes_shapes_and_names_operators(self):
        plain = generate("sqli", backend="unknown", evade=False)
        walled = generate("sqli", backend="unknown", waf="cloudflare", max_per_family=60)
        plain_vals = {p.value for p in plain.payloads}
        assert any("/" in p.vector for p in walled.payloads), "mutations carry their operator"
        assert any(p.value != b for p, b in zip(walled.payloads[1:7],
                   [x.value for x in plain.payloads])), "warped variants differ from base"
        assert all(p.signal for p in walled.payloads)

    def test_unknown_family_is_refused_not_guessed(self):
        with pytest.raises(ValueError):
            generate("telepathy")

    def test_codemap_battery_only_sends_families_the_code_calls_for(self, code_root):
        cm = understand(code_root)
        plans = for_codemap(cm, waf="none", evade=False)
        fams = [p.family for p in plans]
        assert "sqli" in fams and "cmdi" in fams
        assert "xxe" not in fams, "the code never parses xml; the battery does not include it"

    def test_empty_reading_falls_back_honestly(self, tmp_path):
        from nawa_core.understanding.model import CodeMap
        cm = CodeMap()
        plans = for_codemap(cm, evade=False)
        assert plans and plans[0].aimed.get("note", "").startswith("code reading found no sinks")


# ---- the warp layer ---------------------------------------------------------

class TestMutate:
    def test_every_variant_names_its_operator(self):
        variants = mutate("' UNION SELECT 1", waf_name="cloudflare")
        assert variants
        for m in variants:
            assert m.op and m.value and m.note
            assert m.value != "' UNION SELECT 1"

    def test_compose_produces_two_layer_notes(self):
        variants = compose("' OR 1=1", waf_name="generic", max_variants=12)
        two = [m for m in variants if "+" in m.op]
        assert two, "composed variants exist"

    def test_strategies_differ_per_wall(self):
        from nawa_core.payloads.mutate import WAF_STRATEGIES
        assert WAF_STRATEGIES["cloudflare"] != WAF_STRATEGIES["modsecurity"]


# ---- the wall ---------------------------------------------------------------

class TestWafDetection:
    def test_passive_names_cloudflare_from_its_own_headers(self):
        p = detect_passive(403, {"cf-ray": "8a1"}, "Attention Required")
        assert p and p.name == "cloudflare" and p.confidence == "passive"

    def test_active_block_pair_proves_the_baseline(self):
        f = RecordingFetch()
        profile = detect("https://t.example/search", f)
        assert profile.name == "cloudflare"
        assert profile.confidence == "active"
        assert "403" in profile.blocked_baseline
        assert len(f.requests) >= 4, "control, benign, and two malicious probes"
        assert any("saqr-waf-benign-probe" in u for u in f.requests)

    def test_no_wall_is_recorded_as_none_not_guessed(self):
        f = RecordingFetch(blocked_markers=())
        profile = detect("https://t.example/search", f)
        assert profile.name == "none"
        assert profile.confidence == "active"

    def test_gate_refusal_stops_everything(self):
        class Refused:
            ok = False
            refused_reason = "outside scope"
            status = 0
            headers = {}
            text = ""

        def refused_fetch(method, url, headers=None, content=None):
            return Refused()

        profile = detect("https://t.example/", refused_fetch)
        assert profile.name == "unknown"
        assert "outside scope" in profile.evidence[0]


class TestWafBypass:
    def test_bypass_claimed_only_on_the_diff_rule(self):
        assert probe_differs(200, 403, 200) is True
        assert probe_differs(403, 403, 200) is False   # still blocked
        assert probe_differs(200, 200, 200) is False   # no baseline block: nothing to bypass
        assert probe_differs(200, 403, 500) is False   # control broken: no proof

    def test_attempts_record_technique_and_verdict(self):
        f = RecordingFetch(blocked_markers=("{{",))
        # the wall blocks the raw template brace but the double-encoded shape
        # (%7B%7B) reaches it unblocked — the encoding beat the wall, and the
        # report says which technique did it
        report = attempt_bypasses(
            "https://t.example/a", "q", "{{7*7}}", "cloudflare", f,
            baseline_status=403, control_status=200, max_attempts=10)
        assert report.waf == "cloudflare"
        assert len(report.attempts) >= 2
        assert report.attempts[0].technique == "plain"
        assert report.attempts[0].verdict == "blocked"
        assert report.any_bypass, "the encoded variant lands where the raw one was blocked"
        for a in report.bypassed:
            assert a.verdict == "bypassed" and a.status < 400

    def test_every_request_went_through_the_one_fetch(self):
        f = RecordingFetch()
        attempt_bypasses("https://t.example/a", "q", "1' OR '1'='1", "generic", f,
                         baseline_status=403, control_status=200, max_attempts=8)
        assert f.requests, "the gated fetch saw every request"
        assert all(u.startswith("https://t.example/a") for u in f.requests), \
            "no request left the target"

    def test_header_lane_runs_separately(self):
        from nawa_core.waf import header_rotations
        f = RecordingFetch(blocked_markers=())
        attempts = header_rotations("https://t.example/", f, max_attempts=4)
        assert 1 <= len(attempts) <= 4
        assert all(a.technique == "header-rotation" for a in attempts)


class TestWafProfile:
    def test_profile_serializes_for_the_report(self):
        p = WafProfile(name="cloudflare", confidence="active",
                       evidence=["status 403"], blocked_baseline="status 403 page")
        d = p.to_dict()
        assert d["name"] == "cloudflare" and d["confidence"] == "active"
        assert isinstance(d["evidence"], list)
