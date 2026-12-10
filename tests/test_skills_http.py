"""The gated-HTTP skills, run for real against a server that answers the way a real one does.

The first test is the one that matters: a step that uses an HTTP method the scope did not authorise
must be refused by the gate, recorded as refused, and leave nothing in the evidence store. The method
is a new way for a request to leave the machine, so its escape test comes before the breadth.

The rest run each shipped skill against the fixture and check both halves: what it must raise, and
what it must stay quiet about.
"""
import json
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))
sys.path.insert(0, str(ROOT / "tests" / "fixtures" / "web"))

from nawa_core.scope import Scope, ScopeTarget  # noqa: E402
from nawa_core.security.runner import engagement_from_scope  # noqa: E402
from nawa_core.skills import runnable  # noqa: E402
from scopeproof.audit import AuditLog  # noqa: E402
from scopeproof.evidence import Store  # noqa: E402
from scopeproof.httpclient import Blocked, GatedClient  # noqa: E402
from scopeproof.scope import ScopeGate  # noqa: E402
import server as web_fixture  # noqa: E402

SKILLS = ROOT / "skills" / "runnable"


@pytest.fixture(scope="module")
def site():
    server, base = web_fixture.serve()
    yield base
    server.shutdown()


def _signed(port, methods=("GET", "HEAD")):
    scope = Scope(id="scope-http-test", name="http skill test", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="127.0.0.1", ports=(port,),
                                       methods=tuple(methods))])
    scope.sign("test", datetime.now(timezone.utc) + timedelta(minutes=10))
    scope.allow_private = True
    return scope


def _wiring(tmp_path, base, methods=("GET", "HEAD")):
    port = int(base.rsplit(":", 1)[1])
    store = Store(str(tmp_path / "evidence.db"))
    audit = AuditLog(str(tmp_path / "audit.jsonl"))
    engagement = engagement_from_scope(_signed(port, methods), "skill-http-test")
    gate = ScopeGate(engagement)
    client = GatedClient(engagement, gate, store, audit)

    def fetch(url, headers, method="GET"):
        try:
            return client.fetch(url, method, extra_headers=headers or None)
        except Blocked as exc:
            decision = getattr(exc, "decision", None)
            raise runnable.Refused("the gate refused " + method + " " + url + ": " +
                                   str(getattr(decision, "reason", "") or exc))

    return {"store": store, "audit": audit, "gate": gate, "fetch": fetch,
            "engagement": engagement, "audit_path": tmp_path / "audit.jsonl"}


def _skill(name):
    for row in runnable.discover(SKILLS):
        if row["skill"] and row["skill"].name == name:
            return row["skill"]
    raise AssertionError("no skill named " + name)


def _run(name, tmp_path, base, inputs=None, methods=("GET", "HEAD")):
    wiring = _wiring(tmp_path, base, methods)
    skill = _skill(name)
    given = dict(inputs or {})
    given.setdefault("target", base + "/")
    result = runnable.run(skill, given, fetch=wiring["fetch"], audit=wiring["audit"],
                          emit=lambda *_: None)
    return result, wiring


def _events(wiring):
    return [json.loads(line) for line in
            wiring["audit_path"].read_text(encoding="utf-8").splitlines() if line.strip()]


# ---------------------------------------------------------------- the scope boundary, method first

def test_a_method_the_scope_did_not_authorise_is_refused_and_recorded(tmp_path, site):
    """The scope-escape test for the method dimension: signed for GET and HEAD, the skill sends
    OPTIONS."""
    result, wiring = _run("http-methods", tmp_path, site)

    assert result["proof_met"] is False, "a refused step is not a covered step"
    refused = [row for row in result["steps"] if not row["ok"]]
    assert [row["id"] for row in refused] == ["options"], result["steps"]
    assert "refused" in refused[0]["why"].lower()
    assert "method OPTIONS is not permitted" in refused[0]["why"], refused[0]["why"]

    # nothing left the machine with OPTIONS: only the baseline exchange is stored
    methods = [row["method"] for row in wiring["store"].exchanges(wiring["engagement"].id)]
    assert methods == ["GET"], methods

    events = _events(wiring)
    refusals = [event for event in events if event.get("event") == "skill_refused"]
    assert refusals, events
    assert refusals[0]["step"] == "options"
    assert "OPTIONS" in refusals[0]["why"]
    assert wiring["audit"].verify()[0] is True


def test_a_host_outside_the_scope_is_refused_and_nothing_is_recorded(tmp_path, site):
    """The host dimension again for the http step, now that steps can carry a method."""
    result, wiring = _run("security-headers", tmp_path, site,
                          inputs={"target": "http://127.0.0.2:" + site.rsplit(":", 1)[1] + "/"})
    assert result["proof_met"] is False
    assert result["ran"] == 0
    assert "not in the authorized scope" in result["steps"][0]["why"]
    assert wiring["store"].exchanges(wiring["engagement"].id) == []
    assert [event for event in _events(wiring) if event.get("event") == "skill_refused"]


def test_a_request_that_never_answered_is_a_step_that_did_not_run(tmp_path, site):
    """A refused connection must not become a page with no security headers."""
    def fetch(url, headers, method="GET"):
        return {"status": None, "note": "transport error: ConnectionRefusedError: refused",
                "resp_body": "", "body_bytes": 0}

    skill = _skill("security-headers")
    result = runnable.run(skill, {"target": site + "/"}, fetch=fetch, emit=lambda *_: None)
    assert result["proof_met"] is False
    assert result["ran"] == 0
    assert result["steps"][0]["why"].startswith("no response: transport error")
    assert result["findings"] == [], result["findings"]


def test_a_comparison_never_raises_from_a_response_that_carried_no_status():
    silent = {"kind": "http", "data": {"step": "baseline", "url": "http://h/", "status": 0,
                                       "resp_headers": {}}}
    probe = runnable.RunnableSkill(
        name="probe", version="1", description="probe",
        inputs=[{"name": "target"}],
        steps=[{"id": "baseline", "tool": "http", "args": {"url": "{target}"}}],
        proof={"kind": "records", "record_kind": "http", "min": 1}, allowed_tools=["http"],
        rule={"kind": "header_check", "step": "baseline", "mode": "absent",
              "headers": [{"name": "content-security-policy"}]})
    comparison = runnable.compare(probe, [silent], {})
    assert comparison["findings"] == []
    assert "never answered" in comparison["why"]


# ---------------------------------------------------------------- the skills themselves

def test_security_headers_raises_the_missing_headers_and_skips_hsts_over_http(tmp_path, site):
    result, wiring = _run("security-headers", tmp_path, site)
    assert result["proof_met"] is True, result["proof_why"]
    titles = sorted(finding["title"] for finding in result["findings"])
    assert titles == ["No content-security-policy header in the response",
                      "No x-content-type-options header in the response"], titles
    assert "strict-transport-security only counts over https" in result["compare_why"], \
        result["compare_why"]
    for finding in result["findings"]:
        assert finding["evidence_ids"], finding
        assert finding["evidence"]["header"] in ("content-security-policy",
                                                "x-content-type-options")
    # a quote must be something the record holds, so an absent header is quoted by the response's
    # own request line rather than by the header that is not there
    assert all(finding["quote"].startswith("GET " + site + "/ HTTP 200")
               for finding in result["findings"]), [f["quote"] for f in result["findings"]]
    assert len(wiring["store"].exchanges(wiring["engagement"].id)) == 1


def test_a_hardened_response_raises_nothing(tmp_path, site):
    result, _ = _run("security-headers", tmp_path, site, inputs={"target": site + "/hardened"})
    assert result["proof_met"] is True
    assert result["findings"] == [], result["findings"]


def test_exposed_paths_raises_only_a_200_and_ignores_a_403(tmp_path, site):
    result, _ = _run("exposed-paths", tmp_path, site, inputs={"target": site})
    assert result["proof_met"] is True, result["proof_why"]
    hit = sorted(finding["matched_at"].rsplit(str(site), 1)[-1] for finding in result["findings"])
    assert hit == ["/.env", "/.git/config"], hit
    assert all(finding["evidence"]["baseline_status"] == 404 for finding in result["findings"])
    assert not any("/actuator/env" in str(finding["matched_at"]) for finding in result["findings"])


def test_the_cli_stores_a_runs_findings_under_the_engagement_its_exchanges_are_in(tmp_path, site):
    """The command line path, end to end: a finding stored under one engagement while its exchange
    sits under another is a broken evidence chain, and the client report cannot resolve it."""
    from nawa_core.cli import saqr

    data_dir = tmp_path / "run"
    code = saqr.main(["skill", "run", "exposed-paths", site, "--allow-private",
                      "--data-dir", str(data_dir), "--minutes", "5"])
    assert code == 0

    from scopeproof.evidence import Store

    store = Store(str(data_dir / "evidence.db"))
    rows = store._conn.execute("SELECT DISTINCT engagement_id FROM exchanges").fetchall()
    engagement_id = rows[0]["engagement_id"]
    assert len(rows) == 1, [row["engagement_id"] for row in rows]
    assert store.integrity(engagement_id) == [], store.integrity(engagement_id)
    stored = store.findings(engagement_id)
    assert len(stored) == 2, stored
    assert all(finding["evidence_ids"] for finding in stored)


def test_the_exposed_path_finding_quotes_what_the_file_answered(tmp_path, site):
    result, _ = _run("exposed-paths", tmp_path, site, inputs={"target": site})
    env = [finding for finding in result["findings"] if finding["matched_at"].endswith("/.env")][0]
    assert env["quote"].startswith("DB_PASSWORD="), env["quote"]
    assert env["severity"] == "high"


def test_http_methods_reads_the_allow_header_when_the_scope_authorises_options(tmp_path, site):
    result, _ = _run("http-methods", tmp_path, site, methods=("GET", "HEAD", "OPTIONS"))
    assert result["proof_met"] is True, result["proof_why"]
    assert len(result["findings"]) == 1, result["findings"]
    finding = result["findings"][0]
    assert "TRACE" in finding["title"]
    assert finding["evidence"]["header"] == "allow"
    assert finding["evidence"]["exchange_id"]


def test_cors_flags_a_reflected_origin_but_not_a_wildcard(tmp_path, site):
    reflected, _ = _run("cors-reflect", tmp_path / "reflected", site,
                        inputs={"target": site + "/api/data"})
    assert reflected["proof_met"] is True
    assert len(reflected["findings"]) == 1, reflected["findings"]
    assert "saqr-probe.example" in reflected["findings"][0]["quote"]

    wildcard, _ = _run("cors-reflect", tmp_path / "wildcard", site,
                       inputs={"target": site + "/api/wild"})
    assert wildcard["proof_met"] is True
    assert wildcard["findings"] == [], wildcard["findings"]


def test_host_header_reflection_needs_the_page_to_echo_the_host(tmp_path, site):
    result, _ = _run("host-header-reflect", tmp_path, site)
    assert result["proof_met"] is True
    assert len(result["findings"]) == 1, result["findings"]
    assert "saqr-probe.example" in result["findings"][0]["quote"]

    quiet, _ = _run("host-header-reflect", tmp_path / "quiet", site,
                    inputs={"target": site + "/hardened"})
    assert quiet["findings"] == [], quiet["findings"]


def test_open_redirect_proves_the_redirect_without_following_it(tmp_path, site):
    result, wiring = _run("open-redirect", tmp_path, site, inputs={"target": site + "/go"})
    assert result["proof_met"] is True, result["proof_why"]
    assert len(result["findings"]) == 1, result["findings"]
    finding = result["findings"][0]
    assert "saqr-probe.example" in finding["quote"]

    variant = [record["data"] for record in result["records"]
               if record["data"]["step"] == "variant"][0]
    assert variant["status"] == 302
    assert variant["resp_headers"]["location"].startswith("https://saqr-probe.example/")
    # the gate refused the next hop, so the client never went there: every exchange in the store is
    # a request to the host in scope, and the injected destination appears only inside the query
    assert variant["exchange_id"]
    stored = wiring["store"].exchange(variant["exchange_id"])
    assert stored is not None
    # the refusal of the next hop is a decision, so it lives in the audit chain rather than in the
    # exchange row: the store keeps what the server answered, the chain keeps what the client decided
    assert variant["redirect_blocked"]["to"].startswith("https://saqr-probe.example/")
    redirects = [event for event in _events(wiring) if event.get("event") == "redirect"]
    assert redirects and redirects[0]["decision"]["allowed"] is False, redirects
    hosts = {urllib.parse.urlsplit(row["url"]).hostname
             for row in wiring["store"].exchanges(wiring["engagement"].id)}
    assert hosts == {"127.0.0.1"}, hosts
    # and one hop is one exchange, not two rows for the same request
    variant_rows = [row for row in wiring["store"].exchanges(wiring["engagement"].id)
                    if "next=" in row["url"]]
    assert len(variant_rows) == 1, [row["url"] for row in variant_rows]


def test_cookie_flags_names_what_is_missing_and_never_the_value(tmp_path, site):
    result, _ = _run("cookie-flags", tmp_path, site, inputs={"target": site + "/account"})
    assert result["proof_met"] is True, result["proof_why"]
    titles = sorted(finding["title"] for finding in result["findings"])
    assert titles == ["The sessionid cookie is set without httponly",
                      "The sessionid cookie is set without samesite"], titles
    assert "secure only counts over https" in result["compare_why"], result["compare_why"]
    for finding in result["findings"]:
        assert "fixture-session-value" not in finding["quote"], finding["quote"]
        assert finding["quote"] == "Set-Cookie: sessionid=", finding["quote"]


def test_directory_listing_needs_the_marker_not_a_200(tmp_path, site):
    result, _ = _run("directory-listing", tmp_path, site, inputs={"target": site})
    assert result["proof_met"] is True, result["proof_why"]
    hits = [finding["matched_at"].rsplit(str(site), 1)[-1] for finding in result["findings"]]
    assert hits == ["/uploads/"], hits
    assert "Index of /" in result["findings"][0]["quote"]
    # /backup/ answered 200 and was not raised, because the marker decides
    assert not any("/backup/" in str(finding["matched_at"]) for finding in result["findings"])


def test_git_exposure_is_the_reference_line_not_a_200(tmp_path, site):
    result, _ = _run("git-exposure", tmp_path, site, inputs={"target": site})
    assert result["proof_met"] is True, result["proof_why"]
    hits = [finding["matched_at"].rsplit(str(site), 1)[-1] for finding in result["findings"]]
    assert hits == ["/.git/HEAD"], hits
    assert result["findings"][0]["quote"] == "ref: refs/heads/main", result["findings"][0]["quote"]
    assert result["findings"][0]["severity"] == "high"


def test_a_marker_in_the_body_of_a_refusal_is_not_an_exposure(tmp_path, site):
    """The status decides before the words do: /gone-git answers 404 carrying the same reference."""
    skill = runnable.RunnableSkill(
        name="git-marker-any-status", version=1, domain="web",
        description="asks for a path that refuses with the marker in the body",
        inputs=[{"name": "target", "kind": "url", "required": True}],
        steps=[{"id": "control", "tool": "http", "args": {"url": "{target}"}},
               {"id": "variant", "tool": "http", "args": {"url": "{target}/gone-git"}}],
        proof={"kind": "records", "record_kind": "http", "min": 2},
        allowed_tools=["http"],
        rule={"kind": "body_marker", "baseline": "control", "step": "variant",
              "markers": ["ref: refs/heads/"], "check_id": "web-git-exposed"})
    assert runnable.lint(skill) == []
    wiring = _wiring(tmp_path, site)
    result = runnable.run(skill, {"target": site}, fetch=wiring["fetch"], audit=wiring["audit"],
                          emit=lambda *_: None)
    assert result["findings"] == [], result["findings"]
    assert "not checked, answered variant 404" in result["compare_why"], result["compare_why"]


def test_phpinfo_is_the_page_not_any_200(tmp_path, site):
    result, _ = _run("phpinfo-exposure", tmp_path, site, inputs={"target": site})
    assert result["proof_met"] is True, result["proof_why"]
    hits = [finding["matched_at"].rsplit(str(site), 1)[-1] for finding in result["findings"]]
    assert hits == ["/phpinfo.php"], hits
    assert "phpinfo()" in result["findings"][0]["quote"]


def test_api_spec_needs_the_document_not_a_200(tmp_path, site):
    result, _ = _run("api-spec-exposure", tmp_path, site, inputs={"target": site})
    assert result["proof_met"] is True, result["proof_why"]
    hits = [finding["matched_at"].rsplit(str(site), 1)[-1] for finding in result["findings"]]
    assert hits == ["/swagger.json"], hits
    assert '"swagger":' in result["findings"][0]["quote"]


def test_server_status_is_the_page_not_a_200(tmp_path, site):
    result, _ = _run("server-status-exposure", tmp_path, site, inputs={"target": site})
    assert result["proof_met"] is True, result["proof_why"]
    hits = [finding["matched_at"].rsplit(str(site), 1)[-1] for finding in result["findings"]]
    assert hits == ["/server-status"], hits
    assert "Apache Server Status" in result["findings"][0]["quote"]


def test_crossdomain_raises_the_wildcard_and_not_a_named_origin(tmp_path, site):
    result, _ = _run("crossdomain-policy", tmp_path, site, inputs={"target": site})
    assert result["proof_met"] is True, result["proof_why"]
    hits = [finding["matched_at"].rsplit(str(site), 1)[-1] for finding in result["findings"]]
    assert hits == ["/crossdomain.xml"], hits
    assert "allow-access-from" in result["findings"][0]["quote"]
    assert result["findings"][0]["severity"] == "low"
    # the Silverlight policy names one origin, so it was read and not raised
    assert "out of 2 checked" in result["compare_why"], result["compare_why"]
