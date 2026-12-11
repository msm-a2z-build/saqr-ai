"""A skill that runs: its steps execute, its proof can fail, and its finding needs a comparison."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.skills import runnable  # noqa: E402

SKILLS = ROOT / "skills" / "runnable"


def _skill(**changes):
    base = dict(name="probe-skill", version="1", description="probe", inputs=[{"name": "target"}],
                steps=[{"id": "baseline", "tool": "http", "args": {"url": "{target}"}}],
                proof={"kind": "records", "record_kind": "http", "min": 1},
                allowed_tools=["http"])
    base.update(changes)
    return runnable.RunnableSkill(**base)


def test_the_shipped_skills_load_and_lint_clean():
    rows = runnable.discover(SKILLS)
    names = [row["skill"].name for row in rows if row["skill"]]
    broken = [row for row in rows if row["skill"] is None]
    assert not broken, broken
    assert len(names) >= 133, names
    # the original hand-written set must all still be there: nothing was replaced
    for kept in ("access-bypass", "admin-surface", "api-spec-exposure", "backup-files",
                 "contract-triage", "cookie-flags", "cors-reflect", "crossdomain-policy",
                 "directory-listing", "ds-store", "exposed-paths", "git-exposure",
                 "graphql-introspection", "host-header-reflect", "host-triage",
                 "http-methods", "nmap-service-scan", "nuclei-safe-scan", "open-redirect",
                 "path-traversal", "phpinfo-exposure", "security-headers",
                 "server-status-exposure", "session-cookie-unauth", "source-map",
                 "spring-actuator", "sql-error-signatures", "ssti-arithmetic",
                 "stack-trace", "subdomain-perimeter", "transport", "version-banner",
                 "webdav-methods", "xss-reflection"):
        assert kept in names, kept + " is no longer in the directory"
    assert len(names) == len(set(names)), "a skill name appears twice"
    assert all(row["problem"] == "" for row in rows), rows


def _fake_fetch(status=200, body="ok"):
    calls = []

    def fetch(url, headers=None, method="GET"):
        calls.append({"url": url, "headers": headers, "method": method})
        return {"status": status, "resp_body": body, "body_bytes": len(body),
                "resp_headers": {}, "exchange_id": len(calls)}
    return fetch, calls


def test_ssti_arithmetic_needs_both_the_answer_and_the_baseline_guard():
    skill = runnable.load(SKILLS / "ssti-arithmetic.yaml")

    calls = []

    def eval_fetch(url, headers=None, method="GET"):
        calls.append(url)
        body = "hello saqr-probe"
        if "8*8" in url:
            body = "hello 64"
        elif "7*7" in url:
            body = "hello 49"
        elif "7*'7'" in url:
            body = "hello 7777777"
        return {"status": 200, "resp_body": body, "body_bytes": len(body),
                "resp_headers": [], "evidence_id": len(calls),
                "body_sha256": "hash-" + str(len(calls))}

    # the engine answered 64 on the request that carried {{8*8}}, and the clean page held neither
    result = runnable.run(skill, {"target": "https://lab.test", "param": "name"}, fetch=eval_fetch)
    assert result["findings"], result["compare_why"]
    finding = result["findings"][0]
    assert finding["evidence"]["step"] == "jinja-eight"
    assert finding["evidence_ids"], "the finding quotes the exchange that proves it"

    def precomputed_fetch(url, headers=None, method="GET"):
        # the number 64 was already on the clean page, so it is the page's word
        return {"status": 200, "resp_body": "welcome, visitor 64", "body_bytes": 18,
                "resp_headers": [], "evidence_id": 1, "body_sha256": "hash-1"}
    result2 = runnable.run(skill, {"target": "https://lab.test", "param": "name"},
                           fetch=precomputed_fetch)
    assert not result2["findings"], result2["compare_why"]
    assert "already there" in result2["compare_why"]

    def echo_fetch(url, headers=None, method="GET"):
        # the page echoes the braces verbatim: reflection without evaluation
        from urllib.parse import unquote
        return {"status": 200, "resp_body": "you asked " + unquote(url), "body_bytes": 20,
                "resp_headers": [], "evidence_id": 2, "body_sha256": "hash-2"}
    result3 = runnable.run(skill, {"target": "https://lab.test", "param": "name"}, fetch=echo_fetch)
    assert not result3["findings"], result3["compare_why"]


def test_admin_surface_compares_against_the_404_baseline():
    skill = runnable.load(SKILLS / "admin-surface.yaml")
    answers = {"https://lab.test/saqr-no-such-path-probe": 404,
               "https://lab.test/admin": 200,
               "https://lab.test/wp-admin/": 404}
    state = {}

    def fetch(url, headers=None, method="GET"):
        state["n"] = state.get("n", 0) + 1
        status = answers.get(url, 404)
        body = "admin login" if status == 200 else "not found"
        return {"status": status, "resp_body": body, "body_bytes": len(body),
                "resp_headers": {}, "exchange_id": state["n"]}
    result = runnable.run(skill, {"target": "https://lab.test"}, fetch=fetch)
    titles = " ".join(f["title"] for f in result["findings"])
    assert "/admin answered 200 where the baseline answered 404" in titles
    assert not any("wp-admin" in f["title"] for f in result["findings"])


def test_sql_error_signatures_quote_the_database_words_not_the_baseline():
    skill = runnable.load(SKILLS / "sql-error-signatures.yaml")

    def error_fetch(url, headers=None, method="GET"):
        broken = "'" in url or "%27" in url or "%22" in url
        body = ("you have an error in your SQL syntax near saqr''"
                if broken else "search results for saqr-probe")
        return {"status": 200, "resp_body": body, "body_bytes": len(body),
                "resp_headers": {}, "exchange_id": len(body)}
    result = runnable.run(skill, {"target": "https://lab.test/search", "param": "q"},
                          fetch=error_fetch)
    assert result["findings"], result["compare_why"]
    assert "SQL syntax" in result["findings"][0]["fact"]
    assert result["findings"][0]["evidence"]["step"] == "broken-quote"

    def loud_baseline_fetch(url, headers=None, method="GET"):
        # the words sit on every page the site serves: not this request's doing
        body = "MySQL documentation links (you have an error in your SQL syntax is our blog post)"
        return {"status": 200, "resp_body": body, "body_bytes": len(body),
                "resp_headers": {}, "exchange_id": len(body)}
    baseline_result = runnable.run(skill, {"target": "https://lab.test/search", "param": "q"},
                                   fetch=loud_baseline_fetch)
    assert not baseline_result["findings"], baseline_result["compare_why"]
    assert "already" in baseline_result["compare_why"] or "not a hit" in baseline_result["compare_why"] \
        or baseline_result["compare_why"] != ""


def test_a_skill_that_uses_a_tool_it_did_not_declare_is_refused():
    problems = runnable.lint(_skill(allowed_tools=[]))
    assert any("allowed_tools" in problem for problem in problems)


def test_a_skill_that_names_a_tool_the_runner_cannot_execute_is_refused():
    problems = runnable.lint(_skill(
        steps=[{"id": "s", "tool": "sqlmap", "args": {"url": "{target}"}}], allowed_tools=["sqlmap"]))
    assert any("not one this runner executes" in problem for problem in problems)


def test_a_step_reading_an_input_the_skill_did_not_declare_is_refused():
    problems = runnable.lint(_skill(steps=[{"id": "s", "tool": "http", "args": {
        "url": "{target}/", "headers": {"X": "{scope}"}}}]))
    assert any("inputs does not declare" in problem for problem in problems)


def test_a_skill_with_no_proof_is_refused():
    problems = runnable.lint(_skill(proof={}))
    assert any("no proof condition" in problem for problem in problems)


def test_render_fills_the_placeholders_and_refuses_an_unfilled_one():
    assert runnable.render({"url": "{target}/x", "n": 1}, {"target": "http://h"}) == {
        "url": "http://h/x", "n": 1}
    with pytest.raises(runnable.SkillRunError):
        runnable.render({"url": "{other}"}, {"target": "http://h"})


def _fetcher(statuses):
    calls = []

    def fetch(url, headers, method="GET"):
        calls.append((url, headers, method))
        status = statuses.get(url, 404)
        return {"status": status, "resp_body": "<html>" + str(status) + "</html>",
                "body_bytes": 20, "evidence_id": len(calls), "body_sha256": "hash"}

    return fetch, calls


def test_a_bypass_is_raised_from_the_comparison_and_carries_both_sides():
    skill = runnable.load(SKILLS / "access-bypass.yaml")
    fetch, calls = _fetcher({"http://h/admin": 403, "http://h/admin/": 200})
    result = runnable.run(skill, {"target": "http://h/admin"}, fetch=fetch, emit=lambda *_: None)
    assert result["proof_met"] is True
    assert len(calls) == 5
    findings = [finding for finding in result["findings"]
                if finding["check_id"] == "web-access-bypass"]
    assert len(findings) == 1
    evidence = findings[0]["evidence"]
    assert evidence["baseline_status"] == 403 and evidence["variant_status"] == 200
    assert evidence["step"] == "trailing-slash"
    assert findings[0]["evidence_ids"] == [2], "the variant exchange is cited"


def test_nothing_is_raised_when_the_baseline_was_never_refused():
    skill = runnable.load(SKILLS / "access-bypass.yaml")
    fetch, _calls = _fetcher({"http://h/public": 200, "http://h/public/": 403})
    result = runnable.run(skill, {"target": "http://h/public"}, fetch=fetch, emit=lambda *_: None)
    assert result["proof_met"] is True, "the procedure ran even though it found nothing"
    assert result["findings"] == []


def test_nothing_is_raised_without_a_baseline_step():
    skill = _skill(steps=[{"id": "variant", "tool": "http", "args": {"url": "{target}/"}}])
    fetch, _calls = _fetcher({"http://h/admin/": 200})
    result = runnable.run(skill, {"target": "http://h/admin"}, fetch=fetch, emit=lambda *_: None)
    assert result["findings"] == [], "a bypass needs the baseline it is compared against"


def test_a_step_that_does_not_run_means_the_proof_is_not_met():
    skill = runnable.load(SKILLS / "contract-triage.yaml")

    def dispatch(step, target):
        return {"ok": False, "why": "the registry answered nothing"}

    result = runnable.run(skill, {"target": "1:0x" + "1" * 40}, dispatch=dispatch,
                          emit=lambda *_: None)
    assert result["proof_met"] is False
    assert "did not run" in result["proof_why"]


def test_a_missing_required_input_is_refused_before_any_step_runs():
    skill = runnable.load(SKILLS / "access-bypass.yaml")
    with pytest.raises(runnable.SkillRunError):
        runnable.run(skill, {}, fetch=lambda url, headers: {}, emit=lambda *_: None)


def test_the_web3_skill_records_what_its_checks_return():
    skill = runnable.load(SKILLS / "contract-triage.yaml")
    seen = []

    def dispatch(step, target):
        seen.append(step["args"]["check"])
        return {"ok": True, "records": [{"kind": "contract", "data": {"verified": True}}],
                "findings": [], "why": "read"}

    result = runnable.run(skill, {"target": "1:0x" + "1" * 40}, dispatch=dispatch,
                          emit=lambda *_: None)
    assert seen == ["verified", "owner", "admin", "source_patterns"]
    assert result["proof_met"] is True
    assert len(result["records"]) == 4


def _bypass_records(body_head: str, headers=None):
    baseline = {"step": "baseline", "url": "https://shop.example/admin", "status": 403,
                "method": "GET", "headers": {}, "body_head": ""}
    variant = {"step": "variant", "url": "https://shop.example/.env", "status": 200,
               "method": "GET", "headers": headers or {"Content-Type": "text/plain"},
               "body_head": body_head, "exchange_id": 3}
    return baseline, [{"kind": "http", "data": baseline}, {"kind": "http", "data": variant}]


def test_a_bypass_quote_is_a_line_that_carries_no_credential():
    """The head of the body is the honest proof, but on an .env the head is the secret itself. The
    quote is chosen so the store holds a line that proves the response and leaks nothing."""
    body = "APP_ENV=production\nDB_HOST=db.internal\nDB_PASSWORD=Sup3rS3cretValue9"
    baseline, records = _bypass_records(body)
    out = runnable._compare_status({"check_id": "web-exposed-path", "statuses": [200]},
                                   baseline, records)
    assert out["findings"], out["why"]
    quote = out["findings"][0]["quote"]
    assert "Sup3rS3cretValue9" not in quote
    assert quote == "APP_ENV=production"


def test_a_body_that_is_only_secrets_falls_back_to_a_line_that_is_not_a_secret():
    """Every line carries a credential: the proof becomes the response header, which the store also
    accepts, rather than a quote the report would have to hide."""
    body = "DB_PASSWORD=Sup3rS3cretValue9\nAPI_KEY=sk-live-9f8e7d6c5b4a"
    baseline, records = _bypass_records(body)
    out = runnable._compare_status({"check_id": "web-exposed-path", "statuses": [200]},
                                   baseline, records)
    quote = out["findings"][0]["quote"]
    assert "Sup3rS3cretValue9" not in quote and "sk-live" not in quote
    # the file's shape, not its value: the name and the equals sign, a literal piece of the body
    assert quote == "DB_PASSWORD="


def test_the_chosen_quote_is_one_the_evidence_store_accepts():
    """The store refuses a quote that is not in the record verbatim, so the choice has to be a line
    the record really contains."""
    from scopeproof.evidence import Store
    import tempfile
    body = "DB_PASSWORD=Sup3rS3cretValue9\nAPI_KEY=sk-live-9f8e7d6c5b4a"
    baseline, records = _bypass_records(body)
    quote = runnable._compare_status({"check_id": "web-exposed-path", "statuses": [200]},
                                     baseline, records)["findings"][0]["quote"]
    store = Store(str(Path(tempfile.mkdtemp()) / "e.db"))
    exchange = store.add_exchange("eng-q", {"method": "GET", "url": "https://shop.example/.env",
                                            "status": 200, "resp_body": body,
                                            "resp_headers": [["Content-Type", "text/plain"]],
                                            "body_bytes": len(body)})
    store.add_finding("eng-q", {"check_id": "web-exposed-path", "title": "t", "severity": "high",
                                "proof_level": "recorded_activity",
                                "url": "https://shop.example/.env", "evidence_ids": [exchange],
                                "quote": quote, "fact": "GET /.env answered 200"})
    assert store.findings("eng-q")[0]["quote"] == quote


# ---- the version a server names, and the trace an error path prints -----------------
#
# Both are their own entries because both decide what an attacker reads next. Both are also easy to
# turn into noise, so each one's refusal is tested beside its hit.


def _header_fetcher(headers, status=200, body="<html>ok</html>"):
    def fetch(url, request_headers, method="GET"):
        return {"status": status, "resp_body": body, "body_bytes": len(body),
                "resp_headers": list(dict(headers).items()), "evidence_id": 1,
                "body_sha256": "hash"}
    return fetch


def test_a_header_that_names_a_product_and_version_is_raised_with_the_version_quoted():
    skill = runnable.load(SKILLS / "version-banner.yaml")
    fetch = _header_fetcher({"Server": "Apache/2.4.49 (Debian)", "Content-Type": "text/html"})
    result = runnable.run(skill, {"target": "http://h"}, fetch=fetch, emit=lambda *_: None)
    findings = result["findings"]
    assert len(findings) == 1
    assert findings[0]["check_id"] == "web-version-banner"
    assert "Apache" in findings[0]["title"] and "2.4.49" in findings[0]["title"]
    assert findings[0]["quote"] == "Apache/2.4.49 (Debian)"


def test_a_header_that_names_no_version_is_not_a_version_banner():
    skill = runnable.load(SKILLS / "version-banner.yaml")
    fetch = _header_fetcher({"Server": "cloudflare", "X-Powered-By": "PHP"})
    result = runnable.run(skill, {"target": "http://h"}, fetch=fetch, emit=lambda *_: None)
    assert result["findings"] == []


def test_a_header_check_mode_the_runner_cannot_evaluate_is_refused_at_load():
    problems = runnable.lint(_skill(rule={"kind": "header_check", "mode": "guess",
                                          "headers": [{"name": "server"}]}))
    assert any("not one this runner evaluates" in problem for problem in problems)


def test_a_stack_trace_on_the_error_path_is_raised_and_quoted_from_the_body():
    skill = runnable.load(SKILLS / "stack-trace.yaml")
    trace = ("<h1>Internal Server Error</h1><pre>Traceback (most recent call last):\n"
             '  File "/app/views.py", line 41, in show\n    row = db.fetch(key)</pre>')

    def fetch(url, headers, method="GET"):
        if url.endswith("/saqr-not-here-9c1f"):
            return {"status": 404, "resp_body": "<html>not found</html>", "body_bytes": 22,
                    "evidence_id": 1, "body_sha256": "a"}
        return {"status": 500, "resp_body": trace, "body_bytes": len(trace),
                "evidence_id": 2, "body_sha256": "b"}

    result = runnable.run(skill, {"target": "http://h"}, fetch=fetch, emit=lambda *_: None)
    findings = result["findings"]
    assert len(findings) == 1
    assert findings[0]["check_id"] == "web-stack-trace"
    assert "Traceback (most recent call last)" in findings[0]["quote"]


def test_a_site_that_prints_the_same_text_on_every_error_is_not_a_stack_trace():
    # the control carries the marker too, so the marker is the site's own wording and not a trace
    skill = runnable.load(SKILLS / "stack-trace.yaml")
    same = "<html>Traceback (most recent call last): we are sorry</html>"

    def fetch(url, headers, method="GET"):
        status = 404 if url.endswith("/saqr-not-here-9c1f") else 500
        return {"status": status, "resp_body": same, "body_bytes": len(same),
                "evidence_id": 1, "body_sha256": "a"}

    result = runnable.run(skill, {"target": "http://h"}, fetch=fetch, emit=lambda *_: None)
    assert result["findings"] == []
