"""Active tests: a small, fixed set of requests that a person approves one by one.

Every test here is a single, harmless probe against one URL that is already in
scope. None of them changes server state, extracts data, guesses a credential or
replays a known attack. Each one sends a marker the tester invents, reads what
came back, and records the exchange as evidence.

A test cannot run on its own: `plans.run_approved` only executes proposals a
named person approved, and it re-checks the frozen request list first. There is
no "run everything" path that skips approval, and adding a test means editing
this file, which is not something the tool does for itself.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
from dataclasses import dataclass
from typing import Callable

QUOTE_CAP = 320
MARKER = "<spx7Qz9>"
ORIGIN_PROBE = "https://scopeproof.invalid"
REDIRECT_PROBE = "https://scopeproof.invalid/redirect-target"

SQL_SIGNATURES = (
    "you have an error in your sql syntax",
    "unterminated quoted string",
    "syntax error at or near",
    "sqlite3::",
    "mysql_fetch",
    "ora-01",
    "pg_query",
    "odbc sql server driver",
    "system.data.sqlclient",
    "sqlstate[",
)

SENSITIVE_PATHS = (
    ("/.git/config", "[core]", "the repository's git configuration"),
    ("/.env", None, "an environment file"),
    ("/server-status", "apache server status", "the Apache server status page"),
    ("/backup.zip", None, "an archive of the site"),
)


@dataclass
class ActiveTest:
    id: str
    check_id: str
    title: str
    sends: str
    expected: str
    safe_because: str
    risk: str
    changes_state: bool
    applies: Callable[[object, dict], str]
    build: Callable[[object, dict], list]
    analyze: Callable[[list], list]
    summarize: Callable[[list], str]


# ---- helpers ---------------------------------------------------------
def _header(record: dict, name: str) -> str:
    from .planner import header_pairs

    for key, value in header_pairs(record.get("resp_headers")):
        if key.lower() == name.lower():
            return value
    return ""


def _quote_around(body: str, needle: str, before: int = 40, after: int = 60) -> str:
    index = body.find(needle)
    if index < 0:
        return ""
    start = max(0, index - before)
    text = body[start:index + len(needle) + after].strip()
    return text[:QUOTE_CAP]


def _finding(check_id, title, severity, fact, inference, remediation, quote, record,
             source, plan=None):
    finding = {
        "check_id": check_id,
        "title": title,
        "severity": severity,
        "fact": fact,
        "inference": inference,
        "description": inference,
        "remediation": remediation,
        "quote": quote,
        "proof_level": "recorded_activity",
        "source": source,
        "url": record.get("url"),
        "evidence_ids": [record["evidence_id"]],
        "active": True,
    }
    if plan:
        finding["plan_id"] = plan.get("id")
    return finding


def _pairs(pairs):
    for pair in pairs:
        if pair.get("record") and pair["record"].get("status"):
            yield pair["request"], pair["record"]


# ---- param reflection ------------------------------------------------
def _reflection_applies(surface, facts) -> str:
    if 300 <= surface.status < 400:
        return ""  # a redirect has no body to reflect into
    names = surface.param_names + surface.get_form_fields
    if not names:
        return ""
    kind = "query parameter" if surface.param_names else "GET form field"
    return (
        f"This page takes {len(names)} {kind}(s) in the URL. A value the server echoes back "
        "without encoding is where cross-site scripting starts, and one marker request per "
        "input settles it."
    )


def _reflection_build(surface, facts) -> list:
    requests = []
    parsed = urllib.parse.urlsplit(surface.url)
    for name, value in surface.params[:3]:
        query = [(k, v) for k, v in surface.params if k != name]
        query.append((name, MARKER))
        url = urllib.parse.urlunsplit(parsed._replace(
            query=urllib.parse.urlencode(query, doseq=True)))
        requests.append({
            "method": "GET", "url": url, "headers": {},
            "note": f"marker in query parameter {name}",
            "meta": {"param": name, "marker": MARKER},
        })
    for name in surface.get_form_fields[:2]:
        url = urllib.parse.urlunsplit(parsed._replace(
            query=urllib.parse.urlencode({name: MARKER})))
        requests.append({
            "method": "GET", "url": url, "headers": {},
            "note": f"marker in GET form field {name}",
            "meta": {"param": name, "marker": MARKER},
        })
    return requests[:3]


def _reflection_analyze(pairs) -> list:
    out = []
    for request, record in _pairs(pairs):
        marker = (request.get("meta") or {}).get("marker", MARKER)
        body = record.get("resp_body") or ""
        if marker not in body:
            continue
        param = (request.get("meta") or {}).get("param", "input")
        quote = _quote_around(body, marker)
        out.append(_finding(
            "active-reflection",
            f"Input {param} is reflected into the page unencoded",
            "medium",
            f"The response to a request carrying {marker} in {param} contained that string "
            "verbatim, angle brackets included.",
            "The page copies what it is given into its own HTML. Anyone who can send a victim a "
            "link can put markup, and therefore script, on the client's domain under the "
            "client's session.",
            "Encode output by context (HTML entities in HTML, quoted strings in JavaScript) and "
            "add a Content-Security-Policy that refuses inline script.",
            quote, record, "active:param-reflection",
        ))
    return out


def _reflection_summarize(pairs) -> dict:
    tried = hits = 0
    for request, record in _pairs(pairs):
        tried += 1
        marker = (request.get("meta") or {}).get("marker", MARKER)
        if marker in (record.get("resp_body") or ""):
            hits += 1
    return {"tried": tried, "hits": hits}


# ---- SQL error signature ---------------------------------------------
def _sql_applies(surface, facts) -> str:
    if 300 <= surface.status < 400:
        return ""  # the input never reaches a query on a redirect
    if not (surface.param_names or surface.get_form_fields):
        return ""
    return (
        "The page reads a value from the URL. A single quote in that value is the cheapest "
        "way to learn whether the value reaches the database, and an error page answers it."
    )


def _sql_build(surface, facts) -> list:
    parsed = urllib.parse.urlsplit(surface.url)
    name = (surface.param_names or surface.get_form_fields)[0]
    query = [(k, v) for k, v in surface.params if k != name]
    query.append((name, "'"))
    url = urllib.parse.urlunsplit(parsed._replace(
        query=urllib.parse.urlencode(query, doseq=True)))
    return [{
        "method": "GET", "url": url, "headers": {},
        "note": f"single quote in {name}",
        "meta": {"param": name},
    }]


def _sql_analyze(pairs) -> list:
    out = []
    for request, record in _pairs(pairs):
        body = (record.get("resp_body") or "").lower()
        for signature in SQL_SIGNATURES:
            if signature in body:
                original = record.get("resp_body") or ""
                index = original.lower().find(signature)
                quote = original[max(0, index - 40):index + 200].strip()[:QUOTE_CAP]
                param = (request.get("meta") or {}).get("param", "input")
                out.append(_finding(
                    "active-sql-error",
                    f"Database error text returned for input {param}",
                    "high",
                    f"A single quote in {param} produced a database error message in the "
                    f"response ({signature}).",
                    "The value reaches a query without being parameterised. Error text also "
                    "tells an attacker the engine and the shape of the query, which is the "
                    "first step to reading data that is not theirs.",
                    "Use parameterised queries for every value, and return a generic error page "
                    "with the detail written to the server log instead.",
                    quote, record, "active:param-sqli-error",
                ))
                break
    return out


def _sql_summarize(pairs) -> dict:
    tried = hits = 0
    for _request, record in _pairs(pairs):
        tried += 1
        body = (record.get("resp_body") or "").lower()
        if any(sig in body for sig in SQL_SIGNATURES):
            hits += 1
    return {"tried": tried, "hits": hits}


# ---- open redirect ---------------------------------------------------
def _redirect_applies(surface, facts) -> str:
    name = facts.get("redirect_param")
    if not name:
        return ""
    return (
        f"This page takes a destination-looking parameter ({name}). If the server redirects to "
        "whatever it is given, the client's domain becomes a launchpad for phishing."
    )


def _redirect_build(surface, facts) -> list:
    parsed = urllib.parse.urlsplit(surface.url)
    name = facts["redirect_param"]
    query = [(k, v) for k, v in surface.params if k != name]
    query.append((name, REDIRECT_PROBE))
    url = urllib.parse.urlunsplit(parsed._replace(
        query=urllib.parse.urlencode(query, doseq=True)))
    return [{
        "method": "GET", "url": url, "headers": {},
        "note": f"off-site destination in {name}",
        "meta": {"param": name, "probe": REDIRECT_PROBE},
    }]


def _redirect_analyze(pairs) -> list:
    out = []
    for request, record in _pairs(pairs):
        location = _header(record, "location")
        probe = (request.get("meta") or {}).get("probe", REDIRECT_PROBE)
        host = urllib.parse.urlsplit(probe).hostname or ""
        if not location or host not in location:
            continue
        out.append(_finding(
            "active-open-redirect",
            "The page redirects to a destination the visitor supplies",
            "medium",
            f"A request carrying {probe} was answered with a redirect to that host: {location}.",
            "A link on the client's own domain that lands on someone else's page is what "
            "phishing campaigns need. It also leaks tokens when the parameter carries them.",
            "Accept only relative paths, or match the destination against an allow-list of "
            "hosts before redirecting.",
            f"Location: {location}"[:QUOTE_CAP], record, "active:open-redirect",
        ))
    return out


def _redirect_summarize(pairs) -> dict:
    tried = hits = 0
    for _request, record in _pairs(pairs):
        tried += 1
        if "scopeproof.invalid" in _header(record, "location"):
            hits += 1
    return {"tried": tried, "hits": hits}


# ---- CORS origin reflection ------------------------------------------
def _cors_applies(surface, facts) -> str:
    if not facts.get("is_api"):
        return ""
    return (
        "This response looks like it serves data. Whether it hands that data to any origin that "
        "asks is one request away, and it is the difference between a private API and a public one."
    )


def _cors_build(surface, facts) -> list:
    return [{
        "method": "GET", "url": surface.url, "headers": {"Origin": ORIGIN_PROBE},
        "note": "third-party Origin header",
        "meta": {"origin": ORIGIN_PROBE},
    }]


def _cors_analyze(pairs) -> list:
    out = []
    for request, record in _pairs(pairs):
        origin = (request.get("meta") or {}).get("origin", ORIGIN_PROBE)
        allow = _header(record, "access-control-allow-origin")
        creds = _header(record, "access-control-allow-credentials").lower() == "true"
        if allow != origin:
            continue
        out.append(_finding(
            "active-cors-origin",
            "The server trusts any origin that asks for this response",
            "high" if creds else "medium",
            f"A request with Origin: {origin} was answered with "
            f"Access-Control-Allow-Origin: {allow}"
            + (" and Access-Control-Allow-Credentials: true." if creds else "."),
            ("Any site can read this response from a signed-in visitor's browser, so a page the "
             "client does not control can read their data."
             if creds else
             "Any site can read this response from a visitor's browser. Without credentials the "
             "exposure is limited to what the response returns to an anonymous caller."),
            "Return Access-Control-Allow-Origin only for the origins that need it, from an "
            "allow-list, and never combine a reflected origin with credentials.",
            f"Access-Control-Allow-Origin: {allow}"[:QUOTE_CAP], record, "active:cors-origin",
        ))
    return out


def _cors_summarize(pairs) -> dict:
    tried = hits = 0
    for request, record in _pairs(pairs):
        tried += 1
        origin = (request.get("meta") or {}).get("origin", ORIGIN_PROBE)
        if _header(record, "access-control-allow-origin") == origin:
            hits += 1
    return {"tried": tried, "hits": hits}


# ---- exposed files ---------------------------------------------------
def _paths_applies(surface, facts) -> str:
    if not facts.get("root"):
        return ""
    return (
        "This is the site root. Four well-known paths cost four requests and catch the most "
        "common way source, secrets and backups end up on the open web."
    )


def _paths_build(surface, facts) -> list:
    parsed = urllib.parse.urlsplit(surface.url)
    requests = []
    for path, _signature, what in SENSITIVE_PATHS:
        url = urllib.parse.urlunsplit(parsed._replace(path=path, query=""))
        requests.append({
            "method": "GET", "url": url, "headers": {},
            "note": f"look for {what}",
            "meta": {"path": path, "what": what, "baseline_sha": surface.body_sha},
        })
    return requests


def _paths_analyze(pairs) -> list:
    out = []
    for request, record in _pairs(pairs):
        if record.get("status") != 200:
            continue
        body = record.get("resp_body") or ""
        meta = request.get("meta") or {}
        path = meta.get("path", "")
        # A site that answers every unknown path with its home page would make a
        # 200 look like an exposed file. Same bytes as the page we started from
        # means the server is falling back, not serving the file.
        if meta.get("baseline_sha") and hashlib.sha256(
                body.encode("utf-8", "replace")).hexdigest() == meta["baseline_sha"]:
            continue
        signature = next((sig for p, sig, _w in SENSITIVE_PATHS if p == path), None)
        what = (request.get("meta") or {}).get("what", path)
        content_type = _header(record, "content-type").lower()
        if signature and signature not in body.lower():
            continue
        if signature is None and not body.strip():
            continue
        if signature is None and "html" in content_type and path != "/backup.zip":
            continue
        severity = "high" if path in ("/.git/config", "/.env") else "medium"
        quote = body.strip()[:QUOTE_CAP]
        if len(quote) < 12:
            content_type_header = _header(record, "content-type")
            quote = f"Content-Type: {content_type_header}" if content_type_header else ""
        if len(quote) < 12:
            continue  # nothing literal to quote, so nothing to report
        out.append(_finding(
            "active-exposed-path",
            f"{what.capitalize()} is served to anyone",
            severity,
            f"GET {path} returned HTTP 200 with content matching {what}.",
            "Files like this are meant to stay on the server. Source history carries old "
            "credentials, an environment file carries live ones, and a backup carries the "
            "database.",
            f"Remove {path} from the web root, block dotfiles at the web server, and rotate any "
            "secret the file contained.",
            quote, record, "active:exposed-path",
        ))
    return out


def _paths_summarize(pairs) -> dict:
    tried = hits = 0
    for _request, record in _pairs(pairs):
        tried += 1
        if record.get("status") == 200:
            hits += 1
    return {"tried": tried, "hits": hits}


TESTS = (
    ActiveTest(
        id="param-reflection",
        check_id="active-reflection",
        title="Reflected input check",
        sends="one GET per URL input, with a harmless marker string in that input",
        expected="the marker comes back inside the HTML without being encoded",
        safe_because="reads a page with an invented string; nothing is stored or changed",
        risk="low",
        changes_state=False,
        applies=_reflection_applies,
        build=_reflection_build,
        analyze=_reflection_analyze,
        summarize=_reflection_summarize,
    ),
    ActiveTest(
        id="param-sqli-error",
        check_id="active-sql-error",
        title="Database error probe",
        sends="one GET with a single quote in the first URL input",
        expected="database error text appears in the response",
        safe_because="one character, one request, no data read and no query built",
        risk="low",
        changes_state=False,
        applies=_sql_applies,
        build=_sql_build,
        analyze=_sql_analyze,
        summarize=_sql_summarize,
    ),
    ActiveTest(
        id="open-redirect",
        check_id="active-open-redirect",
        title="Redirect destination check",
        sends="one GET with a domain the tester controls in the destination parameter",
        expected="the response redirects to that domain",
        safe_because="the redirect target is an unused domain, and the gate refuses to follow it",
        risk="low",
        changes_state=False,
        applies=_redirect_applies,
        build=_redirect_build,
        analyze=_redirect_analyze,
        summarize=_redirect_summarize,
    ),
    ActiveTest(
        id="cors-origin",
        check_id="active-cors-origin",
        title="CORS origin check",
        sends="one GET with a third-party Origin header",
        expected="the server echoes that origin in Access-Control-Allow-Origin",
        safe_because="a header on a read request; the response is the same data as before",
        risk="low",
        changes_state=False,
        applies=_cors_applies,
        build=_cors_build,
        analyze=_cors_analyze,
        summarize=_cors_summarize,
    ),
    ActiveTest(
        id="sensitive-paths",
        check_id="active-exposed-path",
        title="Well-known path check",
        sends="four GETs for /, .git config, .env, server-status and a backup name",
        expected="one of them answers 200 with file content",
        safe_because="reads four fixed public paths; no directory listing walk, no brute force",
        risk="low",
        changes_state=False,
        applies=_paths_applies,
        build=_paths_build,
        analyze=_paths_analyze,
        summarize=_paths_summarize,
    ),
)

BY_ID = {test.id: test for test in TESTS}


def get(test_id: str) -> ActiveTest:
    if test_id not in BY_ID:
        raise KeyError(f"unknown test {test_id!r}; the catalog is fixed in active.py")
    return BY_ID[test_id]


def analyze(test_id: str, pairs: list) -> list:
    return get(test_id).analyze(pairs)


def summarize(test_id: str, pairs: list) -> dict:
    """What the run found, as numbers a report can phrase in either language."""
    return get(test_id).summarize(pairs)


def summary_text(lang: str, test_id: str, data) -> str:
    from . import i18n

    if isinstance(data, str):
        try:
            import json

            data = json.loads(data)
        except ValueError:
            return data
    if not isinstance(data, dict):
        return ""
    return i18n.summary_line(lang, test_id, int(data.get("hits") or 0),
                             int(data.get("tried") or 0))
