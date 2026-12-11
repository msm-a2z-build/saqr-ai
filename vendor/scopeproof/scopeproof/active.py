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
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Callable

QUOTE_CAP = 320
#: the store refuses a quote shorter than this, so a check must not build one
QUOTE_MIN = 12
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


HIGH_SEVERITIES = ("critical", "high")

#: every refusal this process made, so a run can report a check that tried to claim more than
#: it observed instead of quietly producing nothing
REFUSALS = []


class FindingRefused(ValueError):
    """A check claimed a high severity without stating an impact it actually observed.

    The verifier refuses such a finding later, which is correct and too late: the check should
    never have made the claim. Raising here puts the refusal where the mistake is made.
    """


def _finding(check_id, title, severity, fact, inference, remediation, quote, record,
             source, plan=None, impact="", extra=None):
    impact = (impact or "").strip()
    if severity in HIGH_SEVERITIES and not impact:
        raise FindingRefused(
            check_id + " claims severity " + str(severity) + " but states no observed impact; "
            "a check that cannot say what the exposure gave away must not claim it")
    finding = {
        "check_id": check_id,
        "title": title,
        "severity": severity,
        "fact": fact,
        "inference": inference,
        "description": inference,
        "remediation": remediation,
        "quote": quote,
        "impact": impact,
        "proof_level": "recorded_activity",
        "source": source,
        "url": record.get("url"),
        "evidence_ids": [record["evidence_id"]],
        "active": True,
    }
    if plan:
        finding["plan_id"] = plan.get("id")
    if extra:
        finding.update(extra)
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
            impact=("the response body carried the caller's marker " + marker +
                    " verbatim, so a value the caller supplies is rendered by the page "
                    "without encoding"),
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
                    impact=("the response returned the database's own error text (" + signature +
                            "), which discloses the engine and the shape of the query to anyone "
                            "who sends a quote"),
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
            impact=("the response sent the visitor to " + location +
                    ", a host the caller chose, from a page on the client's own domain"),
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
            impact=("the response echoed Access-Control-Allow-Origin: " + allow
                    + (" and allowed credentials, so any site can read a signed-in visitor's "
                       "data from this endpoint" if creds else
                       " without credentials, so any site can read what this endpoint returns "
                       "to an anonymous caller")),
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


GIT_REMOTE_RE = re.compile(r"^\s*url\s*=\s*(.+)$", re.M)
GIT_SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]", re.M)
ENV_LINE_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", re.M)
SECRET_NAME_RE = re.compile(r"pass|secret|token|key|credential|pwd|private|auth", re.I)


def _fingerprint(value: str) -> dict:
    """A secret reduced to what proves it was seen, without carrying it."""
    value = value.strip().strip('"').strip("'")
    return {"length": len(value),
            "sha256_12": hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]}


def _redact_url(url: str) -> str:
    """A remote URL with any embedded credential replaced, so the finding does not leak it."""
    parts = urllib.parse.urlsplit(url.strip())
    if "@" not in parts.netloc:
        return url.strip()
    userinfo, _, host = parts.netloc.rpartition("@")
    user = userinfo.split(":")[0]
    return urllib.parse.urlunsplit(parts._replace(netloc=user + ":***@" + host))


# A value shaped like a credential never goes into a quote: a password inside a url, a bearer
# token, or a long unbroken run of token characters after an equals sign.
SECRET_VALUE_RE = re.compile(
    r"[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@|\b[Bb]earer\s+\S{8,}"
    r"|=\s*[A-Za-z0-9_\-+/=]{16,}")


def _carries_a_secret(line: str) -> bool:
    return bool(SECRET_VALUE_RE.search(line or ""))


def _safe_quote(path: str, body: str) -> str:
    """A quote from the response that proves the exposure without carrying the secret.

    The store checks that a finding's quote appears verbatim in the record and is at least
    QUOTE_MIN characters, so a quote is always a contiguous piece of the body. For a file that
    holds secrets the proof is the shape of the file, not the value: a whole line whose value is
    not a credential, a variable name with its equals sign, or a section header with the key
    under it. The values themselves are recorded as a length and a hash by _impact_for_path.
    An empty string means the response offered nothing that proves it without leaking, and the
    check then reports no finding rather than a finding the store would refuse.
    """
    lines = (body or "").splitlines()
    if path == "/.env":
        # a whole line whose value is plainly not a credential proves the file and shows its shape
        for line in lines:
            name, sep, value = line.partition("=")
            if not sep or not value.strip():
                continue
            if SECRET_NAME_RE.search(name) or _carries_a_secret(line):
                continue
            if len(line.strip()) >= QUOTE_MIN:
                return line.strip()[:QUOTE_CAP]
        # otherwise the variable name and its equals sign, with no value at all
        best = ""
        for line in lines:
            name, sep, _value = line.partition("=")
            if not sep:
                continue
            candidate = name.strip() + "="
            if len(candidate) >= QUOTE_MIN and len(candidate) > len(best):
                best = candidate
        if best:
            return best[:QUOTE_CAP]
    if path == "/.git/config":
        # a section header with the first key under it: the file's own shape, no remote url
        for index, line in enumerate(lines):
            if not re.match(r"^\s*\[[^\]]+\]", line):
                continue
            block = [line.strip()]
            for following in lines[index + 1:]:
                if not following.strip():
                    continue
                block.append(following)
                break
            quote = "\n".join(block).strip()
            if len(quote) >= QUOTE_MIN and not _carries_a_secret(quote):
                return quote[:QUOTE_CAP]
    candidates = [line.strip() for line in lines
                  if len(line.strip()) >= QUOTE_MIN and not _carries_a_secret(line)]
    if candidates:
        return max(candidates, key=len)[:QUOTE_CAP]
    return ""


def _impact_for_path(path: str, body: str, record: dict):
    """What this response gave away: impact text, whether it is an exposure, secret prints.

    The second value is False when a 200 does not show the content the path promised, so the
    caller does not claim a severity the response cannot support. The third holds one
    fingerprint per credential-shaped value: name, length and hash, never the value.
    """
    secrets = []
    if path == "/.git/config":
        sections = GIT_SECTION_RE.findall(body)
        if not sections:
            return ("the response was 200 but carried no git configuration section, so what it "
                    "gave away is not established", False, [])
        remotes = [match.group(1).strip() for match in GIT_REMOTE_RE.finditer(body)]
        disclosed = ""
        if remotes:
            safe = [_redact_url(url) for url in remotes]
            embedded = any("@" in url for url in remotes)
            disclosed = ("; it names " + str(len(remotes)) + " remote url(s): "
                         + ", ".join(safe[:3])
                         + (" and a url embeds a credential" if embedded else
                            " with no credential in the url"))
            for url in remotes:
                netloc = urllib.parse.urlsplit(url).netloc
                if "@" in netloc:
                    password = netloc.rpartition("@")[0].partition(":")[2]
                    if password:
                        secrets.append(dict(_fingerprint(password), name="git remote password"))
        return ("the repository configuration was returned with " + str(len(sections))
                + " section(s) (" + ", ".join(sections[:4]) + ")" + disclosed
                + ", which tells an attacker where the source lives and how it is built",
                True, secrets)
    if path == "/.env":
        rows = ENV_LINE_RE.findall(body)
        if not rows:
            return ("the response was 200 but carried no KEY=value lines, so no variable names "
                    "are established", False, [])
        for name, value in rows:
            if value.strip() and SECRET_NAME_RE.search(name):
                secrets.append(dict(_fingerprint(value), name=name))
        shown = ", ".join(name for name, _value in rows[:5])
        if len(rows) > 5:
            shown += " and " + str(len(rows) - 5) + " more"
        tail = ""
        if secrets:
            tail = ("; " + str(len(secrets)) + " of them look like credentials and are recorded "
                    "by name, length and hash only: "
                    + ", ".join(row["name"] + " (" + str(row["length"]) + " chars, sha256 "
                                + row["sha256_12"] + ")" for row in secrets[:3]))
        return ("the environment file was returned and exposes " + str(len(rows))
                + " variable name(s) (" + shown + ")" + tail, True, secrets)
    if path == "/server-status":
        return ("the Apache server status page was returned, which lists current requests, "
                "client addresses and server load to anyone who asks", True, [])
    if path == "/backup.zip":
        size = len(body.encode("utf-8", "replace"))
        return ("an archive was returned from the web root (" + str(size)
                + " bytes in the recorded body), which is how a site's source or database ends "
                "up downloadable", True, [])
    return ("the response returned content at a path that is not meant to be served", True, [])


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
        impact, exposed, secrets = _impact_for_path(path, body, record)
        severity = _severity_for(path, exposed, secrets, body)
        quote = _safe_quote(path, body)
        # A quote has to be a line of the body. A bare "NAME=" is short but it is the proof
        # for an environment file: it shows the file's shape without carrying the value.
        # A response header is not a quote: it appears nowhere in the body, so the evidence
        # store refuses it, and there is no fallback to one.
        if len(quote) < QUOTE_MIN:
            # every line of the body carries a credential-shaped value, so no quote can prove
            # the exposure without carrying the secret. Nothing is claimed, and the reason is
            # recorded rather than dropped.
            REFUSALS.append({
                "test_id": "sensitive-paths",
                "check_id": "active-exposed-path",
                "reason": ("the response at " + str(path) + " had no line that proves the file "
                           "without carrying a credential-shaped value"),
                "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            })
            continue
        out.append(_finding(
            "active-exposed-path",
            f"{what.capitalize()} is served to anyone",
            severity,
            f"GET {path} returned HTTP 200 with content matching {what}.",
            *(_reading_and_fix(path)),
            quote, record, "active:exposed-path", impact=impact,
            extra={"secrets_seen": secrets} if secrets else None,
        ))
    return out


def _severity_for(path: str, exposed: bool, secrets: list, body: str) -> str:
    """How bad this exposure is, decided by what the response actually held.

    A file with a live credential and the same file with a debug flag are not the same finding, and
    a report that rates both high teaches the reader to stop reading the badge. So the rating comes
    from the content: a credential-shaped value, a remote url that embeds one, a whole archive, or
    nothing but configuration.
    """
    if not exposed:
        return "low"
    if path == "/.env":
        return "high" if secrets else "medium"
    if path == "/.git/config":
        embedded = any("@" in match.group(1) for match in GIT_REMOTE_RE.finditer(body))
        return "high" if embedded else "medium"
    if path.endswith((".zip", ".tar", ".gz", ".sql", ".bak")):
        return "high"
    if path == "/server-status":
        return "low"
    return "medium"


def _reading_and_fix(path: str) -> tuple:
    """What this particular exposure means and what to do about it.

    One sentence for every path would put a file's advice on a status page, and a report that
    says "rotate any secret the file contained" about a page with no file in it reads as if the
    tool did not look. Each kind of path gets the sentence that is true of it.
    """
    if path in ("/.git/config", "/.git/HEAD", "/.svn/entries"):
        return ("Source history is meant to stay on the server. It carries the project's history "
                "and often old credentials that were deleted from the current code.",
                "Remove " + path + " and the repository directory from the web root, and block "
                "dotfiles at the web server. If the history ever held a credential, rotate it.")
    if path == "/.env":
        return ("An environment file carries the application's live settings and its secrets. "
                "Anyone who reads it has the database password and whatever keys the app uses.",
                "Remove " + path + " from the web root and block dotfiles at the web server. "
                "Treat every value in it as disclosed and rotate them.")
    if path == "/server-status":
        return ("The status page lists the requests other clients are making, their addresses and "
                "the server's load. It is an operational page, not public content, and it also "
                "tells an attacker how busy the host is and who else is using it.",
                "Turn the status handler off on the public server, or restrict it to the local "
                "network and require authentication.")
    if path.endswith((".zip", ".tar", ".gz", ".sql", ".bak")):
        return ("An archive or database dump in the web root is the whole application or its data "
                "in one download.",
                "Remove " + path + " from the web root, keep backups off the public host, and "
                "rotate any credential the archive contained.")
    return ("This path is not meant to be served, and it answered with content.",
            "Remove " + path + " from the web root, or restrict it to the addresses that need it.")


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
    test = get(test_id)
    try:
        return test.analyze(pairs)
    except FindingRefused as exc:
        REFUSALS.append({"test_id": test_id,
                         "reason": str(exc),
                         "at": datetime.now(timezone.utc).isoformat(timespec="seconds")})
        return []


def refusals() -> list:
    """The refusals this process made, for a run summary to print rather than hide."""
    return list(REFUSALS)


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
