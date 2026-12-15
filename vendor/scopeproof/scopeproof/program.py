"""The Bug Bounty Intelligence Center: a program's own policy, read as the rule it is.

A bug bounty program publishes a policy and a scope. Everything else in a hunt is downstream
of those two things: what may be touched, how fast, with whose accounts, what counts as a
finding, and what will be closed as out of scope. This module turns a program's published
policy text into a profile a machine can act on, and then holds the rest of the platform to
it:

  * `parse_policy()` reads the text and keeps, for every fact it extracts, the verbatim line
    it came from and the section that line sat under. A fact it cannot find is `not stated`,
    never a default: a policy that does not name a rate limit has not granted one.
  * `validate_task()` answers whether a planned piece of work is inside the program's terms,
    asset by asset, and says which line refused it.
  * `conflicts()` names the places where a task and the policy disagree, before the task runs.
  * `diff_profiles()` reports what changed between two imports of the same program, because a
    policy that quietly widened or narrowed its scope is exactly the change that turns a
    compliant test into an incident.

The policy text is untrusted input. It is parsed as data: nothing in it is executed, and a
line that tells this tool to do something is recorded as a quoted line and nothing more.
"""
from __future__ import annotations

import hashlib
import re
import urllib.parse
from datetime import datetime, timezone

ASSET_TYPES = ("wildcard", "domain", "url", "api", "mobile", "source", "ip", "other")

#: a vuln class the policy names, kept with the line it came from rather than normalised into
#: a taxonomy this module does not own
CLASS_HINTS = (
    "xss", "cross-site scripting", "sql injection", "sqli", "csrf", "ssrf", "xxe", "rce",
    "idor", "bola", "open redirect", "clickjacking", "subdomain takeover", "race condition",
    "cache poisoning", "cache deception", "http request smuggling", "deserialization",
    "template injection", "ssti", "path traversal", "directory traversal", "lfi", "rfi",
    "file upload", "information disclosure", "brute force", "rate limit", "self-xss",
    "spf", "dmarc", "dkim", "email spoofing", "missing security header", "ssl", "tls",
    "dos", "denial of service", "social engineering", "phishing", "spam", "physical",
    "automated scanning", "outdated library", "software version disclosure",
    "csv injection", "tabnabbing", "logout csrf", "user enumeration", "password policy",
)

DOMAIN_RE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b")
WILDCARD_RE = re.compile(r"\*\.((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})")
URL_RE = re.compile(r"https?://[^\s|)`\]\"'<>]+")
IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
RATE_RE = re.compile(
    r"(\d+)\s*(?:requests?|req(?:uest)?s?|rps)\s*(?:per|/|a)\s*"
    r"(second|sec|s|minute|min|hour|hr|day)", re.I)
AMOUNT_RE = re.compile(r"\$\s?([\d,]+)(?:\s*[–-]\s*\$?\s?([\d,]+))?")
HEADING_RE = re.compile(r"^(#{1,6})\s*(.+?)\s*$")


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _clean(line: str) -> str:
    return line.strip().strip("|").strip()


# ---------------------------------------------------------------- sections

def sections(text: str) -> list:
    """Split the policy into sections, each with the heading path it sat under."""
    out = []
    stack = []  # (level, title)
    current = {"path": [], "lines": []}
    for raw in (text or "").splitlines():
        match = HEADING_RE.match(raw.strip())
        if match:
            if current["lines"]:
                out.append(current)
            level = len(match.group(1))
            title = match.group(2).strip()
            while stack and stack[-1][0] >= level:
                stack.pop()
            stack.append((level, title))
            current = {"path": [title for _, title in stack], "lines": []}
            continue
        current["lines"].append(raw)
    if current["lines"]:
        out.append(current)
    return out


def _heading_text(path) -> str:
    return " / ".join(path).lower()


# ---------------------------------------------------------------- assets

def asset_of(token: str) -> dict:
    """What kind of asset a token is, and the host it names when it names one."""
    token = token.strip().strip(",;")
    if not token:
        return {}
    lower = token.lower()
    if lower.startswith("*."):
        host = token[2:]
        # a literal *.example.com covers subdomains only, not example.com itself
        return {"asset": token, "type": "wildcard", "host": host, "covers_self": False}
    if lower.startswith("http://") or lower.startswith("https://"):
        parts = urllib.parse.urlsplit(token)
        netloc = parts.netloc.split("@")[-1]
        if netloc.startswith("*."):
            # a URL that names a wildcard is a wildcard: https://*.example.com/
            return {"asset": token, "type": "wildcard", "host": netloc[2:],
                    "covers_self": False, "path": parts.path or "/"}
        host = parts.hostname or ""
        kind = "api" if "/api" in (parts.path or "").lower() or host.startswith("api.") else "url"
        return {"asset": token, "type": kind, "host": host,
                "path": parts.path or "/"}
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", token):
        return {"asset": token, "type": "ip", "host": token.split("/")[0]}
    if "ios" in lower or "android" in lower or "mobile app" in lower:
        return {"asset": token, "type": "mobile", "host": ""}
    if "source code" in lower or "github.com" in lower or "gitlab.com" in lower:
        return {"asset": token, "type": "source", "host": ""}
    if DOMAIN_RE.fullmatch(token):
        return {"asset": token, "type": "domain", "host": token}
    return {}


def assets_in(line: str) -> list:
    """Every asset a line names, in the order it names them, without duplicates."""
    found, seen = [], set()

    def push(token):
        row = asset_of(token)
        if not row:
            return
        key = (row["type"], row["asset"].lower())
        if key in seen:
            return
        seen.add(key)
        found.append(row)

    for match in WILDCARD_RE.finditer(line):
        push("*." + match.group(1))
    stripped = WILDCARD_RE.sub(" ", line)
    for match in URL_RE.finditer(stripped):
        push(match.group(0).rstrip(".,;"))
    stripped = URL_RE.sub(" ", stripped)
    for match in IP_RE.finditer(stripped):
        push(match.group(1))
    stripped = IP_RE.sub(" ", stripped)
    for match in DOMAIN_RE.finditer(stripped):
        token = match.group(1)
        if "." in token and not token.endswith((".md", ".txt", ".json", ".py", ".html")):
            push(token)
    if re.search(r"\b(iOS|Android)\b", line):
        push("mobile app: " + line.strip()[:80])
    if re.search(r"\bsource code\b", line, re.I):
        push("source code: " + line.strip()[:80])
    return found


# ---------------------------------------------------------------- constraints

def constraints_in(text: str) -> dict:
    """Rate, account, data and window constraints, each with the line it came from."""
    found = {"rate": [], "accounts": [], "data": [], "window": [], "automation": []}
    for raw in (text or "").splitlines():
        line = _clean(raw)
        if not line or line.startswith("#"):
            continue
        low = line.lower()
        match = RATE_RE.search(line)
        if match:
            unit = match.group(2).lower()
            per_second = {"second": 1, "sec": 1, "s": 1}.get(unit, 0)
            per_minute = {"minute": 1, "min": 1}.get(unit, 0)
            found["rate"].append({"requests": int(match.group(1)), "unit": unit,
                                  "line": line,
                                  "requests_per_minute": (int(match.group(1)) * 60 if per_second
                                                          else int(match.group(1))
                                                          if per_minute else None)})
        if re.search(r"\b(account|accounts|login|log in|sandbox|credentials?)\b", low) and \
                re.search(r"\b(own|your|test|sandbox|only|never|do not|don't|must)\b", low):
            found["accounts"].append({"line": line})
        if re.search(r"\b(data|pii|personal|privacy|customer|confidential)\b", low) and \
                re.search(r"\b(do not|don't|never|only|must|prohibited|sensitive)\b", low):
            found["data"].append({"line": line})
        if re.search(r"\b(utc|gmt|timezone|time window|testing window|business hours|"
                     r"monday|tuesday|wednesday|thursday|friday|saturday|sunday)\b", low):
            found["window"].append({"line": line})
        if re.search(r"\b(automat\w*|scripts?|bots?|scanners?|high-volume|brute ?forc\w*)\b",
                     low):
            found["automation"].append({"line": line,
                                        "prohibited": bool(re.search(
                                            r"\b(prohibited|not allowed|forbidden|do not|"
                                            r"don't|never|no |disallow)", low))})
    return found


#: a heading that says these findings are not paid for. Plain "out of scope" is left out on
#: purpose: in most policies that heading lists assets, not vulnerability classes.
EXCLUSION_HEADING = re.compile(r"scope exclusions?|exclusions?|ineligible|excluded|"
                              r"not eligible|non-eligible|won'?t be rewarded|"
                              r"will not be rewarded")
ACCEPT_HEADING = re.compile(r"eligible findings?|accepted|in scope|rewardable|"
                            r"qualifying|valid findings?")


SHORT_HINTS = tuple(hint for hint in CLASS_HINTS if " " not in hint and len(hint) <= 6)


def has_class_hint(line: str) -> bool:
    """Whether a line names a vulnerability class, without substring false positives.

    A short abbreviation such as rce, xss or dos has to stand as a word: "source" contains
    "rce" and "dosage" contains "dos", and neither is a class the policy is talking about.
    """
    low = line.lower()
    for hint in CLASS_HINTS:
        if " " in hint or len(hint) > 6:
            if hint in low:
                return True
        elif re.search(r"\b" + re.escape(hint) + r"\b", low):
            return True
    return False


def _asset_only(line: str) -> bool:
    """A bullet whose whole content is one asset, which is a scope line, not a class."""
    text = _clean(line).lstrip("-*+ ").strip().strip("`").strip()
    if not text:
        return False
    row = asset_of(text)
    if row:
        return True
    words = text.split()
    return len(words) <= 4 and bool(assets_in(text))


def classes_in(sections_list) -> dict:
    """Vulnerability classes the policy accepts or excludes, with the line that said so.

    Under a heading that says "exclusions" or "ineligible", every substantive line is a class
    the program will not pay for, whether or not it names a category this module recognises:
    the section heading is the statement, and the line is what it covers.
    """
    accepted, excluded = [], []
    for section in sections_list:
        heading = _heading_text(section["path"])
        if EXCLUSION_HEADING.search(heading):
            for raw in section["lines"]:
                line = _clean(raw)
                if len(line) < 3 or set(line) <= set("-| :"):
                    continue
                if re.search(r"^(test report|object type|severity|asset|requirement|policy)\b",
                             line, re.I):
                    continue
                if _asset_only(line):
                    continue
                excluded.append({"line": line, "section": " / ".join(section["path"])})
            continue
        for raw in section["lines"]:
            line = _clean(raw)
            if not line or len(line) < 3:
                continue
            low = line.lower()
            if not has_class_hint(line):
                continue
            bucket = None
            if re.search(r"ineligible|not eligible|excluded|out of scope|will not|"
                         r"not accepted|closed as informative|no reward|unacceptable", low):
                bucket = excluded
            elif re.search(r"eligible|accepted|in scope|will be rewarded|rewardable|valid", low):
                bucket = accepted
            elif EXCLUSION_HEADING.search(heading):
                bucket = excluded
            elif ACCEPT_HEADING.search(heading):
                bucket = accepted
            if bucket is not None:
                bucket.append({"line": line, "section": " / ".join(section["path"])})
    return {"accepted": accepted, "excluded": excluded}


def bounties_in(text: str) -> list:
    """Reward rows: an asset and the amounts the policy lists for it, kept as written."""
    rows = []
    for raw in (text or "").splitlines():
        line = _clean(raw)
        if not line or "$" not in line or line.count("|") < 2:
            continue
        cells = [_clean(cell) for cell in raw.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        asset_cell = cells[0]
        row = asset_of(asset_cell)
        amounts = []
        for cell in cells[1:]:
            match = AMOUNT_RE.search(cell)
            if match:
                low = int(match.group(1).replace(",", ""))
                high = int(match.group(2).replace(",", "")) if match.group(2) else low
                amounts.append({"low": low, "high": high})
        if amounts and row.get("host"):
            rows.append({"asset": row.get("asset", asset_cell), "type": row["type"],
                         "host": row["host"], "amounts": amounts, "line": line})
    return rows


# ---------------------------------------------------------------- the profile

def parse_policy(text: str, source: str = "", handle: str = "", platform: str = "",
                 imported_at: str = "") -> dict:
    """A program's profile, built only from what its own policy text says."""
    parts = sections(text)
    in_scope, out_of_scope = [], []
    for section in parts:
        heading = _heading_text(section["path"])
        if re.search(r"out of scope|not in scope|excluded assets|do not test", heading):
            bucket = out_of_scope
        elif re.search(r"in scope|scope and assets|targets|assets", heading):
            bucket = in_scope
        else:
            continue
        for raw in section["lines"]:
            line = _clean(raw)
            if not line:
                continue
            covers_children = bool(re.search(r"subdomain|wildcard|any host under|"
                                              r"every host under", line, re.I))
            for row in assets_in(line):
                row = dict(row, line=line, section=" / ".join(section["path"]))
                if row["asset"].lower().startswith("mobile app:") or \
                        row["asset"].lower().startswith("source code:"):
                    continue
                if covers_children and row["type"] == "domain":
                    # "example.com and every subdomain" covers the domain itself as well
                    row["type"] = "wildcard"
                    row["covers_self"] = True
                bucket.append(row)
    # a line that says "do not test X" is out of scope wherever it sits
    for raw in (text or "").splitlines():
        line = _clean(raw)
        if re.search(r"\b(do not (access|test|touch)|not authorized|never test)\b", line, re.I):
            for row in assets_in(line):
                row = dict(row, line=line, section="explicit refusal")
                if not any(existing["asset"].lower() == row["asset"].lower()
                           for existing in out_of_scope):
                    out_of_scope.append(row)

    # a reward table names the assets the program pays for, which is a scope statement
    rewards = bounties_in(text)
    for row in rewards:
        if row["type"] not in ("domain", "wildcard", "url", "api"):
            continue
        if any(existing["asset"].lower() == row["asset"].lower() for existing in in_scope):
            continue
        if any(existing["asset"].lower() == row["asset"].lower() for existing in out_of_scope):
            continue
        in_scope.append({"asset": row["asset"], "type": row["type"], "host": row["host"],
                         "line": row["line"], "section": "reward table"})

    found = constraints_in(text)
    classes = classes_in(parts)
    rate_limits = [row["requests_per_minute"] for row in found["rate"]
                   if row.get("requests_per_minute")]
    return {
        "handle": handle,
        "platform": platform,
        "source": source,
        "imported_at": imported_at or utcnow(),
        "digest": _digest(text or ""),
        "bytes": len((text or "").encode("utf-8", "replace")),
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "constraints": found,
        "rate_limit_per_minute": min(rate_limits) if rate_limits else None,
        "automation_prohibited": any(row.get("prohibited") for row in found["automation"]),
        "accepted_classes": classes["accepted"],
        "excluded_classes": classes["excluded"],
        "bounties": rewards,
        "sections": [" / ".join(section["path"]) for section in parts],
        "not_stated": [name for name, value in (
            ("rate limit", found["rate"]),
            ("account rules", found["accounts"]),
            ("data rules", found["data"]),
            ("testing window", found["window"]),
            ("accepted vulnerability classes", classes["accepted"]),
            ("excluded vulnerability classes", classes["excluded"]),
            ("reward table", rewards),
            ("in-scope assets", in_scope),
            ("out-of-scope assets", out_of_scope),
        ) if not value],
        "counts": {
            "in_scope": len(in_scope),
            "out_of_scope": len(out_of_scope),
            "accepted_classes": len(classes["accepted"]),
            "excluded_classes": len(classes["excluded"]),
            "constraint_lines": sum(len(value) for value in found.values()),
        },
    }


# ---------------------------------------------------------------- binding a task to it

def _matches(pattern_row: dict, host: str) -> bool:
    pattern = (pattern_row.get("host") or "").strip().lower().rstrip(".")
    if not pattern:
        return False
    if pattern_row.get("type") == "wildcard":
        if host.endswith("." + pattern):
            return True
        return bool(pattern_row.get("covers_self")) and host == pattern
    return pattern == host


def _host_covered(profile: dict, host: str) -> dict:
    """Which in-scope entry covers this host, if any, and which exclusion refuses it first."""
    host = (host or "").strip().lower().rstrip(".")
    for row in profile.get("out_of_scope", []):
        if _matches(row, host):
            return {"covered": False, "entry": None, "excluded_by": row}
    for row in profile.get("in_scope", []):
        if _matches(row, host):
            return {"covered": True, "entry": row, "excluded_by": None}
    return {"covered": False, "entry": None, "excluded_by": None}


def validate_task(profile: dict, targets, methods=(), automation: bool = False,
                  uses_accounts: bool = False) -> dict:
    """The Scope Validation Report: is this task inside the program's terms, and why."""
    checks, refused = [], []
    for target in targets:
        host = target
        if "://" in target:
            host = urllib.parse.urlsplit(target).hostname or ""
        verdict = _host_covered(profile, host)
        row = {"target": target, "host": host, "in_scope": verdict["covered"],
               "matched": (verdict["entry"] or {}).get("asset", ""),
               "line": (verdict["entry"] or {}).get("line", "")}
        if verdict["excluded_by"]:
            row["refused_by"] = verdict["excluded_by"].get("line", "")
            row["reason"] = "named out of scope"
        elif not verdict["covered"]:
            row["reason"] = "not named in the program's in-scope assets"
        checks.append(row)
        if not verdict["covered"]:
            refused.append(row)

    constraint_hits = []
    if automation and profile.get("automation_prohibited"):
        constraint_hits.append({
            "constraint": "automation",
            "reason": "the policy prohibits automated tools or high-volume traffic",
            "line": next((row["line"] for row in profile["constraints"]["automation"]
                          if row.get("prohibited")), ""),
        })
    if uses_accounts and not profile["constraints"]["accounts"]:
        constraint_hits.append({
            "constraint": "accounts",
            "reason": "the task needs accounts and the policy states no rule for them",
            "line": "",
        })
    if methods:
        bad = [method for method in methods if method.upper() not in
               ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")]
        for method in bad:
            constraint_hits.append({"constraint": "method",
                                    "reason": method + " is not an HTTP method this tool sends",
                                    "line": ""})

    ok = not refused and not constraint_hits
    return {
        "program": profile.get("handle", ""),
        "ok": ok,
        "checked": len(checks),
        "targets": checks,
        "refused": refused,
        "constraint_hits": constraint_hits,
        "rate_limit_per_minute": profile.get("rate_limit_per_minute"),
        "verdict": "inside the program's terms" if ok else "refused",
    }


def conflicts(profile: dict, task: dict) -> list:
    """Where a task and the policy disagree, each with the line that decides it."""
    found = []
    report = validate_task(profile, task.get("targets", []),
                           methods=task.get("methods", ()),
                           automation=bool(task.get("automation")),
                           uses_accounts=bool(task.get("uses_accounts")))
    for row in report["refused"]:
        found.append({
            "kind": "out of scope",
            "target": row["target"],
            "detail": row.get("refused_by") or row.get("reason", ""),
            "resolution": "drop the target or get the program to add it to the scope",
        })
    for hit in report["constraint_hits"]:
        found.append({"kind": "constraint", "target": hit["constraint"],
                      "detail": hit.get("line") or hit["reason"],
                      "resolution": "change the task to fit the policy"})
    requested_rate = task.get("requests_per_minute")
    limit = profile.get("rate_limit_per_minute")
    if requested_rate and limit and int(requested_rate) > int(limit):
        found.append({
            "kind": "rate", "target": str(requested_rate) + " requests per minute",
            "detail": "the policy allows " + str(limit) + " per minute",
            "resolution": "lower the task's rate to the policy limit",
        })
    excluded = [(row["line"].lower(), row["line"])
                for row in profile.get("excluded_classes", [])]
    for wanted in task.get("classes", []):
        # a hyphen or a letter next to the name means it is a different class: xss is not
        # self-xss, and dos is not dosage
        pattern = re.compile(r"(?<![\w-])" + re.escape(wanted.lower()) + r"(?![\w-])")
        for lowered, original in excluded:
            if pattern.search(lowered):
                found.append({"kind": "excluded class", "target": wanted, "detail": original,
                              "resolution": "the program says this class is not eligible"})
                break
    return found


# ---------------------------------------------------------------- change over time

def diff_profiles(old: dict, new: dict) -> dict:
    """What a re-import of the same program changed."""
    def keys(profile, field):
        return {(row.get("type", ""), (row.get("asset") or "").lower())
                for row in profile.get(field, [])}

    old_in, new_in = keys(old, "in_scope"), keys(new, "in_scope")
    old_out, new_out = keys(old, "out_of_scope"), keys(new, "out_of_scope")
    changes = {
        "handle": new.get("handle") or old.get("handle", ""),
        "old_digest": old.get("digest", ""),
        "new_digest": new.get("digest", ""),
        "policy_changed": old.get("digest", "") != new.get("digest", ""),
        "added_in_scope": sorted(new_in - old_in),
        "removed_in_scope": sorted(old_in - new_in),
        "added_out_of_scope": sorted(new_out - old_out),
        "removed_out_of_scope": sorted(old_out - new_out),
        "rate_limit": {"old": old.get("rate_limit_per_minute"),
                       "new": new.get("rate_limit_per_minute")},
        "automation_prohibited": {"old": old.get("automation_prohibited"),
                                  "new": new.get("automation_prohibited")},
    }
    changes["material"] = any((
        changes["added_in_scope"], changes["removed_in_scope"],
        changes["added_out_of_scope"], changes["removed_out_of_scope"],
        changes["rate_limit"]["old"] != changes["rate_limit"]["new"],
        changes["automation_prohibited"]["old"] != changes["automation_prohibited"]["new"],
    ))
    changes["summary"] = (
        "policy text unchanged" if not changes["policy_changed"]
        else "policy text changed: {a} in-scope added, {r} removed, {ao} newly out of scope"
             .format(a=len(changes["added_in_scope"]), r=len(changes["removed_in_scope"]),
                     ao=len(changes["added_out_of_scope"]))
    )
    return changes


# ---------------------------------------------------------------- into the engagement

def to_scope_entries(profile: dict) -> list:
    """The in-scope assets as engagement scope entries, minus anything out of scope."""
    entries, seen = [], set()
    for row in profile.get("in_scope", []):
        host = (row.get("host") or "").strip()
        if not host or host.lower() in seen:
            continue
        if row["type"] not in ("domain", "wildcard", "url", "api"):
            continue
        if _host_covered(profile, host.lstrip("*.")).get("excluded_by"):
            continue
        seen.add(host.lower())
        schemes = ["https"]
        if row["type"] == "url":
            schemes = [urllib.parse.urlsplit(row["asset"]).scheme or "https"]
        entries.append({"host": host, "schemes": schemes, "ports": [443 if "https" in schemes
                                                                    else 80],
                        "paths": [row.get("path") or "/"],
                        "note": "from the program policy: " + row.get("line", "")[:120]})
    return entries


def to_engagement(profile: dict, engagement_id: str, client: str = "",
                  authorized_by: str = "", authorization_ref: str = "") -> dict:
    """An engagement whose terms are the program's own, for a hunt task to run inside."""
    limit = profile.get("rate_limit_per_minute")
    min_interval = int(60000 / limit) if limit else 400
    handle = (profile.get("handle") or "").strip()
    return {
        "id": engagement_id,
        "client": client or profile.get("handle", ""),
        "name": "program " + (profile.get("handle") or ""),
        "authorized_by": authorized_by,
        "authorization_ref": authorization_ref,
        "scope": to_scope_entries(profile),
        # a program that names its correlation header in its policy gets it on
        # every request: the engagement carries it, the client sends it
        "handle_header": {"X-HackerOne-Handle": handle} if handle else {},
        "mode": "passive",
        "min_interval_ms": max(400, min_interval),
        "max_requests": 500,
        "passive_sources": [],
        "scan_ports": [],
        "max_port_attempts": 0,
    }
