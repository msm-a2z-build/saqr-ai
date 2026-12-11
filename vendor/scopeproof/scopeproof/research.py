"""Research planning: what a program has, what has not been looked at, and what to do next.

The program profile says what is allowed and what it pays for. The inventory says what exists.
This module puts the two together and answers three questions a hunter actually asks:

  * where has nothing been looked at yet (coverage gaps, per in-scope asset);
  * which discovered technology or function opens which research path, with the reason;
  * in what order should those paths be worked, given what the program pays and what it
    forbids.

Everything here is a suggestion built from recorded facts, and it says which facts: a path
names the asset row and the technology or function that produced it, a gap names the asset and
what would have counted as coverage. Nothing is invented to fill a table, and a plan that
cannot be tied to the policy keeps the policy's constraint lines attached so the person
running it knows what the program allows.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone

#: discovered function or technology -> the research paths it opens, and why
PATH_RULES = (
    (re.compile(r"\blogin\b|\bsign[- ]?in\b|\bauth\b|\bsession\b|\bpassword\b", re.I),
     ("session and account flows", "authentication surface: BOLA, IDOR on user objects, "
      "session fixation, password reset logic")),
    (re.compile(r"\bregister\b|\bsign[- ]?up\b|\bforgot\b|\breset\b", re.I),
     ("account lifecycle", "self-service account flows: enumeration, token reuse, "
      "reset poisoning")),
    (re.compile(r"\bapi\b|\bgraphql\b|\brest\b|\bv\d+\b", re.I),
     ("object authorisation", "API surface: object-level authorisation, mass assignment, "
      "excessive data exposure")),
    (re.compile(r"\bupload\b|\battachment\b|\bavatar\b|\bdocument\b", re.I),
     ("file handling", "upload path: type and content validation, path traversal, "
      "stored payloads")),
    (re.compile(r"\badmin\b|\bdashboard\b|\bpanel\b|\bmanage\b", re.I),
     ("privileged functions", "administrative surface: missing function-level checks, "
      "privilege escalation")),
    (re.compile(r"\bpay\b|\bcheckout\b|\bcart\b|\border\b|\binvoice\b|\bprice\b", re.I),
     ("business logic", "money and state: race conditions, negative quantities, "
      "price manipulation, replay")),
    (re.compile(r"\bsearch\b|\bquery\b|\bfilter\b|\bsort\b", re.I),
     ("injection surface", "user input reaching a query or a template: injection classes "
      "the program accepts")),
    (re.compile(r"\bredirect\b|\breturn(url)?\b|\bnext=\b|\bcontinue=\b", re.I),
     ("open redirect", "redirect parameters: open redirect and its chaining value")),
    (re.compile(r"\bsso\b|\boauth\b|\bsaml\b|\bjwt\b|\btoken\b", re.I),
     ("token handling", "identity protocols: redirect_uri checks, token validation, "
      "signature and algorithm handling")),
    (re.compile(r"\bexport\b|\breport\b|\bdownload\b|\bcsv\b", re.I),
     ("data export", "export path: CSV injection, authorisation on generated files")),
    (re.compile(r"\bwebhook\b|\bcallback\b|\bintegration\b", re.I),
     ("integration surface", "outbound calls: SSRF reachability, signature checks, "
      "replay of events")),
    (re.compile(r"\bws\b|\bwebsocket\b|\bsocket\b|\bstream\b", re.I),
     ("live channel", "stateful channel: authorisation per message, cross-tenant "
      "subscription")),
)


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _id(*parts) -> str:
    return hashlib.sha256("\x00".join(str(part) for part in parts).encode(
        "utf-8", "replace")).hexdigest()[:12]


def _host_of(url: str) -> str:
    if "://" in (url or ""):
        return re.split(r"[/?#]", url.split("://", 1)[1])[0].lower()
    return (url or "").split("/")[0].lower()


# ---------------------------------------------------------------- coverage

def coverage(profile: dict, inventory: dict, findings=None, plans=None) -> dict:
    """Which in-scope assets have nothing recorded against them yet.

    Coverage is not a claim that an asset was tested well. It is the narrower, checkable
    statement that some recorded work touched the host at all: a finding, a plan, or an
    inventory row that came from an active read rather than a passive listing.
    """
    touched = {}
    for row in findings or []:
        host = _host_of(row.get("target") or row.get("url") or "")
        if host:
            touched.setdefault(host, set()).add("finding")
    for row in plans or []:
        for target in row.get("targets") or []:
            host = _host_of(target)
            if host:
                touched.setdefault(host, set()).add("plan")
    for row in (inventory or {}).get("assets", []):
        if row.get("kind") in ("endpoint", "form", "panel", "javascript"):
            host = _host_of(row.get("host") or row.get("value") or "")
            if host:
                touched.setdefault(host, set()).add("inventory")

    rows, gaps = [], []
    for asset in profile.get("in_scope", []):
        host = (asset.get("host") or "").lower()
        if not host or asset.get("type") not in ("domain", "wildcard", "url", "api"):
            continue
        matched = sorted({name for name in touched
                          if name == host or name.endswith("." + host)})
        seen = sorted({kind for name in matched for kind in touched[name]})
        row = {"asset": asset["asset"], "host": host, "type": asset["type"],
               "touched_by": seen, "matched_hosts": matched,
               "covered": bool(seen)}
        rows.append(row)
        if not seen:
            gaps.append(row)
    by_type = {}
    for row in rows:
        by_type.setdefault(row["type"], {"total": 0, "covered": 0})
        by_type[row["type"]]["total"] += 1
        if row["covered"]:
            by_type[row["type"]]["covered"] += 1
    return {
        "generated_at": utcnow(),
        "assets": rows,
        "counts": {"in_scope": len(rows), "covered": len(rows) - len(gaps),
                   "gaps": len(gaps)},
        "by_type": by_type,
        "gaps": gaps,
    }


# ---------------------------------------------------------------- research paths

def _in_scope(profile, host: str) -> bool:
    """Whether the program's own profile covers this host, when a profile is given."""
    if not profile or not profile.get("in_scope"):
        return True
    from .program import _host_covered

    return bool(_host_covered(profile, host).get("covered"))


def paths(inventory: dict, profile=None, limit: int = 200) -> list:
    """Which discovered function opens which research path, with the row that showed it.

    When a profile is given, a row whose host the program does not cover is left out: a plan
    that suggests testing a host outside the scope is the one suggestion this tool must not
    make. `outside_scope()` reports what was dropped, so the omission is visible.
    """
    found = []
    for row in (inventory or {}).get("assets", []):
        if not _in_scope(profile, (row.get("host") or "").lower()):
            continue
        text = " ".join(str(row.get(key) or "") for key in ("value", "kind", "host"))
        parameters = " ".join(row.get("parameters") or [])
        haystack = text + " " + parameters
        for pattern, (name, why) in PATH_RULES:
            if not pattern.search(haystack):
                continue
            found.append({
                "id": _id(name, row.get("value")),
                "path": name,
                "why": why,
                "asset": row.get("value", ""),
                "kind": row.get("kind", ""),
                "host": row.get("host", ""),
                "parameters": row.get("parameters", []),
                "sources": [src.get("source", "") for src in row.get("sources", [])],
            })
            if len(found) >= limit:
                return found
    # one row per path and asset, in a stable order
    unique = {}
    for row in found:
        unique.setdefault(row["id"], row)
    return sorted(unique.values(), key=lambda row: (row["path"], row["asset"]))


def outside_scope(inventory: dict, profile: dict) -> list:
    """Discovered assets the program does not cover, so a plan can say what it left out."""
    rows = []
    for row in (inventory or {}).get("assets", []):
        host = (row.get("host") or "").lower()
        if host and not _in_scope(profile, host):
            rows.append({"asset": row.get("value", ""), "host": host,
                         "kind": row.get("kind", "")})
    unique = {(row["kind"], row["asset"], row["host"]): row for row in rows}
    return sorted(unique.values(), key=lambda row: (row["host"], row["asset"]))


def _short(line: str, limit: int = 160) -> str:
    line = re.sub(r"\s+", " ", (line or "").strip())
    if len(line) <= limit:
        return line
    cut = line[:limit]
    stop = max(cut.rfind(". "), cut.rfind("; "))
    return (cut[:stop + 1] if stop > 40 else cut) + " ..."


# ---------------------------------------------------------------- priority

def _reward(profile: dict, host: str) -> int:
    best = 0
    for row in profile.get("bounties", []):
        pattern = (row.get("host") or "").lower()
        if not pattern:
            continue
        if pattern == host or host.endswith("." + pattern) or pattern.endswith("." + host):
            for amount in row.get("amounts", []):
                best = max(best, int(amount.get("high") or 0))
    return best


def priority(profile: dict, inventory: dict, coverage_report=None) -> dict:
    """The Research Priority List: what to look at first, and the reasons kept per row."""
    cover = coverage_report or coverage(profile, inventory)
    uncovered = {row["host"] for row in cover["gaps"]}
    path_rows = paths(inventory, profile)
    scores = {}
    for row in path_rows:
        host = (row.get("host") or "").lower()
        entry = scores.setdefault(row["path"], {
            "path": row["path"], "why": row["why"], "assets": [], "score": 0, "reasons": []})
        if row["asset"] not in entry["assets"]:
            entry["assets"].append(row["asset"])
        reward = _reward(profile, host)
        points = 10
        reasons = []
        if row["parameters"]:
            points += 15
            reasons.append("carries parameters: " + ", ".join(row["parameters"]))
        if reward:
            points += min(40, reward // 250)
            reasons.append("the program pays up to $" + str(reward) + " on this host")
        if host in uncovered:
            points += 10
            reasons.append("nothing recorded against this host yet")
        if row["kind"] in ("panel", "form"):
            points += 5
            reasons.append("a form or panel, so state changes are reachable")
        entry["score"] += points
        for reason in reasons:
            if reason not in entry["reasons"]:
                entry["reasons"].append(reason)
    rows = sorted(scores.values(), key=lambda row: (-row["score"], row["path"]))
    for row in rows:
        row["assets"] = sorted(row["assets"])[:10]
    return {"generated_at": utcnow(), "count": len(rows), "rows": rows,
            "uncovered_assets": sorted(uncovered)}


# ---------------------------------------------------------------- the plan

def plan(profile: dict, inventory: dict, findings=None, plans=None, limit: int = 12) -> dict:
    """A research plan for this program: ordered tasks, each tied to a fact and a constraint."""
    ranked = priority(profile, inventory, coverage(profile, inventory, findings, plans))
    constraints = []
    if profile.get("automation_prohibited"):
        constraints.append("manual testing only: the program prohibits automated tools and "
                           "high-volume traffic")
    limit_rate = profile.get("rate_limit_per_minute")
    if limit_rate:
        constraints.append("at most " + str(limit_rate) + " requests per minute")
    else:
        constraints.append("the program states no rate limit, so keep to single requests and "
                           "the engagement's own interval")
    for row in profile.get("constraints", {}).get("window", [])[:2]:
        constraints.append("testing window: " + _short(row["line"]))
    for row in profile.get("constraints", {}).get("accounts", [])[:2]:
        constraints.append("accounts: " + _short(row["line"]))
    for row in profile.get("constraints", {}).get("data", [])[:2]:
        constraints.append("data: " + _short(row["line"]))

    excluded = [_short(row["line"], 120) for row in profile.get("excluded_classes", [])][:20]
    tasks = []
    for row in ranked["rows"][:limit]:
        tasks.append({
            "order": len(tasks) + 1,
            "task": "test " + row["path"] + " on " + ", ".join(row["assets"][:3]),
            "path": row["path"],
            "assets": row["assets"],
            "why": row["why"],
            "score": row["score"],
            "reasons": row["reasons"],
            "constraints": constraints,
            "watch_out_for": excluded[:5],
        })
    return {
        "generated_at": utcnow(),
        "program": profile.get("handle", ""),
        "constraints": constraints,
        "priority": ranked["rows"],
        "tasks": tasks,
        "coverage": {"in_scope": ranked["uncovered_assets"],
                     "count": len(ranked["uncovered_assets"])},
        "outside_scope": outside_scope(inventory, profile)[:50],
        "counts": {"tasks": len(tasks), "paths": len(ranked["rows"]),
                   "uncovered_assets": len(ranked["uncovered_assets"]),
                   "outside_scope": len(outside_scope(inventory, profile))},
    }
