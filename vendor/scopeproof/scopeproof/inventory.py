"""Asset inventory: one row per thing that exists, with where it came from and when.

A surface file is a transcript of a crawl. An inventory is a table you can compare against
the next crawl, so this module turns the surface into stable rows:

  * one row per host, endpoint, JavaScript file, form and discovered path;
  * each row carries the source that revealed it, the evidence id of the response that
    showed it, and the date it was first and last seen;
  * the row id is a hash of kind and value, so the same asset found twice is one row and
    the same asset found on a later run is the same row again.

It also reads the three files a site is supposed to publish about itself: robots.txt,
sitemap.xml and security.txt. Those are fetched through the scope gate like everything else,
and a path a site disallows is recorded as a candidate, never as an exposure: a Disallow
line says the site would rather you did not look, which is a reason to read it carefully,
not a finding.
"""
from __future__ import annotations

import hashlib
import json
import re
import urllib.parse
from datetime import datetime, timezone

FILES_OF_RECORD = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/security.txt")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _id(kind: str, value: str) -> str:
    return hashlib.sha256((kind + "\x00" + value).encode("utf-8", "replace")).hexdigest()[:12]


# ---------------------------------------------------------------- parsers

def parse_robots(text: str) -> dict:
    """Disallowed and allowed paths, and any sitemap the file points at."""
    out = {"disallow": [], "allow": [], "sitemaps": [], "agents": []}
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        field, value = line.split(":", 1)
        field = field.strip().lower()
        value = value.strip()
        if not value:
            continue
        if field == "disallow" and value not in out["disallow"]:
            out["disallow"].append(value)
        elif field == "allow" and value not in out["allow"]:
            out["allow"].append(value)
        elif field == "sitemap" and value not in out["sitemaps"]:
            out["sitemaps"].append(value)
        elif field == "user-agent" and value not in out["agents"]:
            out["agents"].append(value)
    return out


def parse_sitemap(text: str) -> dict:
    """Locations in a sitemap, and the child sitemaps when it is an index."""
    locs = re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text or "", re.I)
    nested = []
    if re.search(r"<sitemapindex", text or "", re.I):
        nested, locs = list(locs), []
    return {"locs": locs, "nested": nested}


def parse_security_txt(text: str) -> dict:
    """The contact and policy fields a site publishes, and whether it has expired."""
    fields = {}
    for line in (text or "").splitlines():
        line = line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key and value:
            fields.setdefault(key, []).append(value)
    expires = (fields.get("expires") or [""])[0]
    expired = None
    if expires:
        try:
            moment = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            expired = moment < datetime.now(timezone.utc)
        except ValueError:
            expired = None
    return {"fields": fields, "expires": expires, "expired": expired,
            "contact": fields.get("contact") or [], "policy": fields.get("policy") or []}


# ---------------------------------------------------------------- fetching

def _looks_like_page(body: str, content_type: str) -> bool:
    """True when a path that must be plain text or xml answered with the site's own page.

    A single-page site answers every unknown path with 200 and its home page. Reading that
    as robots.txt or as a sitemap invents files that are not there, so the body is checked
    before anything is parsed out of it.
    """
    head = (body or "")[:400].lower()
    if "html" in (content_type or "").lower():
        return True
    return head.startswith("<!doctype html") or "<html" in head


def files_of_record(hosts, client, audit, max_sitemaps: int = 3) -> list:
    """Fetch robots.txt, sitemap.xml and security.txt for each host, through the gate."""
    from .httpclient import Blocked

    found = []
    for host in hosts:
        base = host if "://" in host else "https://" + host
        for path in FILES_OF_RECORD:
            url = urllib.parse.urljoin(base, path)
            try:
                record = client.fetch(url, "GET")
            except Blocked as exc:
                found.append({"url": url, "status": None, "blocked": str(exc)})
                continue
            body = record.get("resp_body") or ""
            ctype = ""
            for name, value in (record.get("resp_headers") or []):
                if name.lower() == "content-type":
                    ctype = value
            entry = {"url": url, "status": record.get("status"),
                     "evidence_id": record.get("evidence_id"), "bytes": len(body)}
            if record.get("status") == 200 and _looks_like_page(body, ctype):
                entry["soft_200"] = True
                entry["note"] = "answered 200 with the site's own page, not with this file"
                found.append(entry)
                continue
            if path == "/robots.txt" and record.get("status") == 200:
                entry["parsed"] = parse_robots(body)
            elif path == "/sitemap.xml" and record.get("status") == 200:
                parsed = parse_sitemap(body)
                entry["parsed"] = parsed
                for child in parsed["nested"][:max_sitemaps]:
                    if not child.startswith("http"):
                        child = urllib.parse.urljoin(base, child)
                    try:
                        more = client.fetch(child, "GET")
                    except Blocked as exc:
                        found.append({"url": child, "status": None, "blocked": str(exc)})
                        continue
                    entry.setdefault("children", []).append({
                        "url": child, "status": more.get("status"),
                        "evidence_id": more.get("evidence_id"),
                        "parsed": parse_sitemap(more.get("resp_body") or "")})
            elif "security.txt" in path and record.get("status") == 200:
                entry["parsed"] = parse_security_txt(body)
            found.append(entry)
        audit.append({"event": "files_of_record", "host": host,
                      "found": sum(1 for f in found if f.get("status") == 200)})
    return found


# ---------------------------------------------------------------- the inventory

DEFAULT_PORTS = {"http": 80, "https": 443}


def canonical_url(url: str) -> dict:
    """The identity of an endpoint: scheme, host, port and path, with the query set aside.

    `/a` and `/a?x=1` are one endpoint seen with and without a parameter, so they become one
    row that carries both parameter names. Two rows would hide the fact that they are the same
    thing, and an inventory that splits one endpoint in two cannot answer "what does it take".
    """
    parts = urllib.parse.urlsplit((url or "").strip())
    scheme = (parts.scheme or "https").lower()
    host = (parts.hostname or "").lower()
    netloc = host
    try:
        port = parts.port
    except ValueError:
        port = None
    if port and port != DEFAULT_PORTS.get(scheme):
        netloc = host + ":" + str(port)
    path = re.sub(r"/{2,}", "/", parts.path or "/")
    if len(path) > 1:
        path = path.rstrip("/") or "/"
    parameters = sorted({name for name in
                         urllib.parse.parse_qs(parts.query, keep_blank_values=True)})
    return {"canonical": scheme + "://" + netloc + path, "parameters": parameters,
            "host": host, "path": path, "query": parts.query}


def _asset(kind: str, value: str, host: str, source: str, seen: str,
           evidence_id=None, seen_source: str = "run", parameters=None,
           variant: str = "") -> dict:
    row = {
        "id": _id(kind, value),
        "kind": kind,
        "value": value,
        "host": host,
        "sources": [{"source": source, "evidence_id": evidence_id, "seen": seen}],
        "first_seen": seen,
        "last_seen": seen,
        "seen_source": seen_source,
    }
    if parameters:
        row["parameters"] = sorted(set(parameters))
    if variant:
        row["variants"] = [variant]
    return row


def _endpoint_asset(url: str, host: str, source: str, seen: str, evidence_id=None,
                    seen_source: str = "run", method: str = "GET",
                    extra_parameters=()) -> dict:
    canon = canonical_url(url)
    method = (method or "GET").upper()
    return _asset("endpoint", method + " " + canon["canonical"], canon["host"] or host,
                  source, seen, evidence_id, seen_source,
                  parameters=set(canon["parameters"]) | set(extra_parameters),
                  variant=url)


def build(surface: dict, files=None, now: str = "", exchange_times=None) -> dict:
    """One deduplicated row per asset, with the source and date behind each one.

    `exchange_times` maps an evidence id to the time the recorded response was made. When it
    has an entry, the asset's seen time is that exchange's time and `seen_source` says
    "exchange"; otherwise it is the time this inventory ran and `seen_source` says "run". The
    difference matters when a surface is rebuilt from an older transcript.
    """
    run_at = now or _now()
    exchange_times = exchange_times or {}
    assets = {}

    def seen_for(evidence_id):
        ts = exchange_times.get(evidence_id) or exchange_times.get(str(evidence_id))
        if ts:
            return ts, "exchange"
        return run_at, "run"

    def add(asset):
        existing = assets.get(asset["id"])
        if not existing:
            assets[asset["id"]] = asset
            return
        for source in asset["sources"]:
            if source not in existing["sources"]:
                existing["sources"].append(source)
        if asset.get("parameters"):
            merged = set(existing.get("parameters", [])) | set(asset["parameters"])
            existing["parameters"] = sorted(merged)
        for variant in asset.get("variants", []):
            if variant not in existing.setdefault("variants", []):
                existing["variants"].append(variant)
        existing["first_seen"] = min(existing["first_seen"], asset["first_seen"])
        existing["last_seen"] = max(existing["last_seen"], asset["last_seen"])
        if existing.get("seen_source") != "exchange" and asset.get("seen_source") == "exchange":
            existing["seen_source"] = "exchange"

    # a form's inputs are parameters of the endpoint it posts to
    form_fields = {}
    for row in surface.get("forms", []):
        action = row.get("action") or ""
        if not action:
            continue
        canon = canonical_url(action)
        key = (row.get("method") or "GET").upper() + " " + canon["canonical"]
        form_fields.setdefault(key, set()).update(row.get("inputs") or [])

    for row in surface.get("hosts", []):
        host = row.get("host") or ""
        if host:
            when, how = seen_for(row.get("evidence_id"))
            add(_asset("host", host, host, "crawl", when, row.get("evidence_id"), how))
    for row in surface.get("endpoints", []):
        url = row.get("url") or ""
        when, how = seen_for(row.get("evidence_id"))
        method = (row.get("method") or "GET").upper()
        key = method + " " + canonical_url(url)["canonical"]
        add(_endpoint_asset(url, urllib.parse.urlsplit(url).hostname or "", "crawl", when,
                            row.get("evidence_id"), how, method,
                            extra_parameters=form_fields.get(key, ())))
    for row in surface.get("tool_endpoints", []):
        url = row.get("url") or row.get("target") or ""
        if not url:
            continue
        when, how = seen_for(row.get("evidence_id"))
        method = (row.get("method") or "GET").upper()
        key = method + " " + canonical_url(url)["canonical"]
        add(_endpoint_asset(url, urllib.parse.urlsplit(url).hostname or "",
                            row.get("tool") or "tool", when, row.get("evidence_id"), how,
                            method, extra_parameters=form_fields.get(key, ())))
    for row in surface.get("js", []):
        url = row.get("url") or ""
        when, how = seen_for(row.get("evidence_id"))
        add(_asset("javascript", url, urllib.parse.urlsplit(url).hostname or "", "crawl",
                   when, row.get("evidence_id"), how))
    for row in surface.get("forms", []):
        action = row.get("action") or ""
        if not action:
            continue
        when, how = seen_for(row.get("evidence_id"))
        method = (row.get("method") or "GET").upper()
        add(_asset("form", method + " " + action,
                   urllib.parse.urlsplit(action).hostname or "", "crawl", when,
                   row.get("evidence_id"), how, parameters=row.get("inputs") or []))
        add(_endpoint_asset(action, urllib.parse.urlsplit(action).hostname or "", "form", when,
                            row.get("evidence_id"), how, method,
                            extra_parameters=row.get("inputs") or []))
    for row in surface.get("secrets", []):
        when, how = seen_for(row.get("evidence_id"))
        add(_asset("secret", row.get("kind", "") + " " + row.get("url", ""),
                   urllib.parse.urlsplit(row.get("url") or "").hostname or "", "javascript",
                   when, None, how))

    for row in surface.get("products", []):
        value = row.get("product", "") + (" " + row["version"] if row.get("version") else "")
        add(_asset("product", value.strip(),
                   urllib.parse.urlsplit((surface.get("seeds") or [""])[0]).hostname or "",
                   "fingerprint", run_at))
    for row in surface.get("panels", []):
        when, how = seen_for(row.get("evidence_id"))
        add(_asset("panel", row.get("kind", "") + " " + row.get("url", ""),
                   urllib.parse.urlsplit(row.get("url") or "").hostname or "", "crawl", when,
                   row.get("evidence_id"), how))

    for entry in files or []:
        parsed = entry.get("parsed") or {}
        host = urllib.parse.urlsplit(entry.get("url") or "").hostname or ""
        when, how = seen_for(entry.get("evidence_id"))
        if parsed.get("disallow") or parsed.get("allow"):
            add(_asset("file", entry["url"], host, "robots.txt", when, entry.get("evidence_id"),
                       how))
            for path in parsed.get("disallow", []):
                if path in ("/", "/*"):
                    continue
                add(_asset("path", path, host, "robots.txt", when, entry.get("evidence_id"),
                           how))
            for sitemap in parsed.get("sitemaps", []):
                add(_asset("sitemap", sitemap, host, "robots.txt", when,
                           entry.get("evidence_id"), how))
        for loc in parsed.get("locs", []):
            add(_endpoint_asset(loc, urllib.parse.urlsplit(loc).hostname or host, "sitemap.xml",
                                when, entry.get("evidence_id"), how))
        for child in entry.get("children", []):
            child_when, child_how = seen_for(child.get("evidence_id"))
            for loc in (child.get("parsed") or {}).get("locs", []):
                add(_endpoint_asset(loc, urllib.parse.urlsplit(loc).hostname or host,
                                    "sitemap.xml", child_when, child.get("evidence_id"),
                                    child_how))
        if parsed.get("contact") or parsed.get("policy"):
            add(_asset("security-txt", entry["url"], host, "security.txt", when,
                       entry.get("evidence_id"), how))

    rows = sorted(assets.values(), key=lambda a: (a["kind"], a["value"]))
    counts = {}
    for row in rows:
        counts[row["kind"]] = counts.get(row["kind"], 0) + 1
    return {
        "generated_at": run_at,
        "engagement": surface.get("engagement", ""),
        "assets": rows,
        "counts": counts,
        "total": len(rows),
        "files": [{k: v for k, v in (entry or {}).items() if k != "parsed"}
                  | {"parsed": bool(entry.get("parsed"))} for entry in (files or [])],
    }



# ---------------------------------------------------------------- the graph

#: which edge joins which two kinds of asset
EDGE_KINDS = {
    ("host", "endpoint"): "serves",
    ("host", "javascript"): "loads",
    ("host", "product"): "runs",
    ("host", "panel"): "exposes",
    ("host", "path"): "disallows",
    ("endpoint", "form"): "carries",
    ("host", "secret"): "leaks",
    ("host", "security-txt"): "publishes",
    ("host", "sitemap"): "lists",
    ("host", "form"): "carries",
}


def endpoints(built: dict) -> dict:
    """The endpoint inventory: every endpoint with its method, parameters and provenance."""
    rows = []
    for asset in built.get("assets", []):
        if asset.get("kind") != "endpoint":
            continue
        method, _, url = asset.get("value", "").partition(" ")
        parts = urllib.parse.urlsplit(url)
        rows.append({
            "method": method or "GET",
            "url": url,
            "path": parts.path or "/",
            "host": asset.get("host", ""),
            "parameters": asset.get("parameters", []),
            "sources": sorted({src.get("source", "") for src in asset.get("sources", [])}),
            "evidence_ids": sorted({src.get("evidence_id") for src in asset.get("sources", [])
                                    if src.get("evidence_id") is not None}),
            "variants": asset.get("variants", []),
            "first_seen": asset.get("first_seen", ""),
            "last_seen": asset.get("last_seen", ""),
            "seen_source": asset.get("seen_source", "run"),
        })
    rows.sort(key=lambda row: (row["host"], row["path"], row["method"]))
    return {
        "count": len(rows),
        "with_parameters": sum(1 for row in rows if row["parameters"]),
        "parameters": sorted({name for row in rows for name in row["parameters"]}),
        "endpoints": rows,
    }


def graph(built: dict) -> dict:
    """The same rows as a graph: what belongs to what, and by which relation."""
    by_host = {}
    for row in built.get("assets", []):
        by_host.setdefault(row.get("host", ""), []).append(row)
    nodes = [{"id": row["id"], "kind": row["kind"], "value": row["value"]}
             for row in built.get("assets", [])]
    edges = []
    for row in built.get("assets", []):
        if row["kind"] == "host":
            continue
        parent = next((h for h in by_host.get(row.get("host", ""), [])
                       if h["kind"] == "host"), None)
        if not parent:
            continue
        kind = EDGE_KINDS.get(("host", row["kind"]), "belongs to")
        edges.append({"from": parent["id"], "to": row["id"], "kind": kind})
    return {"nodes": nodes, "edges": edges,
            "counts": {"nodes": len(nodes), "edges": len(edges)}}


# ---------------------------------------------------------------- priority

def score(built: dict, leads_by_product=None) -> dict:
    """A hunting priority per asset, with the reasons kept so the number can be argued with.

    This ranks what to look at first. It is not a severity and it is not a finding: a login
    page scoring high means a login page is worth a look, nothing more.
    """
    leads_by_product = leads_by_product or {}
    scored = []
    for row in built.get("assets", []):
        points, reasons = 0, []
        kind = row["kind"]
        value = row.get("value", "")
        if kind == "panel":
            points += 30
            reasons.append("a way in")
        if kind == "path":
            points += 25
            reasons.append("the site's own robots.txt disallows it")
        if kind == "secret":
            points += 40
            reasons.append("a secret was found in a file the site serves")
        if kind == "product":
            product = value.split(" ")[0]
            leads = leads_by_product.get(product.lower()) or []
            exploited = [lead for lead in leads if lead.get("exploited")]
            if leads:
                points += 20 if exploited else 10
                reasons.append(str(len(leads)) + " advisory lead(s) mention it"
                               + (", one exploited in the wild" if exploited else ""))
            if len(value.split(" ")) > 1:
                points += 5
                reasons.append("the version is advertised")
        if kind == "endpoint":
            if "?" in value:
                points += 15
                reasons.append("it takes parameters")
            if any(word in value.lower() for word in ("/admin", "/api", "/internal",
                                                      "/upload", "/debug")):
                points += 20
                reasons.append("the path reads like a privileged or api surface")
        if kind == "javascript":
            points += 5
            reasons.append("client code, worth reading")
        scored.append({"id": row["id"], "kind": kind, "value": value,
                       "priority": min(points, 100), "reasons": reasons})
    scored.sort(key=lambda row: (-row["priority"], row["kind"], row["value"]))
    return {"scored": scored,
            "top": [row for row in scored if row["priority"] > 0][:20],
            "counts": {"scored": len(scored),
                       "above_zero": sum(1 for row in scored if row["priority"] > 0)}}



# ---------------------------------------------------------------- evidence and orphans

def evidence_check(built: dict, known_ids) -> dict:
    """Every asset's evidence id, checked against the exchanges the store actually holds.

    An asset whose evidence id is missing from the store is not thrown away: it is listed,
    because a row with no exchange behind it is exactly what a client should be told about.
    """
    known = {int(i) for i in known_ids if i is not None}
    backed, unbacked, no_evidence = [], [], []
    for row in built.get("assets", []):
        ids = [source.get("evidence_id") for source in row.get("sources", [])
               if source.get("evidence_id") is not None]
        if not ids:
            no_evidence.append(row)
            continue
        missing = [i for i in ids if int(i) not in known]
        (unbacked if missing else backed).append(dict(row, missing_evidence=missing))
    return {"backed": len(backed), "unbacked": len(unbacked),
            "without_evidence": len(no_evidence),
            "unbacked_rows": unbacked[:50],
            "checked": len(built.get("assets", []))}


def orphans(built: dict) -> dict:
    """Assets nothing on the site links to any more, which is where forgotten things live.

    An asset is an orphan when it was found by something other than the crawl: a sitemap, a
    robots.txt line, or a passive source. That is a lead to look at, not a finding: a sitemap
    entry can be perfectly current.
    """
    found = []
    for row in built.get("assets", []):
        sources = {source.get("source") for source in row.get("sources", [])}
        if not sources:
            continue
        if "crawl" in sources:
            continue
        if sources & {"sitemap.xml", "robots.txt"}:
            found.append({"id": row["id"], "kind": row["kind"], "value": row["value"],
                          "found_by": sorted(sources),
                          "note": "nothing the crawl reached links to this; it came from "
                                  + " and ".join(sorted(sources))})
    return {"orphans": found, "count": len(found)}


def compare(previous: dict, current: dict) -> dict:
    """What appeared and what went away since the last inventory."""
    before = {row["id"]: row for row in (previous or {}).get("assets", [])}
    after = {row["id"]: row for row in (current or {}).get("assets", [])}
    added = [after[i] for i in after if i not in before]
    removed = [before[i] for i in before if i not in after]
    return {
        "added": sorted(added, key=lambda a: (a["kind"], a["value"])),
        "removed": sorted(removed, key=lambda a: (a["kind"], a["value"])),
        "unchanged": len(set(before) & set(after)),
        "previous_generated_at": (previous or {}).get("generated_at", ""),
        "generated_at": (current or {}).get("generated_at", ""),
    }


def write(inventory: dict, path: str) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(inventory, fh, indent=2, ensure_ascii=False)
    return path
