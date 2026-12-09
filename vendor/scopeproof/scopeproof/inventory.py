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

def _asset(kind: str, value: str, host: str, source: str, seen: str,
           evidence_id=None) -> dict:
    return {
        "id": _id(kind, value),
        "kind": kind,
        "value": value,
        "host": host,
        "sources": [{"source": source, "evidence_id": evidence_id, "seen": seen}],
        "first_seen": seen,
        "last_seen": seen,
    }


def build(surface: dict, files=None, now: str = "") -> dict:
    """One deduplicated row per asset, with the source and date behind each one."""
    seen = now or _now()
    assets = {}

    def add(asset):
        existing = assets.get(asset["id"])
        if not existing:
            assets[asset["id"]] = asset
            return
        for source in asset["sources"]:
            if source not in existing["sources"]:
                existing["sources"].append(source)
        existing["first_seen"] = min(existing["first_seen"], asset["first_seen"])
        existing["last_seen"] = max(existing["last_seen"], asset["last_seen"])

    for row in surface.get("hosts", []):
        host = row.get("host") or ""
        if host:
            add(_asset("host", host, host, "crawl", seen, row.get("evidence_id")))
    for row in surface.get("endpoints", []):
        url = row.get("url") or ""
        host = urllib.parse.urlsplit(url).hostname or ""
        add(_asset("endpoint", row.get("method", "GET") + " " + url, host, "crawl", seen,
                   row.get("evidence_id")))
    for row in surface.get("js", []):
        url = row.get("url") or ""
        add(_asset("javascript", url, urllib.parse.urlsplit(url).hostname or "", "crawl",
                   seen, row.get("evidence_id")))
    for row in surface.get("forms", []):
        value = row.get("method", "GET") + " " + (row.get("action") or "")
        add(_asset("form", value, urllib.parse.urlsplit(row.get("action") or "").hostname or "",
                   "crawl", seen, row.get("evidence_id")))
    for row in surface.get("secrets", []):
        add(_asset("secret", row.get("kind", "") + " " + row.get("url", ""),
                   urllib.parse.urlsplit(row.get("url") or "").hostname or "", "javascript",
                   seen))

    for row in surface.get("products", []):
        value = row.get("product", "") + (" " + row["version"] if row.get("version") else "")
        add(_asset("product", value.strip(),
                   urllib.parse.urlsplit((surface.get("seeds") or [""])[0]).hostname or "",
                   "fingerprint", seen))
    for row in surface.get("panels", []):
        add(_asset("panel", row.get("kind", "") + " " + row.get("url", ""),
                   urllib.parse.urlsplit(row.get("url") or "").hostname or "", "crawl", seen,
                   row.get("evidence_id")))

    for entry in files or []:
        parsed = entry.get("parsed") or {}
        host = urllib.parse.urlsplit(entry.get("url") or "").hostname or ""
        if parsed.get("disallow") or parsed.get("allow"):
            add(_asset("file", entry["url"], host, "robots.txt", seen, entry.get("evidence_id")))
            for path in parsed.get("disallow", []):
                if path in ("/", "/*"):
                    continue
                add(_asset("path", path, host, "robots.txt", seen, entry.get("evidence_id")))
            for sitemap in parsed.get("sitemaps", []):
                add(_asset("sitemap", sitemap, host, "robots.txt", seen, entry.get("evidence_id")))
        for loc in parsed.get("locs", []):
            add(_asset("endpoint", "GET " + loc, urllib.parse.urlsplit(loc).hostname or host,
                       "sitemap.xml", seen, entry.get("evidence_id")))
        for child in entry.get("children", []):
            for loc in (child.get("parsed") or {}).get("locs", []):
                add(_asset("endpoint", "GET " + loc,
                           urllib.parse.urlsplit(loc).hostname or host, "sitemap.xml", seen,
                           child.get("evidence_id")))
        if parsed.get("contact") or parsed.get("policy"):
            add(_asset("security-txt", entry["url"], host, "security.txt", seen,
                       entry.get("evidence_id")))

    rows = sorted(assets.values(), key=lambda a: (a["kind"], a["value"]))
    counts = {}
    for row in rows:
        counts[row["kind"]] = counts.get(row["kind"], 0) + 1
    return {
        "generated_at": seen,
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
