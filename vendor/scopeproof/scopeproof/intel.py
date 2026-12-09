"""Vulnerability intelligence: public feeds into one local SQLite index.

Retrieval, not recall. The index is what the agent is allowed to reason from, so
every entry keeps the source it came from and the moment it was fetched, and the
index reports its own size and staleness instead of pretending to be current.

Sources (all public, no key needed):
  * CISA KEV, the exploited-in-the-wild catalogue
  * NVD API 2.0, by last-modified window
  * GitHub Advisory Database, REST /advisories
  * OSV, queried per package

The store is one SQLite file with an FTS5 table, so a match is a query and not a
model call.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

USER_AGENT = "ScopeProof/0.1 (authorized assessment; vuln intel)"
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GHSA = "https://api.github.com/advisories"
OSV = "https://api.osv.dev/v1/query"

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (
  key TEXT PRIMARY KEY,        -- source:id
  source TEXT NOT NULL,
  adv_id TEXT NOT NULL,        -- CVE-2024-1234, GHSA-xxxx, OSV id, KEV cveID
  ecosystem TEXT DEFAULT '',
  package TEXT DEFAULT '',
  title TEXT DEFAULT '',
  summary TEXT DEFAULT '',
  severity TEXT DEFAULT '',
  cvss REAL,
  published TEXT DEFAULT '',
  modified TEXT DEFAULT '',
  url TEXT DEFAULT '',
  exploited INTEGER DEFAULT 0,
  fetched_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS adv_id_idx ON advisories(adv_id);
CREATE INDEX IF NOT EXISTS pkg_idx ON advisories(package);
CREATE VIRTUAL TABLE IF NOT EXISTS advisories_fts USING fts5(
  adv_id, package, title, summary, content='advisories', content_rowid='rowid'
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _get(url: str, timeout: float = 60.0, data: bytes | None = None,
         headers: dict | None = None) -> bytes:
    request = urllib.request.Request(url, data=data, headers={
        "User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return resp.read()


def _post(url: str, payload: dict, timeout: float = 60.0) -> dict:
    raw = _get(url, timeout=timeout, data=json.dumps(payload).encode(),
               headers={"Content-Type": "application/json"})
    return json.loads(raw.decode("utf-8", "replace"))


# ---------------------------------------------------------------- fetchers

def fetch_kev() -> list:
    data = json.loads(_get(KEV).decode("utf-8", "replace"))
    rows = []
    for item in data.get("vulnerabilities", []):
        rows.append({
            "source": "kev", "adv_id": item.get("cveID", ""),
            "title": item.get("vulnerabilityName", ""),
            "summary": (item.get("shortDescription", "") or "")[:4000],
            "severity": "critical", "exploited": 1,
            "published": item.get("dateAdded", ""), "modified": item.get("dateAdded", ""),
            "url": "https://nvd.nist.gov/vuln/detail/" + (item.get("cveID") or ""),
            "package": (item.get("product") or "").strip().lower(),
            "ecosystem": (item.get("vendorProject") or "").strip(),
        })
    return rows


def fetch_nvd(days: int = 30, max_pages: int = 10, per_page: int = 2000) -> list:
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    rows = []
    for page in range(max_pages):
        query = urllib.parse.urlencode({
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "lastModEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000+00:00"),
            "resultsPerPage": per_page, "startIndex": page * per_page,
        })
        data = json.loads(_get(f"{NVD}?{query}", timeout=120).decode("utf-8", "replace"))
        vulns = data.get("vulnerabilities", [])
        for item in vulns:
            cve = item.get("cve", {})
            descriptions = [d.get("value", "") for d in cve.get("descriptions", [])
                            if d.get("lang") == "en"]
            metrics = cve.get("metrics", {})
            score, severity = None, ""
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                for metric in metrics.get(key, []):
                    data_block = metric.get("cvssData", {})
                    if score is None:
                        score = data_block.get("baseScore")
                        severity = (metric.get("baseSeverity")
                                    or data_block.get("baseSeverity") or "").lower()
            rows.append({
                "source": "nvd", "adv_id": cve.get("id", ""),
                "title": (descriptions[0] if descriptions else "")[:200],
                "summary": (descriptions[0] if descriptions else "")[:4000],
                "severity": severity, "cvss": score,
                "published": cve.get("published", ""), "modified": cve.get("lastModified", ""),
                "url": "https://nvd.nist.gov/vuln/detail/" + (cve.get("id") or ""),
            })
        if len(vulns) < per_page or page * per_page + len(vulns) >= data.get("totalResults", 0):
            break
        time.sleep(6)  # NVD asks for a pause between paged calls without a key
    return rows


def fetch_ghsa(pages: int = 5, per_page: int = 100) -> list:
    rows = []
    for page in range(1, pages + 1):
        url = f"{GHSA}?per_page={per_page}&page={page}"
        try:
            data = json.loads(_get(url).decode("utf-8", "replace"))
        except OSError:
            break
        if not isinstance(data, list) or not data:
            break
        for item in data:
            identifiers = item.get("identifiers") or []
            cve = next((i.get("value") for i in identifiers if i.get("type") == "CVE"), "")
            rows.append({
                "source": "ghsa", "adv_id": item.get("ghsa_id") or cve,
                "title": (item.get("summary") or "")[:200],
                "summary": (item.get("description") or "")[:4000],
                "severity": (item.get("severity") or "").lower(),
                "published": item.get("published_at", ""), "modified": item.get("updated_at", ""),
                "url": item.get("html_url", ""),
                "ecosystem": ((item.get("vulnerabilities") or [{}])[0].get("package") or {}).get("ecosystem", ""),
                "package": ((item.get("vulnerabilities") or [{}])[0].get("package") or {}).get("name", ""),
            })
        time.sleep(1)
    return rows


def fetch_osv(packages: list) -> list:
    """packages: ['name:ecosystem', ...]"""
    rows = []
    for spec in packages:
        name, _, ecosystem = spec.partition(":")
        if not name:
            continue
        try:
            data = _post(OSV, {"package": {"name": name, "ecosystem": ecosystem or "npm"}})
        except OSError:
            continue
        for item in data.get("vulns", []):
            aliases = item.get("aliases") or []
            rows.append({
                "source": "osv", "adv_id": item.get("id", ""),
                "title": (item.get("summary") or "")[:200],
                "summary": (item.get("details") or "")[:4000],
                "severity": (item.get("database_specific", {}) or {}).get("severity", "").lower(),
                "published": item.get("published", ""), "modified": item.get("modified", ""),
                "url": "https://osv.dev/vulnerability/" + (item.get("id") or ""),
                "ecosystem": ecosystem or "npm", "package": name,
                "summary_aliases": ", ".join(aliases),
            })
    return rows


# ---------------------------------------------------------------- store

# Fingerprint labels carry no product, and words like these appear in most advisories,
# so they are dropped rather than searched.
_TERM_STOP = {"server", "header", "headers", "cookie", "meta", "generator", "powered",
              "x-powered-by", "version", "unknown", "http", "https", "html"}


def _terms(hints) -> list:
    """Product names to search for, from whatever the fingerprint produced."""
    out = []
    for hint in hints:
        text = str(hint or "").strip().lower()
        if not text:
            continue
        if ":" in text:
            text = text.split(":", 1)[1]
        for token in re.split(r"[^a-z0-9.]+", text):
            token = token.strip("._-")
            if len(token) < 2 or token in _TERM_STOP or token.isdigit():
                continue
            if token[0].isdigit():  # a version number, not a product
                continue
            if token not in out:
                out.append(token)
    return out[:8]


class Index:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def upsert(self, rows: list, rebuild_fts: bool = True) -> int:
        now = _now()
        added = 0
        for row in rows:
            key = f"{row.get('source')}:{row.get('adv_id')}"
            if not row.get("adv_id"):
                continue
            self.db.execute(
                """INSERT INTO advisories (key, source, adv_id, ecosystem, package, title, summary,
                     severity, cvss, published, modified, url, exploited, fetched_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(key) DO UPDATE SET
                     title=excluded.title, summary=excluded.summary, severity=excluded.severity,
                     cvss=excluded.cvss, modified=excluded.modified, url=excluded.url,
                     exploited=excluded.exploited, fetched_at=excluded.fetched_at""",
                (key, row.get("source", ""), row.get("adv_id", ""), row.get("ecosystem", ""),
                 (row.get("package") or "").lower(), row.get("title", ""), row.get("summary", ""),
                 row.get("severity", ""), row.get("cvss"), row.get("published", ""),
                 row.get("modified", ""), row.get("url", ""), int(row.get("exploited") or 0), now))
            added += 1
        if rebuild_fts:
            self.rebuild_fts()
        self.db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_update',?)", (now,))
        self.db.commit()
        return added

    def rebuild_fts(self) -> None:
        """Rebuild the full-text index once, after a bulk load rather than per page."""
        self.db.execute("INSERT INTO advisories_fts(advisories_fts) VALUES('rebuild')")
        self.db.commit()

    def stats(self) -> dict:
        row = self.db.execute("SELECT count(*) FROM advisories").fetchone()
        by_source = dict(self.db.execute(
            "SELECT source, count(*) FROM advisories GROUP BY source").fetchall())
        exploited = self.db.execute("SELECT count(*) FROM advisories WHERE exploited=1").fetchone()[0]
        last = self.db.execute("SELECT value FROM meta WHERE key='last_update'").fetchone()
        size = os.path.getsize(self.path) if os.path.exists(self.path) else 0
        return {
            "path": self.path,
            "entries": row[0],
            "by_source": by_source,
            "exploited": exploited,
            "last_update": last[0] if last else "",
            "bytes": size,
            "mb": round(size / (1024 * 1024), 2),
        }

    def match(self, tech=(), packages=(), limit: int = 20) -> list:
        """Advisories that mention this technology or package, exploited first.

        One unusable term must not silence the others: each term is queried on its own and
        a term the index cannot parse falls back to a substring scan instead of failing the
        whole lookup. A fingerprint reads like "server: cloudflare" or "x-powered-by: PHP/8.1",
        so the product half is what gets searched and the label half is dropped.
        """
        terms = _terms(list(tech) + list(packages))
        if not terms:
            return []
        found, seen = [], set()
        for term in terms:
            for row in self._one(term, limit):
                key = (row["adv_id"], row["source"])
                if key in seen:  # the same record reached by two terms is listed once
                    continue
                seen.add(key)
                found.append(row)
        found.sort(key=lambda r: (bool(r["exploited"]), r["cvss"] or 0), reverse=True)
        return found[:limit]

    def _one(self, term: str, limit: int) -> list:
        columns = ("adv_id", "source", "title", "severity", "cvss", "exploited", "url",
                   "package")
        query = (
            "SELECT a.adv_id, a.source, a.title, a.severity, a.cvss, a.exploited, a.url, a.package "
            "FROM advisories_fts f JOIN advisories a ON a.rowid = f.rowid "
            "WHERE advisories_fts MATCH ? ORDER BY a.exploited DESC, a.cvss DESC LIMIT ?")
        try:
            rows = self.db.execute(query, ('"' + term.replace('"', '') + '"', limit)).fetchall()
        except sqlite3.OperationalError:
            rows = []
        if not rows:
            rows = self.db.execute(
                "SELECT adv_id, source, title, severity, cvss, exploited, url, package "
                "FROM advisories WHERE lower(coalesce(package,'') || ' ' || coalesce(title,'')) "
                "LIKE ? ORDER BY exploited DESC, cvss DESC LIMIT ?",
                ("%" + term + "%", limit)).fetchall()
        return [dict(zip(columns, row)) for row in rows]


def update(path: str, sources=("kev", "nvd", "ghsa"), nvd_days: int = 30,
           ghsa_pages: int = 5, packages=(), nvd_pages: int = 10) -> dict:
    index = Index(path)
    report = {"sources": {}, "started": _now()}
    started = time.time()
    if "kev" in sources:
        rows = fetch_kev()
        report["sources"]["kev"] = {"rows": index.upsert(rows)}
    if "nvd" in sources:
        rows = fetch_nvd(days=nvd_days, max_pages=nvd_pages)
        report["sources"]["nvd"] = {"rows": index.upsert(rows), "days": nvd_days}
    if "ghsa" in sources:
        rows = fetch_ghsa(pages=ghsa_pages)
        report["sources"]["ghsa"] = {"rows": index.upsert(rows), "pages": ghsa_pages}
    if "osv" in sources and packages:
        rows = fetch_osv(list(packages))
        report["sources"]["osv"] = {"rows": index.upsert(rows), "packages": list(packages)}
    report["elapsed_s"] = round(time.time() - started, 1)
    report["stats"] = index.stats()
    return report

# ---------------------------------------------------------------- leads
LEAD_NOTE = ("a retrieved record is a lead to test, never a finding: nothing here has been "
             "verified against the target")


def leads(db_path: str, tech=(), packages=(), limit: int = 5) -> list:
    """Advisories that mention this technology, marked as leads.

    Called by the planner and by the checks so a retrieved record can steer a test. It is
    never written as a finding: the verifier only accepts what the engine recorded.
    """
    if not db_path or not os.path.exists(db_path):
        return []
    index = Index(db_path)
    rows = index.match(tech=tech, packages=packages, limit=limit)
    out = []
    for row in rows:
        out.append({
            "is_lead": True,
            "source": row.get("source") or "",
            "adv_id": row.get("adv_id") or "",
            "title": row.get("title") or "",
            "severity": row.get("severity") or "",
            "exploited": bool(row.get("exploited")),
            "url": row.get("url") or "",
            "note": LEAD_NOTE,
        })
    return out


def lead_line(rows) -> str:
    """One line for a proposal's rationale. Says out loud that these are not findings."""
    if not rows:
        return ""
    parts = []
    for row in rows[:3]:
        parts.append(row["adv_id"] + (" (KEV)" if row.get("exploited") else "")
                     + (", " + row["source"] if row.get("source") else ""))
    return ("Retrieved leads, to test and not to report: " + "; ".join(parts)
            + ". " + LEAD_NOTE + ".")

