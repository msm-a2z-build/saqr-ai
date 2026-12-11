"""The knowledge store: CVE and CWE rows in SQLite, full-text search over both."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cwe (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL,
    category    TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS cve (
    id           TEXT PRIMARY KEY,
    published    TEXT NOT NULL,
    modified     TEXT NOT NULL,
    description  TEXT NOT NULL,
    cvss_score   REAL,
    cvss_vector  TEXT NOT NULL DEFAULT '',
    severity     TEXT NOT NULL DEFAULT '',
    cwe_ids      TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS cve_severity ON cve(severity);
CREATE INDEX IF NOT EXISTS cve_published ON cve(published);
CREATE TABLE IF NOT EXISTS cve_cwe (
    cve_id TEXT NOT NULL,
    cwe_id TEXT NOT NULL,
    PRIMARY KEY (cve_id, cwe_id)
);
CREATE INDEX IF NOT EXISTS cve_cwe_cwe ON cve_cwe(cwe_id);
CREATE TABLE IF NOT EXISTS kev (
    cve_id           TEXT PRIMARY KEY,
    title            TEXT NOT NULL DEFAULT '',
    date_added       TEXT NOT NULL DEFAULT '',
    due_date         TEXT NOT NULL DEFAULT '',
    required_action  TEXT NOT NULL DEFAULT '',
    known_ransomware TEXT NOT NULL DEFAULT '',
    notes            TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS kev_date ON kev(date_added);
"""

FTS = """
CREATE VIRTUAL TABLE IF NOT EXISTS search USING fts5(
    kind, id, title, body, tokenize='porter unicode61'
);
"""


class KnowledgeStore:
    """One SQLite file. Every write is a transaction; a page that half-wrote is rolled back."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path))
        self._conn.executescript(SCHEMA)
        self._conn.executescript(FTS)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # ---- meta -----------------------------------------------------------
    def set_meta(self, key: str, value: str) -> None:
        self._conn.execute("INSERT INTO meta(key, value) VALUES(?,?) "
                           "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))
        self._conn.commit()

    def get_meta(self, key: str, default: str = "") -> str:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    # ---- CWE ------------------------------------------------------------
    def put_cwe(self, cwe_id: str, name: str, description: str, category: str = "",
                status: str = "") -> None:
        self._conn.execute(
            "INSERT INTO cwe(id, name, description, category, status) VALUES(?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description,"
            " category=excluded.category, status=excluded.status",
            (cwe_id, name, description, category, status))
        # fts5 has no upsert: the old row goes, the new one lands
        self._conn.execute("DELETE FROM search WHERE kind='cwe' AND id=?", (cwe_id,))
        self._conn.execute("INSERT INTO search(kind, id, title, body) VALUES('cwe',?,?,?)",
                           (cwe_id, name, description))
        self._conn.commit()

    def get_cwe(self, cwe_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT id, name, description, category, status FROM cwe WHERE id=?",
            (cwe_id.upper(),)).fetchone()
        if not row:
            return None
        counts = self._conn.execute("SELECT COUNT(*) FROM cve_cwe WHERE cwe_id=?",
                                    (row[0],)).fetchone()[0]
        return {"id": row[0], "name": row[1], "description": row[2], "category": row[3],
                "status": row[4], "cve_count": counts}

    # ---- CVE ------------------------------------------------------------
    def put_cve_page(self, records: list[dict]) -> int:
        """One page of NVD records, one transaction. Returns how many rows landed."""
        with self._conn:
            for record in records:
                self._conn.execute(
                    "INSERT INTO cve(id, published, modified, description, cvss_score,"
                    " cvss_vector, severity, cwe_ids, references_json)"
                    " VALUES(?,?,?,?,?,?,?,?,?)"
                    " ON CONFLICT(id) DO UPDATE SET modified=excluded.modified,"
                    " description=excluded.description, cvss_score=excluded.cvss_score,"
                    " cvss_vector=excluded.cvss_vector, severity=excluded.severity,"
                    " cwe_ids=excluded.cwe_ids, references_json=excluded.references_json",
                    (record["id"], record["published"], record["modified"],
                     record["description"], record["cvss_score"], record["cvss_vector"],
                     record["severity"], json.dumps(record["cwe_ids"]),
                     json.dumps(record["references"])))
                for cwe_id in record["cwe_ids"]:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO cve_cwe(cve_id, cwe_id) VALUES(?,?)",
                        (record["id"], cwe_id))
                self._conn.execute("DELETE FROM search WHERE kind='cve' AND id=?", (record["id"],))
                self._conn.execute("INSERT INTO search(kind, id, title, body) VALUES('cve',?,?,?)",
                                   (record["id"], record["id"], record["description"]))
        return len(records)

    def get_cve(self, cve_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT id, published, modified, description, cvss_score, cvss_vector, severity,"
            " cwe_ids, references_json FROM cve WHERE id=?", (cve_id.upper(),)).fetchone()
        if not row:
            return None
        record = {"id": row[0], "published": row[1], "modified": row[2], "description": row[3],
                "cvss_score": row[4], "cvss_vector": row[5], "severity": row[6],
                "cwe_ids": json.loads(row[7]), "references": json.loads(row[8])}
        kev = self.kev_record(cve_id.upper())
        # what the catalog says about exploitation is a fact from CISA's feed, never this store's
        # guess: the flag is the feed's own, with the date it was added
        record["known_exploited"] = kev is not None
        if kev:
            record["kev"] = kev
        return record

    def search_cve(self, query: str, severity: str = "", cwe_id: str = "",
                   limit: int = 20, exploited_only: bool = False) -> list[dict]:
        """Full-text search first; a severity or CWE filter narrows the results, never widens."""
        query = query.strip()
        if not query:
            return []
        sql = ("SELECT c.id, c.published, c.description, c.cvss_score, c.severity, c.cwe_ids"
               " FROM search s JOIN cve c ON c.id = s.id"
               " WHERE s.kind='cve' AND search MATCH ?")
        params: list = [query]
        if severity:
            sql += " AND c.severity=?"
            params.append(severity.upper())
        if cwe_id:
            sql += " AND c.id IN (SELECT cve_id FROM cve_cwe WHERE cwe_id=?)"
            params.append(cwe_id.upper())
        if exploited_only:
            sql += " AND c.id IN (SELECT cve_id FROM kev)"
        sql += " ORDER BY c.cvss_score DESC, c.published DESC LIMIT ?"
        params.append(max(1, min(int(limit), 100)))
        rows = self._conn.execute(sql, params).fetchall()
        return [{"id": r[0], "published": r[1], "description": r[2], "cvss_score": r[3],
                 "severity": r[4], "cwe_ids": json.loads(r[5]),
                 "known_exploited": self.is_kev(r[0])} for r in rows]

    def cves_for_cwe(self, cwe_id: str, limit: int = 20) -> list[dict]:
        rows = self._conn.execute(
            "SELECT c.id, c.published, c.description, c.cvss_score, c.severity"
            " FROM cve_cwe m JOIN cve c ON c.id = m.cve_id WHERE m.cwe_id=?"
            " ORDER BY c.cvss_score DESC, c.published DESC LIMIT ?",
            (cwe_id.upper(), max(1, min(int(limit), 100)))).fetchall()
        return [{"id": r[0], "published": r[1], "description": r[2], "cvss_score": r[3],
                 "severity": r[4]} for r in rows]

    # ---- KEV: CISA's catalog of vulnerabilities exploited in the wild -------------------
    def put_kev_page(self, records: list[dict]) -> int:
        """One KEV feed, one transaction. A CVE that left the catalog keeps its history out:
        the feed is authoritative about what is exploited now."""
        with self._conn:
            self._conn.execute("DELETE FROM kev")
            for record in records:
                self._conn.execute(
                    "INSERT INTO kev(cve_id, title, date_added, due_date, required_action,"
                    " known_ransomware, notes) VALUES(?,?,?,?,?,?,?)"
                    " ON CONFLICT(cve_id) DO UPDATE SET title=excluded.title,"
                    " date_added=excluded.date_added, due_date=excluded.due_date,"
                    " required_action=excluded.required_action,"
                    " known_ransomware=excluded.known_ransomware, notes=excluded.notes",
                    (record["cve_id"], record["title"], record["date_added"],
                     record["due_date"], record["required_action"],
                     record["known_ransomware"], record["notes"]))
        return len(records)

    def kev_count(self) -> int:
        return self._conn.execute("SELECT COUNT(*) FROM kev").fetchone()[0]

    def is_kev(self, cve_id: str) -> bool:
        return self._conn.execute("SELECT 1 FROM kev WHERE cve_id=?",
                                  (cve_id.upper(),)).fetchone() is not None

    def kev_record(self, cve_id: str) -> dict | None:
        row = self._conn.execute(
            "SELECT cve_id, title, date_added, due_date, required_action, known_ransomware"
            ", notes FROM kev WHERE cve_id=?", (cve_id.upper(),)).fetchone()
        if not row:
            return None
        return {"cve_id": row[0], "title": row[1], "date_added": row[2], "due_date": row[3],
                "required_action": row[4], "known_ransomware": row[5], "notes": row[6]}

    def kev_list(self, limit: int = 50, ransomware_only: bool = False) -> list[dict]:
        sql = ("SELECT cve_id, title, date_added, due_date, known_ransomware FROM kev")
        params: list = []
        if ransomware_only:
            sql += " WHERE known_ransomware='Known'"
        sql += " ORDER BY date_added DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        return [{"cve_id": r[0], "title": r[1], "date_added": r[2], "due_date": r[3],
                 "known_ransomware": r[4]} for r in self._conn.execute(sql, params).fetchall()]

    # ---- the whole picture ----------------------------------------------
    def status(self) -> dict:
        cwe_count = self._conn.execute("SELECT COUNT(*) FROM cwe").fetchone()[0]
        cve_count = self._conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0]
        by_severity = dict(self._conn.execute(
            "SELECT severity, COUNT(*) FROM cve GROUP BY severity").fetchall())
        return {"path": str(self.path), "cwe_count": cwe_count, "cve_count": cve_count,
                "by_severity": by_severity,
                "kev_count": self.kev_count(),
                "kev_date_released": self.get_meta("kev_date_released"),
                "kev_fetched_at": self.get_meta("kev_fetched_at"),
                "nvd_total": self.get_meta("nvd_total"),
                "fetched_pages": self.get_meta("fetched_pages", "0"),
                "last_page_at": self.get_meta("last_page_at"),
                "last_window": self.get_meta("last_window"),
                "complete": self.get_meta("complete", "") == "1"}
