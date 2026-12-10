"""The weakness catalogue: CWE and CAPEC, kept apart from the vulnerability index.

Three different things get confused with each other, so they are stored apart:

  * a CVE is a defect that shipped in a named product, and it lives in ``advisories``;
  * a CWE is a class of mistake ("improper neutralisation of special elements used in an
    SQL command"), and it lives in ``weaknesses``;
  * a CAPEC is a way an attacker goes at it ("SQL injection through SOAP parameter
    tampering"), and it lives in ``patterns``.

Each table carries its own source key and the date it was fetched, so a weakness is never
read back as a finding about a target and a pattern is never read back as an exploit that
happened. The mapping runs both ways: a finding names the weakness it belongs to, and a
weakness names the patterns worth trying against it.
"""
from __future__ import annotations

import sqlite3
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from io import BytesIO

CWE_SOURCE = "cwe"
CAPEC_SOURCE = "capec"

SCHEMA = """
CREATE TABLE IF NOT EXISTS weaknesses (
  cwe_id INTEGER PRIMARY KEY,
  name TEXT DEFAULT '',
  abstraction TEXT DEFAULT '',
  status TEXT DEFAULT '',
  description TEXT DEFAULT '',
  consequence TEXT DEFAULT '',
  mitigation TEXT DEFAULT '',
  source TEXT NOT NULL DEFAULT 'cwe',
  fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS weakness_edges (
  cwe_id INTEGER NOT NULL,
  related_cwe INTEGER NOT NULL,
  nature TEXT NOT NULL,          -- ChildOf, ParentOf, PeerOf, CanPrecede, CanFollow
  view_id TEXT DEFAULT '',
  PRIMARY KEY (cwe_id, related_cwe, nature)
);
CREATE TABLE IF NOT EXISTS patterns (
  capec_id INTEGER PRIMARY KEY,
  name TEXT DEFAULT '',
  abstraction TEXT DEFAULT '',
  status TEXT DEFAULT '',
  description TEXT DEFAULT '',
  severity TEXT DEFAULT '',
  likelihood TEXT DEFAULT '',
  source TEXT NOT NULL DEFAULT 'capec',
  fetched_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pattern_targets (
  capec_id INTEGER NOT NULL,
  cwe_id INTEGER NOT NULL,
  PRIMARY KEY (capec_id, cwe_id)
);
CREATE TABLE IF NOT EXISTS pattern_techniques (
  capec_id INTEGER NOT NULL,
  taxonomy TEXT NOT NULL,
  entry_id TEXT NOT NULL,
  PRIMARY KEY (capec_id, taxonomy, entry_id)
);
CREATE INDEX IF NOT EXISTS edge_child_idx ON weakness_edges(cwe_id, nature);
CREATE INDEX IF NOT EXISTS edge_parent_idx ON weakness_edges(related_cwe, nature);
CREATE INDEX IF NOT EXISTS target_idx ON pattern_targets(cwe_id);
"""

# What a finding is called, mapped to the weakness family it belongs to. This is a hint,
# not a verdict: the finding keeps whatever the engine proved, and the CWE is a label on
# it. A finding that carries its own cwe field is never overridden by this table.
CWE_HINTS = (
    ("cross-site scripting", 79), ("xss", 79),
    ("sql injection", 89), ("sqli", 89),
    ("server-side request forgery", 918), ("ssrf", 918),
    ("insecure direct object reference", 639), ("idor", 639), ("authorization", 862),
    ("path traversal", 22), ("directory traversal", 22), ("local file inclusion", 22),
    ("command injection", 78), ("os command", 78),
    ("xml external entity", 611), ("xxe", 611),
    ("deserializ", 502),
    ("open redirect", 601),
    ("cross-site request forgery", 352), ("csrf", 352),
    ("directory listing", 548),
    ("version disclosure", 200), ("information exposure", 200), ("exposed file", 538),
    ("default credential", 1392),
    ("missing security header", 693), ("clickjacking", 1021),
    ("subdomain takeover", 350),
    ("hardcoded", 798), ("secret", 798),
    ("missing authentication", 306),
    ("hsts", 319), ("strict-transport", 319), ("transport security", 319),
    ("content-security-policy", 693), ("content security policy", 693),
    ("cors", 942), ("cache-control", 525), ("http trace", 650),
    ("cookie", 614),
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


#: Set by the platform when the index lives in a configured database instead of a file.
CONNECT = None

ERRORS = (sqlite3.Error,)
try:
    import psycopg2 as _psycopg2

    ERRORS = ERRORS + (_psycopg2.Error,)
except ImportError:
    pass


def _open(db_path: str):
    """A connection to the index, on whichever engine `db_path` names."""
    if CONNECT is not None:
        return CONNECT(db_path)
    return sqlite3.connect(db_path)


def connect(db_path: str) -> "sqlite3.Connection":
    db = _open(db_path)
    db.executescript(SCHEMA)
    return db


def _tag(element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _text(element, name: str) -> str:
    for child in element.iter():
        if _tag(child) == name:
            return " ".join((child.text or "").split())
    return ""


def _xml_bytes(source) -> bytes:
    """Accept a path, raw xml bytes, or the zip MITRE ships the catalogue in."""
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
    else:
        with open(source, "rb") as fh:
            raw = fh.read()
    if raw[:2] == b"PK":
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            names = [n for n in archive.namelist() if n.lower().endswith(".xml")]
            if not names:
                raise ValueError("the archive holds no xml")
            return archive.read(sorted(names)[0])
    return raw


# ---------------------------------------------------------------- loading

def load_cwe(db_path: str, source) -> dict:
    """Read the MITRE CWE catalogue, hierarchy included. Nothing is flattened away."""
    root = ET.fromstring(_xml_bytes(source))
    fetched = _now()
    db = connect(db_path)
    weaknesses = edges = 0
    try:
        for node in root.iter():
            if _tag(node) != "Weakness":
                continue
            cwe_id = int(node.get("ID", "0") or 0)
            if not cwe_id:
                continue
            consequences, mitigations = [], []
            for child in node.iter():
                if _tag(child) == "Consequence":
                    scope = _text(child, "Scope")
                    impact = _text(child, "Impact")
                    note = _text(child, "Note")
                    line = " / ".join(p for p in (scope, impact, note) if p)
                    if line and line not in consequences:
                        consequences.append(line)
                elif _tag(child) == "Mitigation":
                    phase = _text(child, "Phase")
                    description = _text(child, "Description")
                    line = (phase + ": " if phase else "") + description
                    if description and line not in mitigations:
                        mitigations.append(line)
            db.execute(
                "INSERT OR REPLACE INTO weaknesses (cwe_id, name, abstraction, status, "
                "description, consequence, mitigation, source, fetched_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (cwe_id, node.get("Name", ""), node.get("Abstraction", ""),
                 node.get("Status", ""), _text(node, "Description"),
                 " | ".join(consequences[:6]), " | ".join(mitigations[:6]),
                 CWE_SOURCE, fetched))
            weaknesses += 1
            for child in node.iter():
                if _tag(child) != "Related_Weakness":
                    continue
                related = child.get("CWE_ID") or ""
                if not related.isdigit():
                    continue
                db.execute(
                    "INSERT OR REPLACE INTO weakness_edges (cwe_id, related_cwe, nature, "
                    "view_id) VALUES (?,?,?,?)",
                    (cwe_id, int(related), child.get("Nature", ""), child.get("View_ID", "")))
                edges += 1
        db.commit()
    finally:
        db.close()
    return {"source": CWE_SOURCE, "weaknesses": weaknesses, "edges": edges,
            "fetched_at": fetched}


def load_capec(db_path: str, source) -> dict:
    """Read the MITRE CAPEC catalogue: the weaknesses each pattern targets, kept."""
    root = ET.fromstring(_xml_bytes(source))
    fetched = _now()
    db = connect(db_path)
    patterns = targets = techniques = 0
    try:
        for node in root.iter():
            if _tag(node) != "Attack_Pattern":
                continue
            capec_id = int(node.get("ID", "0") or 0)
            if not capec_id:
                continue
            db.execute(
                "INSERT OR REPLACE INTO patterns (capec_id, name, abstraction, status, "
                "description, severity, likelihood, source, fetched_at) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (capec_id, node.get("Name", ""), node.get("Abstraction", ""),
                 node.get("Status", ""), _text(node, "Description"),
                 node.get("Typical_Severity", "") or _text(node, "Typical_Severity"),
                 node.get("Likelihood_Of_Attack", "") or _text(node, "Likelihood_Of_Attack"),
                 CAPEC_SOURCE, fetched))
            patterns += 1
            for child in node.iter():
                if _tag(child) == "Related_Weakness":
                    cwe = child.get("CWE_ID") or ""
                    if cwe.isdigit():
                        db.execute(
                            "INSERT OR REPLACE INTO pattern_targets (capec_id, cwe_id) "
                            "VALUES (?,?)", (capec_id, int(cwe)))
                        targets += 1
                elif _tag(child) == "Taxonomy_Mapping":
                    entry = _text(child, "Entry_ID")
                    if entry:
                        db.execute(
                            "INSERT OR REPLACE INTO pattern_techniques (capec_id, taxonomy, "
                            "entry_id) VALUES (?,?,?)",
                            (capec_id, child.get("Taxonomy", ""), entry))
                        techniques += 1
        db.commit()
    finally:
        db.close()
    return {"source": CAPEC_SOURCE, "patterns": patterns, "targets": targets,
            "techniques": techniques, "fetched_at": fetched}


# ---------------------------------------------------------------- reading

def _row(db, sql, params) -> dict:
    cursor = db.execute(sql, params)
    row = cursor.fetchone()
    if not row:
        return {}
    return {name: row[index] for index, name in enumerate(c[0] for c in cursor.description)}


def weakness(db_path: str, cwe_id: int) -> dict:
    """One weakness, with its parents, its children and the patterns that go at it."""
    if not db_path:
        return {}
    try:
        db = _open(db_path)
    except ERRORS:
        return {}
    try:
        found = _row(db, "SELECT * FROM weaknesses WHERE cwe_id=?", (int(cwe_id),))
        if not found:
            return {}
        found["parents"] = sorted({r[0] for r in db.execute(
            "SELECT related_cwe FROM weakness_edges WHERE cwe_id=? AND nature='ChildOf'",
            (int(cwe_id),))} | {r[0] for r in db.execute(
            "SELECT cwe_id FROM weakness_edges WHERE related_cwe=? AND nature='ParentOf'",
            (int(cwe_id),))})
        found["children"] = sorted({r[0] for r in db.execute(
            "SELECT cwe_id FROM weakness_edges WHERE related_cwe=? AND nature='ChildOf'",
            (int(cwe_id),))} | {r[0] for r in db.execute(
            "SELECT related_cwe FROM weakness_edges WHERE cwe_id=? AND nature='ParentOf'",
            (int(cwe_id),))})
        found["patterns"] = [dict(zip(("capec_id", "name"), r)) for r in db.execute(
            "SELECT p.capec_id, p.name FROM patterns p JOIN pattern_targets t "
            "ON t.capec_id = p.capec_id WHERE t.cwe_id=? ORDER BY p.capec_id",
            (int(cwe_id),))]
        return found
    except ERRORS:
        return {}
    finally:
        db.close()


def patterns_for(db_path: str, cwe_id: int) -> list:
    """The CAPEC patterns worth trying against this weakness."""
    found = weakness(db_path, cwe_id)
    return found.get("patterns", [])


def weaknesses_for(db_path: str, capec_id: int) -> list:
    """The other direction: which weaknesses a pattern goes at."""
    if not db_path:
        return []
    try:
        db = _open(db_path)
    except ERRORS:
        return []
    try:
        return [dict(zip(("cwe_id", "name"), r)) for r in db.execute(
            "SELECT w.cwe_id, w.name FROM weaknesses w JOIN pattern_targets t "
            "ON t.cwe_id = w.cwe_id WHERE t.capec_id=? ORDER BY w.cwe_id", (int(capec_id),))]
    except ERRORS:
        return []
    finally:
        db.close()


def hint_for(text: str) -> int:
    """The weakness family a finding's own wording points at, or 0 for none."""
    lower = (text or "").lower()
    for needle, cwe_id in CWE_HINTS:
        if needle in lower:
            return cwe_id
    return 0


def for_finding(db_path: str, finding: dict) -> dict:
    """A finding's weakness and the patterns worth trying against it.

    The finding's own ``cwe`` field wins; the wording is only a hint. Returns {} when the
    catalogue has nothing, so a report never carries a label nothing supports.
    """
    if not db_path or not finding:
        return {}
    cwe_id = 0
    for field in ("cwe", "cwe_id"):
        value = finding.get(field)
        if value:
            digits = "".join(ch for ch in str(value) if ch.isdigit())
            cwe_id = int(digits) if digits else 0
            if cwe_id:
                break
    if not cwe_id:
        cwe_id = hint_for(" ".join(str(finding.get(k, "")) for k in
                                   ("title", "category", "check", "kind", "summary")))
    if not cwe_id:
        return {}
    found = weakness(db_path, cwe_id)
    if not found:
        return {}
    return {
        "cwe": {"id": found["cwe_id"], "name": found["name"],
                "abstraction": found.get("abstraction", ""),
                "url": f"https://cwe.mitre.org/data/definitions/{found['cwe_id']}.html"},
        "capec": [{"id": row["capec_id"], "name": row["name"],
                   "url": f"https://capec.mitre.org/data/definitions/{row['capec_id']}.html"}
                  for row in found.get("patterns", [])],
        "note": "the weakness and the attack patterns are catalogue references, "
                "not evidence about the target",
    }


def stats(db_path: str) -> dict:
    try:
        db = _open(db_path)
    except ERRORS:
        return {}
    try:
        out = {}
        for table in ("weaknesses", "weakness_edges", "patterns", "pattern_targets",
                      "pattern_techniques"):
            try:
                out[table] = db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            except ERRORS:
                out[table] = 0
        return out
    finally:
        db.close()
