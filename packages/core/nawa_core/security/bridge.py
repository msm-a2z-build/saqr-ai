"""The platform's read side of the security module.

ScopeProof is vendored at `vendor/scopeproof` and keeps its own SQLite evidence database. The console
reads that database through this module: read-only, no writes, no second copy of the data, and no
pretence when the database is not there yet.

The rule the security module itself enforces is carried through here: a finding exists only with
evidence attached or with a stated reason why there is no traffic, and every finding carries a quote
that must appear verbatim in the exchange it cites. If a link in that chain no longer resolves,
`integrity.broken` is non-empty and the console shows it.
"""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

DEFAULT_PATH = Path.home() / ".nawa" / "security" / "evidence.sqlite"
SEVERITIES = ("critical", "high", "medium", "low", "info")


def evidence_path() -> Path:
    return Path(os.environ.get("NAWA_SECURITY_DB") or DEFAULT_PATH)


def _connect(path: Path) -> sqlite3.Connection:
    """Read-only. A reader must never be able to change evidence."""
    uri = "file:" + str(path) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def summary(path: Path | None = None) -> dict:
    """What the console shows. Real rows, or a stated reason there are none."""
    path = Path(path or evidence_path())
    if not path.is_file():
        return {
            "available": False,
            "path": str(path),
            "reason": "no security database yet: run an engagement with the vendored module to create one",
            "engagements": [],
            "findings": [],
            "counts": {"engagements": 0, "findings": 0, "exchanges": 0, "plans_pending": 0,
                       "by_severity": {s: 0 for s in SEVERITIES}},
            "integrity": {"ok": True, "broken": []},
        }
    try:
        conn = _connect(path)
    except sqlite3.Error as exc:
        return {
            "available": False,
            "path": str(path),
            "reason": "the security database could not be opened read-only: " + str(exc)[:200],
            "engagements": [], "findings": [],
            "counts": {"engagements": 0, "findings": 0, "exchanges": 0, "plans_pending": 0,
                       "by_severity": {s: 0 for s in SEVERITIES}},
            "integrity": {"ok": False, "broken": []},
        }
    try:
        return _read(conn, path)
    except sqlite3.Error as exc:
        return {
            "available": False,
            "path": str(path),
            "reason": "the security database is not a ScopeProof evidence store: " + str(exc)[:200],
            "engagements": [], "findings": [],
            "counts": {"engagements": 0, "findings": 0, "exchanges": 0, "plans_pending": 0,
                       "by_severity": {s: 0 for s in SEVERITIES}},
            "integrity": {"ok": False, "broken": []},
        }
    finally:
        conn.close()


def _weakness_labels(findings) -> dict:
    """CWE and CAPEC for the findings a catalogue can actually label.

    The module's own `catalogue.for_finding` answers this, from the intel index named by
    NAWA_SECURITY_CATALOGUE. With no index, or no module, the map is empty and the console shows no
    label: a finding that cannot be labelled stays unlabelled rather than being guessed at.
    """
    path = os.environ.get("NAWA_SECURITY_CATALOGUE") or ""
    if not path or not findings:
        return {}
    try:
        import sys

        root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))
        from scopeproof import catalogue
    except Exception:  # noqa: BLE001 - no catalogue module is a stated absence, not an error
        return {}
    labels = {}
    for finding in findings:
        try:
            weak = catalogue.for_finding(path, finding)
        except Exception:  # noqa: BLE001
            weak = {}
        if weak:
            labels[finding["id"]] = {"cwe": weak.get("cwe"), "capec": weak.get("capec") or []}
    return labels


def _read(conn: sqlite3.Connection, path: Path) -> dict:
    engagements = []
    for row in conn.execute(
            "SELECT engagement_id, COUNT(*) AS n FROM exchanges GROUP BY engagement_id").fetchall():
        engagements.append({"id": row["engagement_id"], "exchanges": row["n"]})
    by_id = {item["id"]: item for item in engagements}

    for row in conn.execute(
            "SELECT engagement_id, COUNT(*) AS n FROM findings GROUP BY engagement_id").fetchall():
        by_id.setdefault(row["engagement_id"], {"id": row["engagement_id"], "exchanges": 0})
        by_id[row["engagement_id"]]["findings"] = row["n"]
    for row in conn.execute(
            "SELECT engagement_id, COUNT(*) AS n FROM plans WHERE status IN ('proposed','pending') "
            "GROUP BY engagement_id").fetchall():
        by_id.setdefault(row["engagement_id"], {"id": row["engagement_id"], "exchanges": 0})
        by_id[row["engagement_id"]]["plans_pending"] = row["n"]
    for item in by_id.values():
        item.setdefault("findings", 0)
        item.setdefault("plans_pending", 0)

    findings = []
    for row in conn.execute(
            "SELECT f.id, f.engagement_id, f.title, f.severity, f.url, f.version, "
            "  (SELECT quote FROM finding_versions v WHERE v.finding_id = f.id "
            "     ORDER BY v.version DESC LIMIT 1) AS quote, "
            "  (SELECT no_traffic_reason FROM finding_versions v WHERE v.finding_id = f.id "
            "     ORDER BY v.version DESC LIMIT 1) AS no_traffic_reason "
            "FROM findings f ORDER BY f.created_at DESC, f.id").fetchall():
        findings.append({
            "id": row["id"], "engagement": row["engagement_id"], "title": row["title"],
            "severity": row["severity"], "url": row["url"], "version": row["version"],
            "quote": row["quote"], "no_traffic_reason": row["no_traffic_reason"],
        })

    # the verifier's verdict per finding, read from the store: class, confidence and the reason given.
    # Nothing here decides a verdict; a finding with no verdict row reads as None.
    verdicts = {}
    try:
        for row in conn.execute(
                "SELECT finding_id, verdict, confidence, reportable, reasons FROM verifications "
                "ORDER BY id").fetchall():
            reasons = row["reasons"]
            try:
                reasons = json.loads(reasons or "[]")
            except (TypeError, ValueError):
                reasons = [reasons] if reasons else []
            verdicts[row["finding_id"]] = {
                "verdict": row["verdict"], "confidence": row["confidence"],
                "reportable": bool(row["reportable"]),
                "reason": (reasons or [""])[0],
            }
    except sqlite3.OperationalError:
        verdicts = {}
    labels = _weakness_labels(findings)
    for finding in findings:
        finding["verdict"] = verdicts.get(finding["id"])
        finding["weakness"] = labels.get(finding["id"])

    by_verdict = {}
    for finding in findings:
        name = (finding["verdict"] or {}).get("verdict") or "no verdict yet"
        by_verdict[name] = by_verdict.get(name, 0) + 1

    exchanges = conn.execute("SELECT COUNT(*) FROM exchanges").fetchone()[0]
    plans_pending = conn.execute(
        "SELECT COUNT(*) FROM plans WHERE status IN ('proposed','pending')").fetchone()[0]
    by_severity = {s: 0 for s in SEVERITIES}
    for finding in findings:
        if finding["severity"] in by_severity:
            by_severity[finding["severity"]] += 1

    broken = []
    for row in conn.execute(
            "SELECT fe.finding_id, fe.version, fe.evidence_id FROM finding_evidence fe").fetchall():
        exists = conn.execute("SELECT 1 FROM exchanges WHERE id=?", (row["evidence_id"],)).fetchone()
        if not exists:
            broken.append({"finding": row["finding_id"], "version": row["version"],
                           "evidence_id": row["evidence_id"]})

    return {
        "available": True,
        "path": str(path),
        "engagements": sorted(by_id.values(), key=lambda item: item["id"]),
        "findings": findings,
        "counts": {"engagements": len(by_id), "findings": len(findings), "exchanges": exchanges,
                   "plans_pending": plans_pending, "by_severity": by_severity,
                   "by_verdict": by_verdict,
                   "reportable": sum(1 for f in findings
                                     if (f["verdict"] or {}).get("reportable"))},
        "integrity": {"ok": not broken, "broken": broken},
    }
