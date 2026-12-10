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

#: What a read can fail with. SQLite and Postgres raise different types for the same situation.
READ_ERRORS = (sqlite3.Error,)
try:  # a Postgres read fails with its own error type; both mean "could not read"
    import psycopg2 as _psycopg2

    READ_ERRORS = READ_ERRORS + (_psycopg2.Error,)
except ImportError:  # no driver installed, so no Postgres read to fail
    pass


def evidence_path() -> Path:
    return Path(os.environ.get("NAWA_SECURITY_DB") or DEFAULT_PATH)


def evidence_target() -> str:
    """Where the evidence is: the configured database, or the file the module keeps."""
    from nawa_core import settings

    return settings.database_url() or str(evidence_path())


def _connect(path: Path):
    """Read-only. A reader must never be able to change evidence.

    With `SAQR_DB_URL` set the evidence is in a database, so the reader opens it in a read-only
    transaction: the guarantee is the engine's, not this module's promise.
    """
    from nawa_core import settings

    given = str(path)
    url = given if settings.is_postgres(given) else settings.database_url()
    if url:
        import psycopg2
        import psycopg2.extras

        from nawa_core.db.postgres import _Connection

        raw = psycopg2.connect(url, cursor_factory=psycopg2.extras.DictCursor,
                               options="-c default_transaction_read_only=on")
        raw.autocommit = True
        return _Connection(raw)
    uri = "file:" + str(path) + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def summary(path: Path | None = None) -> dict:
    """What the console shows. Real rows, or a stated reason there are none."""
    from nawa_core import settings

    if settings.database_url():
        return _summary_from_database(settings.database_url())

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
    except READ_ERRORS as exc:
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
    except READ_ERRORS as exc:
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


def evidence_present(target: str) -> bool:
    """Whether the evidence a run row names can be read right now.

    A file is present when it is there. A database is present when it opens and holds an evidence
    store: on Postgres there is no file to look for, so asking the filesystem would call every
    run's evidence missing. A row that names a database is asked about that database, not about
    whichever one happens to be configured now.
    """
    from nawa_core import settings

    if settings.is_postgres(target):
        return _summary_from_database(str(target)).get("available", False)
    url = settings.database_url()
    if url:
        return _summary_from_database(url).get("available", False)
    return bool(target) and Path(target).exists()


def evidence_target_for_row(path: str) -> str:
    """What a run row should record as the place its evidence went."""
    from nawa_core import settings

    return settings.database_url() or str(path)


def _empty(target: str, reason: str, ok: bool = True) -> dict:
    """The shape a reader gets when there is no evidence to read, with the reason stated."""
    return {
        "available": False, "path": target, "reason": reason,
        "engagements": [], "findings": [],
        "counts": {"engagements": 0, "findings": 0, "exchanges": 0, "plans_pending": 0,
                   "by_severity": {s: 0 for s in SEVERITIES}},
        "integrity": {"ok": ok, "broken": []},
    }


def _summary_from_database(url: str) -> dict:
    """The same reading, from the configured database instead of a file."""
    target = url.split("@")[-1]
    try:
        conn = _connect(url)
    except READ_ERRORS as exc:
        return _empty(target, "the evidence database could not be opened read-only: "
                       + str(exc)[:200], ok=False)
    try:
        present = conn.execute(
            "SELECT count(*) AS n FROM information_schema.tables"
            " WHERE table_name = 'findings'").fetchone()["n"]
        if not present:
            return _empty(target, "no evidence store in this database yet: run an engagement "
                                  "with the vendored module to create one")
        return _read(conn, Path(target))
    except READ_ERRORS as exc:
        return _empty(target, "the database is not a ScopeProof evidence store: " + str(exc)[:200],
                      ok=False)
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
    except READ_ERRORS:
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
