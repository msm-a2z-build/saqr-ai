"""Evidence store.

Rules this module enforces, so that the report can make them to a client:

  * a finding exists only with evidence attached, or with a stated reason why
    there is no traffic to attach (no_traffic_reason);
  * every finding carries a literal quote, and the quote must be found verbatim
    in the recorded exchange it cites;
  * a finding's history is append-only. add_finding writes version 1;
    revise_finding appends the next version and refuses if the caller is working
    from an older version than the store holds;
  * each piece of evidence has a role: baseline, proof, verification or
    supporting. integrity() reports any link that no longer resolves, and the
    report refuses to render while a link is broken.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone

ROLES = ("baseline", "proof", "verification", "supporting")
PROOF_LEVELS = ("recorded_activity", "operator_input", "unverified")

SCHEMA = """
CREATE TABLE IF NOT EXISTS exchanges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  method TEXT, url TEXT, req_headers TEXT, req_body TEXT,
  status INTEGER, resp_headers TEXT, resp_body TEXT,
  body_sha256 TEXT, body_bytes INTEGER, elapsed_ms INTEGER,
  tls TEXT, final_url TEXT, redirect_chain TEXT
);
CREATE TABLE IF NOT EXISTS coverage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  check_id TEXT NOT NULL,
  title TEXT DEFAULT '',
  status TEXT NOT NULL,          -- ran, not_applicable, not_run
  reason TEXT DEFAULT '',
  at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  check_id TEXT, title TEXT, severity TEXT, description TEXT,
  remediation TEXT, url TEXT, evidence_ids TEXT, affected TEXT,
  version INTEGER, created_at TEXT, plan_id TEXT
);
CREATE TABLE IF NOT EXISTS finding_versions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL,
  engagement_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  fact TEXT, inference TEXT, source TEXT, skill TEXT, proof_level TEXT,
  quote TEXT, no_traffic_reason TEXT, title TEXT, severity TEXT,
  remediation TEXT, url TEXT, affected TEXT, created_at TEXT, plan_id TEXT,
  impact TEXT, conditions TEXT, producer TEXT, cvss TEXT,
  UNIQUE(finding_id, version)
);
CREATE TABLE IF NOT EXISTS finding_evidence (
  finding_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  evidence_id INTEGER NOT NULL,
  role TEXT NOT NULL,
  PRIMARY KEY (finding_id, version, evidence_id, role)
);
CREATE TABLE IF NOT EXISTS proposals (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  url TEXT, title TEXT, rationale TEXT, status TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS plans (
  id TEXT PRIMARY KEY,
  engagement_id TEXT NOT NULL,
  test_id TEXT, title TEXT, why TEXT, target TEXT,
  requests TEXT, requests_sha256 TEXT,
  request_count INTEGER, risk TEXT, changes_state INTEGER,
  expected TEXT, safe_because TEXT, priority INTEGER,
  status TEXT, created_at TEXT,
  decision TEXT, decided_at TEXT, decided_by TEXT, decision_ref TEXT,
  decision_reason TEXT,
  run_at TEXT, run_summary TEXT, findings_count INTEGER, evidence_id INTEGER
);
CREATE TABLE IF NOT EXISTS verifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  finding_version INTEGER,
  verdict TEXT NOT NULL,
  confidence TEXT,
  reportable INTEGER,
  checks TEXT, reasons TEXT, requires_manual TEXT, repro TEXT,
  verifier TEXT, producer TEXT, created_at TEXT
);
CREATE TABLE IF NOT EXISTS tool_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  ts TEXT NOT NULL,
  tool TEXT NOT NULL,
  ok INTEGER,
  exit_code INTEGER,
  elapsed_ms INTEGER,
  command TEXT,
  output_sha256 TEXT,
  record_count INTEGER,
  truncated INTEGER,
  reason TEXT,
  stderr_tail TEXT,
  worker TEXT
);
CREATE TABLE IF NOT EXISTS program_profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  handle TEXT NOT NULL,
  imported_at TEXT NOT NULL,
  digest TEXT, source TEXT, payload TEXT
);
CREATE TABLE IF NOT EXISTS program_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  handle TEXT NOT NULL,
  detected_at TEXT NOT NULL,
  material INTEGER, summary TEXT, payload TEXT
);
CREATE TABLE IF NOT EXISTS inventory_snapshots (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  generated_at TEXT NOT NULL,
  total INTEGER, counts TEXT, payload TEXT
);
CREATE TABLE IF NOT EXISTS inventory (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_id TEXT NOT NULL,
  method TEXT, url TEXT, source TEXT, notes TEXT, created_at TEXT
);
"""


class EvidenceError(Exception):
    pass


class StaleVersion(EvidenceError):
    pass


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


#: Set by the platform when every store should run on one PostgreSQL database. A callable that
#: returns a connection speaking the sqlite3 surface; None keeps the store on SQLite.
CONNECTION_FACTORY = None


class Store:
    def __init__(self, path: str, connection=None):
        """A store on `path`, or on `connection` when one is passed in.

        The schema and every guard below are unchanged. `connection` exists so the same store can
        run on another engine that speaks the sqlite3 connection surface (see VENDORED.md).
        """
        self.path = path
        self._lock = threading.Lock()
        if connection is None and CONNECTION_FACTORY is not None:
            connection = CONNECTION_FACTORY(path)
        if connection is None:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            self._conn = sqlite3.connect(path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
        else:
            self._conn = connection
        self._conn.executescript(SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Add columns a database created by an older build is missing."""
        for table in ("findings", "finding_versions"):
            columns = {row["name"] for row in
                       self._conn.execute(f"PRAGMA table_info({table})").fetchall()}
            if "plan_id" not in columns:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN plan_id TEXT")
        version_columns = {row["name"] for row in
                          self._conn.execute("PRAGMA table_info(finding_versions)").fetchall()}
        for column in ("impact", "conditions", "producer", "cvss"):
            if column not in version_columns:
                self._conn.execute(f"ALTER TABLE finding_versions ADD COLUMN {column} TEXT")
        plan_columns = {row["name"] for row in
                        self._conn.execute("PRAGMA table_info(plans)").fetchall()}
        if "decision_reason" not in plan_columns:
            self._conn.execute("ALTER TABLE plans ADD COLUMN decision_reason TEXT")
        run_columns = {row["name"] for row in
                       self._conn.execute("PRAGMA table_info(tool_runs)").fetchall()}
        if "worker" not in run_columns:
            self._conn.execute("ALTER TABLE tool_runs ADD COLUMN worker TEXT")

    # ---- exchanges ---------------------------------------------------
    def add_exchange(self, engagement_id: str, rec: dict) -> int:
        body = rec.get("resp_body") or ""
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO exchanges (engagement_id, ts, method, url, req_headers, req_body,
                   status, resp_headers, resp_body, body_sha256, body_bytes, elapsed_ms,
                   tls, final_url, redirect_chain)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    engagement_id, rec.get("ts") or utcnow(), rec.get("method"), rec.get("url"),
                    json.dumps(rec.get("req_headers") or []), rec.get("req_body"),
                    rec.get("status"), json.dumps(rec.get("resp_headers") or []), body,
                    hashlib.sha256(body.encode("utf-8", "replace")).hexdigest(),
                    rec.get("body_bytes", len(body)), rec.get("elapsed_ms"),
                    json.dumps(rec.get("tls") or {}),
                    rec.get("final_url"), json.dumps(rec.get("redirect_chain") or []),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def exchange(self, exchange_id: int):
        row = self._conn.execute("SELECT * FROM exchanges WHERE id=?", (exchange_id,)).fetchone()
        return dict(row) if row else None

    def latest_exchange_for(self, engagement_id: str, url: str):
        """The newest recorded attempt at this url: a response, or a failure with its note."""
        row = self._conn.execute(
            "SELECT * FROM exchanges WHERE engagement_id=? AND url=? ORDER BY id DESC LIMIT 1",
            (engagement_id, url),
        ).fetchone()
        return dict(row) if row else None

    def exchanges(self, engagement_id: str, limit: int = 500) -> list:
        rows = self._conn.execute(
            "SELECT * FROM exchanges WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
            (engagement_id, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    # ---- quote verification -------------------------------------------
    def _haystack(self, evidence_id: int):
        """Everything a quote may legitimately come from: the request line, the
        recorded response headers and the recorded body."""
        row = self.exchange(evidence_id)
        if not row:
            return None
        headers = json.loads(row.get("resp_headers") or "[]")
        lines = "\n".join(f"{name}: {value}" for name, value in headers)
        request_line = f"{row.get('method')} {row.get('url')} HTTP {row.get('status')}"
        return request_line + "\n" + lines + "\n" + (row.get("resp_body") or "")

    def _check_quote(self, evidence_ids, quote: str) -> None:
        """The quote must appear verbatim in at least one cited exchange."""
        if not quote or len(quote) < 12:
            raise EvidenceError("a finding needs a literal quote of at least 12 characters")
        missing = []
        for evidence_id in evidence_ids:
            haystack = self._haystack(evidence_id)
            if haystack is None:
                missing.append(evidence_id)
                continue
            if quote in haystack:
                return
        if missing and len(missing) == len(evidence_ids):
            raise EvidenceError(f"evidence {missing[0]} does not exist")
        raise EvidenceError(
            "the quote is not found verbatim in any cited exchange; "
            "a finding may not describe something the record does not contain"
        )

    # ---- findings -----------------------------------------------------
    @staticmethod
    def _links(finding: dict) -> list:
        links = []
        for entry in finding.get("evidence") or []:
            role = entry.get("role", "proof")
            if role not in ROLES:
                raise EvidenceError(f"unknown evidence role {role!r}")
            links.append((int(entry["id"]), role))
        for evidence_id in finding.get("evidence_ids") or []:
            if (int(evidence_id), "proof") not in links:
                links.append((int(evidence_id), "proof"))
        return links

    def add_coverage(self, engagement_id: str, rows: list) -> int:
        """One row per playbook entry: what it was asked to do and what it did.

        A run that covers 19 of 21 entries and a run that covers 4 are not the same report, and
        without this the report can only count requests, which says nothing about what was checked.
        """
        now = utcnow()
        written = 0
        with self._lock:
            self._conn.execute("DELETE FROM coverage WHERE engagement_id=?", (engagement_id,))
            for row in rows:
                self._conn.execute(
                    "INSERT INTO coverage (engagement_id, check_id, title, status, reason, at)"
                    " VALUES (?,?,?,?,?,?)",
                    (engagement_id, str(row.get("check_id") or row.get("id") or ""),
                     str(row.get("title") or ""), str(row.get("status") or ""),
                     str(row.get("reason") or row.get("why") or ""), now))
                written += 1
            self._conn.commit()
        return written

    def coverage(self, engagement_id: str) -> list:
        """Every entry the run recorded, in the order it was written."""
        rows = self._conn.execute(
            "SELECT check_id, title, status, reason FROM coverage WHERE engagement_id=?"
            " ORDER BY id", (engagement_id,)).fetchall()
        return [dict(row) for row in rows]

    def add_finding(self, engagement_id: str, finding: dict) -> str:
        links = self._links(finding)
        reason = (finding.get("no_traffic_reason") or "").strip()
        # A finding that came from a tool run is backed by that run: the scanner's own traffic is the
        # evidence, and the run row carries the command, the exit code and the hash of what the tool
        # printed. Local change, recorded in VENDORED.md. Without this the store refused every
        # finding a nuclei or nmap step produced, so a playbook printed findings the report could
        # not show, which is a report saying nothing was found while the run found something.
        source = str(finding.get("source") or "")
        tool_run_id = 0
        if source.startswith("tool_run:"):
            try:
                tool_run_id = int(source.split(":", 1)[1])
            except ValueError:
                tool_run_id = 0
            if tool_run_id and not any(int(row["id"]) == tool_run_id
                                       for row in self.tool_runs(engagement_id, limit=1000)):
                raise EvidenceError(
                    "the tool run this finding cites (" + str(tool_run_id) + ") is not in this "
                    "store, so the finding has nothing behind it")
        if not links and not reason and not tool_run_id:
            raise EvidenceError(
                "a finding cannot be stored without evidence, or a stated reason why no "
                "traffic exists"
            )
        quote = finding.get("quote") or ""
        if links and not reason:
            self._check_quote(sorted({eid for eid, _role in links}), quote)
        proof_level = finding.get("proof_level", "recorded_activity")
        if proof_level not in PROOF_LEVELS:
            raise EvidenceError(f"unknown proof level {proof_level!r}")

        finding_id = finding.get("id") or f"fnd-{uuid.uuid4().hex[:10]}"
        now = finding.get("created_at") or utcnow()
        evidence_ids = sorted({eid for eid, _role in links})
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO findings (id, engagement_id, check_id, title, severity,
                   description, remediation, url, evidence_ids, affected, version, created_at,
                   plan_id)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    finding_id, engagement_id, finding.get("check_id"), finding.get("title"),
                    finding.get("severity"), finding.get("inference") or finding.get("description"),
                    finding.get("remediation"), finding.get("url"), json.dumps(evidence_ids),
                    json.dumps(finding.get("affected") or []), 1, now, finding.get("plan_id"),
                ),
            )
            self._conn.execute(
                """INSERT INTO finding_versions (finding_id, engagement_id, version, fact,
                   inference, source, skill, proof_level, quote, no_traffic_reason, title,
                   severity, remediation, url, affected, created_at, plan_id,
                   impact, conditions, producer, cvss)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    finding_id, engagement_id, 1, finding.get("fact"),
                    finding.get("inference") or finding.get("description"),
                    finding.get("source"), finding.get("skill"), proof_level, quote, reason,
                    finding.get("title"), finding.get("severity"), finding.get("remediation"),
                    finding.get("url"), json.dumps(finding.get("affected") or []), now,
                    finding.get("plan_id"), finding.get("impact"),
                    json.dumps(finding.get("conditions") or []),
                    finding.get("producer") or "", finding.get("cvss") or "",
                ),
            )
            for evidence_id, role in links:
                self._conn.execute(
                    "INSERT OR REPLACE INTO finding_evidence (finding_id, version, evidence_id, role)"
                    " VALUES (?,?,?,?)", (finding_id, 1, evidence_id, role))
            self._conn.commit()
        return finding_id

    def revise_finding(self, finding_id: str, expected_version: int, changes: dict) -> int:
        """Append the next version. Refuses when the caller is behind the store."""
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(version) AS v FROM finding_versions WHERE finding_id=?",
                (finding_id,)).fetchone()
            current = int(row["v"] or 0)
            if current == 0:
                raise EvidenceError(f"finding {finding_id} does not exist")
            if expected_version != current:
                raise StaleVersion(
                    f"finding {finding_id} is at version {current}, caller expected "
                    f"{expected_version}; re-read before revising")
            previous = dict(self._conn.execute(
                "SELECT * FROM finding_versions WHERE finding_id=? AND version=?",
                (finding_id, current)).fetchone())
            merged = {**previous, **changes}
            next_version = current + 1
            self._conn.execute(
                """INSERT INTO finding_versions (finding_id, engagement_id, version, fact,
                   inference, source, skill, proof_level, quote, no_traffic_reason, title,
                   severity, remediation, url, affected, created_at, plan_id,
                   impact, conditions, producer, cvss)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    finding_id, previous["engagement_id"], next_version, merged.get("fact"),
                    merged.get("inference"), merged.get("source"), merged.get("skill"),
                    merged.get("proof_level"), merged.get("quote"),
                    merged.get("no_traffic_reason"), merged.get("title"), merged.get("severity"),
                    merged.get("remediation"), merged.get("url"), merged.get("affected"),
                    utcnow(), merged.get("plan_id"), merged.get("impact"),
                    merged.get("conditions"), merged.get("producer"), merged.get("cvss"),
                ),
            )
            self._conn.execute(
                "UPDATE findings SET description=?, version=? WHERE id=?",
                (merged.get("inference"), next_version, finding_id))
            self._conn.commit()
        return next_version

    def finding_versions(self, finding_id: str) -> list:
        rows = self._conn.execute(
            "SELECT * FROM finding_versions WHERE finding_id=? ORDER BY version",
            (finding_id,)).fetchall()
        return [dict(r) for r in rows]

    def findings(self, engagement_id: str) -> list:
        rows = self._conn.execute(
            "SELECT * FROM findings WHERE engagement_id=? ORDER BY created_at", (engagement_id,)
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["evidence_ids"] = json.loads(item.get("evidence_ids") or "[]")
            item["affected"] = json.loads(item.get("affected") or "[]")
            version = self._conn.execute(
                "SELECT * FROM finding_versions WHERE finding_id=? ORDER BY version DESC LIMIT 1",
                (item["id"],)).fetchone()
            if version:
                v = dict(version)
                item.update({
                    "fact": v["fact"], "inference": v["inference"], "quote": v["quote"],
                    "source": v["source"], "skill": v["skill"],
                    "proof_level": v["proof_level"], "version": v["version"],
                    "no_traffic_reason": v["no_traffic_reason"],
                    "plan_id": v["plan_id"] if "plan_id" in v.keys() else item.get("plan_id"),
                })
                item["affected"] = json.loads(v["affected"] or "[]") or item["affected"]
            item["evidence"] = [
                {"id": r["evidence_id"], "role": r["role"]}
                for r in self._conn.execute(
                    "SELECT evidence_id, role FROM finding_evidence WHERE finding_id=? AND version=?"
                    " ORDER BY evidence_id", (item["id"], item.get("version") or 1)).fetchall()
            ]
            out.append(item)
        return out

    def integrity(self, engagement_id: str) -> list:
        """Every evidence link must resolve to a recorded exchange."""
        broken = []
        for row in self._conn.execute(
                "SELECT fe.finding_id, fe.version, fe.evidence_id FROM finding_evidence fe "
                "JOIN findings f ON f.id = fe.finding_id WHERE f.engagement_id=?",
                (engagement_id,)).fetchall():
            if not self.exchange(row["evidence_id"]):
                broken.append({"finding_id": row["finding_id"], "version": row["version"],
                               "evidence_id": row["evidence_id"]})
        return broken

    # ---- proposals ---------------------------------------------------
    def add_proposal(self, engagement_id: str, proposal: dict) -> str:
        with self._lock:
            self._conn.execute(
                """INSERT OR REPLACE INTO proposals (id, engagement_id, url, title, rationale,
                   status, created_at) VALUES (?,?,?,?,?,?,?)""",
                (
                    proposal["id"], engagement_id, proposal.get("url"), proposal.get("title"),
                    proposal.get("rationale"), proposal.get("status", "pending"),
                    utcnow(),
                ),
            )
            self._conn.commit()
        return proposal["id"]

    def proposals(self, engagement_id: str) -> list:
        rows = self._conn.execute(
            "SELECT * FROM proposals WHERE engagement_id=? ORDER BY created_at", (engagement_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def set_proposal_status(self, proposal_id: str, status: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE proposals SET status=? WHERE id=?", (status, proposal_id))
            self._conn.commit()

    # ---- test plans and approvals ------------------------------------
    @staticmethod
    def _plan_hash(requests: list) -> str:
        return hashlib.sha256(
            json.dumps(requests, sort_keys=True, ensure_ascii=False).encode()
        ).hexdigest()

    def add_plans(self, engagement_id: str, items: list) -> list:
        """Store proposals. A test already proposed, approved or run for the same
        target is not proposed twice."""
        added = []
        with self._lock:
            existing = {
                (row["test_id"], row["target"]) for row in self._conn.execute(
                    "SELECT test_id, target FROM plans WHERE engagement_id=? AND status IN "
                    "('proposed','approved','run')", (engagement_id,)).fetchall()
            }
            for item in items:
                key = (item["test_id"], item["target"])
                if key in existing:
                    continue
                plan_id = item.get("id") or f"pln-{uuid.uuid4().hex[:10]}"
                self._conn.execute(
                    """INSERT INTO plans (id, engagement_id, test_id, title, why, target, requests,
                       requests_sha256, request_count, risk, changes_state, expected, safe_because,
                       priority, status, created_at, evidence_id)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        plan_id, engagement_id, item["test_id"], item.get("title"),
                        item.get("why"), item.get("target"),
                        json.dumps(item.get("requests") or [], ensure_ascii=False), None,
                        int(item.get("request_count") or len(item.get("requests") or [])),
                        item.get("risk", "low"), 1 if item.get("changes_state") else 0,
                        item.get("expected"), item.get("safe_because"),
                        int(item.get("priority") or 0), "proposed", utcnow(),
                        item.get("evidence_id"),
                    ),
                )
                existing.add(key)
                added.append(plan_id)
            self._conn.commit()
        return added

    def _plan_row(self, row) -> dict:
        item = dict(row)
        item["requests"] = json.loads(item.get("requests") or "[]")
        item["changes_state"] = bool(item.get("changes_state"))
        return item

    def plans(self, engagement_id: str, status=None) -> list:
        sql = "SELECT * FROM plans WHERE engagement_id=?"
        args = [engagement_id]
        if status:
            statuses = (status,) if isinstance(status, str) else tuple(status)
            sql += " AND status IN (" + ",".join("?" * len(statuses)) + ")"
            args.extend(statuses)
        sql += " ORDER BY priority, created_at"
        return [self._plan_row(r) for r in self._conn.execute(sql, args).fetchall()]

    def plan(self, plan_id: str):
        row = self._conn.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
        return self._plan_row(row) if row else None

    def decide_plan(self, plan_id: str, decision: str, by: str, ref: str,
                    reason: str = "") -> dict:
        """Approve or reject one proposal. Approval freezes the request list.

        An approval needs a reference: a ticket, an email, a message id. A
        decline needs a reason, because the client reads why a test was not
        run, and "no" without a reason is not something a report can carry.
        """
        if decision not in ("approved", "rejected"):
            raise EvidenceError(f"decision must be approved or rejected, not {decision!r}")
        if not (by or "").strip():
            raise EvidenceError("an approval needs the name of the person giving it")
        if decision == "rejected":
            if not ((ref or "").strip() or (reason or "").strip()):
                raise EvidenceError("a decline needs a reason: say why the test was not approved")
        elif not (ref or "").strip():
            raise EvidenceError("an approval needs a reference: a ticket, an email, a message id")
        with self._lock:
            row = self._conn.execute("SELECT * FROM plans WHERE id=?", (plan_id,)).fetchone()
            if not row:
                raise EvidenceError(f"plan {plan_id} does not exist")
            item = self._plan_row(row)
            if item["status"] != "proposed":
                raise EvidenceError(
                    f"plan {plan_id} is {item['status']}; only a proposed test can be decided")
            frozen = self._plan_hash(item["requests"]) if decision == "approved" else None
            self._conn.execute(
                "UPDATE plans SET status=?, decision=?, decided_at=?, decided_by=?, "
                "decision_ref=?, decision_reason=?, requests_sha256=? WHERE id=?",
                (decision, decision, utcnow(), by.strip(), ref.strip(),
                 (reason or "").strip(), frozen, plan_id),
            )
            self._conn.commit()
        return self.plan(plan_id)

    def plan_is_frozen(self, plan: dict) -> bool:
        return bool(plan.get("requests_sha256")) and \
            self._plan_hash(plan["requests"]) == plan["requests_sha256"]

    def mark_plan_run(self, plan_id: str, summary: str, findings_count: int) -> None:
        with self._lock:
            row = self._conn.execute("SELECT status FROM plans WHERE id=?", (plan_id,)).fetchone()
            if not row:
                raise EvidenceError(f"plan {plan_id} does not exist")
            if row["status"] != "approved":
                raise EvidenceError(
                    f"plan {plan_id} is {row['status']}; only an approved test may run")
            self._conn.execute(
                "UPDATE plans SET status='run', run_at=?, run_summary=?, findings_count=? "
                "WHERE id=?", (utcnow(), summary, int(findings_count), plan_id))
            self._conn.commit()

    # ---- independent verification ------------------------------------
    def add_verification(self, engagement_id: str, record: dict) -> int:
        """Record a verifier's verdict. Append-only: a re-check adds a row."""
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO verifications (engagement_id, finding_id, finding_version,
                   verdict, confidence, reportable, checks, reasons, requires_manual, repro,
                   verifier, producer, created_at)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    engagement_id, record.get("finding_id"), record.get("finding_version"),
                    record.get("verdict"), record.get("confidence"),
                    1 if record.get("reportable") else 0,
                    json.dumps(record.get("checks") or []),
                    json.dumps(record.get("reasons") or []),
                    json.dumps(record.get("requires_manual") or []),
                    json.dumps(record.get("repro") or {}),
                    record.get("verifier"), record.get("producer"),
                    record.get("created_at") or utcnow(),
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def verifications(self, engagement_id: str, finding_id=None) -> list:
        if finding_id:
            rows = self._conn.execute(
                "SELECT * FROM verifications WHERE engagement_id=? AND finding_id=? "
                "ORDER BY id", (engagement_id, finding_id)).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM verifications WHERE engagement_id=? ORDER BY id",
                (engagement_id,)).fetchall()
        return [dict(r) for r in rows]

    def latest_verdicts(self, engagement_id: str) -> dict:
        """The newest verdict per finding: what the console and the report read."""
        rows = self._conn.execute(
            "SELECT * FROM verifications WHERE engagement_id=? ORDER BY id", (engagement_id,)
        ).fetchall()
        latest = {}
        for row in rows:
            latest[row["finding_id"]] = dict(row)
        return latest

    # ---- tool execution history ---------------------------------------
    def add_tool_run(self, engagement_id: str, row: dict) -> int:
        """Every run of a tool, allowed or refused, leaves a row here."""
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO tool_runs (engagement_id, ts, tool, ok, exit_code, elapsed_ms,
                   command, output_sha256, record_count, truncated, reason, stderr_tail, worker)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    engagement_id or row.get("engagement_id") or "",
                    utcnow(), row.get("tool"), 1 if row.get("ok") else 0,
                    row.get("exit_code"), row.get("elapsed_ms"),
                    json.dumps(row.get("command") or []), row.get("output_sha256"),
                    row.get("record_count"), 1 if row.get("truncated") else 0,
                    row.get("reason"), row.get("stderr_tail"), row.get("worker") or "",
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid)

    def tool_runs(self, engagement_id: str, tool=None, limit: int = 200) -> list:
        if tool:
            rows = self._conn.execute(
                "SELECT * FROM tool_runs WHERE engagement_id=? AND tool=? ORDER BY id DESC "
                "LIMIT ?", (engagement_id, tool, limit)).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM tool_runs WHERE engagement_id=? ORDER BY id DESC LIMIT ?",
                (engagement_id, limit)).fetchall()
        return [dict(r) for r in rows]

    # ---- inventory ---------------------------------------------------
    def add_inventory(self, engagement_id: str, items: list) -> int:
        added = 0
        with self._lock:
            for item in items:
                self._conn.execute(
                    "INSERT INTO inventory (engagement_id, method, url, source, notes, created_at)"
                    " VALUES (?,?,?,?,?,?)",
                    (
                        engagement_id, (item.get("method") or "GET").upper(), item.get("url"),
                        item.get("source", "manual"), item.get("notes", ""), utcnow(),
                    ),
                )
                added += 1
            self._conn.commit()
        return added

    # ---- program profiles ---------------------------------------------
    def add_program_profile(self, handle: str, profile: dict) -> int:
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO program_profiles (handle, imported_at, digest, source, payload)"
                " VALUES (?,?,?,?,?)",
                (
                    handle, profile.get("imported_at") or utcnow(),
                    profile.get("digest", ""), profile.get("source", ""),
                    json.dumps(profile, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def latest_program_profile(self, handle: str):
        """The newest profile for this program, or None when it was never imported."""
        row = self._conn.execute(
            "SELECT payload FROM program_profiles WHERE handle=? ORDER BY id DESC LIMIT 1",
            (handle,),
        ).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row["payload"])
        except ValueError:
            return None

    def program_profiles(self, handle: str) -> list:
        rows = self._conn.execute(
            "SELECT id, handle, imported_at, digest, source FROM program_profiles"
            " WHERE handle=? ORDER BY id", (handle,)
        ).fetchall()
        return [dict(row) for row in rows]

    def add_program_change(self, handle: str, changes: dict, detected_at: str = "") -> int:
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO program_changes (handle, detected_at, material, summary, payload)"
                " VALUES (?,?,?,?,?)",
                (
                    handle, detected_at or utcnow(), 1 if changes.get("material") else 0,
                    changes.get("summary", ""), json.dumps(changes, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def program_changes(self, handle: str) -> list:
        rows = self._conn.execute(
            "SELECT id, handle, detected_at, material, summary FROM program_changes"
            " WHERE handle=? ORDER BY id", (handle,)
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["material"] = bool(item.get("material"))
            out.append(item)
        return out

    # ---- inventory snapshots -----------------------------------------
    def add_inventory_snapshot(self, engagement_id: str, built: dict) -> int:
        """Keep a whole inventory, so a re-scan has something to compare against later."""
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO inventory_snapshots"
                " (engagement_id, generated_at, total, counts, payload) VALUES (?,?,?,?,?)",
                (
                    engagement_id, built.get("generated_at") or utcnow(),
                    int(built.get("total") or 0),
                    json.dumps(built.get("counts") or {}, sort_keys=True),
                    json.dumps(built, ensure_ascii=False),
                ),
            )
            self._conn.commit()
            return int(cursor.lastrowid)

    def inventory_snapshots(self, engagement_id: str) -> list:
        rows = self._conn.execute(
            "SELECT id, engagement_id, generated_at, total, counts FROM inventory_snapshots"
            " WHERE engagement_id=? ORDER BY id", (engagement_id,)
        ).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            try:
                item["counts"] = json.loads(item.get("counts") or "{}")
            except ValueError:
                item["counts"] = {}
            out.append(item)
        return out

    def inventory_snapshot(self, engagement_id: str, snapshot_id=None):
        """The named snapshot, or the newest one for the engagement when none is named."""
        if snapshot_id:
            row = self._conn.execute(
                "SELECT payload FROM inventory_snapshots WHERE engagement_id=? AND id=?",
                (engagement_id, int(snapshot_id)),
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT payload FROM inventory_snapshots WHERE engagement_id=?"
                " ORDER BY id DESC LIMIT 1", (engagement_id,),
            ).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row["payload"])
        except ValueError:
            return None

    def inventory(self, engagement_id: str) -> list:
        rows = self._conn.execute(
            "SELECT * FROM inventory WHERE engagement_id=? ORDER BY id", (engagement_id,)
        ).fetchall()
        return [dict(r) for r in rows]
