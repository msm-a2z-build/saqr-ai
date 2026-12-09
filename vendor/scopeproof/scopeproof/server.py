"""Local console: a small HTTP API plus one page, bound to loopback.

The console is a convenience for the tester sitting at the machine. It holds no
new power: every request it triggers still goes through the scope gate, and the
only thing an approval does is record a decision on a proposal.
"""
from __future__ import annotations

import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import report
from .agent import ModelClient, narrative
from .audit import AuditLog
from .config import Engagement
from .evidence import Store
from .scanner import Scanner

UI_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui", "index.html")


class Session:
    def __init__(self, base_dir: str, engagement=None, model: ModelClient = None):
        self.base_dir = os.path.abspath(base_dir)
        os.makedirs(self.base_dir, exist_ok=True)
        self.engagement = engagement
        self.model = model or ModelClient()
        self.store = None
        self.audit = None
        self.scanner = None
        self.token = secrets.token_urlsafe(18)
        token_path = os.path.join(self.base_dir, "session-token.txt")
        with open(token_path, "w", encoding="utf-8") as fh:
            fh.write(self.token)
        try:
            os.chmod(token_path, 0o600)
        except OSError:
            pass
        if engagement is not None:
            self._wire()

    def _wire(self) -> None:
        data_dir = os.path.join(self.base_dir, "data", self.engagement.id)
        # A directory the CLI already used holds evidence.db at its root; a
        # directory the console created holds it under data/<engagement>. Accept
        # both, so `serve --data-dir` cannot open an empty store by surprise.
        if not os.path.exists(os.path.join(data_dir, "evidence.db")) and \
                os.path.exists(os.path.join(self.base_dir, "evidence.db")):
            data_dir = self.base_dir
        self.store = Store(os.path.join(data_dir, "evidence.db"))
        self.audit = AuditLog(os.path.join(data_dir, "audit.log"))
        self.scanner = Scanner(self.engagement, self.store, self.audit, self.model)

    def set_engagement(self, engagement: Engagement) -> list:
        problems = engagement.validate()
        if problems:
            return problems
        self.engagement = engagement
        engagement.save(os.path.join(self.base_dir, "engagement.json"))
        self._wire()
        return []

    # ---- actions -----------------------------------------------------
    def state(self) -> dict:
        if not self.engagement:
            return {"engagement": None, "findings": [], "proposals": [], "audit_head": ""}
        findings = self.store.findings(self.engagement.id)
        verdicts = self.store.latest_verdicts(self.engagement.id)
        tool_runs = self.store.tool_runs(self.engagement.id, limit=10)
        numbers = self.numbers(findings, verdicts, tool_runs)
        return {
            "engagement": self.engagement.to_dict(),
            "findings": findings,
            "proposals": self.store.proposals(self.engagement.id),
            "plans": self.store.plans(self.engagement.id),
            "exchanges": [
                {k: e[k] for k in ("id", "url", "status", "ts")}
                for e in self.store.exchanges(self.engagement.id, limit=50)
            ],
            "audit_head": self.audit.head,
            "audit_ok": self.audit.verify()[0],
            "counts": {
                sev: sum(1 for f in findings if f["severity"] == sev)
                for sev in ("critical", "high", "medium", "low")
            },
            "verdicts": verdicts,
            "tool_runs": tool_runs,
            "numbers": numbers,
        }

    def numbers(self, findings, verdicts, tool_runs) -> list:
        """Every number on the screen comes from the database, as a label and a value."""
        from . import killswitch

        rows = self.audit.read()
        plans = self.store.plans(self.engagement.id)
        exchanges = self.store.exchanges(self.engagement.id, limit=100000)
        by_status = {}
        for plan in plans:
            by_status[plan["status"]] = by_status.get(plan["status"], 0) + 1
        classes = {}
        for row in verdicts.values():
            name = row.get("verdict") or "unrecorded"
            classes[name] = classes.get(name, 0) + 1
        all_runs = self.store.tool_runs(self.engagement.id, limit=100000)
        runs_ok = sum(1 for row in all_runs if row.get("ok"))
        runs_failed = sum(1 for row in all_runs if not row.get("ok"))
        data_dir = killswitch.data_dir_for_store(self.store)
        out = [
            ("exchanges recorded", len(exchanges)),
            ("findings", len(findings)),
            ("findings verified", len(verdicts)),
            ("findings without a verdict", len(findings) - len(verdicts)),
            ("reportable verdicts", sum(1 for row in verdicts.values() if row.get("reportable"))),
            ("plans", len(plans)),
            ("tool runs ok", runs_ok),
            ("tool runs failed or refused", runs_failed),
            ("audit rows", len(rows)),
            ("stop switch", ("engaged: " + (killswitch.reason(data_dir) or ""))
             if killswitch.engaged(data_dir) else "clear"),
        ]
        for name in sorted(classes):
            out.append(("verdict " + name, classes[name]))
        for name in sorted(by_status):
            out.append(("plan " + name, by_status[name]))
        return [{"label": label, "value": value} for label, value in out]

    def plan(self, urls=None) -> dict:
        from . import plans as plans_mod

        if not self.scanner:
            raise RuntimeError("no engagement loaded")
        return plans_mod.build(self.engagement, self.store, self.audit, self.scanner.client, urls)

    def decide_plan(self, plan_id: str, decision: str, by: str, ref: str,
                    reason: str = "") -> dict:
        self.store.decide_plan(plan_id, decision, by, ref, reason)
        self.audit.append({"event": f"plan_{decision}", "plan": plan_id, "by": by, "ref": ref,
                           "reason": reason})
        return {"ok": True, "plan": self.store.plan(plan_id)}

    def run_plans(self, ids=None) -> dict:
        from . import plans as plans_mod

        if not self.scanner:
            raise RuntimeError("no engagement loaded")
        return plans_mod.run_approved(self.engagement, self.store, self.audit,
                                      self.scanner.client, ids)

    def scan(self, urls) -> dict:
        if not self.scanner:
            raise RuntimeError("no engagement loaded")
        return self.scanner.scan(urls)

    def build_report(self, lang: str = "en") -> str:
        findings = self.store.findings(self.engagement.id)
        exchanges = self.store.exchanges(self.engagement.id, limit=1000)
        rows = self.audit.read()
        text = narrative(findings, self.engagement, self.model, lang)
        from . import i18n

        note = (i18n.label(lang, "note_local_model") + " " + self.model.model
                if self.model.backend != "none" and self.model.available()
                else i18n.label(lang, "note_templates"))
        out = os.path.join(self.base_dir, "report.html" if lang == "en" else f"report.{lang}.html")
        plans = self.store.plans(self.engagement.id)
        report.write(self.engagement, findings, exchanges, rows, text, out, note, lang,
                     self.store.integrity(self.engagement.id), plans)
        with open(os.path.join(self.base_dir, "report.json"), "w", encoding="utf-8") as fh:
            json.dump(report.to_json(self.engagement, findings, exchanges, rows, text, plans),
                      fh, indent=2, ensure_ascii=False)
        return out


def make_handler(session: Session):
    class Handler(BaseHTTPRequestHandler):
        server_version = "ScopeProof"
        sys_version = ""

        def log_message(self, fmt, *args):  # quiet by default
            return

        # ---- helpers -------------------------------------------------
        def _send(self, code, body: bytes, content_type="application/json"):
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj, ensure_ascii=False).encode())

        def _authorized(self) -> bool:
            if self.headers.get("X-ScopeProof-Token") == session.token:
                return True
            self._json({"error": "missing or wrong session token"}, 401)
            return False

        def _body(self) -> dict:
            length = int(self.headers.get("Content-Length") or 0)
            if not length:
                return {}
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except json.JSONDecodeError:
                return {}

        # ---- routes --------------------------------------------------
        def do_GET(self):
            path = urlsplit(self.path).path
            if path in ("/", "/index.html"):
                with open(UI_PATH, encoding="utf-8") as fh:
                    page = fh.read().replace("__TOKEN__", session.token)
                self._send(200, page.encode(), "text/html; charset=utf-8")
                return
            if path == "/api/health":
                self._json({"ok": True})
                return
            if not self._authorized():
                return
            if path == "/api/plans":
                self._json({"plans": session.store.plans(session.engagement.id)
                            if session.store and session.engagement else []})
            elif path == "/api/state":
                self._json(session.state())
            elif path == "/api/audit":
                self._json({"rows": session.audit.read() if session.audit else []})
            elif path == "/api/report.html":
                if not session.engagement:
                    self._json({"error": "no engagement"}, 400)
                    return
                query = dict(pair.split("=", 1) for pair in
                             (urlsplit(self.path).query or "").split("&") if "=" in pair)
                out = session.build_report(query.get("lang", "en"))
                with open(out, encoding="utf-8") as fh:
                    self._send(200, fh.read().encode(), "text/html; charset=utf-8")
            elif path == "/api/report.json":
                if not session.engagement:
                    self._json({"error": "no engagement"}, 400)
                    return
                session.build_report()
                with open(os.path.join(session.base_dir, "report.json"), encoding="utf-8") as fh:
                    self._send(200, fh.read().encode())
            else:
                self._json({"error": "not found"}, 404)

        def do_POST(self):
            if not self._authorized():
                return
            path = urlsplit(self.path).path
            body = self._body()
            if path == "/api/engagement":
                eng = Engagement.from_dict(body)
                problems = session.set_engagement(eng)
                self._json({"problems": problems, "engagement": eng.to_dict()},
                           200 if not problems else 400)
            elif path == "/api/scan":
                urls = [u for u in (body.get("urls") or []) if isinstance(u, str) and u.strip()]
                if not urls:
                    self._json({"error": "no urls"}, 400)
                    return
                result = session.scan(urls)
                self._json({
                    "findings": result["findings"],
                    "blocked": result["blocked"],
                    "requests_allowed": result["requests_allowed"],
                    "requests_blocked": result["requests_blocked"],
                })
            elif path == "/api/import":
                items = body.get("requests") or []
                result = session.scanner.import_inventory(items) if session.scanner else {}
                self._json(result)
            elif path == "/api/plan":
                urls = [u for u in (body.get("urls") or []) if isinstance(u, str) and u.strip()]
                if not session.engagement:
                    self._json({"error": "no engagement"}, 400)
                    return
                result = session.plan(urls or None)
                self._json({
                    "proposed": len(result["added"]),
                    "plans": result["plans"],
                    "manual_notes": result["manual_notes"],
                    "blocked": result["blocked"],
                })
            elif path == "/api/plan/decide":
                if not session.engagement:
                    self._json({"error": "no engagement"}, 400)
                    return
                try:
                    result = session.decide_plan(body.get("id", ""), body.get("decision", ""),
                                                 body.get("by", ""), body.get("ref", ""),
                                                 body.get("reason", ""))
                except Exception as exc:  # noqa: BLE001 - the refusal is the answer
                    self._json({"error": str(exc)}, 400)
                    return
                self._json(result)
            elif path == "/api/plan/run":
                if not session.engagement:
                    self._json({"error": "no engagement"}, 400)
                    return
                ids = [i for i in (body.get("ids") or []) if isinstance(i, str)] or None
                self._json(session.run_plans(ids))
            elif path == "/api/proposals":
                pid = body.get("id", "")
                status = body.get("status", "")
                if status not in ("approved", "rejected", "pending"):
                    self._json({"error": "status must be approved, rejected or pending"}, 400)
                    return
                session.store.set_proposal_status(pid, status)
                session.audit.append({"event": "proposal_decision", "proposal": pid, "status": status})
                self._json({"ok": True})
            else:
                self._json({"error": "not found"}, 404)

    return Handler


def serve(session: Session, host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), make_handler(session))
    return httpd
