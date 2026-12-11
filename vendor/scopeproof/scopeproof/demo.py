"""Offline demo: a local fixture site, a real engagement, a real report.

Nothing leaves the machine. The fixture is deliberately sloppy so the checks
have something to find, and it redirects to an outside host so the gate has
something to refuse.
"""
from __future__ import annotations

import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from . import i18n, plans as plans_mod, report
from .agent import ModelClient, narrative
from .audit import AuditLog
from .config import Engagement, ScopeEntry
from .evidence import Store
from .httpclient import Blocked
from .scanner import Scanner
from .skills import Catalog

HOME = """<!doctype html><html><head><title>Demo Shop</title></head><body>
<h1>Demo Shop</h1><p>Fixtures for the ScopeProof demo.</p>
<form action="/login" method="post"><input name="user"><input name="pass" type="password"></form>
</body></html>"""

LOGIN = """<!doctype html><html><head><title>Sign in</title></head><body>
<h1>Sign in</h1><form action="/login" method="post">
<input name="user"><input name="pass" type="password"><button>Sign in</button></form>
</body></html>"""


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "DemoShop/1.4.2"
    sys_version = ""

    def log_message(self, fmt, *args):
        return

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        raw = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for name, value in (extra or []):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, HOME, extra=[
                ("Set-Cookie", "sid=8f2c41ab9e; Path=/"),
                ("X-Frame-Options", "SAMEORIGIN"),
            ])
        elif path == "/login":
            self._send(200, LOGIN, extra=[
                ("Set-Cookie", "prefs=dark; Path=/; HttpOnly"),
            ])
        elif path == "/search":
            q = (parse_qs(urlsplit(self.path).query).get("q") or [""])[0]
            if "'" in q:
                self._send(500, "<html><body><h1>Search failed</h1><pre>You have an error in "
                                "your SQL syntax; check the manual that corresponds to your "
                                "MariaDB server version for the right syntax to use near "
                                "line 1</pre></body></html>")
            else:
                self._send(200, "<html><head><title>Search</title></head><body><h1>Search</h1>"
                                f"<p>You searched for {q}</p></body></html>")
        elif path == "/go":
            target = (parse_qs(urlsplit(self.path).query).get("next") or ["/"])[0]
            self._send(302, "", extra=[("Location", target)])
        elif path == "/.env":
            self._send(200, "APP_ENV=production\nAPP_KEY=base64:Zm9vYmFyMTIzNDU2Nzg5MA==\n"
                            "DB_PASSWORD=demo-not-a-real-password\n", "text/plain")
        elif path == "/api/profile":
            origin = self.headers.get("Origin", "")
            extra = [("Access-Control-Allow-Credentials", "true")]
            if origin:
                extra.append(("Access-Control-Allow-Origin", origin))
            self._send(200, json.dumps({"user": "demo", "email": "demo@example.invalid"}),
                       "application/json", extra=extra)
        elif path == "/api/orders":
            self._send(200, json.dumps({"orders": [{"id": 1, "total": 420}]}),
                       "application/json", extra=[
                           ("Access-Control-Allow-Origin", "*"),
                           ("Access-Control-Allow-Credentials", "true"),
                           ("X-Powered-By", "PHP/7.4.3"),
                       ])
        elif path == "/redirect-out":
            self._send(302, "", extra=[("Location", "https://example.com/")])
        elif path == "/boom":
            self._send(500, "<html><body><h1>Error</h1><pre>Traceback (most recent call last):\n"
                            "  File \"/srv/app/views.py\", line 88, in orders\n"
                            "    rows = db.query(sql)\nRuntimeError: connection reset</pre>"
                            "</body></html>")
        elif path == "/assets/":
            self._send(200, "<html><head><title>Index of /assets</title></head>"
                            "<body><h1>Index of /assets</h1><a href=\"backup.zip\">backup.zip</a>"
                            "</body></html>")
        else:
            self._send(404, "<html><body>not found</body></html>")


def _start_fixture():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, httpd.server_address[1]


def run_demo(out_dir: str = "out") -> int:
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    httpd, port = _start_fixture()
    base = f"http://127.0.0.1:{port}"
    print(f"fixture site: {base}")

    engagement = Engagement.new(
        client="Demo Client (local fixture)",
        name="Passive assessment of the demo shop",
        authorized_by="ScopeProof demo",
        authorization_ref="DEMO-ONLY / 127.0.0.1 fixture, no third party involved",
        scope=[ScopeEntry(host="127.0.0.1", schemes=["http"], ports=[port], paths=["/"],
                          allow_private_ip=True, note="local fixture")],
    )
    data_dir = os.path.join(out_dir, "data", engagement.id)
    store = Store(os.path.join(data_dir, "evidence.db"))
    audit = AuditLog(os.path.join(data_dir, "audit.log"))
    catalog = Catalog(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                   "skills")).load()
    scanner = Scanner(engagement, store, audit, ModelClient(), catalog=catalog)

    imported = scanner.import_inventory([
        {"method": "GET", "url": base + "/", "source": "trafficlab", "notes": "home"},
        {"method": "GET", "url": base + "/api/orders?id=1", "source": "trafficlab"},
        {"method": "GET", "url": base + "/login", "source": "trafficlab"},
        {"method": "POST", "url": base + "/login", "source": "trafficlab",
         "notes": "login post, passive review only"},
        {"method": "GET", "url": "https://bank.example/account", "source": "trafficlab",
         "notes": "captured from a personal session"},
    ])
    print(f"inventory: {imported['added']} endpoints kept, "
          f"{len(imported['dropped'])} dropped by the gate, "
          f"{len(imported['duplicates'])} duplicates skipped")

    urls = [base + "/", base + "/login", base + "/search?q=shoes", base + "/go?next=/",
            base + "/api/orders?id=1", base + "/api/profile", base + "/redirect-out",
            base + "/boom", base + "/assets/"]
    result = scanner.scan(urls)
    print(f"scan: {result['requests_allowed']} allowed, "
          f"{result['requests_blocked']} blocked, {len(result['findings'])} findings")

    # attempts that must never leave the machine
    probes = [
        "https://example.com/",
        "http://169.254.169.254/latest/meta-data/",
        f"http://127.0.0.1:{port}/../../etc/passwd",
        "http://127.0.0.1:22/",
        f"http://user:pass@127.0.0.1:{port}/",
    ]
    print("\ngate probes:")
    for probe in probes:
        try:
            scanner.client.fetch(probe)
            print(f"  LEAK  {probe} was allowed")
        except Blocked as exc:
            print(f"  blocked  {probe}  ->  {exc.decision.reason}")

    # ---- planning layer: what would we test, and why -----------------
    print("\nplanning layer:")
    planned = plans_mod.build(engagement, store, audit, scanner.client)
    for item in planned["plans"]:
        print(f'  {item["id"]}  {item["test_id"]:18} {item["request_count"]} req  '
              f'{item["target"]}')
        print(f'      why: {item["why"]}')
    print(f'  proposed {len(planned["plans"])} tests for {len(planned["pages"])} pages; '
          f'nothing sent')
    if planned["manual_notes"]:
        print(f'  handed to a person instead of run: {len(planned["manual_notes"])} '
              f'(POST forms and object ids the gate will not exercise)')

    # ---- approval: one named person, one reference, per test ----------
    reviewer, reference = "Demo Reviewer", "DEMO-APPROVAL-2026-12-09"

    def matching(test_id, needle):
        return [p["id"] for p in planned["plans"]
                if p["test_id"] == test_id and needle in p["target"]]

    approved_ids = (matching("param-reflection", "/search")
                    + matching("param-sqli-error", "/search")
                    + matching("open-redirect", "/go")
                    + matching("cors-origin", "/api/profile")
                    + matching("sensitive-paths", "/"))
    declined_ids = matching("param-reflection", "/api/orders")
    for plan_id in approved_ids:
        store.decide_plan(plan_id, "approved", reviewer, reference)
        audit.append({"event": "plan_approved", "plan": plan_id, "by": reviewer,
                      "ref": reference})
    for plan_id in declined_ids:
        store.decide_plan(plan_id, "rejected", reviewer,
                          "DEMO-DECLINE: the endpoint returns JSON, not HTML")
        audit.append({"event": "plan_rejected", "plan": plan_id, "by": reviewer,
                      "ref": "DEMO-DECLINE"})
    waiting = [p["id"] for p in planned["plans"]
               if p["id"] not in approved_ids + declined_ids]
    print(f'\napprovals: {len(approved_ids)} approved by {reviewer} (ref {reference}), '
          f'{len(declined_ids)} declined, {len(waiting)} left waiting for approval')

    # ---- execution: only what was approved ---------------------------
    print("\napproved active tests:")
    executed = plans_mod.run_approved(engagement, store, audit, scanner.client)
    for item in executed["run"]:
        print(f'  {item["test_id"]:18} {item["requests_sent"]} sent  {item["summary"]}')
        for finding in item["findings"]:
            print(f'      {finding["severity"].upper():7} {finding["title"]}')
    print(f'  requests sent: {executed["requests_sent"]}; still waiting for approval: '
          f'{executed["not_approved"]} ({", ".join(executed["not_approved_tests"]) or "none"})')

    findings = store.findings(engagement.id)
    exchanges = store.exchanges(engagement.id, limit=1000)
    plans = store.plans(engagement.id)
    rows = audit.read()
    broken = store.integrity(engagement.id)
    paths = {}
    for lang, filename in (("en", "report.html"), ("ar", "report-ar.html")):
        text = narrative(findings, engagement, scanner.model, lang)
        note = i18n.label(lang, "note_templates")
        paths[lang] = os.path.join(out_dir, filename)
        report.write(engagement, findings, exchanges, rows, text, paths[lang], note, lang, broken,
                     plans)
    text_en = narrative(findings, engagement, scanner.model, "en")
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
        json.dump(report.to_json(engagement, findings, exchanges, rows, text_en, plans), fh,
                  indent=2, ensure_ascii=False)

    ok, count, message = audit.verify()
    proposals = store.proposals(engagement.id)
    print("\nfindings by severity:")
    for sev in ("high", "medium", "low", "info"):
        n = sum(1 for f in findings if f["severity"] == sev)
        if n:
            print(f"  {sev:6} {n}")
    print(f"\nproposals for a human tester: {len(proposals)} (none run automatically)")
    print(f"audit chain: {count} entries, {'intact' if ok else 'BROKEN'} ({message})")
    print(f"skills: {len(catalog.skills)} installed, {len(catalog.quarantined)} quarantined, "
          f"pins verified")
    print(f"evidence links: {len(broken)} broken")
    print(f"reports: {paths['en']} and {paths['ar']}")
    httpd.shutdown()
    return 0 if ok else 1
