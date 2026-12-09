"""A deliberately vulnerable two-user app, for the two-session test only.

It exists so the cross-session check can be proven to find a real broken object
level authorization and to leave a correctly authorized endpoint alone. It is a
test fixture, not a demo and not part of the product surface.
"""
from __future__ import annotations

import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USERS = {
    "alice": {"id": 1, "email": "alice@example.test", "balance": 1200},
    "bob": {"id": 2, "email": "bob@example.test", "balance": 30},
}
PASSWORDS = {"alice": "alice-pw", "bob": "bob-pw"}
BY_ID = {u["id"]: name for name, u in USERS.items()}

LOGIN_PAGE = """<!doctype html><html><head><title>Fixture app</title></head><body>
<h1>Sign in</h1>
<form action="/login" method="post">
  <input name="user" type="text"><input name="pass" type="password">
  <button type="submit">Sign in</button>
</form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep the test output clean
        return

    def _send(self, status: int, body: str, ctype: str = "text/html; charset=utf-8",
              headers=None):
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        for name, value in (headers or []):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def _session_user(self):
        cookie = self.headers.get("Cookie", "")
        for part in cookie.split(";"):
            name, _, value = part.strip().partition("=")
            if name == "sid" and value in USERS:
                return value
        return ""

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/":
            return self._send(200, LOGIN_PAGE)
        if path == "/static/app.js":
            return self._send(200, "fetch('/api/me').then(r=>r.json())",
                              "application/javascript")
        if path == "/api/me":
            who = self._session_user()
            if not who:
                return self._send(401, json.dumps({"error": "no session"}),
                                  "application/json")
            return self._send(200, json.dumps(USERS[who]), "application/json")
        if path.startswith("/account/"):
            parts = path.strip("/").split("/")
            try:
                wanted = int(parts[1])
            except (IndexError, ValueError):
                return self._send(400, "bad id")
            who = self._session_user()
            if not who:
                return self._send(401, "sign in first")
            safe = len(parts) > 2 and parts[2] == "safe"
            if safe and USERS[who]["id"] != wanted:
                return self._send(403, "not yours")
            owner = BY_ID.get(wanted)
            if not owner:
                return self._send(404, "no such account")
            # the vulnerable part: no ownership check on the plain route
            return self._send(200, json.dumps(USERS[owner]), "application/json")
        return self._send(404, "not found")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", "replace")
        if path == "/login":
            fields = dict(urllib.parse.parse_qsl(body))
            user = fields.get("user", "")
            if PASSWORDS.get(user) == fields.get("pass"):
                return self._send(302, "", headers=[("Set-Cookie", f"sid={user}; Path=/"),
                                                    ("Location", "/")])
            return self._send(403, "bad credentials")
        return self._send(404, "not found")


def serve():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


if __name__ == "__main__":
    server, port = serve()
    print("fixture on http://127.0.0.1:" + str(port))
    threading.Event().wait()
