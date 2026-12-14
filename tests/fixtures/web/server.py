"""A small web server that answers the way a real one does, so a skill can be run for real.

Every route here exists to make one skill either raise something or stay quiet. It is used by the
tests and by the demo runs that produce the logs, so a skill that passes here is passing against the
same traffic a person would see.

Nothing in this file is a target: it binds 127.0.0.1 on a port the caller chose, and the skills only
reach it through a signed scope that names that port.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

#: the header the host-reflection route puts in the page when a request names another host
HOST_MARKER_ROUTE = "/"
#: the path a scope never contains, so a 404 from it is the control for an exposed-path check
CONTROL_PATH = "/saqr-not-here-9c1f"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the demo log readable
        return

    def _send(self, status, body=b"", headers=None):
        self.send_response(status)
        for name, value in (headers or []):
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, b"", [("Allow", "GET, HEAD, OPTIONS, PUT, DELETE, TRACE")])

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        host = str(self.headers.get("Host") or "")
        origin = str(self.headers.get("Origin") or "")

        if path == "/":
            # one security header is present and three are not, and this server is plain http so a
            # missing HSTS is not a finding
            link = ""
            if "saqr-probe" in host:
                link = '<a href="http://' + host + '/login">sign in</a>'
            body = ("<html><body><h1>fixture</h1>" + link +
                    '<script src="/js/app.js"></script></body></html>').encode()
            self._send(200, body, [("Content-Type", "text/html"),
                                   ("X-Frame-Options", "SAMEORIGIN")])
            return

        if path == "/hardened":
            self._send(200, b"<html>ok</html>", [
                ("Content-Type", "text/html"),
                ("Content-Security-Policy", "default-src 'self'"),
                ("X-Content-Type-Options", "nosniff"),
                ("X-Frame-Options", "DENY"),
            ])
            return

        if path == CONTROL_PATH:
            self._send(404, b"not found")
            return

        if path == "/.env":
            self._send(200, b"DB_PASSWORD=fixture-not-a-real-secret\n", [("Content-Type", "text/plain")])
            return
        if path == "/.git/config":
            self._send(200, b"[core]\n\trepositoryformatversion = 0\n", [("Content-Type", "text/plain")])
            return
        if path == "/admin":
            # a path that refuses, which is the baseline a bypass is measured against
            self._send(403, b"forbidden")
            return

        if path == "/admin/":
            # the trailing-slash variant that answers where the baseline refused: the classic bypass,
            # here so the bypass skill is proved by a run rather than by a test that mocks the fetch
            self._send(200, b"<html>admin</html>", [("Content-Type", "text/html")])
            return

        if path == "/actuator/env":
            # refused, which is not exposure: a 403 must not be reported as an exposed path
            self._send(403, b"forbidden")
            return

        if path == "/echo":
            # echoes the query parameter the way an application would, so the bounded probe
            # has a real reflection to compare against
            x = (parse_qs(parts.query).get("x") or [""])[0]
            self._send(200, ("you said: " + x).encode(), [("Content-Type", "text/plain")])
            return

        if path == "/magic":
            # a template expression the server evaluates and an error it raises on one class:
            # exactly what a bounded probe is supposed to notice, on purpose
            x = (parse_qs(parts.query).get("x") or [""])[0]
            if x.startswith("%s"):
                self._send(500, b"internal error", [("Content-Type", "text/plain")])
                return
            if x == "{{7*7}}":
                self._send(200, b"the answer is 49", [("Content-Type", "text/plain")])
                return
            self._send(200, ("you said: " + x).encode(), [("Content-Type", "text/plain")])
            return

        if path == "/session":
            # a response that declares its own stack, so the fingerprint tool reads a real answer
            self._send(200, b"<html><body>welcome to the wp-content powered app</body></html>",
                       [("Content-Type", "text/html"),
                        ("X-Powered-By", "PHP/8.2.0"),
                        ("Set-Cookie", "PHPSESSID=fixture-session; Path=/")])
            return

        if path == "/js/app.js":
            # the client's own code naming endpoints a hunter would never guess, plus strings
            # shaped like credentials (fixture values; the tool calls them signals, not secrets)
            host = host or ""
            body = (
                "const BASE = \"\n"
                "fetch(BASE + \"/api/v2/users\");\n"
                "fetch(BASE + \"/api/internal/debug?verbose=1\");\n"
                "axios.post(\"http://" + host + "/api/v2/export\");\n"
                "const AWS_KEY = \"AKIAIOSFODNN7EXAMPLE\";\n"
                "const TOKEN = \"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\";\n"
            ).encode()
            self._send(200, body, [("Content-Type", "application/javascript")])
            return

        if path == "/api/data":
            body = json.dumps({"ok": True}).encode()
            headers = [("Content-Type", "application/json")]
            if origin:
                headers.append(("Access-Control-Allow-Origin", origin))
            self._send(200, body, headers)
            return

        if path == "/api/wild":
            # a wildcard origin is not a reflection of what the client sent
            self._send(200, b'{"ok": true}', [("Content-Type", "application/json"),
                                              ("Access-Control-Allow-Origin", "*")])
            return

        if path == "/account":
            # a session cookie with no HttpOnly and no SameSite, and this server is plain http so a
            # missing Secure is not a finding
            self._send(200, b"<html>account</html>",
                       [("Content-Type", "text/html"),
                        ("Set-Cookie", "sessionid=fixture-session-value; Path=/")])
            return

        if path == "/uploads/":
            # a real directory index: the server's own words, not the client's
            self._send(200, b"<html><title>Index of /uploads</title><body>..</body></html>",
                       [("Content-Type", "text/html")])
            return
        if path == "/files/":
            self._send(404, b"not found")
            return
        if path == "/backup/":
            # a 200 that is not a listing: the marker is what decides, not the status
            self._send(200, b"<html><title>Nothing here</title></body></html>",
                       [("Content-Type", "text/html")])
            return

        if path == "/.git/HEAD":
            # the one file a published .git always has, and the reference line it always starts with
            self._send(200, b"ref: refs/heads/main\n", [("Content-Type", "text/plain")])
            return
        if path == "/gone-git":
            # a refusal whose body carries the marker anyway: the status has to decide, not the words
            self._send(404, b"ref: refs/heads/main\n", [("Content-Type", "text/plain")])
            return

        if path == "/phpinfo.php":
            self._send(200, b"<html><head><title>PHP 8.2.0 - phpinfo()</title></head>"
                            b"<body>PHP Version 8.2.0</body></html>",
                       [("Content-Type", "text/html")])
            return
        if path == "/info.php":
            # a success that is the application answering, not a diagnostic page
            self._send(200, b"<html><body>welcome</body></html>", [("Content-Type", "text/html")])
            return

        if path == "/swagger.json":
            self._send(200, b'{"swagger": "2.0", "paths": {"/v1/orders": {}}}',
                       [("Content-Type", "application/json")])
            return
        if path == "/openapi.json":
            self._send(404, b"not found")
            return

        if path == "/server-status":
            self._send(200, b"<html><head><title>Apache Server Status for 127.0.0.1</title>"
                            b"</head><body>requests</body></html>",
                       [("Content-Type", "text/html")])
            return
        if path == "/server-info":
            self._send(404, b"not found")
            return

        if path == "/crossdomain.xml":
            self._send(200, b'<?xml version="1.0"?>\n<cross-domain-policy>\n'
                            b'  <allow-access-from domain="*" />\n</cross-domain-policy>\n',
                       [("Content-Type", "text/xml")])
            return
        if path == "/clientaccesspolicy.xml":
            # a policy that names one origin is a decision, not a wildcard
            self._send(200, b'<?xml version="1.0"?>\n<access-policy>\n  <cross-domain-access>\n'
                            b'    <policy><allow-from http-request-headers="*">\n'
                            b'      <domain uri="https://app.example" />\n'
                            b'    </allow-from></policy>\n  </cross-domain-access>\n'
                            b'</access-policy>\n',
                       [("Content-Type", "text/xml")])
            return

        if path == "/go":
            target = (parse_qs(parts.query).get("next") or [""])[0]
            self._send(302, b"", [("Location", target)])
            return

        # ---- the files a server leaves in the open on purpose: the well-known set
        # the recon sweep reads, and the leads each one hands over
        if path == "/robots.txt":
            body = ("User-agent: *\n"
                    "Disallow: /admin\n"
                    "Disallow: /hidden\n"
                    "\n"
                    "User-agent: Googlebot\n"
                    "Disallow: /staging\n"
                    "\n"
                    "Sitemap: http://" + host + "/sitemap.xml\n").encode()
            self._send(200, body, [("Content-Type", "text/plain")])
            return
        if path == "/sitemap.xml":
            body = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                    '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                    '  <url><loc>http://' + host + '/</loc></url>\n'
                    '  <url><loc>http://' + host + '/account</loc></url>\n'
                    '</urlset>\n').encode()
            self._send(200, body, [("Content-Type", "text/xml")])
            return
        if path == "/.well-known/security.txt":
            body = ("Contact: mailto:security@fixture.invalid\n"
                    "Encryption: https://fixture.invalid/pgp-key.txt\n"
                    "Preferred-Languages: en, ar\n").encode()
            self._send(200, body, [("Content-Type", "text/plain")])
            return
        if path == "/humans.txt":
            self._send(200, b"/* team */\nSAQR fixture\n", [("Content-Type", "text/plain")])
            return

        self._send(404, b"not found")


def serve(port=0):
    """Start the server on a thread and return (server, base_url). Call server.shutdown() to stop."""
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:" + str(server.server_address[1])
