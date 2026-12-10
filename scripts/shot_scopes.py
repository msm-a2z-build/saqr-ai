"""A screenshot of the scope registry with a real row, for a report. Not a test.

The row is written through the API the screen itself uses (`POST /api/scopes`), so what the screen
shows afterwards is the row that call wrote, read back from the scopes table.
"""
import json
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.api.app import create_app
from nawa_core.db.accounts import Accounts
from nawa_core.db.store import open_database

work = Path("/tmp/shot-scopes")
work.mkdir(parents=True, exist_ok=True)
for f in work.glob("*"):
    if f.is_file():
        f.unlink()

db = open_database(str(work / "ui.sqlite"))
Accounts(db).create_user("owner@example.com", "owner password 1", "owner")

import uvicorn

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
server = uvicorn.Server(uvicorn.Config(create_app(db), host="127.0.0.1", port=port, log_level="warning"))
threading.Thread(target=server.run, daemon=True).start()
base = f"http://127.0.0.1:{port}"
deadline = time.time() + 30
while time.time() < deadline:
    try:
        urllib.request.urlopen(base + "/login/", timeout=1).read()
        break
    except Exception:
        time.sleep(0.2)


def call(path, body=None, cookie=""):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(base + path, data=data,
                                     headers={"content-type": "application/json", "cookie": cookie})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read()), response.headers.get("set-cookie", "")


login, cookie = call("/api/login", {"email": "owner@example.com", "password": "owner password 1"})
cookie = cookie.split(";", 1)[0]
print("signed in as", login["user"]["email"])

from datetime import datetime, timedelta, timezone

neon = {
    "document": {
        "name": "Neon staging authorization",
        "kind": "security_engagement",
        "project_id": "hackerone-neon",
        "signed_by": "xxssrf",
        "authorization": "https://hackerone.com/neon_bbp",
        "targets": [{"kind": "host", "pattern": "console-stage.neon.build",
                     "ports": [443], "methods": ["GET", "HEAD"]}],
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
        "max_requests_per_second": 5,
        "max_requests_total": 200,
        "restricted_methods": ["POST", "PUT", "PATCH", "DELETE"],
        "excluded_assets": [],
        "required_headers": {"X-Bug-Bounty": "xxssrf"},
    }
}
created, _ = call("/api/scopes", neon, cookie)
print("wrote", created["scope"]["id"], created["scope"]["content_hash"])

from playwright.sync_api import sync_playwright

with sync_playwright() as play:
    try:
        browser = play.chromium.launch(channel="chrome", args=["--no-sandbox"])
    except Exception:
        browser = play.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    page = browser.new_page(viewport={"width": 1340, "height": 1000})
    page.goto(base + "/", wait_until="networkidle")
    page.fill("#email", "owner@example.com")
    page.fill("#password", "owner password 1")
    page.click("button[type=submit]")
    page.wait_for_url(base + "/", timeout=15000)
    page.click("nav >> text=Scopes")
    page.wait_for_selector("text=console-stage.neon.build", timeout=15000)
    page.wait_for_timeout(500)
    out = Path("/downloads/saqr-scopes-dark-en.png")
    page.screenshot(path=str(out), full_page=True)
    print("wrote", out, out.stat().st_size, "bytes")

    # the same row in Arabic and light, because the language is one click and not a second screen
    page.click("button:has-text('العربية')")
    page.wait_for_timeout(400)
    page.click("button:has-text('فاتح')")
    page.wait_for_timeout(400)
    out_ar = Path("/downloads/saqr-scopes-light-ar.png")
    page.screenshot(path=str(out_ar), full_page=True)
    print("wrote", out_ar, out_ar.stat().st_size, "bytes")
    browser.close()

server.should_exit = True
db.close()
