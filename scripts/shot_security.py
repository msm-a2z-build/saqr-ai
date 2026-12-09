"""A screenshot of the security area with real rows, for a report. Not a test."""
import os
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.api.app import create_app
from nawa_core.db.accounts import Accounts
from nawa_core.db.store import open_database
from scopeproof.evidence import Store

work = Path("/tmp/shot-security")
work.mkdir(parents=True, exist_ok=True)
for f in work.glob("*"):
    if f.is_file():
        f.unlink()

db = open_database(str(work / "ui.sqlite"))
Accounts(db).create_user("owner@example.com", "owner password 1", "owner")

evidence = Store(str(work / "evidence.sqlite"))
for url, title, sev, quote, body in [
    ("https://staging.example.com/.git/config", "/.git/config is publicly readable", "high",
     "repositoryformatversion = 0", "[core]\n\trepositoryformatversion = 0\n"),
    ("https://staging.example.com/.env", "/.env is publicly readable", "high",
     "APP_KEY=base64", "APP_NAME=staging\nAPP_KEY=base64:9x2\n"),
    ("https://staging.example.com/", "Missing Content-Security-Policy header", "medium",
     "Server: nginx/1.24.0", "<html><body>ok</body></html>"),
]:
    ex = evidence.add_exchange("eng-2026-12", {
        "method": "GET", "url": url, "status": 200,
        "resp_headers": [["Server", "nginx/1.24.0"]], "resp_body": body,
    })
    evidence.add_finding("eng-2026-12", {
        "id": "fnd-" + title[:6].replace("/", "").replace(" ", "-").lower(),
        "title": title, "severity": sev, "url": url, "evidence_ids": [ex],
        "quote": quote, "fact": "the response shows it", "inference": "exposed",
    })
os.environ["NAWA_SECURITY_DB"] = str(work / "evidence.sqlite")

# the verifier's verdicts, as the module records them: the screen shows the class and the reason, and a
# finding with no verdict row reads as not verified rather than as clean
for title, verdict, confidence, reportable, reason in [
    ("/.git/config is publicly readable", "Confirmed", "high", True,
     "the same request produced the same observable response, and the evidence, scope, preconditions "
     "and impact all hold"),
    ("/.env is publicly readable", "Needs Manual Verification", "low", False,
     "the claim's severity or preconditions are not backed by what was recorded"),
]:
    evidence.add_verification("eng-2026-12", {
        "finding_id": "fnd-" + title[:6].replace("/", "").replace(" ", "-").lower(),
        "verdict": verdict, "confidence": confidence, "reportable": reportable,
        "checks": [], "reasons": [reason], "requires_manual": [], "repro": None,
        "verifier": "run-1-verifier", "producer": "agent-producer", "finding_version": 1,
    })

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

from playwright.sync_api import sync_playwright

with sync_playwright() as play:
    try:
        browser = play.chromium.launch(channel="chrome", args=["--no-sandbox"])
    except Exception:
        browser = play.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    page = browser.new_page(viewport={"width": 1280, "height": 900})
    page.goto(base + "/", wait_until="networkidle")
    page.fill("#email", "owner@example.com")
    page.fill("#password", "owner password 1")
    page.click("button[type=submit]")
    page.wait_for_url(base + "/", timeout=15000)
    page.click("nav >> text=Security")
    page.wait_for_selector("text=config is publicly readable", timeout=15000)
    page.wait_for_timeout(400)
    out = Path("/downloads/saqr-security-dark-en.png")
    page.screenshot(path=str(out), full_page=True)
    print("wrote", out, out.stat().st_size, "bytes")
    browser.close()
server.should_exit = True
db.close()
