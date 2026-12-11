"""The console in a real browser.

Playwright drives the built Next.js app served by the FastAPI app, over HTTP, with a real login and
real rows in the database. It uses the Chrome already on the machine, so no browser download is
needed. If Playwright or Chrome is missing the module skips rather than pretending.
"""
import os
import socket
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pytest.importorskip("playwright.sync_api")

from nawa_core.api.app import WEB_OUT, create_app                  # noqa: E402
from nawa_core.db.accounts import Accounts                          # noqa: E402
from nawa_core.db.approvals import ApprovalStore                    # noqa: E402
from nawa_core.db.runs import RunStore                              # noqa: E402
from nawa_core.db.store import open_database                        # noqa: E402

if not WEB_OUT.is_dir():
    pytest.skip("the front end is not built (apps/web/out missing)", allow_module_level=True)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture()
def live(tmp_path):
    db = open_database(str(tmp_path / "ui.sqlite"))
    accounts = Accounts(db)
    owner = accounts.create_user("owner@example.com", "owner password 1", "owner")
    runs = RunStore(db)
    run = runs.create(owner, "Check the invoice run against the payment records")
    runs.add_item(owner, run["id"], "chat.question", {"text": "Check the invoice run", "model": "echo"})
    runs.add_item(owner, run["id"], "chat.answer", {"text": "three invoices have no payment", "model": "echo"})
    runs.set_status(owner, run["id"], "done")
    accounts.create_user("sara@example.com", "sara password 1", "admin")
    ApprovalStore(db).request(owner, "http.request", "net:fetch", "fetch the bank statement page",
                              target="https://bank.example.com/statements")

    # a real ScopeProof evidence database, written by the vendored module, read by the console
    sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))
    from scopeproof.evidence import Store

    evidence = Store(str(tmp_path / "evidence.sqlite"))
    exchange = evidence.add_exchange("eng-ui", {
        "method": "GET", "url": "https://staging.example.com/.git/config", "status": 200,
        "resp_headers": [["Server", "nginx/1.24.0"]],
        "resp_body": "[core]\n\trepositoryformatversion = 0\n",
    })
    evidence.add_finding("eng-ui", {
        "id": "fnd-ui", "title": "/.git/config is publicly readable", "severity": "high",
        "url": "https://staging.example.com/.git/config", "evidence_ids": [exchange],
        "quote": "Server: nginx/1.24.0", "fact": "the file is served",
        "inference": "source code is exposed",
    })
    os.environ["NAWA_SECURITY_DB"] = str(tmp_path / "evidence.sqlite")

    import uvicorn

    port = free_port()
    config = uvicorn.Config(create_app(db), host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            urllib.request.urlopen(base + "/login/", timeout=1).read()
            break
        except Exception:
            time.sleep(0.2)
    else:
        raise AssertionError("the server did not come up")
    yield base, db, run["id"]
    server.should_exit = True
    thread.join(timeout=10)
    db.close()


def test_the_console_works_in_a_browser(live):
    from playwright.sync_api import sync_playwright

    base, _db, run_id = live
    with sync_playwright() as play:
        browser = None
        for attempt in (
            lambda: play.chromium.launch(channel="chrome", args=["--no-sandbox"]),
            lambda: play.chromium.launch(executable_path="/usr/bin/google-chrome",
                                         args=["--no-sandbox"]),
            lambda: play.chromium.launch(executable_path="/usr/bin/chromium",
                                         args=["--no-sandbox"]),
        ):
            try:
                browser = attempt()
                break
            except Exception:  # noqa: BLE001 - the next path, or a skip, is the honest answer
                browser = None
        if browser is None:
            pytest.skip("no Chrome/Chromium binary on this machine; the browser test is an "
                        "environment failure, not a code failure")
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        try:
            page.goto(base + "/", wait_until="networkidle")
            assert page.url.endswith("/login/"), "an unauthenticated visit must land on the login page"

            page.fill("#email", "owner@example.com")
            page.fill("#password", "owner password 1")
            page.click("button[type=submit]")
            page.wait_for_url(base + "/", timeout=15000)
            page.wait_for_selector("text=Check the invoice run against the payment records", timeout=15000)

            # the run page: items and the audit chain, read from the database
            page.click("text=Check the invoice run against the payment records")
            page.wait_for_selector("text=three invoices have no payment", timeout=15000)
            assert "chain verifies" in page.content()

            # approvals: a real pending row, decided through the UI
            page.click("nav >> text=Approvals")
            page.wait_for_selector("text=fetch the bank statement page", timeout=15000)
            page.click("button:has-text('Allow')")
            page.wait_for_selector("text=nothing here", timeout=15000)

            # the security area: real rows from the security module's own database
            page.click("nav >> text=Security")
            page.wait_for_selector("text=config is publicly readable", timeout=15000)
            assert "Every finding cites an exchange that exists." in page.content()
            assert "Server: nginx/1.24.0" in page.content()

            # accounts: the owner sees everyone, cannot disable itself, and a role change persists
            page.click("nav >> text=Accounts")
            page.wait_for_selector("text=sara@example.com", timeout=15000)
            mine = page.locator("tr", has_text="owner@example.com")
            assert mine.locator("text=you").count() == 1
            assert mine.locator("button", has_text="Disable").count() == 0, \
                "an account must not offer to disable itself"
            page.locator("tr", has_text="sara@example.com").locator("select").select_option("viewer")
            page.wait_for_timeout(1500)
            assert page.locator("tr", has_text="sara@example.com").locator("select").input_value() == "viewer"
            stored = _db.conn.execute("SELECT role FROM users WHERE email = 'sara@example.com'").fetchone()
            assert stored["role"] == "viewer", "the change has to be in the store, not only on the screen"

            # Arabic is one click, and it flips the document direction
            page.click("button:has-text('العربية')")
            page.wait_for_function("document.documentElement.dir === 'rtl'", timeout=5000)
            assert page.evaluate("document.documentElement.lang") == "ar"

            # light theme is one click too (in Arabic the toggle offers "فاتح", the theme it goes to)
            page.click("button:has-text('فاتح')")
            page.wait_for_function("document.documentElement.dataset.theme === 'light'", timeout=5000)
        finally:
            browser.close()
