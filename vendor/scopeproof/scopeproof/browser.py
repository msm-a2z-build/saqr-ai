"""Browser-driven hunting loop, and the two-session check that finds BOLA.

An expert human opens the app, reads it, maps the flows, logs in twice and swaps
one account's object id into the other account's request. This module does that
with Playwright, under the same rules as the rest of the product:

  * every navigation and every request a page makes passes the scope gate, and a
    refused request is aborted before it leaves the machine and recorded as
    refused;
  * every request that is allowed is recorded as an exchange, so a finding can
    quote the response that proved it;
  * credentials are read from the environment only. They are never written to
    the repository, the evidence store or a report. The vault fills the
    environment at run time, which is the only place they exist.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.parse
from datetime import datetime, timezone

from . import killswitch

DEFAULT_CHROME = "/usr/bin/google-chrome"
RECORD_TYPES = ("document", "xhr", "fetch")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _sha(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()[:16]


def credentials(prefix: str) -> dict:
    """Account credentials from the environment, never from a file or a message.

    The vault writes these two variables for the run; nothing else may.
    """
    user = os.environ.get(prefix + "_USER", "")
    password = os.environ.get(prefix + "_PASS", "")
    return {"user": user, "password": password, "present": bool(user and password)}


class Session:
    """One browser context, one identity, its own cookie jar."""

    def __init__(self, label: str, context, loop: "BrowserLoop"):
        self.label = label
        self.context = context
        self.loop = loop
        self.page = context.new_page()
        self.page.set_default_timeout(loop.timeout_ms)
        self.requests = []  # captured document/xhr requests, for cross-session replay

    # ---- navigation -------------------------------------------------
    def visit(self, url: str, wait: str = "domcontentloaded") -> dict:
        response = self.page.goto(url, wait_until=wait)
        return {
            "url": self.page.url,
            "status": response.status if response else 0,
            "title": self.page.title(),
            "text": self.page.inner_text("body")[:4000],
        }

    def snapshot(self) -> dict:
        page = self.page
        forms = []
        for form in page.query_selector_all("form"):
            action = form.get_attribute("action") or page.url
            method = (form.get_attribute("method") or "GET").upper()
            fields = []
            for field in form.query_selector_all("input, select, textarea"):
                name = field.get_attribute("name")
                if name:
                    fields.append({"name": name,
                                   "type": (field.get_attribute("type") or "text").lower()})
            forms.append({"action": urllib.parse.urljoin(page.url, action),
                          "method": method, "fields": fields})
        links = []
        for anchor in page.query_selector_all("a[href]"):
            href = anchor.get_attribute("href") or ""
            if href and not href.startswith(("javascript:", "mailto:", "#")):
                links.append(urllib.parse.urljoin(page.url, href))
        buttons = [b.inner_text().strip()[:60] for b in page.query_selector_all("button")
                   if b.inner_text().strip()]
        return {
            "url": page.url,
            "title": page.title(),
            "forms": forms,
            "links": sorted(set(links)),
            "buttons": buttons[:20],
            "text": page.inner_text("body")[:4000],
        }

    # ---- login ------------------------------------------------------
    def login(self, url: str, user: str, password: str, user_selector: str = "",
              pass_selector: str = "", submit_selector: str = "") -> dict:
        page = self.page
        page.goto(url, wait_until="domcontentloaded")
        user_selector = user_selector or ("input[type=email]" if page.query_selector("input[type=email]")
                                          else "input[name*=user i], input[name*=email i], input[type=text]")
        pass_selector = pass_selector or "input[type=password]"
        page.fill(user_selector, user)
        page.fill(pass_selector, password)
        if submit_selector:
            page.click(submit_selector)
        else:
            page.press(pass_selector, "Enter")
        try:
            page.wait_for_load_state("networkidle", timeout=8000)
        except Exception:  # noqa: BLE001
            pass
        cookies = self.context.cookies()
        return {"url": page.url, "cookies": [c["name"] for c in cookies],
                "logged_in": bool(cookies), "title": page.title()}

    def close(self) -> None:
        try:
            self.context.close()
        except Exception:  # noqa: BLE001
            pass


class BrowserLoop:
    """Playwright with the scope gate wired into the request path."""

    def __init__(self, engagement, gate, store, audit, headless: bool = True,
                 executable_path: str = DEFAULT_CHROME, timeout_ms: int = 20000):
        self.engagement = engagement
        self.gate = gate
        self.store = store
        self.audit = audit
        self.headless = headless
        self.executable_path = executable_path
        self.timeout_ms = timeout_ms
        self._pw = None
        self.browser = None
        self.blocked = 0
        self.allowed = 0
        self._last_by_host = {}

    # ---- lifecycle ---------------------------------------------------
    def start(self) -> "BrowserLoop":
        from playwright.sync_api import sync_playwright

        self._pw = sync_playwright().start()
        self.browser = self._pw.chromium.launch(
            executable_path=self.executable_path, headless=self.headless,
            args=["--no-sandbox", "--disable-dev-shm-usage"])
        return self

    def stop(self) -> None:
        try:
            if self.browser:
                self.browser.close()
        finally:
            if self._pw:
                self._pw.stop()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # ---- gated recording --------------------------------------------
    def _record(self, method: str, url: str, status: int, req_headers, resp_headers,
                body: str, elapsed_ms: int, note: str = "") -> int:
        rec = {
            "ts": _now(), "method": method, "url": url,
            "req_headers": req_headers, "req_body": None,
            "status": status, "resp_headers": resp_headers, "resp_body": body,
            "body_bytes": len(body.encode("utf-8", "replace")),
            "elapsed_ms": elapsed_ms, "tls": {}, "note": note,
        }
        return self.store.add_exchange(self.engagement.id, rec)

    def _pace(self, host: str) -> None:
        gap = self.engagement.min_interval_ms / 1000.0
        last = self._last_by_host.get(host, 0.0)
        wait = gap - (time.time() - last)
        if wait > 0:
            time.sleep(min(wait, gap))
        self._last_by_host[host] = time.time()

    def new_session(self, label: str) -> Session:
        context = self.browser.new_context(
            user_agent="ScopeProof/0.1 (authorized assessment)",
            ignore_https_errors=False)
        session = Session(label, context, self)
        self._install_route(context, session)
        return session

    def _install_route(self, context, session: Session) -> None:
        def handle(route):
            request = route.request
            url = request.url
            method = request.method.upper()
            if not url.startswith(("http://", "https://")):
                route.continue_()
                return
            run_dir = killswitch.data_dir_for_store(self.store)
            if killswitch.engaged(run_dir):
                self.blocked += 1
                self.audit.append({"event": "kill_switch", "method": method, "url": url,
                                   "reason": killswitch.reason(run_dir)})
                route.abort()
                return
            decision = self.gate.check(url, method)
            if not decision.allowed:
                self.blocked += 1
                self.audit.append({"event": "browser_blocked", "method": method, "url": url,
                                   "reason": decision.reason})
                route.abort()
                return
            self.allowed += 1
            self._pace(decision.host)
            started = time.time()
            try:
                response = route.fetch()
                raw = response.body()
                body = raw.decode("utf-8", "replace")[: self.engagement.max_body_bytes]
                status = response.status
                headers = list(response.headers.items())
            except Exception as exc:  # noqa: BLE001
                body, status, headers = "", 0, []
                self.audit.append({"event": "browser_error", "url": url,
                                   "note": type(exc).__name__})
            elapsed = int((time.time() - started) * 1000)
            evidence_id = self._record(method, url, status, [], headers, body, elapsed,
                                       note="browser")
            self.audit.append({"event": "browser_request", "method": method, "url": url,
                               "status": status, "bytes": len(body), "elapsed_ms": elapsed})
            rtype = request.resource_type
            if rtype in RECORD_TYPES:
                session.requests.append({
                    "url": url, "method": method, "status": status,
                    "body_hash": _sha(body), "evidence_id": evidence_id,
                    "sample": body[:400],
                })
            try:
                route.fulfill(response=response)
            except Exception:  # noqa: BLE001
                route.continue_()

        context.route("**/*", handle)

    # ---- the loop ----------------------------------------------------
    def map_flows(self, session: Session, seeds, max_pages: int = 10) -> dict:
        """Open the app, read it, and write down what it offers."""
        flows = {"pages": [], "forms": [], "endpoints": [], "refused": self.blocked}
        queue, seen = list(seeds), set()
        while queue and len(flows["pages"]) < max_pages:
            url = queue.pop(0)
            if url in seen:
                continue
            seen.add(url)
            try:
                page = session.visit(url)
            except Exception as exc:  # noqa: BLE001
                flows["pages"].append({"url": url, "error": type(exc).__name__})
                continue
            snap = session.snapshot()
            flows["pages"].append({"url": page["url"], "status": page["status"],
                                   "title": snap["title"], "buttons": snap["buttons"]})
            flows["forms"] += snap["forms"]
            for link in snap["links"]:
                if link not in seen and self.gate.check(link, "GET").allowed:
                    queue.append(link)
        flows["endpoints"] = [{"url": r["url"], "method": r["method"], "status": r["status"],
                               "evidence_id": r["evidence_id"]} for r in session.requests]
        flows["refused"] = self.blocked
        flows["counts"] = {"pages": len(flows["pages"]), "forms": len(flows["forms"]),
                           "endpoints": len(flows["endpoints"]), "refused": self.blocked}
        return flows


# ---------------------------------------------------------------- two sessions

def cross_session(loop: BrowserLoop, session_a: Session, session_b: Session,
                  marker: str = "", baseline: Session | None = None) -> dict:
    """Replay A's requests inside B's session and see whether B gets A's data.

    marker is something that identifies A (an email, a user id). A replay that
    returns 200 with A's marker in the body, from B's cookies, is broken object
    level authorization: B read an object that belongs to A.

    baseline is an anonymous session. A page that answers an anonymous caller
    with the same body is public, not broken authorization, so it is dropped
    before it can become a false positive.
    """
    results = {"checked": 0, "findings": [], "clean": [], "refused": [], "public": []}
    for captured in session_a.requests:
        if captured["method"] not in ("GET", "HEAD"):
            continue
        if captured["status"] not in (200, 201):
            continue
        decision = loop.gate.check(captured["url"], captured["method"])
        if not decision.allowed:
            results["refused"].append({"url": captured["url"], "reason": decision.reason})
            continue
        results["checked"] += 1
        if baseline is not None:
            loop._pace(decision.host)
            b_started = time.time()
            try:
                anon = baseline.context.request.fetch(captured["url"],
                                                      method=captured["method"],
                                                      timeout=loop.timeout_ms)
                anon_body = anon.text()[: loop.engagement.max_body_bytes]
                anon_status = anon.status
                anon_headers = list(anon.headers.items())
            except Exception:  # noqa: BLE001
                anon_body, anon_status, anon_headers = "", 0, []
            anon_elapsed = int((time.time() - b_started) * 1000)
            anon_id = loop._record(captured["method"], captured["url"], anon_status, [],
                                   anon_headers, anon_body, anon_elapsed,
                                   note="anonymous baseline")
            if anon_status in (200, 201) and _sha(anon_body) == captured["body_hash"]:
                results["public"].append({"url": captured["url"], "evidence_id": anon_id,
                                          "baseline_evidence_id": anon_id})
                continue
        loop._pace(decision.host)
        started = time.time()
        try:
            response = session_b.context.request.fetch(
                captured["url"], method=captured["method"], timeout=loop.timeout_ms)
            body = response.text()[: loop.engagement.max_body_bytes]
            status = response.status
            headers = list(response.headers.items())
        except Exception as exc:  # noqa: BLE001
            results["clean"].append({"url": captured["url"], "note": type(exc).__name__})
            continue
        elapsed = int((time.time() - started) * 1000)
        evidence_id = loop._record(captured["method"], captured["url"], status, [], headers,
                                   body, elapsed, note="cross-session replay from " + session_b.label)
        same = _sha(body) == captured["body_hash"]
        leaked = bool(marker) and marker in body
        entry = {"url": captured["url"], "status": status, "same_body": same,
                 "leaked_marker": leaked, "evidence_id": evidence_id,
                 "a_evidence_id": captured["evidence_id"]}
        if status in (200, 201) and (leaked or same):
            results["findings"].append(entry)
        else:
            results["clean"].append(entry)
    results["summary"] = {
        "checked": results["checked"],
        "findings": len(results["findings"]),
        "clean": len(results["clean"]),
        "public": len(results["public"]),
        "refused": len(results["refused"]),
    }
    return results


def write_json(payload: dict, path: str) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return path
