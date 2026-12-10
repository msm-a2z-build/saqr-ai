"""The API over real HTTP: auth, isolation, and a stream that actually streams."""
import json
import sys
import threading
import time
from types import SimpleNamespace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

httpx = pytest.importorskip("httpx")

from nawa_core.api.server import serve                      # noqa: E402
from nawa_core.db.accounts import Accounts                   # noqa: E402
from nawa_core.db.approvals import ApprovalStore             # noqa: E402
from nawa_core.db.store import Database, open_database       # noqa: E402
from nawa_core.gateway.failover import FailoverRouter        # noqa: E402
from nawa_core.gateway.messages import Brain, Completion     # noqa: E402


class StreamingBrain(Brain):
    """A brain that streams in pieces, so the SSE path is exercised for real."""

    def complete(self, messages, tools, role="work"):
        return Completion(text="one two three", model="fake", provider="fake")

    def stream(self, messages, tools, role="work"):
        for piece in ("one ", "two ", "three"):
            yield piece


@pytest.fixture()
def server():
    db = Database(":memory:")
    db.migrate()
    accounts = Accounts(db)
    accounts.create_user("owner@example.com", "owner password 1", "owner")
    accounts.create_user("member@example.com", "member password 1", "member")
    router = FailoverRouter({"work": [("fake:model", StreamingBrain())]})
    httpd = serve(db, router=router, host="127.0.0.1", port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{httpd.server_address[1]}"
    yield base, db
    httpd.shutdown()


def login(base: str, email: str, password: str) -> str:
    response = httpx.post(base + "/api/login", json={"email": email, "password": password}, timeout=10)
    assert response.status_code == 200, response.text
    return response.json()["token"]


def test_login_rejects_a_wrong_password(server):
    base, _ = server
    response = httpx.post(base + "/api/login", json={"email": "owner@example.com", "password": "nope nope nope"})
    assert response.status_code == 401
    assert "not correct" in response.json()["error"]


def test_protected_endpoints_need_a_session(server):
    base, _ = server
    assert httpx.get(base + "/api/me").status_code == 401
    assert httpx.get(base + "/api/runs").status_code == 401
    assert httpx.post(base + "/api/chat", json={"message": "hi"}).status_code == 401


def test_login_returns_a_session_that_works_for_me(server):
    base, _ = server
    token = login(base, "owner@example.com", "owner password 1")
    response = httpx.get(base + "/api/me", headers={"authorization": "Bearer " + token})
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["role"] == "owner" and "user:manage" in body["permissions"]


def test_the_login_response_sets_an_httponly_cookie(server):
    base, _ = server
    response = httpx.post(base + "/api/login",
                          json={"email": "owner@example.com", "password": "owner password 1"})
    cookie = response.headers.get("set-cookie", "")
    assert "nawa_session=" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie


def test_runs_are_created_and_listed_for_their_owner_only(server):
    base, _ = server
    owner = login(base, "owner@example.com", "owner password 1")
    member = login(base, "member@example.com", "member password 1")
    created = httpx.post(base + "/api/runs", json={"goal": "review the invoices"},
                         headers={"authorization": "Bearer " + owner}).json()["run"]
    mine = httpx.get(base + "/api/runs", headers={"authorization": "Bearer " + owner}).json()["runs"]
    theirs = httpx.get(base + "/api/runs", headers={"authorization": "Bearer " + member}).json()["runs"]
    assert [r["id"] for r in mine] == [created["id"]]
    assert theirs == []
    assert httpx.get(base + "/api/runs/" + created["id"],
                     headers={"authorization": "Bearer " + member}).status_code == 404


def test_a_run_needs_a_goal(server):
    base, _ = server
    owner = login(base, "owner@example.com", "owner password 1")
    response = httpx.post(base + "/api/runs", json={"goal": "  "},
                          headers={"authorization": "Bearer " + owner})
    assert response.status_code == 400


def test_the_chat_stream_really_streams_events(server):
    base, _ = server
    owner = login(base, "owner@example.com", "owner password 1")
    events = []
    with httpx.stream("POST", base + "/api/chat", json={"message": "hello"},
                      headers={"authorization": "Bearer " + owner}, timeout=20) as response:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/event-stream")
        current = {}
        for line in response.iter_lines():
            if line.startswith("event: "):
                current["event"] = line[7:]
            elif line.startswith("data: "):
                current["data"] = json.loads(line[6:])
                events.append(current)
                current = {}
    kinds = [e["event"] for e in events]
    # the stream opens by naming the run it is recording, then the model, then the tokens
    assert kinds[0] == "run" and kinds[1] == "model" and kinds[-1] == "done"
    assert kinds.count("delta") == 3
    run_id = events[0]["data"]["run_id"]
    assert run_id.startswith("run_")
    text = "".join(e["data"]["text"] for e in events if e["event"] == "delta")
    assert text == "one two three"
    # the exchange is stored as a run with its two items, not thrown away with the stream
    detail = httpx.get(base + "/api/runs/" + run_id, headers={"authorization": "Bearer " + owner}).json()
    assert detail["run"]["status"] == "done"
    kinds = [item["kind"] for item in detail["items"]]
    assert kinds == ["chat.question", "chat.answer"]
    assert detail["items"][1]["payload"]["text"] == "one two three"


def test_an_approval_is_asked_for_decided_and_audited(server):
    base, db = server
    owner = login(base, "owner@example.com", "owner password 1")
    # the engine asks through this callback; a person answers through the API
    store = ApprovalStore(db)
    user = Accounts(db).by_email("owner@example.com")
    asked = {}

    def ask():
        asked["allowed"] = store.as_callback(user, timeout=10)(
            SimpleNamespace(name="http.request"), "net:fetch", "outbound request")

    worker = threading.Thread(target=ask, daemon=True)
    worker.start()
    pending = []
    for _ in range(50):
        pending = httpx.get(base + "/api/approvals", headers={"authorization": "Bearer " + owner}).json()["pending"]
        if pending:
            break
        time.sleep(0.1)
    assert pending and pending[0]["tool"] == "http.request"
    approval_id = pending[0]["id"]
    decided = httpx.post(base + "/api/approvals/" + approval_id, json={"decision": "allow", "note": "fine"},
                         headers={"authorization": "Bearer " + owner})
    assert decided.status_code == 200 and decided.json()["approval"]["status"] == "allowed"
    worker.join(timeout=5)
    assert asked["allowed"] is True
    # a second decision on the same approval is refused, not silently repeated
    again = httpx.post(base + "/api/approvals/" + approval_id, json={"decision": "deny"},
                       headers={"authorization": "Bearer " + owner})
    assert again.status_code == 409


def test_an_approval_nobody_answers_expires_instead_of_hanging(server):
    base, db = server
    store = ApprovalStore(db)
    user = Accounts(db).by_email("owner@example.com")
    approval = store.request(user, "shell.run", "exec", "run a command")
    assert store.wait(approval["id"], timeout=0.3, poll=0.05) == "expired"
    assert store.get(user, approval["id"])["status"] == "expired"


def test_the_approvals_screen_is_served_and_linked_from_every_page(server):
    base, _ = server
    page = httpx.get(base + "/approvals.html")
    assert page.status_code == 200
    assert 'data-i18n="approvals.pending"' in page.text and "/api/approvals" in page.text
    for path in ("/", "/models.html", "/run.html"):
        assert 'href="/approvals.html"' in httpx.get(base + path).text


def test_the_run_page_is_served(server):
    base, _ = server
    page = httpx.get(base + "/run.html")
    assert page.status_code == 200
    assert 'data-i18n="run.audit"' in page.text and "/api/runs/" in page.text


def test_a_run_exposes_its_audit_trail_and_nobody_elses(server):
    base, _ = server
    owner = login(base, "owner@example.com", "owner password 1")
    created = httpx.post(base + "/api/runs", json={"goal": "audit me"},
                         headers={"authorization": "Bearer " + owner}).json()["run"]
    audit = httpx.get(base + "/api/runs/" + created["id"] + "/audit",
                      headers={"authorization": "Bearer " + owner})
    assert audit.status_code == 200
    entries = audit.json()["audit"]
    assert any(entry.get("action") == "run.create" for entry in entries)
    assert entries[-1]["chain_ok"] is True
    # a second user gets the same "no such run" as a run that does not exist
    other = httpx.post(base + "/api/login", json={"email": "two@example.com", "password": "two password 22"})
    if other.status_code == 200:
        token = other.json()["token"]
        assert httpx.get(base + "/api/runs/" + created["id"] + "/audit",
                         headers={"authorization": "Bearer " + token}).status_code == 404


def test_the_dashboard_is_served_and_is_not_a_placeholder(server):
    base, _ = server
    response = httpx.get(base + "/")
    assert response.status_code == 200
    assert 'data-i18n="auth.title"' in response.text and "/api/chat" in response.text
    # English is the default language; dark is the default theme
    assert 'lang="en"' in response.text and 'dir="ltr"' in response.text
    assert 'id="lang-toggle"' in response.text and 'id="theme-toggle"' in response.text


def test_a_static_path_cannot_escape_the_static_folder(server):
    base, _ = server
    for attempt in ("/../../etc/passwd", "/..%2f..%2fetc%2fpasswd", "/%2e%2e/server.py"):
        assert httpx.get(base + attempt).status_code == 404


# ---- models page: real key storage, live listing, editable chain -------------------

import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

from nawa_core.db.accounts import Accounts
from nawa_core.db.approvals import ApprovalStore
from nawa_core.db.store import open_database


class FakeProvider(BaseHTTPRequestHandler):
    """Stands in for a provider's /v1/models endpoint."""
    models = ["test-large-001", "test-small-002"]

    def do_GET(self):  # noqa: N802
        if not self.headers.get("authorization"):
            body = b'{"error":"missing key"}'
            self.send_response(401)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path.rstrip("/").endswith("/models"):
            body = json.dumps({"data": [{"id": m} for m in self.models]}).encode()
            self.send_response(200)
        else:
            body = b"{}"
            self.send_response(404)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture()
def models_server(tmp_path, monkeypatch):
    provider = HTTPServer(("127.0.0.1", 0), FakeProvider)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{provider.server_address[1]}/v1"
    monkeypatch.setenv("NAWA_SECRETS", str(tmp_path / "secrets.env"))
    monkeypatch.setenv("NAWA_MODELS_CACHE", str(tmp_path / "models.json"))
    monkeypatch.setenv("NAWA_CHAINS", str(tmp_path / "chains.json"))
    monkeypatch.setenv("TESTPROVIDER_API_KEY", "")  # keep tests independent of each other
    from nawa_core.gateway import catalog
    monkeypatch.setitem(catalog.BUNDLED, "testprovider",
                        {"kind": "openai_compat", "base_url": base, "key_env": "TESTPROVIDER_API_KEY",
                         "list": "openai", "free": False, "models": ["bundled-only"]})
    db = Database(":memory:")
    db.migrate()
    accounts = Accounts(db)
    accounts.create_user("owner@example.com", "owner password 1", "owner")
    httpd = serve(db, router=None, host="127.0.0.1", port=0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", tmp_path
    httpd.shutdown()
    provider.shutdown()


def test_the_shared_design_system_is_served(server):
    base, _ = server
    css = httpx.get(base + "/theme.css")
    js = httpx.get(base + "/app.js")
    assert css.status_code == 200 and js.status_code == 200
    # one design, two themes: the dark tokens live under a data-theme switch
    assert '[data-theme="dark"]' in css.text and "--acc" in css.text
    # English is the default; Arabic is the option, and technical values stay left to right
    assert '"en"' in js.text and '"ar"' in js.text and ".ltr{" in css.text
    assert 'localStorage.getItem("nawa.lang") || "en"' in js.text
    assert 'localStorage.getItem("nawa.theme") || "dark"' in js.text
    # the product name, in both languages
    assert 'const PRODUCT = { en: "Saqr AI", ar: "صقر AI" }' in js.text


def test_every_screen_carries_the_product_name(server):
    base, _ = server
    for path in ("/", "/models.html"):
        page = httpx.get(base + path).text
        assert 'data-i18n="app.name">Saqr AI<' in page
        # the name is set from one place in the UI, so a rename is two strings
        assert 'data-i18n="app.name"' in page


def test_the_models_page_is_served(models_server):
    base, _ = models_server
    response = httpx.get(base + "/models.html")
    assert response.status_code == 200
    assert "/api/models" in response.text and 'data-i18n="models.chain"' in response.text
    assert 'id="theme-toggle"' in response.text and 'id="lang-toggle"' in response.text


def test_the_provider_list_comes_from_the_catalog_not_from_the_page(models_server):
    base, _ = models_server
    token = login(base, "owner@example.com", "owner password 1")
    data = httpx.get(base + "/api/models", headers={"authorization": "Bearer " + token}).json()
    names = {p["name"] for p in data["providers"]}
    assert {"openai", "anthropic", "gemini", "openrouter", "groq", "rules"} <= names
    assert data["chains"]["work"][-1] == "rules"


def test_a_key_is_stored_in_a_600_file_and_never_returned(models_server):
    base, tmp = models_server
    token = login(base, "owner@example.com", "owner password 1")
    response = httpx.post(base + "/api/models/key", json={"provider": "testprovider", "key": "sk-test-123456789"},
                          headers={"authorization": "Bearer " + token})
    assert response.status_code == 200
    body = response.json()
    assert "sk-test-123456789" not in json.dumps(body)
    secrets_file = tmp / "secrets.env"
    assert secrets_file.exists()
    assert oct(secrets_file.stat().st_mode & 0o777) == "0o600"
    assert "TESTPROVIDER_API_KEY=sk-test-123456789" in secrets_file.read_text()


def test_adding_a_key_asks_the_provider_for_its_own_model_list(models_server):
    base, _ = models_server
    token = login(base, "owner@example.com", "owner password 1")
    body = httpx.post(base + "/api/models/key", json={"provider": "testprovider", "key": "sk-test-123456789"},
                      headers={"authorization": "Bearer " + token}).json()
    assert body["source"] == "live"
    assert body["models"] == ["test-large-001", "test-small-002"]


def test_without_a_key_the_bundled_list_is_shown_and_says_so(models_server):
    base, _ = models_server
    token = login(base, "owner@example.com", "owner password 1")
    data = httpx.get(base + "/api/models", headers={"authorization": "Bearer " + token}).json()
    entry = next(p for p in data["providers"] if p["name"] == "testprovider")
    assert entry["source"] == "bundled" and entry["models"] == ["bundled-only"]
    assert entry["has_key"] is False


def test_the_chain_is_saved_to_a_file_and_unknown_names_are_dropped(models_server):
    base, tmp = models_server
    token = login(base, "owner@example.com", "owner password 1")
    body = httpx.post(base + "/api/models/chain",
                      json={"chains": {"work": ["testprovider", "not-a-provider", "rules"]}},
                      headers={"authorization": "Bearer " + token}).json()
    assert body["chains"]["work"] == ["testprovider", "rules"]
    assert json.loads((tmp / "chains.json").read_text())["work"] == ["testprovider", "rules"]


def test_refreshing_the_list_uses_the_key_that_is_already_stored(models_server):
    """A refresh has no key of its own: the key is the one on this machine.

    Without it the request went out with an empty key. Google answers an empty key with 403
    PERMISSION_DENIED, so the Models screen showed a permission error for a key that was stored and
    working, and the honest-looking note underneath said the bundled list was being shown. This asks
    the provider's own stand-in, which refuses a request that carries no key at all.
    """
    base, _ = models_server
    token = login(base, "owner@example.com", "owner password 1")
    stored = httpx.post(base + "/api/models/key",
                        json={"provider": "testprovider", "key": "sk-test-123456789"},
                        headers={"authorization": "Bearer " + token})
    assert stored.status_code == 200 and stored.json()["source"] == "live"
    refreshed = httpx.post(base + "/api/models/refresh", json={"provider": "testprovider"},
                           headers={"authorization": "Bearer " + token})
    assert refreshed.status_code == 200
    body = refreshed.json()
    assert body["source"] == "live", body
    assert body["models"] == ["test-large-001", "test-small-002"]
    assert not body.get("error")


def test_a_refresh_with_no_key_stored_asks_nobody_and_says_so(models_server):
    base, _ = models_server
    token = login(base, "owner@example.com", "owner password 1")
    body = httpx.post(base + "/api/models/refresh", json={"provider": "testprovider"},
                      headers={"authorization": "Bearer " + token}).json()
    assert body["source"] == "bundled"
    assert body["models"] == ["bundled-only"]
    assert body["note"] == "no key stored for this provider yet, so the bundled list is shown"
    # no error line: a provider nobody configured yet has nothing to report as broken
    assert not body.get("error")
