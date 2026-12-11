"""Phase 2: the security repairs and the report surface.

Each test pins a repair the audit called for: the Gemini key travels in a header and is
redacted from every error; private space needs two keys, the runtime flag and the signed
scope's own declaration; the API counts its traffic; errors leave without secrets; and the
run's report — markdown, HTML or PDF — is built from the evidence store at request time,
with a tampered store refused instead of rendered.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

import httpx  # noqa: E402

from nawa_core.api.app import _RateLimiter, create_app  # noqa: E402
from nawa_core.db.accounts import Accounts  # noqa: E402
from nawa_core.db.store import Database  # noqa: E402
from nawa_core.evidence.store import EvidenceStore  # noqa: E402
from nawa_core.errors import ReportRefused  # noqa: E402
from nawa_core.gateway.gemini_adapter import GeminiBrain  # noqa: E402
from nawa_core.gateway.messages import Message  # noqa: E402
from nawa_core.policy import Policy  # noqa: E402
from nawa_core.security.redact import redact  # noqa: E402

from conftest import make_scope  # noqa: E402
from nawa_core.tools.base import ToolCall  # noqa: E402
from nawa_core.tools.http_tool import HttpGetTool  # noqa: E402

SPEC_HTTP = HttpGetTool.spec


# ---- redaction ----------------------------------------------------------------------

def test_named_secrets_are_masked_and_names_survive():
    line = "login failed for api_key=sk1234567890abcdef and password: hunter2!"
    out = redact(line)
    assert "sk1234567890abcdef" not in out and "hunter2" not in out
    assert "api_key" in out and "password" in out


def test_provider_key_shapes_are_masked_without_a_name():
    key = "AIza" + "aB3xYz9Q_" * 4
    out = redact("GET /v1/data?key=" + key + " returned 403")
    assert key not in out and "[REDACTED]" in out


def test_bearer_headers_are_masked():
    out = redact("authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzIn0.abc")
    assert "eyJhbGciOiJIUzI1NiJ9" not in out


# ---- gemini: the key never rides in the url -----------------------------------------

class _RecordingTransport(httpx.BaseTransport):
    """Grabs the request the adapter sends, then answers like Google would."""

    def __init__(self, status: int = 200, body: bytes = b"{}") -> None:
        self.status = status
        self.body = body
        self.last: httpx.Request | None = None
        super().__init__()

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.last = request
        return httpx.Response(self.status, content=self.body)


def test_gemini_key_travels_in_the_header_not_the_url():
    transport = _RecordingTransport(status=200, body=b'{"candidates": [], "usageMetadata": {}}')
    brain = GeminiBrain("gemini-2.5-flash", base_url="http://gemini.test/v1",
                        api_key="AIzaSecretKeyForTesting12345")
    monkey_transport = transport
    # the adapter builds its own client; patch the transport layer it lands on
    real_client = httpx.Client

    def client_with_recorder(*args, **kwargs):
        kwargs["transport"] = monkey_transport
        return real_client(*args, **kwargs)

    import unittest.mock as mock

    with mock.patch("httpx.Client", client_with_recorder):
        completion = brain.complete([Message(role="user", content="hi")], [])
    assert completion.error is None
    assert transport.last is not None
    assert "key=" not in str(transport.last.url)
    assert transport.last.headers.get("x-goog-api-key") == "AIzaSecretKeyForTesting12345"


def test_gemini_error_paths_never_quote_the_key():
    transport = _RecordingTransport(status=403, body=b"API key AIzaSecretKeyForTesting12345 invalid")
    brain = GeminiBrain("gemini-2.5-flash", base_url="http://gemini.test/v1",
                        api_key="AIzaSecretKeyForTesting12345")
    real_client = httpx.Client

    def client_with_recorder(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    import unittest.mock as mock

    with mock.patch("httpx.Client", client_with_recorder):
        completion = brain.complete([Message(role="user", content="hi")], [])
    assert completion.error is not None
    assert "AIzaSecretKeyForTesting12345" not in completion.error


# ---- private space: two keys, not one -----------------------------------------------

def test_runtime_flag_alone_cannot_open_private_space():
    from nawa_core.egress import EgressGuard

    scope = make_scope(pattern="lab.test", port=80)
    guard = EgressGuard(scope, resolver=lambda host: ["127.0.0.1"], allow_private=True)
    decision = guard.check("GET", "http://lab.test:80/")
    assert not decision.allowed and "private or loopback" in decision.reason


def test_dual_consent_opens_the_lab_and_logs_it():
    from nawa_core.egress import EgressGuard

    scope = make_scope(pattern="lab.test", port=80)
    scope.allow_private = True
    guard = EgressGuard(scope, resolver=lambda host: ["127.0.0.1"], allow_private=True)
    decision = guard.check("GET", "http://lab.test:80/")
    assert decision.allowed
    assert any(row["decision"] == "private-allowed" for row in guard.log)


def test_scope_declaration_alone_is_not_enough_either():
    from nawa_core.egress import EgressGuard

    scope = make_scope(pattern="lab.test", port=80)
    scope.allow_private = True
    guard = EgressGuard(scope, resolver=lambda host: ["127.0.0.1"], allow_private=False)
    assert not guard.check("GET", "http://lab.test:80/").allowed


def _policy_ctx(scope):
    from types import SimpleNamespace

    return SimpleNamespace(scope=scope, budget_cents=0, spent_cents=0, approvals_used=0,
                           live_checks=())


def test_policy_refuses_a_private_literal_without_the_scope_declaration():
    call = ToolCall("http_get", {"url": "http://127.0.0.1:9/x"})
    scope = make_scope(pattern="127.0.0.1", port=9)
    decision = Policy(allow_private=True).evaluate(call, _policy_ctx(scope), SPEC_HTTP)
    assert decision.decision == "deny" and decision.rule == "R-NET-FORBIDDEN-IP"


def test_policy_allows_a_private_literal_with_dual_consent():
    call = ToolCall("http_get", {"url": "http://127.0.0.1:9/x"})
    scope = make_scope(pattern="127.0.0.1", port=9)
    scope.allow_private = True
    decision = Policy(allow_private=True).evaluate(call, _policy_ctx(scope), SPEC_HTTP)
    assert decision.decision == "allow"


# ---- the rate limiter ---------------------------------------------------------------

def test_the_login_tier_counts_and_refuses():
    limiter = _RateLimiter(general=600, login=3)

    class _Req:
        class client:  # noqa: N801 - a namespace, not a type
            host = "10.0.0.1"

        url = type("U", (), {"path": "/api/login"})(  )

    for _ in range(3):
        allowed, _, _ = limiter.check(_Req())
        assert allowed
    allowed, _, tier = limiter.check(_Req())
    assert not allowed and tier == "login"


def test_the_general_tier_counts_and_refuses():
    limiter = _RateLimiter(general=2, login=30)

    class _Req:
        class client:  # noqa: N801 - a namespace, not a type
            host = "10.0.0.2"

        url = type("U", (), {"path": "/api/runs"})()

    limiter.check(_Req())
    limiter.check(_Req())
    allowed, _, tier = limiter.check(_Req())
    assert not allowed and tier == "api"


def test_a_zero_limit_disables_a_tier():
    limiter = _RateLimiter(general=0, login=0)

    class _Req:
        class client:  # noqa: N801 - a namespace, not a type
            host = "10.0.0.3"

        url = type("U", (), {"path": "/api/login"})()

    for _ in range(50):
        allowed, remaining, _ = limiter.check(_Req())
        assert allowed and remaining == -1


# ---- the report surface -------------------------------------------------------------

@pytest.fixture()
def client():
    db = Database(":memory:")
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    app = create_app(db)
    with TestClient(app) as test_client:
        test_client.db = db
        yield test_client


def sign_in(client: TestClient) -> dict:
    response = client.post("/api/login", json={"email": "owner@example.com",
                                               "password": "owner password 1"})
    assert response.status_code == 200, response.text
    return {"authorization": "Bearer " + response.json()["token"]}


def _flushed_store(tmp_path: Path, tampered: bool = False) -> Path:
    """A real engine store: one exchange, one fact bound to it, one finding on top."""
    store = EvidenceStore(tmp_path / "evidence")
    exchange = store.record_exchange("run-test", "GET", "http://lab.test:80/login",
                                     200, {"user-agent": "SaqrAI/0.1"}, "welcome to the lab")
    fact = store.add_fact("run-test", "the login page answers without a session",
                          kind="fact", confidence="high", proof_level="observed",
                          source_exchange_id=exchange)
    store.bind_evidence(fact, exchange, role="proof", quote="welcome to the lab")
    store.add_finding("run-test", "Login page is reachable unauthenticated", "low",
                      "restrict who can read the login page", fact_ids=[fact])
    target = store.flush(tmp_path / "engine-evidence.json")
    if tampered:
        import json

        data = json.loads(target.read_text(encoding="utf-8"))
        data["facts"][0]["statement"] = "edited after the fact"
        target.write_text(json.dumps(data), encoding="utf-8")
    return target


def test_the_report_route_builds_markdown_from_the_engine_store(client, tmp_path):
    headers = sign_in(client)
    target = _flushed_store(tmp_path)
    response = client.get("/api/runs/run-test/report?format=md",
                          params={"store": str(target)}, headers=headers)
    assert response.status_code == 200, response.text
    body = response.text
    assert "Login page is reachable unauthenticated" in body
    assert "welcome to the lab" in body


def test_the_report_route_builds_html_and_pdf(client, tmp_path):
    headers = sign_in(client)
    target = _flushed_store(tmp_path)
    html = client.get("/api/runs/run-test/report",
                      params={"format": "html", "store": str(target)}, headers=headers)
    assert html.status_code == 200 and "<html" in html.text.lower()
    pdf = client.get("/api/runs/run-test/report",
                     params={"format": "pdf", "store": str(target)}, headers=headers)
    assert pdf.status_code == 200
    assert pdf.content[:4] == b"%PDF"
    assert len(pdf.content) > 1000


def test_a_tampered_store_is_refused_not_rendered(client, tmp_path):
    headers = sign_in(client)
    target = _flushed_store(tmp_path, tampered=True)
    response = client.get("/api/runs/run-test/report?format=md",
                          params={"store": str(target)}, headers=headers)
    assert response.status_code == 409
    message = response.json()["error"].lower()
    assert "mismatch" in message or "broken" in message


def test_a_missing_store_is_a_404_and_a_missing_run_store_is_a_404(client, tmp_path):
    headers = sign_in(client)
    response = client.get("/api/runs/run-test/report?format=md",
                          params={"store": str(tmp_path / "nothing.json")}, headers=headers)
    assert response.status_code == 404
    response = client.get("/api/runs/run-there-is-nothing/report", headers=headers)
    assert response.status_code == 404


def test_an_arabic_pdf_is_refused_with_the_reason_and_the_path_forward(client, tmp_path):
    headers = sign_in(client)
    target = _flushed_store(tmp_path)
    response = client.get("/api/runs/run-test/report",
                          params={"format": "pdf", "lang": "ar", "store": str(target)},
                          headers=headers)
    assert response.status_code == 409
    assert "markdown" in response.json()["error"] or "HTML" in response.json()["error"]


def test_the_report_route_needs_a_session(client, tmp_path):
    target = _flushed_store(tmp_path)
    response = client.get("/api/runs/run-test/report?format=md",
                          params={"store": str(target)})
    assert response.status_code == 401


def test_the_engine_store_builder_refuses_a_dangling_fact_with_the_reason(tmp_path):
    """A finding whose fact was removed after the flush is an edited store: refused, named."""
    import json

    from nawa_core.report_export import build_engine_store

    store = EvidenceStore(tmp_path / "evidence")
    exchange = store.record_exchange("run-x", "GET", "http://lab.test/x", 200, {}, "body of the thing")
    fact = store.add_fact("run-x", "the endpoint answers", source_exchange_id=exchange)
    store.bind_evidence(fact, exchange, role="proof", quote="body of the thing")
    store.add_finding("run-x", "a finding", "low", "fix it", fact_ids=[fact])
    target = store.flush(tmp_path / "engine-evidence.json")
    data = json.loads(target.read_text(encoding="utf-8"))
    data["facts"] = []                      # the fact disappears after the flush
    target.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ReportRefused) as raised:
        build_engine_store(str(target))
    message = str(raised.value)
    assert "no longer in the store" in message or "unknown fact" in message
