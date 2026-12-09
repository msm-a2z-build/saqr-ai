"""The console's scope request: the server signs, the browser only names a host and its ports.

A scope is the authorisation a security run acts inside, so it is signed on the server as the signed-in
user and it can never be wider than the host and ports that were asked for.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from nawa_core.api.app import create_app                  # noqa: E402
from nawa_core.db.accounts import Accounts                # noqa: E402
from nawa_core.db.store import Database                   # noqa: E402
from nawa_core.scope import Scope                         # noqa: E402


@pytest.fixture
def client():
    db = Database(":memory:")
    db.migrate()
    Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    with TestClient(create_app(db)) as test_client:
        token = test_client.post("/api/login", json={
            "email": "owner@example.com", "password": "owner password 1"}).json()["token"]
        test_client.headers.update({"authorization": "Bearer " + token})
        yield test_client
    db.close()


def test_the_scope_is_signed_on_the_server_for_the_host_and_ports_named(client):
    response = client.post("/api/security/scope", json={
        "host": "staging.example.com", "ports": [443, 8443], "minutes": 60})

    assert response.status_code == 201, response.text
    body = response.json()
    scope = Scope.from_dict(body["scope"])
    scope.require_active()
    assert scope.status == "signed"
    assert scope.signed_by == "owner@example.com"
    assert scope.kind == "security_engagement"
    assert len(scope.targets) == 1
    assert scope.targets[0].pattern == "staging.example.com"
    assert scope.targets[0].ports == (443, 8443)
    # the browser cannot widen what it may reach: a port it did not name is not in scope
    allowed, _ = scope.permits(host="staging.example.com", port=443, method="GET",
                               url="https://staging.example.com/")
    refused, _ = scope.permits(host="staging.example.com", port=22, method="GET",
                               url="https://staging.example.com:22/")
    assert allowed is True and refused is False


def test_a_url_instead_of_a_host_is_refused_with_the_shape_to_use(client):
    response = client.post("/api/security/scope", json={"host": "https://staging.example.com/app"})

    assert response.status_code == 400
    assert "give the host, not a URL" in response.json()["detail"] if "detail" in response.json() \
        else "give the host, not a URL" in response.json()["error"]


def test_an_empty_port_list_and_an_out_of_range_port_are_refused(client):
    empty = client.post("/api/security/scope", json={"host": "example.com", "ports": []})
    high = client.post("/api/security/scope", json={"host": "example.com", "ports": [70000]})

    assert empty.status_code == 400 and high.status_code == 400
    assert "at least one port" in str(empty.json())
    assert "between 1 and 65535" in str(high.json())


def test_an_authorisation_window_outside_the_allowed_range_is_refused(client):
    too_long = client.post("/api/security/scope", json={"host": "example.com", "minutes": 5000})
    too_short = client.post("/api/security/scope", json={"host": "example.com", "minutes": 1})

    assert too_long.status_code == 422 or too_long.status_code == 400
    assert too_short.status_code == 422 or too_short.status_code == 400


def test_the_scope_the_console_gets_is_the_scope_the_execute_endpoint_accepts(client):
    """The two calls the button makes, in order: sign a scope, then queue a security run with it."""
    created = client.post("/api/runs", json={"goal": "security run for staging.example.com"})
    assert created.status_code == 201, created.text
    run_id = created.json()["run"]["id"]

    signed = client.post("/api/security/scope", json={
        "host": "staging.example.com", "ports": [443], "minutes": 30}).json()

    queued = client.post(f"/api/runs/{run_id}/execute", json={
        "mode": "security", "scope": signed["scope"], "urls": ["https://staging.example.com/"]})

    # without a broker the queue answers 503; either way the scope itself was accepted
    assert queued.status_code != 400, queued.text
    if queued.status_code == 202:
        assert queued.json()["mode"] == "security"
    else:
        assert "job queue" in queued.json().get("error", ""), queued.text
