"""The rest of the PART 9 registry: the fields, and the gate that reads them.

Every test here is written so it fails without its fix. The screen is the visible part; what makes it
worth reading is that the value it shows is the value the gate checked, so these tests drive the gate
and then read the row back through the same call the screen makes.
"""
import json
import threading
from pathlib import Path
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from conftest import make_scope
from nawa_core.api.server import Api
from nawa_core.db.accounts import Accounts
from nawa_core.db.scopes import ScopeStore, content_hash
from nawa_core.db.store import open_database
from nawa_core.egress import EgressGuard
from nawa_core.policy import Policy
from nawa_core.scope import Scope
from nawa_core.tools.base import CallContext, ToolCall, ToolSpec

SPEC_HTTP = ToolSpec("http_get", "", frozenset({"net.http.read"}), {})


def neon_document(**overrides) -> dict:
    """The engagement the report is about, as the screen writes it."""
    document = {
        "name": "Neon staging authorization",
        "kind": "security_engagement",
        "project_id": "hackerone-neon",
        "authorization": "Authorized under the HackerOne Neon programme policy",
        "targets": [{"kind": "host", "pattern": "console-stage.neon.build",
                     "ports": [443], "methods": ["GET", "HEAD"]}],
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=24)).isoformat(),
        "max_requests_per_second": 5,
        "max_requests_total": 200,
        "restricted_methods": ["POST", "PUT", "PATCH", "DELETE"],
        "excluded_assets": ["billing.neon.build"],
        "required_headers": {"X-Bug-Bounty": ""},
    }
    document.update(overrides)
    return document


def scope_from(document: dict) -> Scope:
    """The same object the engine loads for a run, built the same way."""
    signed = dict(document)
    signed["id"] = "s1"
    signed["status"] = "signed"
    signed["signed_by"] = "owner@example.com"
    signed["signed_at"] = datetime.now(timezone.utc).isoformat()
    return Scope.from_dict(signed)


@pytest.fixture
def store(tmp_path):
    db = open_database(str(tmp_path / "scopes.sqlite"))
    owner = Accounts(db).create_user("owner@example.com", "owner password 1", "owner")
    return db, owner, ScopeStore(db)


# ---- the row the screen reads -------------------------------------------------------

def test_the_registry_reads_back_what_the_api_wrote(store):
    db, owner, _ = store
    api = Api(db)
    status, payload = api.save_scope(owner, {"document": neon_document()})
    assert status == 201, payload

    read = api.scopes_state(owner)[1]
    assert read["count"] == 1
    row = read["scopes"][0]
    assert row["hash_matches"] is True
    assert row["live"] == "active"
    document = row["document"]
    assert document["project_id"] == "hackerone-neon"
    assert document["authorization"].startswith("Authorized under the HackerOne Neon")
    assert document["targets"][0]["pattern"] == "console-stage.neon.build"
    assert document["max_requests_per_second"] == 5
    assert document["max_requests_total"] == 200
    assert document["restricted_methods"] == ["POST", "PUT", "PATCH", "DELETE"]
    assert document["excluded_assets"] == ["billing.neon.build"]
    assert document["required_headers"] == {"X-Bug-Bounty": ""}
    assert row["content_hash"] == content_hash(json.dumps(document, sort_keys=True, ensure_ascii=False))
    assert row["signed_by"] == owner.email        # the document named nobody, so the account stands in
    assert row["recorded_by"] == owner.email


def test_the_holder_the_document_names_is_kept_beside_the_account_that_recorded_it(store):
    """A programme authorization is signed by its holder, not by whichever local account typed it in.

    The two are different facts and the screen shows both: `signed_by` is what the record says, and
    `recorded_by` is the account the audit chain names as having written the row.
    """
    db, owner, _ = store
    api = Api(db)
    document = neon_document(signed_by="xxssrf",
                             authorization="https://hackerone.com/neon_bbp",
                             required_headers={"X-Bug-Bounty": "xxssrf"})
    status, payload = api.save_scope(owner, {"document": document})
    assert status == 201, payload

    row = api.scopes_state(owner)[1]["scopes"][0]
    assert row["signed_by"] == "xxssrf"
    assert row["recorded_by"] == owner.email
    assert row["document"]["authorization"] == "https://hackerone.com/neon_bbp"
    assert row["document"]["required_headers"] == {"X-Bug-Bounty": "xxssrf"}
    # the audit chain still names the account that recorded it, whatever the document says
    entry = db.conn.execute(
        "SELECT user_id, action FROM audit_log WHERE subject = ?", (row["id"],)).fetchone()
    assert entry is not None and entry["action"] == "scope.record"
    assert entry["user_id"] == owner.id
    assert db.audit_ok()[0] is True


def test_a_row_edited_after_it_was_stored_is_shown_as_not_matching(store):
    db, owner, _ = store
    api = Api(db)
    api.save_scope(owner, {"document": neon_document()})
    row = api.scopes_state(owner)[1]["scopes"][0]

    # someone widens the scope in the table itself, without touching the hash
    edited = dict(row["document"])
    edited["targets"] = [{"kind": "host", "pattern": "*.neon.build", "ports": [443], "methods": ["GET"]}]
    db.conn.execute("UPDATE scopes SET document = ? WHERE id = ?",
                    (json.dumps(edited, sort_keys=True), row["id"]))
    db.conn.commit()

    shown = api.scopes_state(owner)[1]["scopes"][0]
    assert shown["hash_matches"] is False
    with pytest.raises(Exception):
        ScopeStore(db).load(owner, row["id"])       # and the engine will not load it


# ---- the gate ------------------------------------------------------------------------

def evaluate(scope, url, method="GET", workdir=None):
    import tempfile

    ctx = CallContext(run_id="r1", scope=scope, workdir=workdir or Path(tempfile.mkdtemp()))
    return Policy().evaluate(ToolCall("http_get", {"url": url, "method": method}), ctx, SPEC_HTTP)


def test_the_allowed_host_is_allowed():
    decision = evaluate(scope_from(neon_document()), "https://console-stage.neon.build/")
    assert decision.decision == "allow", decision


def test_an_excluded_asset_is_refused_even_though_a_target_covers_it():
    document = neon_document(excluded_assets=["billing.neon.build"])
    document["targets"].append({"kind": "host", "pattern": "*.neon.build",
                                "ports": [443], "methods": ["GET", "HEAD"]})
    decision = evaluate(scope_from(document), "https://billing.neon.build/invoices")
    assert decision.decision == "deny"
    assert decision.rule == "R-NET-OUT-OF-SCOPE" and "excluded asset" in decision.reason


def test_a_restricted_method_is_refused_on_an_allowed_host():
    document = neon_document()
    document["targets"][0]["methods"] = ["GET", "HEAD", "DELETE"]
    decision = evaluate(scope_from(document), "https://console-stage.neon.build/x", method="DELETE")
    assert decision.decision == "deny" and "restricted" in decision.reason


def test_the_scope_rate_is_enforced_per_second():
    scope = scope_from(neon_document())
    verdicts = [evaluate(scope, "https://console-stage.neon.build/").decision for _ in range(6)]
    assert verdicts[:5] == ["allow"] * 5
    assert verdicts[5] == "deny"
    decision = evaluate(scope, "https://console-stage.neon.build/")
    assert decision.rule == "R-SCOPE-RATE" and "per second" in decision.reason


def test_outside_the_allowed_days_the_gate_refuses():
    now = datetime.now(timezone.utc)
    other = (now + timedelta(days=1)).strftime("%a").lower()[:3]
    document = neon_document(time_restrictions={"days": [other], "start": "00:00",
                                                "end": "23:59", "timezone": "UTC"})
    decision = evaluate(scope_from(document), "https://console-stage.neon.build/")
    assert decision.decision == "deny" and "outside the allowed days" in decision.reason


def test_inside_the_window_the_gate_allows():
    day = datetime.now(timezone.utc).strftime("%a").lower()[:3]
    document = neon_document(time_restrictions={"days": [day], "start": "00:00",
                                                "end": "23:59", "timezone": "UTC"})
    decision = evaluate(scope_from(document), "https://console-stage.neon.build/")
    assert decision.decision == "allow", decision


def test_a_scope_can_demand_a_person_for_every_request():
    document = neon_document(approval_required=True)
    decision = evaluate(scope_from(document), "https://console-stage.neon.build/")
    assert decision.decision == "ask" and decision.rule == "R-SCOPE-APPROVAL"


class _Echo(BaseHTTPRequestHandler):
    seen: dict = {}

    def do_GET(self):  # noqa: N802
        _Echo.seen = {name.lower(): value for name, value in self.headers.items()}
        body = b"ok"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


def test_every_request_carries_the_header_the_programme_requires():
    """The header is not drawn on the screen: it arrives at the other side of a real connection."""
    httpd = HTTPServer(("127.0.0.1", 0), _Echo)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    try:
        scope = make_scope(pattern="pinned.test", port=port)
        scope.required_headers = {"X-Bug-Bounty": "al"}
        # dual consent: the scope itself declares private space, not only the guard's flag
        scope.allow_private = True
        guard = EgressGuard(scope, resolver=lambda host: ["127.0.0.1"], allow_private=True)
        response = guard.fetch("GET", f"http://pinned.test:{port}/")
        assert response.ok
        assert _Echo.seen.get("x-bug-bounty") == "al"
    finally:
        httpd.shutdown()
