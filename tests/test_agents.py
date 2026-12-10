"""The agent registry: the profiles are real bounds on the engine, not names.

Each test proves the registry does what the platform claims it does: twenty profiles exist,
every tool an agent names is a tool the engine registers, an agent's tool list is what the
model sees, what the policy enforces, and what the run records.
"""
import pytest

from conftest import make_scope
from nawa_core.agents.registry import (AGENT_PROFILES, AgentProfile, UnknownAgent, agent_summary,
                                       get_agent, list_agents, validate_registry)
from nawa_core.engine.executor import default_registry, run_engine
from nawa_core.engine.plan import Plan, Task
from nawa_core.engine.run import RunEngine
from nawa_core.db.accounts import Accounts
from nawa_core.db.runs import RunStore
from nawa_core.db.store import Database
from nawa_core.gateway.fake import ScriptedBrain
from nawa_core.gateway.router import ModelRouter
from nawa_core.errors import PolicyDenied
from nawa_core.tools.base import CallContext, ToolCall
from nawa_core.policy import Policy


# ---- the registry itself --------------------------------------------------------------------

def test_the_registry_holds_the_twenty_spec_roles():
    assert len(AGENT_PROFILES) == 20
    expected = {"recon", "program-intelligence", "web-research", "api-research", "auth-research",
                "business-logic", "access-control", "vulnerability-hunter", "code-audit",
                "variant-analysis", "mobile-research", "cloud-research", "network-research",
                "binary-research", "fuzzing", "exploitability", "attack-path", "evidence",
                "report", "qa"}
    assert set(AGENT_PROFILES) == expected


def test_every_tool_every_agent_names_is_registered():
    names = set(default_registry().names())
    assert validate_registry(names) == []


def test_statuses_are_honest_and_counted():
    counts = {}
    for p in AGENT_PROFILES.values():
        counts[p.status] = counts.get(p.status, 0) + 1
    assert counts == {"active": 8, "partial": 7, "planned": 5}


def test_unknown_agent_names_the_known_ones():
    with pytest.raises(UnknownAgent, match="recon"):
        get_agent("no-such-agent")


def test_lookup_is_case_insensitive_and_stripped():
    assert get_agent("  Recon ").id == "recon"


# ---- the bounds are real --------------------------------------------------------------------

def _engine_for(agent, registry, tmp_path):
    return RunEngine(
        router=ModelRouter({"default": ScriptedBrain([{"final": "done"}])}),
        registry=registry,
        policy=Policy(max_approvals=2,
                      allowed_tools=(set(agent.tools) if agent and agent.tools else None)),
        evidence=None, audit=None, workdir=tmp_path / "work", agent=agent)


def test_the_model_sees_only_the_agents_tools(tmp_path):
    from nawa_core.evidence.store import EvidenceStore

    agent = get_agent("evidence")
    registry = default_registry()
    engine = _engine_for(agent, registry, tmp_path)
    spec_names = [s["name"] for s in engine._tools_spec()]
    assert set(spec_names) == set(agent.tools)
    assert "http_get" not in spec_names


def test_the_generic_worker_still_sees_every_tool(tmp_path):
    engine = _engine_for(None, default_registry(), tmp_path)
    assert "http_get" in [s["name"] for s in engine._tools_spec()]


def test_the_policy_refuses_a_tool_outside_the_agent_list(tmp_path):
    from nawa_core.evidence.store import EvidenceStore

    agent = get_agent("evidence")          # reads and records; never sends HTTP
    registry = default_registry()
    evidence = EvidenceStore(tmp_path / "ev")
    engine = _engine_for(agent, registry, tmp_path)
    ctx = CallContext(run_id="r1", scope=make_scope(), workdir=tmp_path, evidence=evidence)
    with pytest.raises(PolicyDenied) as exc:
        registry.dispatch(ToolCall(tool="http_get", args={"url": "https://example.com/"}),
                          ctx, engine.policy)
    assert exc.value.rule == "R-TOOL-NOT-ENABLED"


def test_the_agent_instructions_join_the_system_prompt(tmp_path):
    from nawa_core.evidence.store import EvidenceStore

    agent = get_agent("recon")
    engine = _engine_for(agent, default_registry(), tmp_path)
    prompt = engine._system_prompt()
    assert "Recon agent" in prompt
    assert "signed scope" in prompt


def test_the_identity_block_carries_the_known_limits():
    partial = get_agent("business-logic")
    block = partial.identity_block()
    assert "state machine" in block          # the limit is stated, not hidden
    planned = get_agent("fuzzing")
    assert "no coverage-guided fuzzing engine" in planned.identity_block()


# ---- the executor wiring ----------------------------------------------------------------------

def _db_and_user(tmp_path):
    db = Database(tmp_path / "saqr.db")
    db.migrate()
    user = Accounts(db).create_user("owner@example.com", "correct horse", role="owner")
    return db, user


def test_a_run_with_an_agent_records_the_selection_end_to_end(tmp_path):
    db, user = _db_and_user(tmp_path)
    runs = RunStore(db)
    run = runs.create(user, "map the host")
    from datetime import datetime, timedelta, timezone

    from nawa_core.scope import Scope, ScopeTarget

    scope = Scope(id="s1", name="test", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern="example.com", ports=(443,),
                                       methods=("GET",))])
    scope.sign("tester", datetime.now(timezone.utc) + timedelta(hours=1))

    class _Scripted:
        def complete(self, role, messages, tools):
            from nawa_core.gateway.messages import Completion

            self.last_messages = messages
            return Completion(provider="test", model="script", text="done", tool_calls=[])

        @property
        def spent_cents(self):
            return 0.0

        stream = complete

    result = run_engine(db, user, run["id"], _Scripted(), scope, agent_id="recon",
                        workdir=tmp_path / "run")
    assert result["status"] in ("done", "failed")     # the engine ran, the wiring did not crash
    items = runs.items(user, run["id"])
    selected = [i for i in items if i["kind"] == "agent.selected"]
    assert selected and selected[0]["payload"]["id"] == "recon"
    assert selected[0]["payload"]["tools"][0] == "http_get"
    actions = [row["action"] for row in db.conn.execute(
        "SELECT action FROM audit_log WHERE subject = ?", (run["id"],))]
    assert "agent.selected" in actions


def test_an_unknown_agent_fails_the_run_with_the_reason(tmp_path):
    db, user = _db_and_user(tmp_path)
    runs = RunStore(db)
    run = runs.create(user, "goal")
    from nawa_core.scope import Scope, ScopeTarget

    scope = Scope(id="s1", name="test", kind="internal",
                  targets=[ScopeTarget(kind="host", pattern="example.com")])
    result = run_engine(db, user, run["id"], None, scope, agent_id="wizard",
                        workdir=tmp_path / "run")
    assert result["status"] == "failed"
    assert "unknown agent" in result["error"]
    assert [i for i in runs.items(user, run["id"]) if i["kind"] == "engine.error"]


def test_the_api_lists_the_registry_with_its_own_honesty(tmp_path):
    from fastapi.testclient import TestClient

    from nawa_core.api.app import create_app

    db, user = _db_and_user(tmp_path)
    accounts = Accounts(db)
    token = accounts.login_as(user)[0]
    app = create_app(db)
    client = TestClient(app)
    response = client.get("/api/agents", cookies={"nawa_session": token})
    assert response.status_code == 200
    body = response.json()
    assert body["count"] == 20
    assert body["problems"] == []        # the API says the registry is consistent, and checks it
    by_id = {a["id"]: a for a in body["agents"]}
    assert by_id["recon"]["status"] == "active"
    assert by_id["binary-research"]["status"] == "planned"
