"""The chain system's tests: catalog integrity, the walk, the account gate,
the cancel, the scope refusal, the executor's honest parsing, and the registry.

Every test runs the real code — the only doubles are the step executors, because
a test that needs a live model to pass is not a test, it is a bill.
"""
from __future__ import annotations

import time

import pytest

from nawa_core.chain import (ChainError, ChainRunner, CatalogError, ModelStepExecutor,
                             ScriptedExecutor, StepOutcome, chain_registry, load_catalog)
from nawa_core.chain.executor import parse_record, sanitize_flags
from nawa_core.chain.models import ChainContext, ChainStep, FLAG_VOCABULARY
from nawa_core.chain.prompts import render


@pytest.fixture(scope="module")
def catalog():
    return load_catalog()


def _step(id="P00-TEST-001", **kw):
    base = dict(id=id, phase=0, family="test", title="a test step",
                prompt="Do the thing on {target}.")
    base.update(kw)
    return ChainStep(**base)


# ---- the catalog ------------------------------------------------------

class TestCatalog:
    def test_the_catalog_holds_the_full_methodology(self, catalog):
        assert len(catalog) >= 800, f"the catalog has {len(catalog)} steps; the methodology is 800+"
        assert catalog.phase_count() == 11

    def test_every_step_id_is_unique(self, catalog):
        ids = [s.id for s in catalog.steps]
        assert len(ids) == len(set(ids)), "duplicate step ids in the catalog"

    def test_every_step_has_its_parts(self, catalog):
        for step in catalog.steps:
            assert step.title, step.id
            assert len(step.prompt) > 40, f"{step.id}: prompt is too thin to be a methodology step"
            assert step.family, f"{step.id}: no family"

    def test_account_steps_name_their_kind(self, catalog):
        for step in catalog.steps:
            if step.accounts:
                assert step.account_kind, f"{step.id}: needs accounts but names no kind"

    def test_flags_reference_the_vocabulary(self, catalog):
        for step in catalog.steps:
            for key in (step.when.get("flags") or {}):
                assert key in FLAG_VOCABULARY, f"{step.id}: unknown flag {key}"
            for key in (step.when.get("unless") or {}):
                assert key in FLAG_VOCABULARY, f"{step.id}: unknown flag {key}"

    def test_a_broken_catalog_refuses_to_load(self, tmp_path):
        (tmp_path / "phases").mkdir()
        (tmp_path / "phases" / "phase_00.yaml").write_text(
            "phase: 0\nname: x\ngoal: y\nsteps:\n  - id: A\ntitle: broken: no prompt\n")
        with pytest.raises(CatalogError):
            load_catalog(tmp_path)

    def test_missing_catalog_is_an_error_not_an_empty_walk(self):
        with pytest.raises(CatalogError):
            load_catalog("/nonexistent/chains/dir")

    def test_plan_skips_only_with_reasons(self, catalog):
        plan, skipped = catalog.build_plan({})
        assert plan and skipped
        assert all(s["why"] for s in skipped)


# ---- applicability ----------------------------------------------------

class TestApplicability:
    def test_empty_when_always_applies(self):
        assert _step().applicable({})

    def test_flags_require_all(self):
        step = _step(when={"flags": {"webapp": True, "api": True}})
        assert not step.applicable({"webapp": True})
        assert step.applicable({"webapp": True, "api": True})

    def test_unless_excludes(self):
        step = _step(when={"unless": {"graphql": True}})
        assert step.applicable({})
        assert not step.applicable({"graphql": True})

    def test_why_not_says_what_is_missing(self):
        step = _step(when={"flags": {"code": True}})
        why = step.why_not({})
        assert "code" in why


# ---- the walk ---------------------------------------------------------

class TestWalk:
    def test_the_walk_runs_applicable_steps_and_skips_the_rest(self):
        cat = _two_step_catalog()
        runner = ChainRunner(cat, ScriptedExecutor([]))
        state = runner.run("r1", "target.test")
        assert state.status == "completed"
        statuses = {s.id: s.status for s in state.steps}
        assert statuses["A"] == "done"
        assert statuses["B"] == "skipped" and "code" in state.steps[1].why

    def test_flags_from_earlier_steps_open_later_steps(self):
        cat = _two_step_catalog()
        outcome = StepOutcome(ok=True, summary="found the code",
                              data={"flags": {"code": True}, "findings": []})
        runner = ChainRunner(cat, ScriptedExecutor([outcome, None]))
        state = runner.run("r2", "target.test")
        statuses = {s.id: s.status for s in state.steps}
        assert statuses["A"] == "done" and statuses["B"] == "done"

    def test_findings_land_deduplicated_with_their_step(self):
        step = _step()
        runner = ChainRunner(_one_step_catalog(step), ScriptedExecutor([]))
        runner._context = ChainContext(target="t")
        runner._absorb(None, step, StepOutcome(ok=True, data={"findings": [
            {"title": "Open redirect", "severity": "high", "evidence": "the response"},
            {"title": "Open redirect", "severity": "high", "evidence": "again"},
        ]}))
        assert len(runner._context.findings) == 1
        assert runner._context.findings[0]["step"] == step.id

    def test_unknown_flags_are_refused_by_the_context(self):
        ctx = ChainContext(target="t")
        with pytest.raises(ChainError):
            ctx.set_flag("not_a_real_flag")

    def test_consecutive_failures_stop_the_walk_with_the_reason(self):
        from nawa_core.chain.catalog import Catalog
        steps = [ChainStep(id=f"F{i}", phase=0, family="f", title="t", prompt="p")
                 for i in range(4)]
        cat = Catalog([{"phase": 0, "name": "t", "goal": "g", "steps": steps}], "test")
        runner = ChainRunner(cat, _failing_executor(), consecutive_failures_max=2)
        state = runner.run("r3", "target.test")
        assert state.status == "failed"
        assert state.stopped_because == "consecutive_failures"
        done_or_failed = {s.id: s.status for s in state.steps}
        assert done_or_failed["F0"] == "failed" and done_or_failed["F1"] == "failed"

    def test_a_budget_stop_names_the_spend(self):
        runner = ChainRunner(_one_step_catalog(_step()), _costly_executor(),
                             budget_cents=5.0)
        state = runner.run("r4", "target.test")
        assert state.status == "canceled"
        assert "budget" in state.stopped_because

    def test_a_scope_refusal_stops_everything(self):
        runner = ChainRunner(_one_step_catalog(_step()),
                             ScriptedExecutor([]),
                             scope_guard=lambda s: (False, "out of the register"))
        state = runner.run("r5", "target.test")
        assert state.status == "failed"
        assert state.stopped_because == "scope_refused"
        assert state.steps[0].status == "blocked_scope"

    def test_a_scope_pass_lets_the_walk_continue(self):
        runner = ChainRunner(_one_step_catalog(_step()), ScriptedExecutor([]),
                             scope_guard=lambda s: (True, ""))
        state = runner.run("r6", "target.test")
        assert state.status == "completed"

    def test_the_digest_carries_findings_and_flags_forward(self):
        ctx = ChainContext(target="t")
        ctx.set_flag("webapp")
        ctx.add_finding({"title": "X", "evidence": "e"}, "S1")
        ctx.summaries.append("S1: did the thing")
        digest = ctx.digest()
        assert "webapp" in digest and "X" in digest and "S1: did the thing" in digest


def _two_step_catalog():
    from nawa_core.chain.catalog import Catalog
    steps = [
        ChainStep(id="A", phase=0, family="a", title="always", prompt="p"),
        ChainStep(id="B", phase=0, family="b", title="needs code",
                  prompt="p", when={"flags": {"code": True}}),
    ]
    return Catalog([{"phase": 0, "name": "t", "goal": "g", "steps": steps}], "test")


def _one_step_catalog(step):
    from nawa_core.chain.catalog import Catalog
    return Catalog([{"phase": 0, "name": "t", "goal": "g", "steps": [step]}], "test")


def _failing_executor():
    class Fail:
        def execute(self, step, context):
            return StepOutcome(ok=False, error="the router gave nothing")
    return Fail()


def _costly_executor():
    class Costly:
        def execute(self, step, context):
            return StepOutcome(ok=True, summary="x", cost_cents=100.0)
    return Costly()


# ---- the account gate -------------------------------------------------

class TestAccountGate:
    def test_a_step_needing_accounts_stops_and_names_the_need(self):
        cat = _one_step_catalog(_step(id="G1", accounts=True, account_kind="web"))
        runner = ChainRunner(cat, ScriptedExecutor([]))
        import threading
        result = {}

        def walk():
            result["state"] = runner.run("g1", "target.test")

        thread = threading.Thread(target=walk, daemon=True)
        thread.start()
        deadline = time.time() + 5
        while time.time() < deadline:
            if runner._state.status == "awaiting_credentials":
                break
            time.sleep(0.05)
        assert runner._state.status == "awaiting_credentials"
        assert "web" in runner._state.needs and "G1" in runner._state.needs
        assert runner._state.waiting_step == "G1"
        runner.cancel("test done")
        thread.join(timeout=5)
        assert result["state"].status == "canceled"

    def test_provided_credentials_resume_the_same_step(self):
        cat = _one_step_catalog(_step(id="G2", accounts=True, account_kind="web"))
        runner = ChainRunner(cat, ScriptedExecutor([None]))
        import threading
        result = {}

        def walk():
            result["state"] = runner.run("g2", "target.test")

        thread = threading.Thread(target=walk)
        thread.start()
        time.sleep(0.15)
        assert runner.provide_credentials([{"kind": "web", "username": "u",
                                            "password": "p"}]) is None
        thread.join(timeout=5)
        state = result["state"]
        assert state.status == "completed"
        assert state.steps[0].status == "done"
        assert runner._context.credentials[0]["username"] == "u"

    def test_wrong_kind_credentials_do_not_run_the_step(self):
        cat = _one_step_catalog(_step(id="G3", accounts=True, account_kind="db"))
        runner = ChainRunner(cat, ScriptedExecutor([]))
        import threading
        result = {}

        def walk():
            result["state"] = runner.run("g3", "target.test")

        thread = threading.Thread(target=walk)
        thread.start()
        time.sleep(0.15)
        runner.provide_credentials([{"kind": "web", "username": "u", "password": "p"}])
        thread.join(timeout=5)
        state = result["state"]
        # the ask was answered with the wrong kind: the chain stops and says so,
        # it does not silently pretend the need was met
        assert state.status == "failed"
        assert state.stopped_because == "credential_ask_unanswered"
        assert state.steps[0].status == "skipped"

    def test_cancel_during_the_wait_ends_canceled(self):
        cat = _one_step_catalog(_step(id="G4", accounts=True, account_kind="web"))
        runner = ChainRunner(cat, ScriptedExecutor([]))
        import threading
        result = {}

        def walk():
            result["state"] = runner.run("g4", "target.test")

        thread = threading.Thread(target=walk)
        thread.start()
        time.sleep(0.15)
        runner.cancel("person asked")
        thread.join(timeout=5)
        state = result["state"]
        assert state.status == "canceled"
        assert "person asked" in state.stopped_because

    def test_a_step_that_asks_mid_run_resumes_once(self):
        ask = StepOutcome(ok=True, summary="need a login",
                          data={"needs_accounts": {"kind": "web", "why": "the panel"}})
        after = StepOutcome(ok=True, summary="ran with the account",
                            data={"flags": {}, "findings": []})
        cat = _one_step_catalog(_step(id="G5"))
        runner = ChainRunner(cat, ScriptedExecutor([ask, after]))
        import threading
        result = {}

        def walk():
            result["state"] = runner.run("g5", "target.test")

        thread = threading.Thread(target=walk)
        thread.start()
        time.sleep(0.15)
        runner.provide_credentials([{"kind": "web", "username": "u", "password": "p"}])
        thread.join(timeout=5)
        state = result["state"]
        assert state.status == "completed"
        assert state.steps[0].summary == "ran with the account"


# ---- cancel between steps ---------------------------------------------

class TestCancelBetweenSteps:
    def test_the_person_stop_lands_between_steps(self):
        cat = _two_step_catalog()
        runner = ChainRunner(cat, ScriptedExecutor([]),
                             cancel_check=lambda: ("person asked",))
        state = runner.run("c1", "target.test")
        assert state.status == "canceled"
        assert "person asked" in state.stopped_because


# ---- the executor's honest parsing ------------------------------------

class TestExecutorParsing:
    def test_strict_json_parses(self):
        record = parse_record('{"summary": "s", "flags": {}, "findings": []}')
        assert record["summary"] == "s"

    def test_fenced_json_parses(self):
        record = parse_record("here:\n```json\n{\"summary\": \"s\"}\n```\n")
        assert record["summary"] == "s"

    def test_prose_is_not_a_record(self):
        assert parse_record("I could not complete this step.") is None

    def test_unknown_flags_are_dropped_not_extended(self):
        assert sanitize_flags({"webapp": True, "made_up": True}) == {"webapp": True}

    def test_findings_with_no_title_are_dropped(self):
        from nawa_core.chain.executor import sanitize_findings
        assert sanitize_findings([{"title": ""}, {"evidence": "x"}]) == []

    def test_findings_with_bad_severity_fall_to_info(self):
        from nawa_core.chain.executor import sanitize_findings
        assert sanitize_findings([{"title": "t", "severity": "cat1"}])[0]["severity"] == "info"


# ---- the prompt --------------------------------------------------------

class TestPrompt:
    def test_the_prompt_carries_target_digest_and_contract(self):
        step = _step(id="P09-CHAIN-001", title="chain it")
        ctx = ChainContext(target="example.com")
        ctx.set_flag("webapp")
        text = render(step, ctx)
        assert "example.com" in text
        assert "Do the thing on example.com." in text
        assert "webapp" in text
        assert "JSON" in text

    def test_the_system_prompt_refuses_scope_drift(self):
        from nawa_core.chain.prompts import SYSTEM_PROMPT
        assert "scope" in SYSTEM_PROMPT.lower()
        assert "Never invent" in SYSTEM_PROMPT


# ---- the registry ------------------------------------------------------

class TestRegistry:
    def test_start_status_credentials_cancel(self):
        from nawa_core.chain.catalog import Catalog
        steps = [ChainStep(id="R1", phase=0, family="r", title="t", prompt="p",
                           accounts=True, account_kind="web")]
        cat = Catalog([{"phase": 0, "name": "r", "goal": "g", "steps": steps}], "test")

        registry = chain_registry
        run_id = "reg-test-1"
        runner = ChainRunner(cat, ScriptedExecutor([None]))
        registry.start(run_id, "target.test", runner)
        deadline = time.time() + 5
        while time.time() < deadline:
            status = registry.status(run_id)
            if status["status"] == "awaiting_credentials":
                break
            time.sleep(0.05)
        assert registry.status(run_id)["status"] == "awaiting_credentials"
        assert registry.provide_credentials(
            run_id, [{"kind": "web", "username": "u", "password": "p"}]) is True
        deadline = time.time() + 5
        while time.time() < deadline:
            if registry.status(run_id)["status"] == "completed":
                break
            time.sleep(0.05)
        assert registry.status(run_id)["status"] == "completed"
        with pytest.raises(KeyError):
            registry.status("no-such-run")

    def test_cancel_a_waiting_run(self):
        from nawa_core.chain.catalog import Catalog
        steps = [ChainStep(id="R2", phase=0, family="r", title="t", prompt="p",
                           accounts=True, account_kind="web")]
        cat = Catalog([{"phase": 0, "name": "r", "goal": "g", "steps": steps}], "test")
        registry = chain_registry
        run_id = "reg-test-2"
        registry.start(run_id, "target.test", ChainRunner(cat, ScriptedExecutor([])))
        deadline = time.time() + 5
        while time.time() < deadline:
            if registry.status(run_id)["status"] == "awaiting_credentials":
                break
            time.sleep(0.05)
        registry.cancel(run_id)
        deadline = time.time() + 5
        while time.time() < deadline:
            if registry.status(run_id)["status"] == "canceled":
                break
            time.sleep(0.05)
        assert registry.status(run_id)["status"] == "canceled"

    def test_a_duplicate_run_id_is_refused(self):
        from nawa_core.chain.catalog import Catalog
        cat = Catalog([{"phase": 0, "name": "r", "goal": "g",
                        "steps": [ChainStep(id="R3", phase=0, family="r",
                                            title="t", prompt="p")]}], "test")
        registry = chain_registry
        registry.start("reg-test-3", "t", ChainRunner(cat, ScriptedExecutor([])))
        with pytest.raises(ValueError):
            registry.start("reg-test-3", "t", ChainRunner(cat, ScriptedExecutor([])))
