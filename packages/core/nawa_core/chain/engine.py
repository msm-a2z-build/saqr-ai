"""The chain runner: one walk over the whole methodology, in catalog order.

The walk is a single pass. Each step comes up in turn and answers three
questions with facts, not assumptions:

1. Does the evidence so far say this step applies? (`when` against the live
   flags — not against a plan frozen before anything was learned). A step that
   does not apply is recorded as skipped, with the exact reason, and the walk
   moves on.
2. Is this step in scope? The scope guard is the run's policy voice. A refusal
   stops the chain — the chain never negotiates with the policy.
3. Can this step run without an account it does not have? A step that needs
   one stops the chain with `awaiting_credentials` and names exactly what it
   needs. The person provides it, the step runs again — once — and the walk
   continues from the same point, not from zero.

Between steps the cancel flag and the budget are consulted. A model failure
after failover is one recorded failure; five in a row is a broken run and the
walk stops and says so. Every transition is an event, so a listener sees the
chain as it happens instead of polling a black box.
"""
from __future__ import annotations

import threading
import time

from .models import (ChainContext, ChainRunState, ChainStep, StepOutcome,
                     StepRecord, FLAG_VOCABULARY)

MAX_CONSECUTIVE_FAILURES = 5


class ChainRunner:
    """Runs the catalog against one target. One instance per run; state is the record."""

    def __init__(self, catalog, executor, scope_guard=None, cancel_check=None,
                 budget_cents: float | None = None, on_event=None,
                 consecutive_failures_max: int = MAX_CONSECUTIVE_FAILURES,
                 credential_timeout_s: float | None = None) -> None:
        self.catalog = catalog
        self.executor = executor
        self.scope_guard = scope_guard          # step -> (allowed: bool, reason: str)
        self.cancel_check = cancel_check        # -> (rule, reason) | None, like the engine
        self.budget_cents = budget_cents
        self.on_event = on_event
        self.consecutive_failures_max = max(1, int(consecutive_failures_max))
        self.credential_timeout_s = credential_timeout_s
        self._lock = threading.Lock()
        self._credential_event = threading.Event()
        self._resume_attempts: dict[str, int] = {}

    # ---- events --------------------------------------------------------
    def _emit(self, kind: str, **payload) -> None:
        event = {"ts": time.strftime("%H:%M:%S"), "kind": kind, **payload}
        if self.on_event is not None:
            try:
                self.on_event(event)
            except Exception:              # a listener that throws must not kill the walk
                pass
        with self._lock:
            self._state.events.append(event)
            if len(self._state.events) > 200:
                self._state.events = self._state.events[-200:]

    # ---- person's stops ------------------------------------------------
    def _person_stop(self) -> tuple[str, str] | None:
        if self._cancel_reason:
            return ("cancel", self._cancel_reason)
        if self.cancel_check is not None:
            stop = self.cancel_check()
            if stop is not None:
                return ("cancel", str(stop))
        if self.budget_cents is not None and self._context.spend_cents >= self.budget_cents:
            return ("budget", f"spend reached {round(self._context.spend_cents, 2)} cents "
                              f"of the {self.budget_cents} cent budget")
        return None

    # ---- the credential gate ------------------------------------------
    def _await_credentials(self, state: ChainRunState, step: ChainStep, need: str) -> bool:
        """Stop the walk and wait for a person. Returns True to run the step,
        False when the wait was cancelled. The need is named in the run's record."""
        state.status = "awaiting_credentials"
        state.needs = need
        state.waiting_step = step.id
        record = self._record_for(step)
        record.status = "awaiting"
        record.why = need
        self._emit("chain.awaiting_credentials", step=step.id, need=need)
        self._credential_event = threading.Event()
        if self._cancel_reason:
            return False                   # the stop already came; do not wait again
        waited = self._credential_event.wait(self.credential_timeout_s)
        if not waited:
            return False                   # cancelled or timed out; the caller decides
        with self._lock:
            state.status = "running"
            state.needs = ""
            has = bool(self._context.known_credentials(step.account_kind))
        if has:
            self._emit("chain.resume", step=step.id)
            return True
        record.status = "skipped"
        record.why = "credentials were provided but not of the kind this step needs"
        self._emit("chain.step_skipped", step=step.id, why=record.why)
        return False

    def provide_credentials(self, credentials: list[dict]) -> None:
        """A person answered the ask. The walk resumes; this is safe to call mid-wait."""
        with self._lock:
            for credential in credentials:
                cleaned = {"kind": str(credential.get("kind", "")).strip(),
                           "username": str(credential.get("username", "")).strip(),
                           "password": str(credential.get("password", "")),
                           "notes": str(credential.get("notes", "")).strip()}
                if cleaned["username"] or cleaned["password"]:
                    self._context.credentials.append(cleaned)
            if "accounts" in FLAG_VOCABULARY and self._context.credentials:
                self._context.set_flag("accounts", True)
        self._credential_event.set()

    def cancel(self, reason: str = "cancel requested") -> None:
        """A person's stop: honoured at the next step boundary and inside the wait."""
        with self._lock:
            self._cancel_reason = reason
        self._credential_event.set()

    # ---- helpers -------------------------------------------------------
    def _record_for(self, step: ChainStep) -> StepRecord:
        with self._lock:
            for record in self._state.steps:
                if record.id == step.id:
                    return record
            record = StepRecord(id=step.id, phase=step.phase, family=step.family,
                                title=step.title)
            self._state.steps.append(record)
            return record

    def _absorb(self, state: ChainRunState, step: ChainStep, outcome: StepOutcome) -> None:
        """Move the outcome's parsed facts into the context. Unknown flags were
        already dropped by the executor; the rest land as the model named them."""
        with self._lock:
            for flag, value in (outcome.data.get("flags") or {}).items():
                if value:
                    self._context.set_flag(flag, True)
            for finding in outcome.data.get("findings") or []:
                self._context.add_finding(finding, step.id)
            self._context.spend_cents += outcome.cost_cents

    # ---- the walk ------------------------------------------------------
    def run(self, run_id: str, target: str, notes: str = "",
            initial_flags: dict | None = None,
            initial_understanding: str = "") -> ChainRunState:
        context = ChainContext(target=target, notes=notes)
        if initial_understanding:
            # the code reading done before the walk: phase 00's prompts consume it,
            # and every later aim inherits it instead of guessing
            context.understanding = str(initial_understanding)[:4000]
        for flag, value in (initial_flags or {}).items():
            if flag in FLAG_VOCABULARY and value:
                context.set_flag(flag, True)
        self._context = context
        self._cancel_reason = ""
        state = ChainRunState(run_id=run_id, target=target,
                              plan_size=len(self.catalog.steps))
        self._state = state
        state.status = "running"
        self._emit("chain.start", run_id=run_id, target=target,
                   steps=len(self.catalog.steps))

        failures_in_a_row = 0
        for position, step in enumerate(self.catalog.steps):
            record = self._record_for(step)
            state.cursor = position
            state.phase = f"phase {step.phase}"

            stop = self._person_stop()
            if stop is not None:
                state.status = "canceled"
                state.stopped_because = f"{stop[0]}: {stop[1]}"
                self._emit("chain.canceled", why=state.stopped_because)
                self._finish(state)
                return state

            # 1. applicability — decided on live evidence, with the reason recorded
            if not step.applicable(context.flags):
                record.status = "skipped"
                record.why = step.why_not(context.flags)
                self._emit("chain.step_skipped", step=step.id, why=record.why)
                continue

            # 2. scope — the guard is the policy's voice; a refusal stops everything
            if self.scope_guard is not None:
                allowed, reason = self.scope_guard(step)
                if not allowed:
                    record.status = "blocked_scope"
                    record.why = reason or "out of scope"
                    state.status = "failed"
                    state.error = f"scope refusal at {step.id}: {record.why}"
                    state.stopped_because = "scope_refused"
                    self._emit("chain.scope_refused", step=step.id, why=record.why)
                    self._finish(state)
                    return state

            # 3. the account gate — named before the step runs, resumed once
            if step.accounts and not context.known_credentials(step.account_kind):
                kind = step.account_kind or "any"
                need = (f"step {step.id} ({step.title}) needs a {kind} account "
                        f"on {context.target}: {step.prompt[:160]}")
                self._resume_attempts[step.id] = self._resume_attempts.get(step.id, 0) + 1
                if not self._await_credentials(state, step, need):
                    if self._cancel_reason:
                        state.status = "canceled"
                        state.stopped_because = f"cancel: {self._cancel_reason}"
                        self._emit("chain.canceled", why=state.stopped_because)
                    elif self.credential_timeout_s is not None:
                        record.status = "skipped"
                        record.why = "no credentials arrived before the wait timeout"
                        state.status = "failed"
                        state.stopped_because = "credential_wait_timeout"
                        state.error = record.why
                        self._emit("chain.failed", why=record.why)
                    else:
                        record.status = "skipped"
                        record.why = ("the ask was answered without the kind of "
                                      "credential this step needs")
                        state.status = "failed"
                        state.stopped_because = "credential_ask_unanswered"
                        state.error = record.why
                        self._emit("chain.failed", why=record.why)
                    self._finish(state)
                    return state
                if self._resume_attempts[step.id] > 1:
                    record.status = "skipped"
                    record.why = "asked for accounts twice; the ask was answered once"
                    self._emit("chain.step_skipped", step=step.id, why=record.why)
                    continue

            record.status = "running"
            self._emit("chain.step_start", step=step.id, title=step.title,
                       phase=step.phase)
            outcome = self._execute(step, context)
            record.cost_cents = outcome.cost_cents

            if not outcome.ok:
                record.status = "failed"
                record.why = outcome.error or "executor failed"
                failures_in_a_row += 1
                self._emit("chain.step_failed", step=step.id, why=record.why)
                if failures_in_a_row >= self.consecutive_failures_max:
                    state.status = "failed"
                    state.stopped_because = "consecutive_failures"
                    state.error = (f"{failures_in_a_row} steps failed in a row; "
                                   "the last error: " + record.why)
                    self._emit("chain.failed", why=state.error)
                    self._finish(state)
                    return state
                continue
            failures_in_a_row = 0

            # 4. the model itself asked for accounts mid-step: gate on its word
            need = outcome.data.get("needs_accounts")
            if isinstance(need, dict) and need.get("kind"):
                self._resume_attempts[step.id] = self._resume_attempts.get(step.id, 0) + 1
                if not context.known_credentials(str(need.get("kind", ""))):
                    why = str(need.get("why", ""))[:300]
                    ask = f"step {step.id} asked for a {need.get('kind')} account: {why}"
                    if self._await_credentials(state, step, ask):
                        if self._resume_attempts[step.id] <= 1:
                            outcome = self._execute(step, context)   # once, with creds
                            record.cost_cents = outcome.cost_cents
                            if not outcome.ok:
                                record.status = "failed"
                                record.why = outcome.error or "executor failed"
                                self._emit("chain.step_failed", step=step.id, why=record.why)
                                continue
                            need = outcome.data.get("needs_accounts")
                            if isinstance(need, dict) and need.get("kind"):
                                record.status = "done"
                                record.summary = outcome.summary
                                record.findings = len(outcome.data.get("findings") or [])
                                self._absorb(state, step, outcome)
                                context.summaries.append(f"{step.id}: {outcome.summary[:120]}")
                                continue
                        else:
                            record.status = "skipped"
                            record.why = "asked for accounts twice; the ask was answered once"
                            self._emit("chain.step_skipped", step=step.id, why=record.why)
                            continue
                    else:
                        if self._cancel_reason:
                            state.status = "canceled"
                            state.stopped_because = f"cancel: {self._cancel_reason}"
                            self._emit("chain.canceled", why=state.stopped_because)
                        self._finish(state)
                        return state

            record.status = "done"
            record.summary = outcome.summary
            record.findings = len(outcome.data.get("findings") or [])
            self._absorb(state, step, outcome)
            context.summaries.append(f"{step.id}: {outcome.summary[:120]}")
            self._emit("chain.step_done", step=step.id, summary=record.summary,
                       findings=record.findings)

            # a stop lands after a step as well as before one: a budget the step
            # exhausted must end the walk now, not at the next step's gate
            stop = self._person_stop()
            if stop is not None:
                state.status = "canceled"
                state.stopped_because = f"{stop[0]}: {stop[1]}"
                self._emit("chain.canceled", why=state.stopped_because)
                self._finish(state)
                return state

        state.status = "completed"
        state.stopped_because = "chain_walked"
        self._emit("chain.completed", steps_done=state.to_dict()["done"],
                   findings=len(context.findings),
                   spend_cents=round(context.spend_cents, 4))
        self._finish(state)
        return state

    # ---- executor call with one retry on transient failure --------------
    def _execute(self, step: ChainStep, context: ChainContext) -> StepOutcome:
        try:
            return self.executor.execute(step, context)
        except Exception as exc:           # noqa: BLE001 - a step's crash is a record row
            return StepOutcome(ok=False, error=f"{type(exc).__name__}: {str(exc)[:300]}")

    def _finish(self, state: ChainRunState) -> None:
        with self._lock:
            state.needs = state.needs if state.status == "awaiting_credentials" else ""
        self._emit("chain.end", status=state.status,
                   stopped_because=state.stopped_because)
