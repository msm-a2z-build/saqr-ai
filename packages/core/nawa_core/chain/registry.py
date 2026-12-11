"""The run registry: chain runs live here, one state per run, thread-safe.

The registry owns the lifecycle the API sees: start a run in a background
thread, answer its credential asks, cancel it, read its state. It is an
in-memory registry on purpose and says so: the chain's durable record is the
run's audit chain and evidence store; the registry is the control surface.
A process restart ends chain runs — that is honest, and the record says it.
"""
from __future__ import annotations

import threading
import time


class UnknownChainRun(KeyError):
    pass


class ChainRegistry:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._runs: dict[str, dict] = {}

    # ---- lifecycle ------------------------------------------------------
    def start(self, run_id: str, target: str, runner, notes: str = "",
              initial_flags: dict | None = None,
              initial_understanding: str = "") -> dict:
        """Register and launch the walk in a daemon thread. Returns the live status."""
        with self._lock:
            if run_id in self._runs:
                raise ValueError(f"chain run {run_id} already exists")
            self._runs[run_id] = {"runner": runner, "state": None,
                                  "thread": None, "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
        thread = threading.Thread(
            target=self._walk,
            args=(run_id, target, notes, initial_flags, initial_understanding),
            daemon=True, name=f"chain-{run_id}")
        with self._lock:
            self._runs[run_id]["thread"] = thread
        thread.start()
        return {"run_id": run_id, "status": "running", "target": target}

    def _walk(self, run_id: str, target: str, notes: str, initial_flags: dict | None,
              initial_understanding: str = "") -> None:
        with self._lock:
            runner = self._runs[run_id]["runner"]
        try:
            state = runner.run(run_id, target, notes=notes, initial_flags=initial_flags,
                               initial_understanding=initial_understanding)
        except Exception as exc:           # noqa: BLE001 - the run's failure is its record
            runner._state.status = "failed"
            runner._state.error = f"{type(exc).__name__}: {str(exc)[:300]}"
            runner._state.stopped_because = "runner_crashed"
            runner._emit("chain.failed", why=runner._state.error)
            state = runner._state
        with self._lock:
            self._runs[run_id]["state"] = state

    # ---- access ---------------------------------------------------------
    def _entry(self, run_id: str) -> dict:
        with self._lock:
            if run_id not in self._runs:
                raise UnknownChainRun(run_id)
            return self._runs[run_id]

    def status(self, run_id: str, include_steps: bool = True) -> dict:
        entry = self._entry(run_id)
        runner = entry["runner"]
        with runner._lock:
            return runner._state.to_dict(include_steps=include_steps)

    def provide_credentials(self, run_id: str, credentials: list[dict]) -> bool:
        """True when the run was actually waiting; False when it was not."""
        entry = self._entry(run_id)
        runner = entry["runner"]
        with runner._lock:
            waiting = runner._state.status == "awaiting_credentials"
        runner.provide_credentials(credentials)
        return waiting

    def cancel(self, run_id: str, reason: str = "cancel requested") -> None:
        entry = self._entry(run_id)
        entry["runner"].cancel(reason)

    def is_running(self, run_id: str) -> bool:
        entry = self._entry(run_id)
        return entry["runner"]._state.status in {"queued", "running", "awaiting_credentials"}


chain_registry = ChainRegistry()
