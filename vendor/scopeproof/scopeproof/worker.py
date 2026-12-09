"""The isolated worker: a shell and a browser that can only reach the proxy.

The worker runs inside a network namespace that has loopback and nothing else:
no route to any address, no resolver. Its only way out is a loopback port that a
small shim inside the namespace forwards to the egress proxy over a unix socket,
so every byte it sends is authorized by the same code the agent's own HTTP tool
uses, and a refusal is a refusal, not a suggestion.

If the shim dies the worker has no network at all. That is the failure mode we
want: closed, not open.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
CHROME_CANDIDATES = ("/usr/bin/google-chrome", "/usr/bin/google-chrome-stable",
                     "/usr/bin/chromium", "/usr/bin/chromium-browser")


class WorkerError(Exception):
    pass


class Worker:
    def __init__(self, egress, workdir: str, timeout: int = 60):
        self.egress = egress
        self.workdir = os.path.abspath(workdir)
        os.makedirs(self.workdir, exist_ok=True)
        self.timeout = timeout
        self.sock_path = os.path.join(tempfile.gettempdir(), f"spx-egress-{uuid.uuid4().hex[:8]}.sock")
        self.egress.serve_unix(self.sock_path)
        self.chrome = next((path for path in CHROME_CANDIDATES if os.path.exists(path)), "")
        self.runs = 0

    # ---- plumbing -----------------------------------------------------
    def _run(self, command: str, timeout: int) -> dict:
        self.runs += 1
        out_path = os.path.join(tempfile.gettempdir(), f"spx-worker-{uuid.uuid4().hex[:8]}.json")
        argv = [
            "unshare", "-rn", sys.executable, "-m", "scopeproof.workerchild",
            "--sock", self.sock_path, "--out", out_path, "--cwd", self.workdir,
            "--timeout", str(timeout), "--", command,
        ]
        started = time.time()
        env = dict(os.environ)
        env["PYTHONPATH"] = os.path.dirname(HERE) + (":" + env["PYTHONPATH"]
                                                     if env.get("PYTHONPATH") else "")
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout + 30, env=env)
        elapsed = int((time.time() - started) * 1000)
        result = {}
        if os.path.exists(out_path):
            try:
                with open(out_path, encoding="utf-8") as fh:
                    result = json.load(fh)
            finally:
                os.unlink(out_path)
        if not result:
            result = {"exit_code": proc.returncode,
                      "stdout": proc.stdout[-8000:], "stderr": proc.stderr[-4000:],
                      "error": "worker did not report"}
        result["duration_ms"] = elapsed
        result["command"] = command
        return result

    # ---- tools --------------------------------------------------------
    def shell(self, command: str, timeout: int = 30) -> dict:
        return self._run(command, min(timeout, self.timeout))

    def browser(self, url: str, timeout: int = 45) -> dict:
        """Headless Chrome inside the same namespace, forced through the proxy."""
        if not self.chrome:
            raise WorkerError("no headless browser on this machine")
        budget = min(timeout, self.timeout)
        profile = f"/tmp/spx-chrome-{uuid.uuid4().hex[:6]}"
        command = (
            f"{self.chrome} --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage "
            f"--disable-extensions --no-first-run --user-data-dir={profile} "
            f"--virtual-time-budget=9000 --dump-dom {json.dumps(url)} 2>/dev/null"
        )
        result = self._run(command, budget)
        result["url"] = url
        result["rendered"] = bool(result.get("stdout", "").strip())
        return result

    def describe(self) -> dict:
        return {"workdir": self.workdir, "chrome": self.chrome, "sock": self.sock_path,
                "runs": self.runs}


def has_unshare() -> bool:
    if not shutil.which("unshare"):
        return False
    try:
        return subprocess.run(["unshare", "-rn", "true"], capture_output=True,
                              timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
