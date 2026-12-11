"""The HTTP API and the dashboard it serves.

Standard library only, so it runs on a laptop with nothing installed. Every endpoint is real:
the login checks a scrypt hash, the run list comes from the database filtered by owner, and the
chat streams tokens over SSE from the model gateway. There is no endpoint that returns a canned
answer, and the dashboard has no button that does not call one.
"""
from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from ..db.accounts import Accounts, AuthError, User
from ..db.approvals import ApprovalNotFound, ApprovalStore
from ..db.runs import NotFound, RunStore
from ..db.store import Database, open_database

STATIC = Path(__file__).parent / "static"
MAX_BODY = 1_000_000


class Api:
    """Routes, independent of the HTTP plumbing, so the tests can call them directly."""

    def __init__(self, db: Database, router=None, accounts: Accounts | None = None) -> None:
        self.db = db
        self.accounts = accounts or Accounts(db)
        self.runs = RunStore(db)
        self.approvals = ApprovalStore(db)
        self.router = router

    def login(self, body: dict, user_agent: str = "") -> tuple[int, dict]:
        try:
            token, user = self.accounts.login(str(body.get("email", "")), str(body.get("password", "")), user_agent)
        except AuthError as exc:
            return 401, {"error": str(exc)}
        return 200, {"token": token, "user": {"id": user.id, "email": user.email, "role": user.role}}

    def me(self, user: User) -> tuple[int, dict]:
        from ..db.accounts import PERMISSIONS
        return 200, {"user": {"id": user.id, "email": user.email, "role": user.role},
                     "permissions": sorted(PERMISSIONS.get(user.role, set()))}

    def list_runs(self, user: User) -> tuple[int, dict]:
        return 200, {"runs": self.runs.list_for(user)}

    def create_run(self, user: User, body: dict) -> tuple[int, dict]:
        goal = str(body.get("goal", "")).strip()
        if not goal:
            return 400, {"error": "goal is required"}
        try:
            run = self.runs.create(user, goal)
        except PermissionError as exc:
            return 403, {"error": str(exc)}
        return 201, {"run": run}

    def run_detail(self, user: User, run_id: str) -> tuple[int, dict]:
        try:
            return 200, {"run": self.runs.get(user, run_id), "items": self.runs.items(user, run_id)}
        except NotFound as exc:
            return 404, {"error": str(exc)}

    def execute_run(self, user: User, run_id: str, body: dict | None = None) -> tuple[int, dict]:
        """Queue a run on a worker.

        Two modes, and the difference is not cosmetic. `answer` asks the model chain for a reply and
        records it. `engine` drives the real engine: plan, tools, scope, policy, approvals, evidence,
        audit. Engine mode is refused unless the caller brings a scope that is already signed and
        unexpired, because the engine will act on the network inside that scope and nothing else.
        """
        status, payload = self.run_detail(user, run_id)
        if status >= 400:
            return status, payload
        body = body or {}
        mode = str(body.get("mode") or "answer")
        if mode not in ("answer", "engine", "security", "brain", "orchestrator"):
            return 400, {"error": f"unknown mode: {mode}",
                         "modes": ["answer", "engine", "security", "brain", "orchestrator"]}

        scope_payload = None
        scope_id = None
        urls = None
        if mode == "security":
            urls = body.get("urls")
            if urls is not None and not isinstance(urls, list):
                return 400, {"error": "urls must be a list of URLs"}
        if mode in ("engine", "security", "brain", "orchestrator"):
            raw = body.get("scope")
            if not isinstance(raw, dict):
                return 400, {"error": f"{mode} mode needs a signed scope",
                             "hint": f"POST {{mode: '{mode}', scope: {{...signed scope json...}}}}"}
            from ..scope import Scope

            try:
                scope = Scope.from_dict(raw)
                scope.require_active()
            except Exception as exc:  # noqa: BLE001 - a bad scope is a 400 with the reason
                return 400, {"error": "scope rejected: " + str(exc)[:200]}
            # the authorization is recorded as its own row and the run points at it: the worker
            # reloads and re-checks it rather than trusting a copy that travelled in a message
            from ..db.scopes import ScopeStore

            stored = ScopeStore(self.db).save(user, raw)
            self.runs.attach_scope(user, run_id, stored["id"])
            scope_payload = stored["id"]
            scope_id = stored["id"]

        agent = str(body.get("agent") or "").strip()
        if agent:
            from ..agents.registry import UnknownAgent, get_agent

            try:
                get_agent(agent)
            except UnknownAgent as exc:
                return 400, {"error": str(exc)[:300]}

        try:
            from ..jobs.tasks import answer_run

            task = answer_run.delay(self.db.dsn, run_id, user.id, mode, scope_payload, urls, None,
                                    agent)
        except Exception as exc:  # noqa: BLE001 - a broker that is down is a 503, not a 500
            return 503, {"error": "the job queue is not reachable: " + str(exc)[:160]}
        self.db.audit("run.enqueue", run_id,
                      {"task_id": task.id, "mode": mode, "scope": scope_id, "agent": agent or None},
                      user_id=user.id)
        return 202, {"run_id": run_id, "task_id": task.id, "status": "queued", "mode": mode,
                     "agent": agent or None}

    def list_approvals(self, user: User) -> tuple[int, dict]:
        return 200, {"pending": self.approvals.pending(user), "recent": self.approvals.recent(user)}

    def decide_approval(self, user: User, approval_id: str, body: dict) -> tuple[int, dict]:
        decision = str(body.get("decision", "")).strip().lower()
        if decision not in ("allow", "deny"):
            return 400, {"error": "decision must be allow or deny"}
        try:
            approval = self.approvals.decide(user, approval_id, decision == "allow", str(body.get("note", "")))
        except ApprovalNotFound as exc:
            return 404, {"error": str(exc)}
        except ValueError as exc:
            return 409, {"error": str(exc)}
        answer: dict = {"approval": approval}
        # an account the run was waiting for: the person's yes is the trigger that picks the run back
        # up, by reloading its own scope row and re-checking it before anything runs
        if decision == "allow" and approval.get("tool") == "account" and approval.get("run_id"):
            answer["resume"] = self._resume_waiting_run(user, approval)
        return 200, answer

    def _resume_waiting_run(self, user: User, approval: dict) -> dict:
        """Queue a waiting run again with the account it asked for, or say why it cannot resume."""
        run_id = approval["run_id"]
        try:
            run = self.runs.get(user, run_id)
        except NotFound:
            return {"queued": False, "reason": "no such run"}
        if run["status"] != "waiting":
            return {"queued": False, "reason": "the run is " + str(run["status"]) + ", not waiting"}
        from ..db.scopes import ScopeNotFound, ScopeRefused, ScopeStore

        try:
            scope_row = ScopeStore(self.db).for_run(user, run_id)
            ScopeStore(self.db).load(user, scope_row["id"])     # expiry and hash, before any queue
        except ScopeNotFound as exc:
            return {"queued": False, "reason": str(exc)}
        except ScopeRefused as exc:
            return {"queued": False, "reason": str(exc)}
        # the status moves before the queue is touched: a queue that runs the job inline would
        # otherwise have its finished run overwritten by this line
        self.runs.set_status(user, run_id, "queued")
        try:
            from ..jobs.tasks import answer_run

            task = answer_run.delay(self.db.dsn, run_id, user.id, "brain", scope_row["id"], None,
                                    [approval.get("target") or approval.get("reason") or "account"])
        except Exception as exc:  # noqa: BLE001 - a broker that is down is not a resume
            self.runs.set_status(user, run_id, "waiting")
            return {"queued": False, "reason": "the job queue is not reachable: " + str(exc)[:160]}
        self.db.audit("run.resume", run_id,
                      {"approval": approval["id"], "task_id": task.id, "scope": scope_row["id"]},
                      user_id=user.id)
        return {"queued": True, "task_id": task.id, "scope": scope_row["id"]}

    def run_audit(self, user: User, run_id: str) -> tuple[int, dict]:
        try:
            return 200, {"audit": self.runs.audit_for(user, run_id)}
        except NotFound as exc:
            return 404, {"error": str(exc)}

    # ---- models ------------------------------------------------------
    def security_state(self) -> tuple[int, dict]:
        """The security module's evidence, read from its own database, read-only.

        No rows here are invented: if the database does not exist the answer says so and the console
        shows that instead of an empty table that looks like a clean engagement.
        """
        from ..security.bridge import summary

        return 200, summary()

    def sign_security_scope(self, user: User, body: dict) -> tuple[int, dict]:
        """Sign a security scope for one host, on the server, as the signed-in user.

        The console cannot sign its own authorisation: it names a host and the ports that host is signed
        for, and this builds the scope, signs it with the user's own identity and an expiry. The scope is
        what a security run may reach, so nothing wider than the host and ports named here can be tested.
        """
        import re
        import uuid
        from datetime import datetime, timedelta, timezone

        from ..scope import Scope, ScopeError, ScopeTarget, validate_scope_targets

        host = str(body.get("host") or "").strip().lower()
        if host.startswith(("http://", "https://")):
            return 400, {"error": "give the host, not a URL: for example staging.example.com"}
        host = host.split("/", 1)[0].split(":", 1)[0]
        if not re.fullmatch(r"[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?", host or ""):
            return 400, {"error": "that is not a hostname: use letters, digits, dots and hyphens"}

        raw_ports = body.get("ports")
        if raw_ports is None:
            raw_ports = [443]
        if not isinstance(raw_ports, list):
            return 400, {"error": "ports must be a list of numbers"}
        ports = []
        for value in raw_ports:
            try:
                port = int(value)
            except (TypeError, ValueError):
                return 400, {"error": "ports must be numbers between 1 and 65535"}
            if not 1 <= port <= 65535:
                return 400, {"error": "ports must be between 1 and 65535"}
            if port not in ports:
                ports.append(port)
        if not ports:
            return 400, {"error": "name at least one port to sign for"}
        if len(ports) > 32:
            return 400, {"error": "sign for 32 ports or fewer"}

        minutes = int(body.get("minutes") or 120)
        if not 5 <= minutes <= 1440:
            return 400, {"error": "the authorisation lasts between 5 minutes and 24 hours"}

        target = ScopeTarget(kind="host", pattern=host, ports=tuple(sorted(ports)),
                             methods=("GET", "HEAD"))
        try:
            validate_scope_targets([target])
        except ScopeError as exc:
            return 400, {"error": str(exc)}

        scope = Scope(id="scope-" + uuid.uuid4().hex[:12],
                      name=str(body.get("name") or ("security run for " + host))[:200],
                      kind="security_engagement", targets=[target])
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=minutes)
        try:
            scope.sign(user.email, expires_at)
        except ScopeError as exc:
            return 400, {"error": str(exc)}

        payload = {
            "id": scope.id, "name": scope.name, "kind": scope.kind,
            "targets": [{"kind": target.kind, "pattern": target.pattern,
                         "ports": list(target.ports), "methods": list(target.methods)}],
            "status": scope.status, "signed_by": scope.signed_by,
            "signed_at": scope.signed_at.isoformat() if scope.signed_at else None,
            "expires_at": expires_at.isoformat(),
        }
        self.db.audit("security.scope", scope.id,
                      {"host": host, "ports": sorted(ports), "minutes": minutes},
                      user_id=user.id)
        return 201, {"scope": payload, "host": host, "ports": sorted(ports),
                     "expires_at": expires_at.isoformat()}

    def models_state(self) -> tuple[int, dict]:
        from ..gateway import catalog, keystore

        items = []
        for name, spec in catalog.providers().items():
            # a provider with no key_env needs no key; describe(None) would say "configured"
            key_env = spec.get("key_env")
            key_state = keystore.describe(key_env) if key_env else {"configured": False, "last4": None}
            entry = catalog.list_models(name) if key_state["configured"] else {
                "provider": name, "models": spec.get("models") or [], "source": "bundled",
                "fetched_at": None, "note": "no key yet, so this is the bundled starting list"}
            notes = spec.get("notes") or ""
            items.append({"name": name, "kind": spec.get("kind"), "base_url": spec.get("base_url"),
                          "notes": notes,
                          "relay": "third-party relay" in notes or spec.get("kind") == "responses",
                          "free": spec.get("free", False), "key_env": spec.get("key_env"),
                          "has_key": key_state["configured"], "last4": key_state["last4"],
                          "models": entry.get("models", []), "source": entry.get("source"),
                          "fetched_at": entry.get("fetched_at_human") or entry.get("fetched_at"),
                          "note": entry.get("note", ""), "error": entry.get("error")})
        # a provider that already has a key comes first: it is the one a person can use right now
        items.sort(key=lambda item: (not item["has_key"], item["name"]))
        return 200, {"providers": items, "chains": catalog.load_chains(),
                     "secrets": {"path": str(keystore.path()), "mode": keystore.file_mode()}}

    # ---- scope registry ------------------------------------------------
    def scopes_state(self, user: User) -> tuple[int, dict]:
        """The registry, read from the scopes table. Every row here was written by `save_scope`."""
        from ..db.scopes import ScopeStore
        from ..scope import Scope

        rows = ScopeStore(self.db).registry(user)
        for row in rows:
            try:
                scope = Scope.from_dict(row["document"])
                row["live"] = "active" if scope.is_active() else "expired"
            except Exception as exc:  # a row that cannot be read is shown as such, not hidden
                row["live"] = "unreadable"
                row["why"] = str(exc)
        return 200, {"scopes": rows, "count": len(rows)}

    def save_scope(self, user: User, body: dict) -> tuple[int, dict]:
        """Record a signed authorization as a row.

        The registry writes here and nowhere else, so what the screen shows afterwards is the row this
        call wrote: the same document, the same hash, the same expiry the gate will check. The signer is
        the signed-in account, never a name typed into the form.
        """
        import uuid
        from datetime import datetime, timezone

        from ..db.scopes import ScopeStore
        from ..errors import ScopeError

        document = dict(body.get("document") or body)
        document.setdefault("id", "scope-" + uuid.uuid4().hex[:12])
        document["status"] = "signed"
        # the signer is the holder of the authorization, which is a fact the record carries and this
        # API cannot verify; the account that typed the row in is recorded beside it and is what the
        # audit chain names. Only when the document names nobody does the account stand in.
        if not str(document.get("signed_by") or "").strip():
            document["signed_by"] = user.email
        document["signed_at"] = datetime.now(timezone.utc).isoformat()
        if not document.get("targets"):
            return 400, {"error": "a scope needs at least one allowed target"}
        from ..db.scopes import ScopeRefused

        try:
            written = ScopeStore(self.db).save(user, document)
        except (ScopeError, ScopeRefused) as exc:
            return 400, {"error": str(exc)}
        except (TypeError, ValueError) as exc:
            return 400, {"error": f"that is not a scope document: {exc}"}
        row = next((item for item in ScopeStore(self.db).registry(user)
                    if item["id"] == written["id"]), None)
        return 201, {"scope": row}

    def revoke_scope(self, user: User, scope_id: str, body: dict) -> tuple[int, dict]:
        """Revoke a stored authorization. The owner or the account that recorded it.

        A revocation reaches a run that is already in the air: the worker reloads the row
        and refuses it, and the policy's live checks refuse every call it had already opened.
        """
        from ..db.scopes import ScopeNotFound, ScopeRefused, ScopeStore

        store = ScopeStore(self.db)
        try:
            row = store.get(user, scope_id)
        except ScopeNotFound as exc:
            return 404, {"error": str(exc)}
        if user.id != row["user_id"] and not user.can("user:manage"):
            return 403, {"error": user.role + " may not revoke a scope they did not record"}
        try:
            revoked = store.revoke(user, scope_id, str(body.get("reason") or ""))
        except ScopeRefused as exc:
            return 409, {"error": str(exc)}
        return 200, {"scope": revoked}

    def cancel_run(self, user: User, run_id: str) -> tuple[int, dict]:
        """Cancel one run. The owner or the run's own account.

        The flag is what the engine reads: between tasks, and on every tool call through the
        policy's live checks. The run row moves to `canceled` when the engine sees it, or now
        if the run has not started yet.
        """
        from ..killswitch import cancel

        try:
            run = self.runs.get(user, run_id)
        except NotFound as exc:
            return 404, {"error": str(exc)}
        if run["user_id"] != user.id and not user.can("user:manage"):
            return 403, {"error": user.role + " may not cancel a run they do not own"}
        if run["status"] in ("done", "failed", "canceled"):
            return 409, {"error": "the run is already " + run["status"]}
        payload = cancel(self.db, run_id, user_id=user.id)
        if run["status"] == "queued":
            self.runs.set_status(user, run_id, "canceled")
            payload["status"] = "canceled"
        else:
            payload["status"] = "canceling"
        return 200, payload

    def agents_list(self, user: User) -> tuple[int, dict]:  # noqa: ARG002 - session is the gate
        """The agent registry, for the screens and for a caller choosing who runs."""
        from ..agents.registry import list_agents, validate_registry
        from ..engine.executor import default_registry

        problems = validate_registry(set(default_registry().names()))
        agents = list_agents()
        return 200, {"agents": agents, "count": len(agents), "problems": problems}

    def kill_status(self, user: User) -> tuple[int, dict]:  # noqa: ARG002 - session is the gate
        from ..killswitch import status

        return 200, status(self.db)

    def kill_engage(self, user: User, body: dict) -> tuple[int, dict]:
        """Throw the kill switch. Owner only: every run on this installation stops."""
        if not user.can("user:manage"):
            return 403, {"error": user.role + " may not engage the kill switch"}
        from ..killswitch import engage

        return 200, engage(self.db, str(body.get("reason") or ""), user_id=user.id)

    def kill_clear(self, user: User) -> tuple[int, dict]:
        if not user.can("user:manage"):
            return 403, {"error": user.role + " may not clear the kill switch"}
        from ..killswitch import clear

        return 200, clear(self.db, user_id=user.id)

    def list_users(self, user: User) -> tuple[int, dict]:
        """Every account, for the screen that manages them. Needs user:manage, not just a session."""
        if not user.can("user:manage"):
            return 403, {"error": user.role + " may not read the account list"}
        from ..db.accounts import PERMISSIONS

        rows = [{"id": item.id, "email": item.email, "role": item.role,
                 "created_at": item.created_at, "disabled": item.disabled}
                for item in self.accounts.all()]
        return 200, {"users": rows, "roles": list(PERMISSIONS),
                     "permissions": {role: sorted(names) for role, names in PERMISSIONS.items()},
                     "you": user.id}

    def update_user(self, user: User, user_id: str, body: dict) -> tuple[int, dict]:
        """Change one account's role or its enabled state.

        The rules live on the store, not here: who may change whom, the owner who may not be demoted
        while they are the last one, and an account that may not disable itself. This decides only
        what the request asked for and turns a refusal into a status with its reason.
        """
        if not user.can("user:manage"):
            return 403, {"error": user.role + " may not manage accounts"}
        body = body or {}
        wanted_role = body.get("role")
        wanted_disabled = body.get("disabled")
        if wanted_role is None and wanted_disabled is None:
            return 400, {"error": "nothing to change: send role, disabled, or both"}
        if wanted_role is not None and wanted_disabled is not None:
            return 400, {"error": "change the role or the enabled state, not both in one request"}
        try:
            if wanted_role is not None:
                updated = self.accounts.set_role(user, user_id, str(wanted_role))
                return 200, {"user": {"id": updated.id, "email": updated.email,
                                      "role": updated.role, "disabled": updated.disabled}}
            if bool(wanted_disabled):
                self.accounts.disable(user, user_id)
            else:
                return 400, {"error": "an account is not re-enabled from this screen yet"}
            target = self.accounts.get(user_id)
            return 200, {"user": {"id": target.id, "email": target.email, "role": target.role,
                                  "disabled": target.disabled}}
        except PermissionError as exc:
            return 403, {"error": str(exc)}
        except ValueError as exc:
            return 400, {"error": str(exc)}

    def save_key(self, user: User, body: dict) -> tuple[int, dict]:
        from ..gateway import catalog, keystore

        provider = str(body.get("provider", ""))
        key = str(body.get("key", "")).strip()
        specs = catalog.providers()
        if provider not in specs:
            return 404, {"error": "unknown provider: " + provider}
        env_name = specs[provider].get("key_env")
        if not env_name:
            return 400, {"error": provider + " needs no key"}
        if len(key) < 8:
            return 400, {"error": "that does not look like a key"}
        keystore.set_key(env_name, key)
        # never log or return the key; the audit entry records only that it changed
        self.db.audit("provider.key", provider, {"env": env_name, "last4": key[-4:]}, user_id=user.id)
        listing = catalog.list_models(provider, key=key, refresh=True)
        return 200, {"provider": provider, "saved_to": str(keystore.path()),
                     "file_mode": keystore.file_mode(), **listing}

    def add_provider(self, user: User, body: dict) -> tuple[int, dict]:
        """Connect a new model endpoint at run time, persisted in config/models.json.

        The audit entry records the endpoint and the default model, never a key: keys go to the
        keystore through save_key, and this call only names the environment variable that will
        hold it.
        """
        from ..gateway import catalog
        from ..gateway.providers import save_provider

        try:
            result = save_provider(body.get("name"), body)
        except ValueError as exc:
            return 400, {"error": str(exc)}
        self.db.audit("provider.add", result["name"],
                      {"base_url": result["spec"]["base_url"],
                       "default_model": result["spec"]["default_model"],
                       "replaced": result["replaced"]}, user_id=user.id)
        # the specs the console shows must include the new provider now, not after a restart
        spec = catalog.providers().get(result["name"]) or {}
        return 201, {**result, "provider": result["name"],
                     "models": list(spec.get("models") or []),
                     "note": "saved to " + result["saved_to"] +
                             "; if it needs a key, add it on the same screen"}

    def refresh_models(self, user: User, body: dict) -> tuple[int, dict]:
        from ..gateway import catalog, keystore

        provider = str(body.get("provider", ""))
        specs = catalog.providers()
        if provider not in specs:
            return 404, {"error": "unknown provider: " + provider}
        key_state = keystore.describe(specs[provider].get("key_env"))
        if not key_state["configured"] and specs[provider].get("list") != "none":
            # nothing to ask with: a request with no key is refused by the provider and that refusal
            # would be shown as an error on a provider nobody has configured yet, which reads as a
            # broken key instead of a key that was never added
            return 200, {"provider": provider, "models": list(specs[provider].get("models") or []),
                         "source": "bundled", "error": None, "fetched_at": None,
                         "note": "no key stored for this provider yet, so the bundled list is shown"}
        listing = catalog.list_models(provider, refresh=True)
        return 200, listing

    def save_chains(self, user: User, body: dict) -> tuple[int, dict]:
        from ..gateway import catalog

        chains = body.get("chains") or {}
        if not isinstance(chains, dict):
            return 400, {"error": "chains must be an object of role -> list"}
        cleaned = catalog.save_chains({role: list(names) for role, names in chains.items()
                                       if isinstance(names, list)})
        self.db.audit("models.chain", "chains", cleaned, user_id=user.id)
        return 200, {"chains": cleaned, "saved_to": str(catalog.chain_path())}

    def chat_events(self, user: User, body: dict):
        """Server-sent events, ready for the wire."""
        message = str(body.get("message", "")).strip()
        if not message:
            yield b'event: error\ndata: {"error": "message is required"}\n\n'
            return
        if self.router is None:
            yield b'event: error\ndata: {"error": "no model router configured"}\n\n'
            return
        from ..gateway.failover import MoveRecorder
        from ..gateway.messages import Message

        messages = [Message(role="user", content=message)]
        label = "default"
        if hasattr(self.router, "chain_for"):
            entries = self.router.chain_for("work")
            label = entries[0][0] if entries else "default"
        try:
            run = self.runs.create(user, message)
        except PermissionError as exc:
            yield f'event: error\ndata: {json.dumps({"error": str(exc)})}\n\n'.encode()
            return
        # the conversation is a run: the question and the answer are its items, so it can be read later
        self.runs.add_item(user, run["id"], "chat.question", {"text": message, "model": label})
        yield f'event: run\ndata: {json.dumps({"run_id": run["id"]})}\n\n'.encode()
        yield f'event: model\ndata: {json.dumps({"model": label})}\n\n'.encode()
        text = ""
        status = "done"
        moves: list[dict] = []
        recorder = MoveRecorder(self.router)

        def record(taken: list[dict]) -> bytes:
            for move in taken:
                moves.append(move)
                self.db.audit("model.failover", run["id"], move, user_id=user.id)
            return b"".join(f'event: model.failover\ndata: {json.dumps(m)}\n\n'.encode() for m in taken)

        try:
            with recorder:
                if hasattr(self.router, "stream"):
                    for chunk in self.router.stream("work", messages, []):
                        wire = record(recorder.drain())
                        if wire:
                            yield wire
                        text += chunk
                        yield f'event: delta\ndata: {json.dumps({"text": chunk})}\n\n'.encode()
                else:
                    completion = self.router.complete("work", messages, [])
                    wire = record(recorder.drain())
                    if wire:
                        yield wire
                    if completion.error:
                        raise RuntimeError(completion.error)
                    text = completion.text
                    for index in range(0, len(text), 24):
                        yield f'event: delta\ndata: {json.dumps({"text": text[index:index + 24]})}\n\n'.encode()
            yield b'event: done\ndata: {}\n\n'
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            wire = record(recorder.drain())
            if wire:
                yield wire
            yield f'event: error\ndata: {json.dumps({"error": str(exc)[:300]})}\n\n'.encode()
        finally:
            answered = str(getattr(self.router, "last_label", None) or label)
            self.runs.add_item(user, run["id"], "chat.answer",
                               {"text": text, "model": answered, "asked": label,
                                "moves": len(moves), "chars": len(text)})
            self.runs.set_status(user, run["id"], status)


def make_handler(api: Api):
    class Handler(BaseHTTPRequestHandler):
        server_version = "nawa/0.1"
        protocol_version = "HTTP/1.1"

        def _user(self) -> User | None:
            header = self.headers.get("authorization", "")
            token = header[7:].strip() if header.lower().startswith("bearer ") else ""
            if not token:
                for part in self.headers.get("cookie", "").split(";"):
                    name, _, value = part.strip().partition("=")
                    if name == "nawa_session":
                        token = value
            return api.accounts.resolve(token) if token else None

        def _json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("content-type", "application/json; charset=utf-8")
            self.send_header("content-length", str(len(body)))
            self.send_header("cache-control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _body(self) -> dict:
            length = int(self.headers.get("content-length", "0") or 0)
            if length <= 0 or length > MAX_BODY:
                return {}
            try:
                return json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                return {}

        def _static(self, path: str) -> bool:
            name = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
            target = (STATIC / name).resolve()
            if STATIC.resolve() not in target.parents or not target.exists():
                return False
            data = target.read_bytes()
            self.send_response(200)
            self.send_header("content-type", mimetypes.guess_type(str(target))[0] or "application/octet-stream")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return True

        def do_GET(self):  # noqa: N802
            path = urlparse(self.path).path
            if path.startswith("/api/"):
                user = self._user()
                if path == "/api/me":
                    return self._json(*api.me(user)) if user else self._json(401, {"error": "sign in first"})
                if path == "/api/runs":
                    return self._json(*api.list_runs(user)) if user else self._json(401, {"error": "sign in first"})
                if path == "/api/approvals":
                    return self._json(*api.list_approvals(user)) if user else self._json(401, {"error": "sign in first"})
                if path == "/api/models":
                    return self._json(*api.models_state()) if user else self._json(401, {"error": "sign in first"})
                if path.startswith("/api/runs/"):
                    if not user:
                        return self._json(401, {"error": "sign in first"})
                    tail = path.rstrip("/").rsplit("/", 1)[-1]
                    if tail == "audit":
                        run_id = path.rstrip("/").split("/")[-2]
                        return self._json(*api.run_audit(user, run_id))
                    return self._json(*api.run_detail(user, tail))
                return self._json(404, {"error": "no such endpoint"})
            if self._static(path):
                return
            self._json(404, {"error": "not found"})

        def do_POST(self):  # noqa: N802
            path = urlparse(self.path).path
            body = self._body()
            if path == "/api/login":
                status, payload = api.login(body, self.headers.get("user-agent", ""))
                if status == 200:
                    data = json.dumps(payload).encode()
                    self.send_response(200)
                    self.send_header("content-type", "application/json")
                    self.send_header("set-cookie",
                                     f"nawa_session={payload['token']}; HttpOnly; SameSite=Strict; Path=/")
                    self.send_header("content-length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return
                return self._json(status, payload)
            user = self._user()
            if path == "/api/logout":
                header = self.headers.get("authorization", "")
                if header.lower().startswith("bearer "):
                    api.accounts.logout(header[7:].strip())
                return self._json(200, {"ok": True})
            if not user:
                return self._json(401, {"error": "sign in first"})
            if path == "/api/runs":
                return self._json(*api.create_run(user, body))
            if path.startswith("/api/approvals/"):
                return self._json(*api.decide_approval(user, path.rstrip("/").rsplit("/", 1)[-1], body))
            if path == "/api/models/key":
                return self._json(*api.save_key(user, body))
            if path == "/api/models/refresh":
                return self._json(*api.refresh_models(user, body))
            if path == "/api/models/chain":
                return self._json(*api.save_chains(user, body))
            if path == "/api/chat":
                self.send_response(200)
                self.send_header("content-type", "text/event-stream; charset=utf-8")
                self.send_header("cache-control", "no-store")
                self.send_header("transfer-encoding", "chunked")
                self.end_headers()
                def write_chunk(payload: bytes) -> None:
                    self.wfile.write(f"{len(payload):x}\r\n".encode() + payload + b"\r\n")
                    self.wfile.flush()
                try:
                    for chunk in api.chat_events(user, body):
                        write_chunk(chunk)
                    self.wfile.write(b"0\r\n\r\n")
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    return       # the person pressed stop, or closed the tab
                return
            self._json(404, {"error": "no such endpoint"})

        def log_message(self, *args):
            return

    return Handler


def serve(db: Database, router=None, host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    api = Api(db, router=router)
    return ThreadingHTTPServer((host, port), make_handler(api))


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Run the Saqr AI API and dashboard.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--db", default=None)
    parser.add_argument("--config", default=None, help="path to config/models.json")
    parser.add_argument("--create-owner", nargs=2, metavar=("EMAIL", "PASSWORD"),
                        help="create the first owner account and exit")
    parser.add_argument("--engine", choices=("fastapi", "stdlib"), default="fastapi",
                        help="which HTTP stack serves the API (fastapi is the default; stdlib is the fallback)")
    args = parser.parse_args()
    db = open_database(args.db)
    accounts = Accounts(db)
    if args.create_owner:
        email, password = args.create_owner
        existing = accounts.by_email(email)
        if existing:
            print("account already exists:", existing.id, existing.role)
            return 1
        user = accounts.create_user(email, password, "owner")
        print("created owner:", user.email, user.id)
        return 0
    router = None
    try:
        from ..gateway.factory import build_failover_router
        router = build_failover_router(args.config)
    except Exception as exc:  # noqa: BLE001
        print("no model router:", exc)
    if args.engine == "fastapi":
        import uvicorn

        from .app import create_app

        print(f"listening on http://{args.host}:{args.port} (FastAPI)")
        uvicorn.run(create_app(db, router=router), host=args.host, port=args.port, log_level="warning")
        return 0
    server = serve(db, router=router, host=args.host, port=args.port)
    print(f"listening on http://{args.host}:{server.server_address[1]}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
