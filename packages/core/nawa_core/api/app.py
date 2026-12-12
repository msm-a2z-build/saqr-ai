"""The API as a FastAPI application with Pydantic models.

The routes and their behaviour live in `server.Api`; this module is the HTTP surface: typed request
bodies, a session dependency, JSON error shapes, and the SSE stream. `server.serve()` (the standard
library server) stays available as a fallback, but the app here is what the CLI runs.

Errors keep the same shape as before (`{"error": "..."}`) so the dashboard and the tests read the
same thing they always did, and a validation failure is a 400 with a readable message rather than
FastAPI's default 422 envelope.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..db.accounts import User
from ..db.store import Database
from ..security.redact import redact
from .server import STATIC, Api

# The built front end. `apps/web` is a Next.js static export, committed so the product runs as one
# Python process on a machine with no Node at all. Rebuild it with `npm run build` in apps/web.
REPO = Path(__file__).resolve().parents[4]
WEB_OUT = REPO / "apps" / "web" / "out"


# ---- request and response models -------------------------------------------------

class LoginBody(BaseModel):
    email: str = Field(min_length=3, max_length=320, description="the account email")
    password: str = Field(min_length=1, max_length=1024)


class UserOut(BaseModel):
    id: str
    email: str
    role: str


class LoginOut(BaseModel):
    token: str
    user: UserOut


class MeOut(BaseModel):
    user: UserOut
    permissions: list[str]


class RunBody(BaseModel):
    goal: str = Field(min_length=1, max_length=4000)


# ---- the methodology chain -------------------------------------------------------
# Module-level on purpose: `from __future__ import annotations` makes every annotation a
# string, and a model defined inside `create_app` cannot be resolved from the function's
# globals — FastAPI would see the body param as unresolvable and refuse every request.

class ChainStartBody(BaseModel):
    """The person's ask: the authorized target, the signed scope that names it, and
    anything the chain should know walking in. `initial_flags` carries only what the
    operator already knows is true (a repository exists, accounts will be provided)."""

    target: str = Field(min_length=3, max_length=500)
    notes: str = Field(default="", max_length=4000)
    scope_id: str = ""
    initial_flags: dict[str, bool] = Field(default_factory=dict)
    code_root: str = Field(default="", max_length=2000,
                           description="path with the target's code; when given, the walk "
                                       "opens with a static reading and phase 00 consumes it")


class ChainCredentialsBody(BaseModel):
    """The answer to the chain's ask: who may sign in as what. Passwords stay in the
    run's memory, are never logged, and are redacted from every record that echoes."""

    credentials: list[dict]


class ExecuteBody(BaseModel):
    """How a queued run should run.

    `answer` is the plain model reply. `engine` runs the real engine and therefore needs a signed,
    unexpired scope in the same request; the API refuses engine mode without one. `agent` names a
    profile from the agent registry, which bounds the run's tools and joins its instructions.
    `brain` runs the plan-act-verify loop; `orchestrator` runs the multi-agent loop, where the
    planner is whatever model the gateway holds and the registry's matcher assigns each task to a
    profile, with its reasoning recorded.
    """
    mode: Literal["answer", "engine", "security", "brain", "orchestrator"] = "answer"
    scope: dict | None = None
    urls: list[str] | None = None
    agent: str = Field(default="", max_length=64)


class SecurityScopeBody(BaseModel):
    """What the console asks for when someone starts a security run.

    A host, the ports that host is signed for, and how long the authorisation lasts. No credential
    belongs in this body: a run that needs a session pauses and asks for one through the vault.
    """
    host: str = Field(min_length=1, max_length=253)
    ports: list[int] = Field(default_factory=lambda: [443], max_length=32)
    minutes: int = Field(default=120, ge=5, le=1440)
    name: str = Field(default="", max_length=200)


class RunOut(BaseModel):
    id: str
    user_id: str
    goal: str
    status: str
    created_at: str
    updated_at: str


class RunsOut(BaseModel):
    runs: list[RunOut]


class ItemOut(BaseModel):
    id: str
    kind: str
    payload: dict
    ts: str


class RunDetailOut(BaseModel):
    run: RunOut
    items: list[ItemOut]


class AuditEntryOut(BaseModel):
    """One audit entry. The last element of the list is the chain summary, which carries
    `chain_ok` and `broken_at` and no entry fields, so everything here is optional."""

    action: str | None = None
    # the store keeps the detail as JSON text, and this surface passes it through unchanged
    detail: str | dict | None = None
    ts: str | None = None
    hash: str | None = None
    chain_ok: bool | None = None
    broken_at: int | None = None


class AuditOut(BaseModel):
    audit: list[AuditEntryOut]


class ApprovalOut(BaseModel):
    id: str
    user_id: str
    run_id: str | None = None
    tool: str
    capability: str
    target: str | None = None
    reason: str = ""
    status: str
    created_at: str
    decided_at: str | None = None
    decided_by: str | None = None
    note: str | None = None


class ApprovalsOut(BaseModel):
    pending: list[ApprovalOut]
    recent: list[ApprovalOut]


class ApprovalBody(BaseModel):
    decision: Literal["allow", "deny"]
    note: str = Field(default="", max_length=2000)


class ApprovalDecisionOut(BaseModel):
    approval: ApprovalOut


class KeyBody(BaseModel):
    provider: str = Field(min_length=1, max_length=64)
    key: str = Field(min_length=1, max_length=4096)


class ProviderBody(BaseModel):
    provider: str = Field(min_length=1, max_length=64)


class NewProviderBody(BaseModel):
    name: str = Field(min_length=1, max_length=40)
    kind: str = Field(default="openai_compat", max_length=32)
    base_url: str = Field(min_length=1, max_length=400)
    default_model: str = Field(min_length=1, max_length=200)
    api_key_env: str | None = Field(default=None, max_length=100)
    free: bool | None = None
    notes: str | None = Field(default=None, max_length=300)
    price_in_per_mtok: float | None = None
    price_out_per_mtok: float | None = None


class ChainsBody(BaseModel):
    chains: dict[str, list[str]]


class ChatBody(BaseModel):
    message: str = Field(min_length=1, max_length=20000)


class OkOut(BaseModel):
    ok: bool = True


class ThreadBody(BaseModel):
    title: str = Field(default="", max_length=200)


class ThreadMessageBody(BaseModel):
    message: str = Field(min_length=1, max_length=20000)


class TerminalBody(BaseModel):
    argv: list[str] = Field(min_length=1, max_length=64)


class ShellBody(BaseModel):
    command: str = Field(min_length=1, max_length=8000)


class KillBody(BaseModel):
    reason: str = Field(default="", max_length=500)


class RevokeBody(BaseModel):
    reason: str = Field(default="", max_length=500)


class BrainUnderstandBody(BaseModel):
    root: str = Field(default="", max_length=2000,
                      description="directory to read; empty means the repo root")


class BrainPayloadsBody(BaseModel):
    family: str = Field(min_length=1, max_length=40)
    backend: str = Field(default="unknown", max_length=20)
    place: str = Field(default="query", max_length=10)
    waf: str = Field(default="generic", max_length=30)
    os_hint: str = Field(default="unix", max_length=10)
    engine_hint: str = Field(default="", max_length=40)
    evade: bool = True
    max_per_family: int = Field(default=40, ge=1, le=120)


class BrainWafBody(BaseModel):
    url: str = Field(min_length=8, max_length=2000)
    run_id: str = Field(min_length=1, max_length=100,
                        description="the run whose signed scope the probes go under")
    active: bool = True


class BrainBypassBody(BrainWafBody):
    param: str = Field(min_length=1, max_length=200)
    payload: str = Field(min_length=1, max_length=4000)
    waf: str = Field(default="generic", max_length=30)
    max_attempts: int = Field(default=30, ge=1, le=120)
    header_lane: bool = False


class BrainConfirmBody(BaseModel):
    """One candidate, executed: the exploit engine runs the battery against the
    signed scope's target and answers with the verdict and the PoC."""
    run_id: str = Field(min_length=1, max_length=100)
    base_url: str = Field(min_length=1, max_length=2000)
    family: str = Field(min_length=1, max_length=30)
    cwe_id: str = Field(default="", max_length=20)
    place: str = Field(default="query", max_length=10)
    param: str = Field(default="", max_length=200)
    endpoint_path: str = Field(default="", max_length=2000)
    backend: str = Field(default="unknown", max_length=20)
    os_hint: str = Field(default="unix", max_length=10)
    engine_hint: str = Field(default="", max_length=60)
    waf_name: str = Field(default="generic", max_length=30)
    max_attempts: int = Field(default=60, ge=1, le=200)
    title: str = Field(default="", max_length=300)


class BrainVerifyAllBody(BaseModel):
    """The whole ledger: read the code, take every sink as a candidate, take
    every CVE the knowledge base holds against the read stack, execute each.
    max_candidates bounds a short run; zero means the whole list."""
    run_id: str = Field(min_length=1, max_length=100)
    base_url: str = Field(min_length=1, max_length=2000)
    root: str = Field(default="", max_length=2000)
    waf_name: str = Field(default="generic", max_length=30)
    max_attempts: int = Field(default=60, ge=1, le=200)
    max_candidates: int = Field(default=0, ge=0, le=200)
    stop_on_first_confirmed: bool = False


# ---- the application -------------------------------------------------------------

class _RateLimiter:
    """A fixed-window counter per client, in this process, with two tiers.

    The general tier keeps a confused script from hammering the dashboard; the login tier keeps
    a password guesser from running its wordlist through the API. It is per-process state: one
    server process counts its own traffic, which is what a single-box deployment needs, and a
    reverse proxy in front of it still sees the same 429s.

    Both tiers are settable by environment (`SAQR_RATE_LIMIT`, `SAQR_LOGIN_RATE_LIMIT`, per
    minute); `0` turns a tier off. The counters live in one dict keyed by client and window,
    and old windows fall out of the dict as the clock moves.
    """

    def __init__(self, general: int | None = None, login: int | None = None) -> None:
        self.general = int(general if general is not None else
                           os.environ.get("SAQR_RATE_LIMIT", "600"))
        self.login = int(login if login is not None else
                         os.environ.get("SAQR_LOGIN_RATE_LIMIT", "30"))
        self.window = 60.0
        self.hits: dict[tuple[str, int], int] = {}

    def _key(self, request: Request, login_tier: bool) -> tuple[str, int]:
        client = request.client.host if request.client else "unknown"
        name = "login" if login_tier else "api"
        bucket = int(time.time() // self.window)
        return (client + "|" + name, bucket)

    def check(self, request: Request) -> tuple[bool, int, str]:
        """(allowed, remaining, tier). The login tier is checked first: it is the tighter one."""
        path = request.url.path
        login_tier = path.startswith("/api/login")
        limit = self.login if login_tier else self.general
        if limit <= 0:
            return True, -1, "login" if login_tier else "api"
        key = self._key(request, login_tier)
        now_bucket = key[1]
        # the window that just closed is dropped; anything older than the current window is dead
        for stale in [k for k in self.hits if k[0] == key[0] and k[1] < now_bucket]:
            self.hits.pop(stale, None)
        current = self.hits.get(key, 0) + 1
        self.hits[key] = current
        return current <= limit, max(limit - current, 0), "login" if login_tier else "api"


def create_app(db: Database, router=None) -> FastAPI:
    api = Api(db, router=router)
    app = FastAPI(
        title="Saqr AI",
        version="0.1",
        description="The internal Saqr AI API: runs, approvals, models and the chat stream.",
        docs_url="/api/docs",
        openapi_url="/api/openapi.json",
    )

    def session(request: Request) -> User:
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header.lower().startswith("bearer ") else ""
        if not token:
            token = request.cookies.get("nawa_session", "")
        user = api.accounts.resolve(token) if token else None
        if user is None:
            raise HTTPException(status_code=401, detail="sign in first")
        return user

    def _session_kind(request: Request) -> str:
        """How this session was opened, which decides whether the shell may run."""
        header = request.headers.get("authorization", "")
        token = header[7:].strip() if header.lower().startswith("bearer ") else ""
        if not token:
            token = request.cookies.get("nawa_session", "")
        return api.accounts.session_kind(token)

    def fail(status: int, payload: dict) -> None:
        raise HTTPException(status_code=status, detail=str(payload.get("error", "error")))

    limiter = _RateLimiter()

    @app.middleware("http")
    async def rate_limit(request: Request, call_next):
        """Every /api request passes the counter; the pages do not (they are one load)."""
        if not request.url.path.startswith("/api/"):
            return await call_next(request)
        allowed, remaining, tier = limiter.check(request)
        if not allowed:
            return JSONResponse({"error": "rate limit exceeded on " + tier +
                                        ": wait for the next window"}, status_code=429,
                                headers={"retry-after": "60"})
        response = await call_next(request)
        if remaining >= 0:
            response.headers["x-ratelimit-limit"] = str(limiter.login if tier == "login"
                                                         else limiter.general)
            response.headers["x-ratelimit-remaining"] = str(remaining)
        return response

    @app.exception_handler(HTTPException)
    def on_http_error(request: Request, exc: HTTPException) -> JSONResponse:  # noqa: ARG001
        # an error leaves the building: any credential-shaped material inside the detail is
        # masked here, once, at the single door every error response walks through
        return JSONResponse({"error": redact(str(exc.detail))}, status_code=exc.status_code)

    @app.exception_handler(RequestValidationError)
    def on_bad_body(request: Request, exc: RequestValidationError) -> JSONResponse:  # noqa: ARG001
        first = exc.errors()[0] if exc.errors() else {}
        field = ".".join(str(part) for part in first.get("loc", ())[1:]) or "body"
        return JSONResponse({"error": redact(f"{field}: {first.get('msg', 'invalid')}")},
                            status_code=400)

    # ---- auth
    @app.post("/api/login", response_model=LoginOut)
    def login(body: LoginBody, request: Request, response: Response) -> dict:
        status, payload = api.login(body.model_dump(), request.headers.get("user-agent", ""))
        if status != 200:
            fail(status, payload)
        response.set_cookie("nawa_session", payload["token"], httponly=True, samesite="strict", path="/")
        return payload

    @app.post("/api/logout", response_model=OkOut)
    def logout(request: Request, user: User = Depends(session)) -> dict:
        """End the caller's session. The session dependency makes an unauthenticated
        call a 401 before any logout logic runs, and the cookie session — which the
        bearer-only version could never end — ends here too."""
        header = request.headers.get("authorization", "")
        token = (header[7:].strip() if header.lower().startswith("bearer ")
                 else request.cookies.get("nawa_session", ""))
        if token:
            api.accounts.logout(token)
        return {"ok": True}

    @app.get("/api/me", response_model=MeOut)
    def me(user: User = Depends(session)) -> dict:
        return api.me(user)[1]

    # ---- runs
    @app.get("/api/runs", response_model=RunsOut)
    def list_runs(user: User = Depends(session)) -> dict:
        return api.list_runs(user)[1]

    @app.post("/api/runs", response_model=dict, status_code=201)
    def create_run(body: RunBody, user: User = Depends(session)) -> dict:
        status, payload = api.create_run(user, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    @app.get("/api/runs/{run_id}", response_model=RunDetailOut)
    def run_detail(run_id: str, user: User = Depends(session)) -> dict:
        status, payload = api.run_detail(user, run_id)
        if status >= 400:
            fail(status, payload)
        return payload

    @app.get("/api/runs/{run_id}/audit", response_model=AuditOut)
    def run_audit(run_id: str, user: User = Depends(session)) -> dict:
        status, payload = api.run_audit(user, run_id)
        if status >= 400:
            fail(status, payload)
        return payload

    @app.get("/api/runs/{run_id}/stream")
    def run_stream(run_id: str, user: User = Depends(session)) -> StreamingResponse:
        """The run, pushed the moment it moves: status, items, audit rows, one open connection.

        The stream tails the database, not the queue, so whatever writes the run — the worker,
        the brain loop, the orchestrator — arrives here the same way. It opens with a full
        snapshot (the status first, then every item and audit row already on record) and then
        emits only what is new. It ends when the run reaches a settled status, or after
        `SAQR_STREAM_MAX` seconds (default 900); `EventSource` reconnects on its own after that.
        """
        from ..db.runs import NotFound

        try:
            api.runs.get(user, run_id)  # 404 before the stream opens, never inside it
        except NotFound:
            fail(404, {"error": "no such run"})

        settled = {"done", "failed", "canceled", "stopped", "completed", "error"}
        max_seconds = float(os.environ.get("SAQR_STREAM_MAX", "") or 900)

        def events():
            def sse(event: str, data: dict) -> bytes:
                return ("event: " + event + "\ndata: " +
                        json.dumps(data, ensure_ascii=False, default=str) + "\n\n").encode("utf-8")

            seen_items = 0
            seen_audit = 0
            last_status = ""
            last_chain: dict | None = None
            deadline = time.time() + max_seconds
            while True:
                try:
                    run = api.runs.get(user, run_id)
                    items = api.runs.items(user, run_id)
                    audit = api.runs.audit_for(user, run_id)
                except NotFound:
                    yield sse("run.gone", {"error": "the run is no longer visible"})
                    return
                status = str(run.get("status", ""))
                if status != last_status:
                    yield sse("run.status", {"status": status, "goal": run.get("goal", "")})
                    last_status = status
                for item in items[seen_items:]:
                    yield sse("run.item", item)
                seen_items = len(items)
                # audit_for ends with a chain summary that is not an entry; it travels separately
                entries = [a for a in audit if "action" in a]
                chain = next((a for a in audit if "chain_ok" in a), None)
                for entry in entries[seen_audit:]:
                    yield sse("run.audit", entry)
                seen_audit = len(entries)
                if chain is not None and chain != last_chain:
                    yield sse("run.chain", chain)
                    last_chain = chain
                if status in settled or time.time() > deadline:
                    yield sse("run.end", {"status": status})
                    return
                time.sleep(0.5)

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"cache-control": "no-store",
                                          "x-accel-buffering": "no"})

    @app.get("/api/runs/{run_id}/report")
    def run_report(run_id: str, format: Literal["md", "html", "pdf"] = "md",
                   lang: Literal["en", "ar"] = "en", engagement: str = "",
                   store: str = "", user: User = Depends(session)) -> Response:
        """The client-facing document for this run's evidence, built at request time.

        The store is found, not assumed: the engine's flush beside the run first, then an
        explicit `store` path for a scopeproof module store. A store that does not exist, or a
        chain that no longer verifies, is a 404 or a 409 with the reason — never a document
        that looks intact.
        """
        import tempfile

        from ..errors import ReportRefused as Refused
        from ..report_export import build, build_engine_store, to_html, to_markdown, to_pdf

        candidates: list[Path] = []
        if store:
            given = Path(store).expanduser().resolve()
            if not given.is_file():
                raise HTTPException(status_code=404, detail="no evidence store at " + str(given))
            candidates.append(given)
        else:
            home_engine = Path.home() / ".nawa" / "runs" / run_id / "evidence" / "engine-evidence.json"
            if home_engine.is_file():
                candidates.append(home_engine)
            local_engine = REPO / "runs" / run_id / "evidence" / "engine-evidence.json"
            if local_engine.is_file():
                candidates.append(local_engine)
        if not candidates:
            raise HTTPException(status_code=404,
                                detail="this run has no evidence store yet; run it in engine "
                                       "mode first, or pass the store path explicitly")
        errors: list[str] = []
        report = None
        for candidate in candidates:
            try:
                if candidate.suffix == ".json":
                    report = build_engine_store(str(candidate), engagement=engagement or None,
                                                lang=lang)
                else:
                    report = build(str(candidate), engagement=engagement or None, lang=lang)
                break
            except Refused as exc:
                errors.append(str(exc))
        if report is None:
            raise HTTPException(status_code=409, detail=redact("; ".join(errors) or
                                                               "the store refused to export"))
        try:
            if format == "pdf":
                with tempfile.TemporaryDirectory() as tmp:
                    target = Path(tmp) / ("saqr-report-" + run_id + ".pdf")
                    to_pdf(report, target)
                    data = target.read_bytes()
                return Response(content=data, media_type="application/pdf",
                                headers={"content-disposition":
                                         'inline; filename="saqr-' + run_id + '.pdf"'})
            if format == "html":
                return Response(content=to_html(report), media_type="text/html; charset=utf-8")
            return Response(content=to_markdown(report), media_type="text/markdown; charset=utf-8")
        except Refused as exc:
            raise HTTPException(status_code=409, detail=redact(str(exc))) from exc

    @app.get("/api/runs/{run_id}/surface")
    def run_surface(run_id: str, user: User = Depends(session)) -> dict:  # noqa: ARG001
        """The run's own record, as the graph it makes: hosts, paths, facts, findings.

        The store is found the way the report route finds it, restored with its chain
        verified on the way in, and the graph is built only from what this run recorded —
        a node that is not in the evidence is not in the graph.
        """
        from ..tools.recon_tool import surface_from_store
        from ..evidence.store import EvidenceStore

        candidates: list[tuple[Path, Path]] = []
        for root in (Path.home() / ".nawa" / "runs" / run_id / "evidence",
                     REPO / "runs" / run_id / "evidence"):
            source = root / "engine-evidence.json"
            if source.is_file():
                candidates.append((root, source))
        if not candidates:
            raise HTTPException(status_code=404,
                                detail="this run has no evidence store yet; run it in engine "
                                       "mode first")
        errors: list[str] = []
        store = None
        source_used = None
        for root, source in candidates:
            try:
                store = EvidenceStore.restore(root, source)
                source_used = source
                break
            except Exception as exc:  # noqa: BLE001 - a store that will not restore says why
                errors.append(str(exc))
        if store is None:
            raise HTTPException(status_code=409,
                                detail=redact("the store did not restore: " + "; ".join(errors)))
        graph = surface_from_store(store, run_id)
        graph["store"] = str(source_used)
        return graph

    @app.post("/api/runs/{run_id}/execute", status_code=202)
    def execute_run(run_id: str, body: ExecuteBody | None = None,
                    user: User = Depends(session)) -> dict:
        """Queue the run on a worker. The outcome lands in the database, not in this request."""
        status, payload = api.execute_run(user, run_id, body.model_dump() if body else {})
        if status >= 400:
            fail(status, payload)
        return payload

    @app.post("/api/runs/{run_id}/cancel")
    def cancel_run(run_id: str, user: User = Depends(session)) -> dict:
        """Cancel a run. The flag reaches the engine between tasks and on every tool call."""
        status, payload = api.cancel_run(user, run_id)
        if status >= 400:
            fail(status, payload)
        return payload

    # ---- the methodology chain: the 800+ step walk -------------------------
    # The person hands the chain an authorized target; the chain answers with a
    # methodology: code understanding first, then every family the evidence says
    # applies, each step a model call through the run's own router. A step that
    # needs an account stops the chain and names the need; the operator answers
    # and the walk continues from the same step.

    _chain_catalog_cache: list = []          # [Catalog] — loaded once, validated once

    def _chain_catalog():
        if not _chain_catalog_cache:
            from ..chain import load_catalog
            _chain_catalog_cache.append(load_catalog())
        return _chain_catalog_cache[0]

    def _chain_scope_guard(scope):
        """Every step faces the same question: is the target still in the signed scope?

        The walk's steps are model calls; the probes they describe run through the
        run engine's own policy and egress later. This guard is the chain's own
        promise: while the scope is live the walk continues, and a revoked or
        expired scope stops the walk at the next step boundary.
        """
        def guard(step):                 # noqa: ARG001 - the check is the target's, not the step's
            try:
                scope.require_active()
                return True, ""
            except Exception as exc:     # ScopeError and anything the store raises
                return False, str(exc)
        return guard

    @app.get("/api/chain/catalog")
    def chain_catalog(user: User = Depends(session)) -> dict:
        """The methodology's shape: phases, families, the honest step count, and
        the flag vocabulary the walk's applicability gates speak — one source for
        the API and the screen, so neither invents a flag name."""
        from ..chain.models import FLAG_VOCABULARY
        payload = _chain_catalog().stats()
        payload["flag_vocabulary"] = dict(FLAG_VOCABULARY)
        return payload

    @app.post("/api/chain/start", status_code=202)
    def chain_start(body: ChainStartBody, user: User = Depends(session)) -> dict:
        """Start the walk. The target must sit inside a signed scope the caller owns."""
        import uuid as _uuid
        from ..chain import ChainRunner, ModelStepExecutor, chain_registry
        from ..db.scopes import ScopeNotFound, ScopeRefused, ScopeStore

        if router is None:
            fail(503, {"error": "no model router is configured; the chain cannot walk"})
        target = body.target.strip()
        host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
        if not host:
            fail(400, {"error": "the target does not contain a host"})
        if not body.scope_id:
            fail(400, {"error": "the chain requires a scope_id: name the signed scope "
                                "that authorizes this target"})
        try:
            scope = ScopeStore(db).load(user, body.scope_id)
        except (ScopeNotFound, ScopeRefused) as exc:
            fail(404, {"error": "the scope cannot be used: " + str(exc)})
        try:
            scope.require_active()
        except Exception as exc:
            fail(400, {"error": "scope is not usable: " + str(exc)})
        covered = any(
            t.matches(host=host, port=port, method="GET", url=f"https://{host}/")
            for t in scope.targets for port in (80, 443))
        if not covered:
            fail(400, {"error": f"{host} is not inside the scope's targets; the chain "
                                "never walks outside the signed scope"})

        # the reading before the walk: when the operator points at code, the walk
        # opens with facts instead of guesses, exactly the order the methodology fixes
        initial_understanding = ""
        if body.code_root.strip():
            from ..understanding import understand as _understand
            _root = Path(body.code_root.strip()).resolve()
            if not _root.is_dir():
                fail(400, {"error": f"code_root is not a directory: {_root}"})
            try:
                initial_understanding = _understand(_root).synthesis()
            except Exception as exc:  # noqa: BLE001 - a failed reading is recorded, not fatal
                initial_understanding = ""
                _chain_catalog()  # keep the import observed; the note below carries the fact
                initial_understanding = f"code reading failed: {type(exc).__name__}: {exc}"

        run_id = "chain-" + _uuid.uuid4().hex[:12]
        executor = ModelStepExecutor(router)
        runner = ChainRunner(_chain_catalog(), executor,
                             scope_guard=_chain_scope_guard(scope))
        try:
            registry_payload = chain_registry.start(
                run_id, target, runner, notes=body.notes,
                initial_flags=body.initial_flags,
                initial_understanding=initial_understanding)
        except ValueError as exc:
            fail(400, {"error": str(exc)})
        registry_payload["plan_size"] = len(_chain_catalog())
        return registry_payload

    @app.get("/api/chain/{run_id}")
    def chain_status(run_id: str, include_steps: bool = True,
                     user: User = Depends(session)) -> dict:
        """The walk's state: status, cursor, per-step records, and the outstanding ask."""
        from ..chain import chain_registry
        from ..chain.registry import UnknownChainRun
        try:
            return chain_registry.status(run_id, include_steps=include_steps)
        except UnknownChainRun:
            fail(404, {"error": "no such chain run"})

    @app.post("/api/chain/{run_id}/credentials")
    def chain_credentials(run_id: str, body: ChainCredentialsBody,
                          user: User = Depends(session)) -> dict:
        """Answer the chain's ask. The walk resumes at the step that stopped it."""
        from ..chain import chain_registry
        from ..chain.registry import UnknownChainRun
        if not body.credentials:
            fail(400, {"error": "credentials list is empty; the ask stays unanswered"})
        cleaned = []
        for credential in body.credentials[:20]:
            if not isinstance(credential, dict):
                continue
            cleaned.append({"kind": str(credential.get("kind", "")).strip(),
                            "username": str(credential.get("username", "")).strip(),
                            "password": str(credential.get("password", "")),
                            "notes": str(credential.get("notes", "")).strip()})
        if not cleaned:
            fail(400, {"error": "no usable credentials in the list"})
        try:
            was_waiting = chain_registry.provide_credentials(run_id, cleaned)
        except UnknownChainRun:
            fail(404, {"error": "no such chain run"})
        return {"ok": True, "was_waiting": was_waiting,
                "accepted": len(cleaned),
                "note": "passwords are held in the run's memory only, never logged"}

    @app.post("/api/chain/{run_id}/cancel")
    def chain_cancel(run_id: str, user: User = Depends(session)) -> dict:
        """A person's stop: honored at the next step boundary, or inside the wait."""
        from ..chain import chain_registry
        from ..chain.registry import UnknownChainRun
        try:
            chain_registry.cancel(run_id)
        except UnknownChainRun:
            fail(404, {"error": "no such chain run"})
        return {"ok": True, "status": "cancel requested"}

    @app.get("/api/chain/{run_id}/stream")
    def chain_stream(run_id: str, user: User = Depends(session)) -> StreamingResponse:
        """The walk, pushed the moment it moves: the same shape the run stream speaks."""
        from ..chain import chain_registry
        from ..chain.registry import UnknownChainRun
        try:
            chain_registry.status(run_id, include_steps=False)
        except UnknownChainRun:
            fail(404, {"error": "no such chain run"})
        settled = {"completed", "failed", "canceled"}
        max_seconds = float(os.environ.get("SAQR_STREAM_MAX", "") or 900)

        def events():
            def sse(event: str, data: dict) -> bytes:
                return ("event: " + event + "\ndata: " +
                        json.dumps(data, ensure_ascii=False, default=str) + "\n\n").encode("utf-8")

            deadline = time.time() + max_seconds
            last_signature = ""
            while True:
                from ..chain import chain_registry as _reg
                try:
                    status = _reg.status(run_id)
                except UnknownChainRun:
                    yield sse("chain.gone", {"error": "the chain run is no longer visible"})
                    return
                signature = (status["status"] + "|" + str(status["cursor"]) + "|" +
                             str(status.get("needs", "")))
                if signature != last_signature:
                    yield sse("chain.status", {k: status[k] for k in
                                               ("run_id", "status", "cursor", "plan_size",
                                                "phase", "needs", "waiting_step",
                                                "done", "skipped", "failed")})
                    last_signature = signature
                if status["status"] in settled:
                    yield sse("chain.end", {"status": status["status"],
                                            "stopped_because": status["stopped_because"]})
                    return
                if time.time() > deadline:
                    yield sse("chain.timeout", {"error": "stream window closed; reconnect"})
                    return
                time.sleep(1.0)

        return StreamingResponse(events(), media_type="text/event-stream")

    # ---- the agent registry
    @app.get("/api/agents")
    def agents_state(user: User = Depends(session)) -> dict:
        return api.agents_list(user)[1]

    # ---- the knowledge base: the operator's corpus, read-only here
    @app.get("/api/kb/status")
    def kb_status(user: User = Depends(session)) -> dict:  # noqa: ARG001
        from ..knowledge.store import KnowledgeStore

        path = Path(os.environ.get("SAQR_KB_PATH", "") or
                    (REPO / "data" / "knowledge" / "kb.sqlite"))
        if not path.is_file():
            return {"path": str(path), "exists": False, "cve_count": 0, "cwe_count": 0,
                    "by_severity": {}, "complete": False,
                    "note": "no knowledge base yet; the operator runs scripts/kb_refresh.py"}
        store = KnowledgeStore(path)
        try:
            payload = store.status()
        finally:
            store.close()
        payload["exists"] = True
        return payload

    @app.get("/api/kb/cve/search")
    def kb_cve_search(q: str = "", severity: str = "", cwe: str = "", limit: int = 20,
                      exploited: bool = False,
                      user: User = Depends(session)) -> dict:  # noqa: ARG001
        from ..knowledge.store import KnowledgeStore

        path = Path(os.environ.get("SAQR_KB_PATH", "") or
                    (REPO / "data" / "knowledge" / "kb.sqlite"))
        if not path.is_file():
            raise HTTPException(status_code=404, detail="no knowledge base is built yet")
        store = KnowledgeStore(path)
        try:
            rows = store.search_cve(q, severity=severity, cwe_id=cwe, limit=limit,
                                    exploited_only=exploited)
            counts = store.status()
        finally:
            store.close()
        return {"query": q, "results": rows,
                "coverage": {"cve_count": counts["cve_count"],
                             "kev_count": counts.get("kev_count", 0),
                             "kev_date_released": counts.get("kev_date_released", ""),
                             "last_page_at": counts["last_page_at"],
                             "complete": counts["complete"]}}

    @app.get("/api/kb/kev")
    def kb_kev(limit: int = 50, ransomware: bool = False,
               user: User = Depends(session)) -> dict:  # noqa: ARG001
        """CISA's known-exploited catalog as this store holds it, with the feed's own date."""
        from ..knowledge.store import KnowledgeStore

        path = Path(os.environ.get("SAQR_KB_PATH", "") or
                    (REPO / "data" / "knowledge" / "kb.sqlite"))
        if not path.is_file():
            raise HTTPException(status_code=404, detail="no knowledge base is built yet")
        store = KnowledgeStore(path)
        try:
            rows = store.kev_list(limit=limit, ransomware_only=ransomware)
            released = store.get_meta("kev_date_released")
            fetched_at = store.get_meta("kev_fetched_at")
            count = store.kev_count()
        finally:
            store.close()
        if not released:
            raise HTTPException(status_code=404,
                                detail="the KEV catalog is not loaded; the operator runs "
                                       "scripts/kb_refresh.py")
        return {"entries": rows, "total": count, "date_released": released,
                "fetched_at": fetched_at,
                "note": "CISA's catalog: vulnerabilities confirmed exploited in the wild, "
                        "as the feed published it on " + released}

    @app.get("/api/kb/cve/{cve_id}")
    def kb_cve(cve_id: str, user: User = Depends(session)) -> dict:  # noqa: ARG001
        from ..knowledge.store import KnowledgeStore

        path = Path(os.environ.get("SAQR_KB_PATH", "") or
                    (REPO / "data" / "knowledge" / "kb.sqlite"))
        if not path.is_file():
            raise HTTPException(status_code=404, detail="no knowledge base is built yet")
        store = KnowledgeStore(path)
        try:
            record = store.get_cve(cve_id)
        finally:
            store.close()
        if record is None:
            raise HTTPException(status_code=404, detail=cve_id + " is not in the local corpus")
        return record

    @app.get("/api/kb/cwe/{cwe_id}")
    def kb_cwe(cwe_id: str, user: User = Depends(session)) -> dict:  # noqa: ARG001
        from ..knowledge.store import KnowledgeStore

        path = Path(os.environ.get("SAQR_KB_PATH", "") or
                    (REPO / "data" / "knowledge" / "kb.sqlite"))
        if not path.is_file():
            raise HTTPException(status_code=404, detail="no knowledge base is built yet")
        store = KnowledgeStore(path)
        try:
            record = store.get_cwe(cwe_id)
            related = store.cves_for_cwe(cwe_id, limit=10) if record else []
        finally:
            store.close()
        if record is None:
            raise HTTPException(status_code=404, detail=cwe_id + " is not in the catalog")
        record["related_cves"] = related
        return record

    # ---- the attack brain: understand the code, aim the battery, beat the wall
    @app.post("/api/brain/understand")
    def brain_understand(body: BrainUnderstandBody, user: User = Depends(session)) -> dict:
        from ..understanding import understand

        root = (Path(os.environ.get("SAQR_BRAIN_CODE_ROOT", "") or str(REPO))
                if not body.root else Path(body.root).resolve())
        if not root.exists() or not root.is_dir():
            raise HTTPException(status_code=400, detail=f"no such directory: {body.root or root}")
        cm = understand(root)
        out = cm.to_dict()
        out["synthesis"] = cm.synthesis()
        return out

    @app.post("/api/brain/payloads")
    def brain_payloads(body: BrainPayloadsBody, user: User = Depends(session)) -> dict:  # noqa: ARG001
        from ..payloads import generate

        try:
            plan = generate(
                body.family.strip().lower(), backend=body.backend, place=body.place,
                waf=body.waf, os_hint=body.os_hint, engine_hint=body.engine_hint,
                evade=body.evade, max_per_family=min(120, max(1, body.max_per_family)))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return plan.to_dict()

    @app.post("/api/brain/waf/detect")
    def brain_waf_detect(body: BrainWafBody, request: Request,
                         user: User = Depends(session)) -> dict:
        """Detect the wall in front of a URL. The host must be inside a signed
        scope the session's run owns; a URL with no scope behind it is refused,
        because detection is traffic and traffic needs a scope."""
        from ..scope import Scope
        from ..egress import EgressGuard
        from ..waf import detect as waf_detect

        scope = _brain_scope_for(body, request, user)
        guard = EgressGuard(scope, user_agent="SAQR-AI/1.0 (+authorized-scan)",
                            allow_private=bool(getattr(scope, "allow_private", False)))
        profile = waf_detect(body.url, guard.fetch, active=bool(body.active))
        return profile.to_dict()

    @app.post("/api/brain/waf/bypass")
    def brain_waf_bypass(body: BrainBypassBody, request: Request,
                         user: User = Depends(session)) -> dict:
        """The bypass loop for one payload against the wall in front of body.url.
        Same scope rule as detect: no signed scope, no traffic."""
        from ..scope import Scope
        from ..egress import EgressGuard
        from ..waf import attempt_bypasses, detect as waf_detect, header_rotations

        scope = _brain_scope_for(body, request, user)
        guard = EgressGuard(scope, user_agent="SAQR-AI/1.0 (+authorized-scan)",
                            allow_private=bool(getattr(scope, "allow_private", False)))
        profile = waf_detect(body.url, guard.fetch, active=True)
        baseline = _observed_block_status(profile)
        report = attempt_bypasses(body.url, body.param, body.payload,
                                  profile.name or body.waf, guard.fetch,
                                  baseline_status=baseline, control_status=200,
                                  max_attempts=min(120, max(1, body.max_attempts)))
        out = report.to_dict()
        out["baseline_observed"] = baseline
        out["waf_detected"] = profile.to_dict()
        if body.header_lane:
            out["header_lane"] = [a.to_dict() for a in header_rotations(body.url, guard.fetch)]
        return out

    def _brain_scope_for(body, request: Request, user: User):
        """Resolve the signed scope a brain request runs under: the run's own
        recorded scope, restored from its stored document and re-checked for
        activity. A run with no recorded scope, or an expired one, refuses —
        the brain sends traffic, and traffic without a live scope is not ours
        to send."""
        from ..db.scopes import ScopeNotFound, ScopeStore
        from ..scope import Scope

        run_id = getattr(body, "run_id", "") or ""
        if not run_id:
            raise HTTPException(status_code=400,
                                detail="traffic needs a scope: name the run whose scope to use")
        try:
            row = ScopeStore(db).for_run(user, run_id)
        except ScopeNotFound as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        try:
            document = json.loads(row["document"]) if isinstance(row.get("document"), str) \
                else dict(row.get("document") or {})
            scope_obj = Scope.from_dict(document)
            scope_obj.require_active()
        except Exception as exc:  # noqa: BLE001 - a bad scope is a refusal with the reason
            raise HTTPException(status_code=403,
                                detail="scope rejected: " + str(exc)[:200]) from exc
        return scope_obj

    def _observed_block_status(profile) -> int:
        import re as _re
        m = _re.search(r"status (\d{3})", getattr(profile, "blocked_baseline", "") or "")
        return int(m.group(1)) if m else 403

    def _brain_evidence_store(run_id: str, fresh: bool = False):
        """The run's evidence store, restored when it exists. A run with no
        store yet gets one at the run's own evidence path; `fresh` builds a new
        store that will be flushed beside the old one only if the caller
        confirms — the confirm routes keep their own file, confirmation.json,
        so an engine-mode run's chain is never mixed with confirmation work."""
        from ..evidence.store import EvidenceStore

        for root in (Path.home() / ".nawa" / "runs" / run_id / "evidence",
                     REPO / "runs" / run_id / "evidence"):
            source = root / "engine-evidence.json"
            if source.is_file() and not fresh:
                try:
                    return EvidenceStore.restore(root, source)
                except Exception:  # noqa: BLE001 - fall through to a fresh store
                    pass
        root = Path.home() / ".nawa" / "runs" / run_id / "evidence"
        return EvidenceStore(root=root)

    # ---- the exploit engine: execute the candidate, confirm on the wire ---
    @app.post("/api/brain/confirm")
    def brain_confirm(body: BrainConfirmBody, request: Request,
                      user: User = Depends(session)) -> dict:
        from ..scope import Scope  # noqa: F401
        from ..egress import EgressGuard
        from ..exploit import Candidate, ExploitConfirmer, build_poc

        scope_obj = _brain_scope_for(body, request, user)
        guard = EgressGuard(scope_obj, user_agent="SAQR-AI/1.0 (+authorized-scan)",
                            allow_private=bool(getattr(scope_obj, "allow_private", False)))
        store = _brain_evidence_store(body.run_id)
        candidate = Candidate(
            title=body.title or f"{body.family} at {body.base_url}{body.endpoint_path or '/'}",
            family=body.family.strip().lower(), cwe_id=body.cwe_id,
            place=body.place, param=body.param, endpoint_path=body.endpoint_path)
        confirmer = ExploitConfirmer(guard, store, body.run_id,
                                     max_attempts=body.max_attempts)
        confirmation = confirmer.confirm(
            candidate, base_url=body.base_url, backend=body.backend,
            os_hint=body.os_hint, engine_hint=body.engine_hint,
            waf_name=body.waf_name)
        flushed = None
        if confirmation.finding_id:
            flushed = str(store.flush(Path.home() / ".nawa" / "runs" / body.run_id
                                      / "evidence" / "confirmation.json"))
        out = {"confirmation": confirmation.to_dict(), "poc": build_poc(confirmation),
               "evidence_flushed": flushed}
        if confirmation.finding_id:
            from ..report.pack import build_pack
            pack = build_pack(store, [confirmation], run_id=body.run_id)
            out["pack"] = pack.to_dict()
            out["reports"] = {"bugcrowd": pack.items[0].bugcrowd if pack.items else "",
                              "hackerone": pack.items[0].hackerone if pack.items else "",
                              "platform": pack.items[0].platform if pack.items else ""}
        return out

    @app.post("/api/brain/verify-all")
    def brain_verify_all(body: BrainVerifyAllBody, request: Request,
                         user: User = Depends(session)) -> dict:
        """The ledger: read the target's code, take every sink as a candidate,
        take every CVE the knowledge base holds against the read stack, execute
        each one, and answer for all of them. No root, no reading, no ledger."""
        from ..scope import Scope  # noqa: F401
        from ..egress import EgressGuard
        from ..understanding import understand
        from ..exploit import (candidates_from_codemap, cve_candidates_for_stack,
                               verify_all)

        scope_obj = _brain_scope_for(body, request, user)
        root = (Path(os.environ.get("SAQR_BRAIN_CODE_ROOT", "") or str(REPO))
                if not body.root else Path(body.root).resolve())
        if not root.exists() or not root.is_dir():
            raise HTTPException(status_code=400,
                                detail=f"no such directory: {body.root or root}")
        cm = understand(root)
        candidates = candidates_from_codemap(cm)

        kb = None
        kb_path = Path(os.environ.get("SAQR_KB_PATH", "") or
                       (REPO / "data" / "knowledge" / "kb.sqlite"))
        if kb_path.is_file():
            from ..knowledge.store import KnowledgeStore
            kb = KnowledgeStore(kb_path)
            candidates += cve_candidates_for_stack(kb, cm.stack)

        guard = EgressGuard(scope_obj, user_agent="SAQR-AI/1.0 (+authorized-scan)",
                            allow_private=bool(getattr(scope_obj, "allow_private", False)))
        store = _brain_evidence_store(body.run_id)
        ledger = verify_all(
            candidates, base_url=body.base_url, egress=guard, evidence=store,
            run_id=body.run_id, waf_name=body.waf_name,
            max_attempts=body.max_attempts,
            max_candidates=body.max_candidates,
            stop_on_first_confirmed=body.stop_on_first_confirmed)
        flushed = None
        if ledger.rows:
            flushed = str(store.flush(Path.home() / ".nawa" / "runs" / body.run_id
                                      / "evidence" / "confirmation.json"))
        from ..report.pack import build_pack
        pack = build_pack(store, ledger.confirmations, run_id=body.run_id)
        return {"ledger": ledger.to_dict(), "summary": ledger.summary(),
                "candidates_seen": len(candidates), "evidence_flushed": flushed,
                "pack": pack.to_dict()}

    # ---- the runnable skills, as the directory holds them
    @app.get("/api/skills")
    def skills_state(user: User = Depends(session)) -> dict:  # noqa: ARG001
        from ..skills.runnable import discover

        directory = Path(os.environ.get("SAQR_SKILLS_DIR", "") or (REPO / "skills" / "runnable"))
        skills, broken = [], []
        if directory.is_dir():
            for item in discover(directory):
                if item.get("skill") is None:
                    broken.append({"path": item.get("path"), "problem": item.get("problem")})
                    continue
                skill = item["skill"]
                skills.append({"id": str(skill.name), "name": str(skill.name),
                               "version": str(skill.version), "description": str(skill.description),
                               "domain": str(skill.domain), "tools": list(skill.allowed_tools),
                               "inputs": list(skill.inputs), "steps": len(skill.steps),
                               "status": "runnable", "lint": []})
        return {"directory": str(directory), "skills": skills, "broken": broken}

    # ---- the person's switches
    @app.get("/api/system/kill")
    def kill_state(user: User = Depends(session)) -> dict:
        return api.kill_status(user)[1]

    @app.post("/api/system/kill")
    def kill_engage(body: KillBody, user: User = Depends(session)) -> dict:
        status, payload = api.kill_engage(user, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    @app.post("/api/system/kill/clear")
    def kill_clear(user: User = Depends(session)) -> dict:
        status, payload = api.kill_clear(user)
        if status >= 400:
            fail(status, payload)
        return payload

    # ---- approvals
    @app.get("/api/approvals", response_model=ApprovalsOut)
    def list_approvals(user: User = Depends(session)) -> dict:
        return api.list_approvals(user)[1]

    @app.post("/api/approvals/{approval_id}", response_model=ApprovalDecisionOut)
    def decide_approval(approval_id: str, body: ApprovalBody, user: User = Depends(session)) -> dict:
        status, payload = api.decide_approval(user, approval_id, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    # ---- the security module (ScopeProof, vendored)
    @app.get("/api/security")
    def security_state(user: User = Depends(session)) -> dict:  # noqa: ARG001
        return api.security_state()[1]

    @app.get("/api/console")
    def console_state(user: User = Depends(session)) -> dict:  # noqa: ARG001
        """Assets and leads from this machine's evidence stores, each marked backed or not."""
        from ..console import build

        return build()

    @app.post("/api/security/scope", status_code=201)
    def security_scope(body: SecurityScopeBody, user: User = Depends(session)) -> dict:
        """Sign a scope for one host, on the server, as the signed-in user."""
        status, payload = api.sign_security_scope(user, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    # ---- scope registry

    @app.get("/api/scopes")
    def scopes_state(user: User = Depends(session)) -> dict:
        """Every recorded authorization, read from the scopes table."""
        return api.scopes_state(user)[1]

    @app.post("/api/scopes", status_code=201)
    def save_scope(body: dict, user: User = Depends(session)) -> dict:
        """Record a signed authorization. The document is validated by the scope itself, not here."""
        status, payload = api.save_scope(user, body)
        if status >= 400:
            fail(status, payload)
        return payload

    @app.post("/api/scopes/{scope_id}/revoke")
    def revoke_scope(scope_id: str, body: RevokeBody | None = None,
                     user: User = Depends(session)) -> dict:
        """Revoke a stored authorization. Reaches runs that are already in the air."""
        status, payload = api.revoke_scope(user, scope_id, body.model_dump() if body else {})
        if status >= 400:
            fail(status, payload)
        return payload

    # ---- accounts

    @app.get("/api/users")
    def list_users(user: User = Depends(session)) -> dict:
        status, payload = api.list_users(user)
        if status >= 400:
            fail(status, payload)
        return payload

    @app.patch("/api/users/{user_id}")
    def update_user(user_id: str, body: dict, user: User = Depends(session)) -> dict:
        status, payload = api.update_user(user, user_id, body)
        if status >= 400:
            fail(status, payload)
        return payload

    # ---- models
    @app.get("/api/models")
    def models_state(user: User = Depends(session)) -> dict:  # noqa: ARG001
        return api.models_state()[1]

    @app.get("/api/models/discover")
    def discover_models(provider: str, refresh: bool = False,
                        user: User = Depends(session)) -> dict:
        """The live model list for one provider, straight from its own /models endpoint.

        A free key plugged in a minute ago does not need a hand-written model list: the
        provider is asked, and its models are what it says they are — or the honest
        error when it does not answer.
        """
        from ..gateway import catalog

        try:
            return catalog.list_models(provider.strip(), refresh=refresh)
        except KeyError:
            fail(404, {"error": "unknown provider: " + provider})
        except Exception as exc:  # noqa: BLE001 - a dead endpoint is a named failure
            fail(502, {"error": "the provider did not answer: " + str(exc)[:200]})

    @app.post("/api/models/key")
    def save_key(body: KeyBody, user: User = Depends(session)) -> dict:
        status, payload = api.save_key(user, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    @app.post("/api/models/refresh")
    def refresh_models(body: ProviderBody, user: User = Depends(session)) -> dict:
        status, payload = api.refresh_models(user, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    @app.post("/api/models/provider")
    def add_provider(body: NewProviderBody, user: User = Depends(session)) -> dict:
        """Connect any OpenAI-compatible (or native) endpoint, now, without a hand edit."""
        status, payload = api.add_provider(user, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    @app.post("/api/models/chain")
    def save_chains(body: ChainsBody, user: User = Depends(session)) -> dict:
        status, payload = api.save_chains(user, body.model_dump())
        if status >= 400:
            fail(status, payload)
        return payload

    @app.get("/api/login/link", include_in_schema=False)
    def login_link(token: str = "", request: Request = None) -> Response:
        """The launcher's one-time link: one use, then it asks for the owner login."""
        try:
            session, _user = api.accounts.use_login_link(
                token, request.headers.get("user-agent", "") if request else "")
        except Exception:  # noqa: BLE001 - any refusal lands on the login page, with no detail
            return RedirectResponse("/login?link=spent", status_code=303)
        response = RedirectResponse("/", status_code=303)
        response.set_cookie("nawa_session", session, httponly=True, samesite="strict", path="/")
        return response

    # ---- chat, streamed
    @app.post("/api/chat")
    def chat(body: ChatBody, user: User = Depends(session)) -> StreamingResponse:
        return StreamingResponse(
            api.chat_events(user, body.model_dump()),
            media_type="text/event-stream",
            headers={"cache-control": "no-store", "x-accel-buffering": "no"},
        )

    # ---- conversations: kept, so a reload finds them and a restart does not lose them.
    # Renamed: this helper used to shadow the /api/chat route handler of the same name above it.
    def _chat_service():
        from ..chat import Chat

        return Chat(db, router=router)

    @app.get("/api/chat/threads")
    def list_threads(user: User = Depends(session)) -> dict:
        return {"threads": _chat_service().threads(user)}

    @app.post("/api/chat/threads", status_code=201)
    def create_thread(body: ThreadBody, user: User = Depends(session)) -> dict:
        return _chat_service().create(user, body.title)

    @app.get("/api/chat/threads/{thread_id}")
    def read_thread(thread_id: str, user: User = Depends(session)) -> dict:
        from ..chat import ChatError

        try:
            return _chat_service().thread(user, thread_id)
        except ChatError as exc:
            fail(exc.status, {"error": str(exc)})

    @app.delete("/api/chat/threads/{thread_id}")
    def delete_thread(thread_id: str, user: User = Depends(session)) -> dict:
        from ..chat import ChatError

        try:
            return _chat_service().delete(user, thread_id)
        except ChatError as exc:
            fail(exc.status, {"error": str(exc)})

    @app.post("/api/chat/threads/{thread_id}/messages")
    def send_message(thread_id: str, body: ThreadMessageBody,
                     user: User = Depends(session)) -> StreamingResponse:
        from ..chat import ChatError
        from ..commander import Commander

        service = _chat_service()
        try:
            service.thread(user, thread_id)          # 404 before the stream opens
        except ChatError as exc:
            fail(exc.status, {"error": str(exc)})

        # the commander first: the operator's own sentence («التارجت: host ابدأ») is what
        # starts work, and it must answer even when no model is connected yet, because
        # telling the operator how to connect one is exactly what that reply is for.
        commander = Commander(api, service)
        handled = commander.handle(user, thread_id, body.message,
                                   service.messages(user, thread_id))
        if handled:
            def command_events():
                for item in handled:
                    yield ("event: " + item["event"] + "\ndata: " +
                           json.dumps(item["data"], ensure_ascii=False) + "\n\n").encode("utf-8")
            return StreamingResponse(command_events(), media_type="text/event-stream",
                                     headers={"cache-control": "no-store",
                                              "x-accel-buffering": "no"})

        try:
            if service.router is None:
                raise ChatError("no model is connected yet", 409)
        except ChatError as exc:
            fail(exc.status, {"error": str(exc)})

        def events():
            try:
                for item in service.send(user, thread_id, body.message):
                    yield ("event: " + item["event"] + "\ndata: " +
                           json.dumps(item["data"], ensure_ascii=False) + "\n\n").encode("utf-8")
            except ChatError as exc:
                yield ('event: error\ndata: ' + json.dumps({"error": str(exc)}) + "\n\n").encode()

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"cache-control": "no-store",
                                          "x-accel-buffering": "no"})

    # ---- the terminal: the product's own CLI, run as a child process and streamed here
    @app.get("/api/terminal/commands")
    def terminal_commands(user: User = Depends(session)) -> dict:  # noqa: ARG001
        from ..terminal import commands

        return {"commands": commands()}

    @app.get("/api/terminal/history")
    def terminal_history(user: User = Depends(session)) -> dict:
        from ..terminal import Terminal

        return {"runs": Terminal(db).history(user)}

    @app.post("/api/terminal/run")
    def terminal_run(body: TerminalBody, user: User = Depends(session)) -> StreamingResponse:
        from ..terminal import Terminal, TerminalError, check

        try:
            argv = check(body.argv)
        except TerminalError as exc:
            fail(exc.status, {"error": str(exc)})

        def events():
            from ..terminal import run as run_command

            started_at = ""
            code = 0
            output = ""
            command_id = ""
            for event, payload in run_command(argv):
                if event == "start":
                    command_id = payload["id"]
                    started_at = payload["started_at"]
                elif event == "done":
                    code = payload["code"]
                    output = payload["output"]
                yield ("event: " + event + "\ndata: " +
                       json.dumps(payload, ensure_ascii=False) + "\n\n").encode("utf-8")
            if command_id:
                Terminal(db).record(user, command_id, argv, code, output, started_at,
                                    payload.get("ended_at") or started_at)

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"cache-control": "no-store",
                                          "x-accel-buffering": "no"})

    # ---- the system shell: loopback only, owner only, one switch off, everything recorded
    @app.get("/api/shell")
    def shell_state(request: Request, user: User = Depends(session)) -> dict:
        from ..shell import Shell, state

        payload = state()
        payload["owner"] = getattr(user, "role", "") == "owner"
        payload["password_session"] = _session_kind(request) == "password"
        payload["session"] = Shell(db).session(user)
        return payload

    @app.get("/api/shell/history")
    def shell_history(user: User = Depends(session)) -> dict:
        from ..shell import Shell

        return {"commands": Shell(db).history(user)}

    @app.post("/api/shell/run")
    def shell_run(body: ShellBody, request: Request,
                  user: User = Depends(session)) -> StreamingResponse:
        from ..shell import Shell, ShellRefused, events, require

        try:
            require(user, _session_kind(request))
        except ShellRefused as exc:
            fail(exc.status, {"error": str(exc)})
        service = Shell(db)
        session = service.session(user)
        command = body.command

        def stream():
            output = ""
            code = 0
            started_at = session["created_at"]
            ended_at = started_at
            directory = session["cwd"]
            for event, payload in events(command, session["cwd"]):
                if event == "exit":
                    output = payload["output"]
                    code = payload["code"]
                    directory = payload["cwd"]
                    started_at = payload["started_at"]
                    ended_at = payload["ended_at"]
                yield ("event: " + event + "\ndata: " +
                       json.dumps(payload, ensure_ascii=False) + "\n\n").encode("utf-8")
            service.record(user, session["id"], command, session["cwd"], code, output,
                           started_at, ended_at)
            if directory and directory != session["cwd"]:
                service.set_directory(user, session["id"], directory)
            yield ("event: done\ndata: " +
                   json.dumps({"code": code, "cwd": directory}) + "\n\n").encode("utf-8")

        return StreamingResponse(stream(), media_type="text/event-stream",
                                 headers={"cache-control": "no-store",
                                          "x-accel-buffering": "no"})

    # ---- the pages: the built Next.js app at the root, the first pages kept at /legacy
    app.mount("/legacy", StaticFiles(directory=str(STATIC), html=True), name="legacy")

    if WEB_OUT.is_dir():
        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(WEB_OUT / "index.html")

        app.mount("/", StaticFiles(directory=str(WEB_OUT), html=True), name="web")
    else:  # a source checkout with no build yet still serves something real
        @app.get("/", include_in_schema=False)
        def index() -> FileResponse:
            return FileResponse(STATIC / "index.html")

        app.mount("/", StaticFiles(directory=str(STATIC), html=True), name="static")
    return app
