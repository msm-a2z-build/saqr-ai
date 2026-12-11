"""A runnable skill, reachable as a tool from an engine run.

A skill is a procedure the engine can execute: declared steps over gated tools with a proof
condition that is evaluated on real records, not prose it reads. This tool is the bridge between
the run's funnel and `skills/runnable/`: the policy sees one `run_skill` call, and everything the
skill does inside is bounded by the same scope the run was signed with — HTTP through the run's
egress guard with every exchange recorded in the run's own evidence store, security tools through
the vendored module's dispatcher with its own gate, and web3 checks through the intel module.

Two things this tool will not do:

  * it will not carry a non-passive method inside a skill step: the funnel evaluated one call
    (this one), so a POST from inside a skill step would be traffic no approval ever named. The
    refusal says so, and the shipped skills are all GET/HEAD procedures anyway;
  * it will not run a skill whose own lint fails, and it will not invent inputs: a missing input
    is a refusal that names what is missing.
"""
from __future__ import annotations

import urllib.parse
from pathlib import Path

from .base import CallContext, ToolCall, ToolResult, ToolSpec

#: what an inner skill step may send without passing the per-call approval funnel itself
SKILL_METHODS = ("GET", "HEAD")


class SkillRunTool:
    spec = ToolSpec(
        name="run_skill",
        description=(
            "Run a runnable skill by name against a target: a declared procedure of gated steps "
            "(HTTP GET/HEAD and the security tool dispatcher) whose proof condition is evaluated "
            "on real records. Findings cite the exchanges they came from. The target is the "
            "site root when the skill sends HTTP."
        ),
        capabilities=frozenset({"skill.run"}),
        parameters={
            "type": "object",
            "properties": {
                "skill": {"type": "string",
                          "description": "the skill's name, for example security-headers"},
                "target": {"type": "string",
                           "description": "the site the skill works on, for example https://host"},
                "inputs": {"type": "object",
                           "description": "the skill's other declared inputs, by name"},
            },
            "required": ["skill"],
        },
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..skills import runnable

        name = str(call.args.get("skill") or "").strip()
        if not name:
            return ToolResult(ok=False, error="this tool needs the name of a runnable skill")
        root = Path(__file__).resolve().parents[4]
        path = root / "skills" / "runnable" / (name if name.endswith(".yaml") else name + ".yaml")
        if not path.is_file():
            return ToolResult(ok=False,
                              error="no runnable skill named " + name + " (the runnable directory "
                                    "is skills/runnable/, not the prose catalogue)")
        try:
            skill = runnable.load(path)
        except runnable.SkillRunError as exc:
            return ToolResult(ok=False, error="the skill does not load: " + str(exc)[:240])
        warnings = runnable.lint(skill)
        if warnings:
            return ToolResult(ok=False, error="the skill fails its own lint: " +
                              "; ".join(warnings)[:400])

        if ctx.egress is None:
            return ToolResult(ok=False, error="no egress guard in context")
        if any(str((step or {}).get("tool") or "") == "http" for step in skill.steps) \
                and ctx.scope is None:
            return ToolResult(ok=False, error="a skill that sends HTTP needs the run's signed "
                              "scope in context; there is no scope to check a target against")

        methods = {str((step or {}).get("method") or "GET").upper() for step in skill.steps}
        wider = methods - set(SKILL_METHODS)
        if wider:
            return ToolResult(ok=False, error="the skill asks for " + ", ".join(sorted(wider)) +
                              ", which a skill step may not send: the funnel evaluated one call "
                              "(this one), so a non-passive method inside a step would be traffic "
                              "no approval ever named")

        inputs = {str(k): v for k, v in (call.args.get("inputs") or {}).items()}
        target = str(call.args.get("target") or inputs.get("target") or "").strip()
        if target:
            # skills build their own paths ("{target}/.env"), so a trailing slash would produce
            # "//.env" and two records for one fact
            inputs.setdefault("target", target.rstrip("/"))

        missing, _ = runnable.required_inputs(skill, inputs)
        if missing:
            return ToolResult(ok=False, error="this skill needs inputs: " + ", ".join(missing))

        def fetch(url: str, headers: dict, method: str = "GET") -> dict:
            # the funnel saw one call (this tool), so the scope's own rules are re-checked here,
            # per inner request, and the request is counted against the scope's rate limits —
            # otherwise five inner requests would cost the scope one
            if ctx.scope is not None:
                parts = urllib.parse.urlsplit(url)
                host = (parts.hostname or "").lower()
                port = parts.port or (443 if parts.scheme == "https" else 80)
                ok, why = ctx.scope.permits(host=host, port=port, method=method, url=url)
                if not ok:
                    raise runnable.Refused("the scope refused " + method + " " + url + ": " + why)
                counted, rate_why = ctx.scope.note_request()
                if not counted:
                    raise runnable.Refused("the scope's rate limit refused " + url + ": " + rate_why)
            resp = ctx.egress.fetch(method, url, headers=dict(headers or {}))
            exchange_id = None
            if ctx.evidence is not None:
                exchange_id = ctx.evidence.record_exchange(
                    run_id=ctx.run_id, method=method, url=url,
                    status=resp.status if resp.ok else 0,
                    headers=dict(resp.headers or {}), body=resp.text,
                    refused_reason=resp.refused_reason)
            if not resp.ok:
                raise runnable.Refused("the egress guard refused " + method + " " + url + ": " +
                                       str(resp.refused_reason or "no response"))
            return {"status": resp.status,
                    "resp_headers": list(dict(resp.headers or {}).items()),
                    "resp_body": resp.text, "body_bytes": len(resp.text),
                    "body_sha256": resp.body_sha256, "evidence_id": exchange_id,
                    "final_url": resp.final_url, "redirect_blocked": False,
                    "note": "one " + method + " inside the run's scope, recorded in the run's "
                            "evidence"}

        def web3_dispatch(step_call: dict, web3_target: str) -> dict:
            from ..security import web3

            # the run's own gate goes with the dispatch: web3 intel sends its
            # bytes through the same scope this run signed, and sends nothing
            # without one
            web3.EGRESS = ctx.egress
            try:
                return web3.run_step({"args": dict((step_call or {}).get("args") or {})},
                                     web3_target)
            finally:
                web3.EGRESS = None

        tool_dispatch = self._dispatcher(ctx, inputs.get("target") or "")
        if tool_dispatch is None:
            def tool_dispatch(entry, step):
                # a refusal the record shows, not a silent nothing: the skill's other steps still
                # ran, and this one says exactly what it lacked
                return {"ok": False, "records": [], "findings": [],
                        "why": "this step needs the security tool dispatcher: the run carries no "
                               "signed scope to build an engagement from, the target is unknown, "
                               "or the vendored module is absent"}

        try:
            result = runnable.run(skill, inputs, fetch=fetch, dispatch=web3_dispatch,
                                  tool_dispatch=tool_dispatch, emit=lambda *_: None)
        except runnable.SkillRunError as exc:
            return ToolResult(ok=False, error="the skill did not run: " + str(exc)[:240])

        filed = self._file_findings(ctx, result.get("findings") or [])
        return ToolResult(
            ok=True,
            output={
                "skill": result.get("skill"), "version": result.get("version"),
                "steps": result.get("steps") or [], "proof_met": bool(result.get("proof_met")),
                "proof_why": str(result.get("proof_why") or ""),
                "compare_why": str(result.get("compare_why") or ""),
                "ran": result.get("ran"), "total_steps": result.get("total_steps"),
                "findings": result.get("findings") or [],
                "facts_filed": filed,
                "records": len(result.get("records") or []),
            },
            meta={"skill": str(result.get("skill") or name),
                  "proof_met": bool(result.get("proof_met")),
                  "findings": len(result.get("findings") or []),
                  "records": len(result.get("records") or [])},
        )

    # ---- the pieces, each honest about what it can reach ------------------------------------

    def _dispatcher(self, ctx: CallContext, target: str):
        """The vendored module's dispatcher for a skill's nmap/nuclei/httpx/subfinder steps.

        It exists only where the run carries a signed scope: the engagement is built from that
        scope and can never be wider, the vendor store sits beside the security module's evidence,
        and each tool call asks the run's own approval callback. A run without a scope, or a
        target nobody named, gets None and the step refuses with that reason — it does not run.
        """
        if ctx.scope is None or not target:
            return None

        import sys

        root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))

        try:
            from ..security.playbook_run import make_dispatch
            from ..security.runner import engagement_from_scope
        except Exception:  # noqa: BLE001 - without the module the step refuses, honestly
            return None

        try:
            engagement = engagement_from_scope(ctx.scope, ctx.run_id)
        except Exception as exc:  # noqa: BLE001 - a scope that builds no engagement says why
            self._why = "the scope builds no engagement: " + str(exc)[:160]
            return None

        from ..security.bridge import evidence_path

        path = Path(evidence_path())
        path.parent.mkdir(parents=True, exist_ok=True)
        from scopeproof.audit import AuditLog
        from scopeproof.evidence import Store
        from scopeproof.scope import ScopeGate

        store = Store(str(path))
        audit = AuditLog(str(path.parent / "audit.jsonl"))

        def approver(name: str, args: dict) -> bool:
            if ctx.approval is None:
                return False
            probe = ToolCall(tool=name, args=dict(args or {}))
            return bool(ctx.approval(probe, "the skill's " + name + " step", probe.action_hash()))

        return make_dispatch(str(target), data_dir=str(path.parent), approver=approver,
                             gate=ScopeGate(engagement), store=store, audit=audit,
                             emit=lambda *_: None)

    def _file_findings(self, ctx: CallContext, findings: list) -> list:
        """Every finding becomes a fact in the run's evidence, citing the exchange it came from.

        A finding with no exchange behind it (a tool run's own output, kept in the vendor store)
        is filed as an inference that names where its proof lives, never as an observed fact.
        """
        if ctx.evidence is None:
            return []
        filed = []
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            statement = str(finding.get("fact") or finding.get("title") or "")[:500]
            if not statement:
                continue
            exchange_id = ((finding.get("evidence") or {}).get("exchange_id")
                           if isinstance(finding.get("evidence"), dict) else None)
            try:
                if exchange_id:
                    fact_id = ctx.evidence.add_fact(ctx.run_id, statement, source_exchange_id=str(exchange_id))
                else:
                    fact_id = ctx.evidence.add_fact(
                        ctx.run_id,
                        statement + " (proof: the " + str(finding.get("source") or "tool")
                        + " tool run's own records, not an HTTP exchange in this store)",
                        kind="inference", proof_level="inferred")
                filed.append(fact_id)
            except Exception:  # noqa: BLE001 - a fact that cannot cite its proof is not filed
                continue
        return filed
