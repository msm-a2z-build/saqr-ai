"""The attack brain's tools: read the code, aim the battery, beat the wall.

Four tools, each honest about what it does and what it does not:

  * code_understand  — static reading of the run's work directory (or a path in
                       it): stack, endpoints, sources, sinks, each stamped with
                       file and line. Nothing executes.
  * payload_generate — the aimed battery for one family (or the reading's whole
                       list), with backend/place/WAF context. Strings and
                       signals only; it sends nothing.
  * waf_detect       — fingerprint the wall in front of a target through the
                       egress guard: passive signs plus the active control pair,
                       with the block answer recorded as the bypass baseline.
  * waf_bypass       — the warp-and-send loop for one payload against the wall:
                       plain, single-operator, composed variants through the
                       gated fetch, verdicts by the diff rule, evidence for every
                       claim. Header rotation runs as its own lane.

Everything network-bound goes through ctx.egress — the same gate every other
tool passes. A tool that could reach around the scope is not a tool, it is a
hole; this file refuses to be one.
"""
from __future__ import annotations

from pathlib import Path

from .base import CallContext, ToolCall, ToolResult, ToolSpec

MAX_BODY = 20000


def _gated_fetch(ctx: CallContext):
    """The run's gated fetch, shaped the way the waf module expects it."""
    if ctx.egress is None:
        return None
    return ctx.egress.fetch


class CodeUnderstandTool:
    spec = ToolSpec(
        name="code_understand",
        description="Static reading of target code: tech stack, declared endpoints with the "
                    "parameters each reads, data sources, dangerous sinks — every fact stamped "
                    "with file and line. Nothing is executed. This is Phase 00's product; the "
                    "payload battery and the injection phases aim from it.",
        capabilities=frozenset({"fs.read"}),
        parameters={"type": "object", "properties": {
            "root": {"type": "string",
                     "description": "directory under the work dir to read (default: the work dir)"},
            "synthesize": {"type": "boolean",
                           "description": "also return the prose synthesis (default true)"},
        }, "required": []},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..understanding import understand

        root_arg = call.args.get("root")
        base = Path(ctx.workdir)
        root = (base / str(root_arg)).resolve() if root_arg else base.resolve()
        # the reading stays inside the run's work dir: the tool reads what the
        # run has, not what the machine has
        if base.resolve() not in root.parents and root != base.resolve():
            return ToolResult(ok=False, error="root must be inside the run's work directory")
        if not root.exists():
            return ToolResult(ok=False, error=f"no such directory: {root}")
        try:
            cm = understand(root)
        except FileNotFoundError as exc:
            return ToolResult(ok=False, error=str(exc))
        data = cm.to_dict()
        if call.args.get("synthesize", True):
            data["synthesis"] = cm.synthesis()
        return ToolResult(
            ok=True, output=data,
            meta={"files": cm.files_scanned, "endpoints": len(cm.endpoints),
                  "sinks": len(cm.sinks), "families": cm.families()})


class PayloadGenerateTool:
    spec = ToolSpec(
        name="payload_generate",
        description="The aimed payload battery for one family — sqli, xss, cmdi, ssti, "
                    "traversal, ssrf, xxe, nosqli, openredirect, headeri, upload, "
                    "deserialization, ldap — shaped by the situation: backend named by error "
                    "shapes, parameter place, WAF in front (mutations composed per its "
                    "strategy), OS hint, template engine. Strings and signals only; this sends "
                    "nothing. Use waf_bypass to send them.",
        capabilities=frozenset({"attack.plan"}),
        parameters={"type": "object", "properties": {
            "family": {"type": "string",
                       "description": "one family, or 'all' for the reading-driven battery"},
            "backend": {"type": "string",
                        "description": "mysql|postgres|mssql|sqlite|oracle|mongodb|unknown"},
            "place": {"type": "string",
                      "description": "query|body|json|header|cookie|path"},
            "waf": {"type": "string", "description": "wall name from waf_detect (default generic)"},
            "os_hint": {"type": "string", "description": "unix|windows"},
            "engine_hint": {"type": "string", "description": "template engine, for ssti"},
            "evade": {"type": "boolean", "description": "compose WAF mutations (default true)"},
            "max_per_family": {"type": "integer", "description": "cap (default 40)"},
        }, "required": ["family"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..payloads import aimed_battery, generate

        family = str(call.args.get("family", "sqli")).lower()
        max_per_family = min(120, max(1, int(call.args.get("max_per_family", 40))))
        waf = str(call.args.get("waf", "generic"))
        kwargs = dict(
            backend=str(call.args.get("backend", "unknown")),
            place=str(call.args.get("place", "query")),
            waf=waf,
            os_hint=str(call.args.get("os_hint", "unix")),
            engine_hint=str(call.args.get("engine_hint", "")),
            evade=bool(call.args.get("evade", True)),
            max_per_family=max_per_family,
        )
        try:
            if family == "all":
                # the reading-driven battery: aim from the code the run holds;
                # without a code map the universal five go out unaimed
                if ctx.workdir is not None:
                    from ..understanding import understand
                    cm = understand(Path(ctx.workdir).resolve())
                else:
                    cm = None
                plans = aimed_battery(cm, None, max_per_family=max_per_family)
                return ToolResult(ok=True,
                                  output={"plans": [p.to_dict() for p in plans]},
                                  meta={"families": [p.family for p in plans],
                                        "count": sum(len(p.payloads) for p in plans)})
            plan = generate(family, **kwargs)
            return ToolResult(ok=True, output=plan.to_dict(),
                              meta={"family": family, "count": len(plan.payloads)})
        except ValueError as exc:
            return ToolResult(ok=False, error=str(exc))


class WafDetectTool:
    spec = ToolSpec(
        name="waf_detect",
        description="Fingerprint the wall in front of a target URL through the egress guard: "
                    "passive signatures (Cloudflare, AWS WAF, Imperva, Akamai, ModSecurity, F5, "
                    "Sucuri, Wallarm, CloudFront) plus an active control pair — one benign probe "
                    "and two malicious-shaped probes. The block answer is recorded as the "
                    "baseline a bypass must beat. The host must be inside the run's scope.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {
            "url": {"type": "string", "description": "absolute http(s) url inside the scope"},
            "active": {"type": "boolean", "description": "send the probe pair (default true)"},
        }, "required": ["url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..waf import detect

        fetch = _gated_fetch(ctx)
        if fetch is None:
            return ToolResult(ok=False, error="no egress guard in context")
        url = str(call.args["url"])
        try:
            profile = detect(url, fetch, active=bool(call.args.get("active", True)))
        except Exception as exc:  # noqa: BLE001 - a wall that crashes detection gets recorded
            return ToolResult(ok=False, error=f"detection failed: {exc}")
        return ToolResult(ok=True, output=profile.to_dict(),
                          meta={"waf": profile.name, "confidence": profile.confidence})


class WafBypassTool:
    spec = ToolSpec(
        name="waf_bypass",
        description="Try to land one payload in one parameter past the detected wall: the plain "
                    "payload, single-operator warps, then two-layer composed warps per the "
                    "wall's strategy — all through the egress guard, one exchange each. A "
                    "bypass is claimed only on evidence: variant below 400, wall baseline at or "
                    "above 400, control below 400. Every attempt names the technique that made "
                    "it. set_header_lane=true also rotates origin-style headers as a separate lane.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {
            "url": {"type": "string", "description": "absolute http(s) url inside the scope"},
            "param": {"type": "string", "description": "the parameter the payload lands in"},
            "payload": {"type": "string", "description": "the payload to land (from payload_generate)"},
            "waf": {"type": "string", "description": "wall name (default generic)"},
            "max_attempts": {"type": "integer", "description": "cap (default 30)"},
            "header_lane": {"type": "boolean", "description": "also rotate origin headers"},
        }, "required": ["url", "param", "payload"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..waf import attempt_bypasses, header_rotations, detect

        fetch = _gated_fetch(ctx)
        if fetch is None:
            return ToolResult(ok=False, error="no egress guard in context")
        url = str(call.args["url"])
        param = str(call.args["param"])
        payload = str(call.args["payload"])
        waf_name = str(call.args.get("waf", "generic"))
        max_attempts = min(120, max(1, int(call.args.get("max_attempts", 30))))

        # the wall's baseline first, so every verdict has its reference point
        profile = detect(url, fetch, active=True)
        baseline = _block_status(profile)

        report = attempt_bypasses(url, param, payload, waf_name, fetch,
                                  baseline_status=baseline, control_status=200,
                                  max_attempts=max_attempts)
        out = report.to_dict()
        out["baseline_observed"] = baseline
        if bool(call.args.get("header_lane", False)):
            out["header_lane"] = [a.to_dict() for a in header_rotations(url, fetch)]
        return ToolResult(
            ok=True, output=out,
            meta={"waf": report.waf, "attempts": len(report.attempts),
                  "bypassed": len(report.bypassed)})


def _block_status(profile) -> int:
    """The wall's observed block status from its profile, 403 as the honest default."""
    baseline = getattr(profile, "blocked_baseline", "") or ""
    import re
    m = re.search(r"status (\d{3})", baseline)
    return int(m.group(1)) if m else 403


class ExploitConfirmTool:
    """The execution-and-confirmation tool: a candidate in, a verdict out.

    This is the tool that turns "possible" into "confirmed" inside a run. The
    engine sends the baseline and the control first, then the aimed battery —
    plain shapes once, the generator's evasion variants when the wall blocks,
    then the mutation warps — every attempt an exchange in the evidence store,
    and the verdict comes from the machine-checkable rules, not from the
    model's reading of a response. A Confirmed finding here cites the attempt
    that landed, with the quote that matched, ready for the PoC and the pack.
    """

    spec = ToolSpec(
        name="exploit_confirm",
        description="Execute a candidate vulnerability and confirm it on the wire, or state "
                    "honestly that it did not land. Sends baseline + control first, then the "
                    "aimed payload battery for the family, judging every response by "
                    "machine-checkable rules against those references. Verdicts: Confirmed "
                    "(exploit-grade on the wire), Strong Evidence (signal only), Needs Manual "
                    "Verification (blocked / needs a listener / exhausted). Every attempt is "
                    "recorded as an exchange; a confirmed verdict is recorded as a finding.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {
            "base_url": {"type": "string", "description": "absolute target url inside the scope"},
            "family": {"type": "string",
                       "description": "one of: sqli nosqli cmdi ssti xss traversal ssrf xxe "
                                      "openredirect headeri ldap deserialization upload"},
            "cwe_id": {"type": "string", "description": "the CWE the candidate maps to (CWE-89...)"},
            "place": {"type": "string",
                      "description": "query | body | json | header | cookie | path (default query)"},
            "param": {"type": "string", "description": "the parameter to inject (default q)"},
            "endpoint_path": {"type": "string", "description": "path after base_url (default '')"},
            "backend": {"type": "string", "description": "mysql | postgres | mssql | sqlite | "
                                                         "oracle | mongodb | unknown"},
            "os_hint": {"type": "string", "description": "unix | windows"},
            "engine_hint": {"type": "string", "description": "template engine hint for ssti"},
            "waf_name": {"type": "string", "description": "wall name from waf_detect (default generic)"},
            "max_attempts": {"type": "integer", "description": "cap on plain attempts (default 60)"},
            "title": {"type": "string", "description": "a name for the candidate"},
        }, "required": ["base_url", "family"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..exploit import Candidate, ExploitConfirmer, build_poc

        if ctx.egress is None:
            return ToolResult(ok=False, error="no egress guard in context")
        family = str(call.args["family"]).strip().lower()
        base_url = str(call.args["base_url"])
        candidate = Candidate(
            title=str(call.args.get("title", "") or f"{family} at {base_url}"),
            family=family,
            cwe_id=str(call.args.get("cwe_id", "") or ""),
            place=str(call.args.get("place", "query") or "query"),
            param=str(call.args.get("param", "") or ""),
            endpoint_path=str(call.args.get("endpoint_path", "") or ""))
        confirmer = ExploitConfirmer(
            ctx.egress, ctx.evidence, ctx.run_id,
            max_attempts=min(200, max(1, int(call.args.get("max_attempts", 60)))))
        confirmation = confirmer.confirm(
            candidate, base_url=base_url,
            backend=str(call.args.get("backend", "unknown") or "unknown"),
            os_hint=str(call.args.get("os_hint", "unix") or "unix"),
            engine_hint=str(call.args.get("engine_hint", "") or ""),
            waf_name=str(call.args.get("waf_name", "generic") or "generic"))
        out = {"confirmation": confirmation.to_dict(), "poc": build_poc(confirmation)}
        return ToolResult(
            ok=True, output=out,
            meta={"verdict": confirmation.verdict, "family": family,
                  "attempts": len(confirmation.attempts),
                  "finding_id": confirmation.finding_id,
                  "confirmed": confirmation.confirmed})
