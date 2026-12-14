"""The policy. Pure functions over an explicit context, default deny.

Deliberately not stored in a table and not editable from a UI: the only way to
change it is a code change or a signed policy file with a new version string.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from .errors import ScopeError
from .scope import Scope, is_forbidden_address

Decision = Literal["allow", "deny", "ask"]

# capability -> baseline decision. Anything not listed here is denied by R-CAPABILITY-UNDECLARED.
CAPABILITY_RULES: dict[str, Decision] = {
    "net.http.read": "allow",
    "net.http.write": "ask",
    # passive DNS reads: queries go to a public resolver about the target's published
    # records — the same trust class as crt.sh, so the same baseline
    "net.dns.read": "allow",
    "fs.read": "allow",
    "fs.write": "ask",
    "shell.exec": "ask",
    "memory.read": "allow",
    "memory.write": "allow",
    "report.write": "allow",
    # a security scan sends traffic at a host and writes findings; it asks every time, and the
    # scope the run was signed with is what bounds it
    "security:scan": "ask",
    # reading a mobile package is a file read with consequences (findings, and the package may be
    # a client's unreleased build), so the exact path is approved every time
    "security:mobile": "ask",
    # a runnable skill is a compound procedure: several requests in one call, so a person approves
    # the skill run by name, the way a scan is approved. The scope is still re-checked per inner
    # request by the tool itself, and the egress guard per byte
    "skill.run": "ask",
}


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    rule: str
    reason: str


class Policy:
    """One instance per run, handed to every task and every agent in it."""

    version = "policy:1"

    def __init__(
        self,
        allowed_tools: set[str] | None = None,
        max_approvals: int | None = None,
        capability_rules: dict[str, Decision] | None = None,
        allow_private: bool = False,
    ) -> None:
        self.allow_private = allow_private
        self.allowed_tools = allowed_tools
        self.max_approvals = max_approvals
        self.capability_rules = {**CAPABILITY_RULES, **(capability_rules or {})}

    def evaluate(self, call, ctx, spec) -> PolicyDecision:
        # 0. the person's switches: the kill switch and the run cancel flag outrank every
        #    rule below, because a stop that arrives while a run is in the air must not be
        #    argued with by a capability baseline.
        for check in getattr(ctx, "live_checks", ()) or ():
            verdict = check()
            if verdict is not None:
                rule, reason = verdict
                return PolicyDecision("deny", rule, reason)

        # 1. unknown tool
        if spec is None:
            return PolicyDecision("deny", "R-TOOL-UNKNOWN", f"no such tool: {call.tool}")
        if self.allowed_tools is not None and call.tool not in self.allowed_tools:
            return PolicyDecision("deny", "R-TOOL-NOT-ENABLED", f"tool not enabled for this run: {call.tool}")

        scope: Scope | None = ctx.scope
        net_caps = {c for c in spec.capabilities if c.startswith("net.")}
        scope_ask = False

        # 2. scope lifecycle, checked before anything network-bound
        if net_caps:
            if scope is None:
                return PolicyDecision("deny", "R-SCOPE-MISSING", "network tool without a scope")
            try:
                scope.require_active()
            except ScopeError as exc:
                return PolicyDecision("deny", "R-SCOPE-INACTIVE", str(exc))

        # 3. argument shape
        if net_caps:
            url = call.args.get("url")
            if not isinstance(url, str) or not url.startswith(("http://", "https://")):
                return PolicyDecision("deny", "R-ARG-INVALID", "network tool needs an absolute http(s) url")
            parts = urlsplit(url)
            host = (parts.hostname or "").lower()
            port = parts.port or (443 if parts.scheme == "https" else 80)
            method = str(call.args.get("method", "GET")).upper()

            # 4. forbidden space, before the scope is even consulted.
            #    A literal address in private or metadata space is refused, and metadata is
            #    never allowed. Private space needs two keys, like the egress boundary: the
            #    runtime flag and the signed scope's own declaration, so a flag on a call
            #    alone cannot open the lab.
            if host.startswith("169.254.") or host in ("metadata.google.internal", "metadata"):
                return PolicyDecision("deny", "R-NET-METADATA", f"metadata endpoint refused: {host}")
            if is_forbidden_address(host) and not (
                    self.allow_private and bool(getattr(scope, "allow_private", False))):
                return PolicyDecision("deny", "R-NET-FORBIDDEN-IP", f"forbidden address: {host}")

            # 5. scope match
            ok, why = scope.permits(host=host, port=port, method=method, url=url)
            if not ok:
                return PolicyDecision("deny", "R-NET-OUT-OF-SCOPE", f"{host}:{port} {method} - {why}")

            # 6. rate and total budget on the scope itself
            ok, why = scope.note_request()
            if not ok:
                return PolicyDecision("deny", "R-SCOPE-RATE", why)

            # 6b. the signed scope can require a person for every request it authorises. The scope
            #     says so; the gate asks, so a field on the registry is not decoration.
            scope_ask = bool(getattr(scope, "approval_required", False))

        # 7. run budget
        if ctx.budget_cents > 0 and ctx.spent_cents >= ctx.budget_cents:
            return PolicyDecision("deny", "R-BUDGET", "run budget exhausted")

        # 8. capability baseline
        caps = sorted(spec.capabilities)
        verdicts = [self.capability_rules.get(c) for c in caps]
        if any(v is None for v in verdicts):
            return PolicyDecision("deny", "R-CAPABILITY-UNDECLARED", f"capability has no rule: {caps}")
        if "deny" in verdicts:
            return PolicyDecision("deny", "R-CAPABILITY-DENY", f"capability denied: {caps}")

        if "ask" in verdicts:
            cap = self.max_approvals
            if cap is not None and ctx.approvals_used >= cap:
                return PolicyDecision(
                    "deny",
                    "R-APPROVAL-LIMIT",
                    f"approval budget spent ({ctx.approvals_used}); failing instead of asking again",
                )
            return PolicyDecision(
                "ask",
                "R-CAPABILITY-ASK",
                f"needs approval: {[c for c in caps if self.capability_rules.get(c) == 'ask']}",
            )

        # 9. explicit allow by capability, unless the signed scope demands a person first
        if scope_ask:
            return PolicyDecision("ask", "R-SCOPE-APPROVAL",
                                  "the signed scope requires a person to approve each request")
        return PolicyDecision("allow", "R-CAPABILITY-ALLOW", f"allowed by capability: {caps}")
