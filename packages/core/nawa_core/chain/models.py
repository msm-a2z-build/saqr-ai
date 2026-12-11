"""Chain types: the step, the context it reads, the record the run keeps.

The vocabulary of flags is fixed on purpose. A step's applicability is written
against these names, and only these names pass validation — a catalog that
references a flag outside the vocabulary is a broken catalog, and the loader
refuses it instead of skipping steps silently at runtime.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

# The applicability vocabulary. Every `when.flags` / `when.unless` key must be
# one of these; the catalog validation enforces it.
FLAG_VOCABULARY: dict[str, str] = {
    "webapp":       "a web application was confirmed on the target",
    "code":         "source code or a repository for the target is available",
    "api":          "a REST-like API surface was observed",
    "api_docs":     "machine-readable API documentation exists (OpenAPI/Swagger)",
    "graphql":      "a GraphQL endpoint was observed",
    "websocket":    "a WebSocket endpoint was observed",
    "grpc":         "a gRPC service was observed",
    "auth":         "the application has login or registration functionality",
    "auth_jwt":     "JSON Web Tokens are in use",
    "auth_oauth":   "an OAuth2/OIDC flow is in use",
    "auth_saml":    "a SAML flow is in use",
    "accounts":     "at least one account/credential set was provided for the run",
    "mfa":          "multi-factor or OTP verification was observed",
    "forms":        "HTML forms were observed (login, search, contact, ...)",
    "upload":       "a file upload feature was observed",
    "search":       "a search feature was observed",
    "admin_panel":  "an admin or back-office panel was observed",
    "cms_wordpress":"the target runs WordPress",
    "cms_generic":  "the target runs a known CMS (non-WordPress)",
    "framework":    "a server-side framework was identified",
    "spa":          "the front end is a single-page application",
    "js_files":     "JavaScript bundles were collected",
    "subdomains":   "in-scope subdomains were enumerated",
    "endpoints":    "URL endpoints were discovered",
    "params":       "request parameters were collected on discovered endpoints",
    "database_error":"database error text leaked in any response",
    "waf":          "a WAF or rate limiter was detected",
    "rate_limit":   "rate limiting behavior was observed",
    "cloud":        "cloud infrastructure evidence was observed (S3/GCS/Azure blobs, metadata hints)",
    "ci_cd":        "CI/CD infrastructure evidence was observed (Jenkins, GitLab, Actions)",
    "mail":         "mail infrastructure or MX records were observed",
    "payment":      "a payment or billing flow was observed",
    "sso":          "single sign-on was observed",
    "cookies":      "cookies were observed in responses",
    "cache":        "a caching layer (CDN/proxy) was observed",
    "mail_feature": "an email-sending feature was observed (password reset, invites)",
    "docs":         "documentation pages were observed",
    "mobile_api":   "an API consumed by a mobile client was observed",
    "webhook":      "outbound webhook configuration was observed",
}


class ChainError(ValueError):
    """A chain definition or run is invalid; the message says what and where."""


@dataclass
class ChainStep:
    """One prompt in the methodology, with its applicability and its needs."""

    id: str
    phase: int
    family: str
    title: str
    prompt: str
    refs: str = ""                 # CWE / WSTG / methodology references, semicolon list
    when: dict = field(default_factory=dict)        # {"flags": {...}, "unless": {...}}
    accounts: bool = False         # True: the step cannot run without provided accounts
    account_kind: str = ""         # web | api | db | "" (any)
    tools: list[str] = field(default_factory=list)  # informational tool hints
    sets: list[str] = field(default_factory=list)   # flags this step may legitimately set

    def applicable(self, flags: dict) -> bool:
        wanted = (self.when or {}).get("flags", {}) or {}
        for key, value in wanted.items():
            if bool(flags.get(key, False)) != bool(value):
                return False
        forbidden = (self.when or {}).get("unless", {}) or {}
        for key, value in forbidden.items():
            if bool(flags.get(key, False)) == bool(value):
                return False
        return True

    def why_not(self, flags: dict) -> str:
        wanted = (self.when or {}).get("flags", {}) or {}
        missing = [k for k, v in wanted.items() if bool(flags.get(k, False)) != bool(v)]
        forbidden = (self.when or {}).get("unless", {}) or {}
        hit = [k for k, v in forbidden.items() if bool(flags.get(k, False)) == bool(v)]
        reasons = []
        if missing:
            reasons.append("needs " + ", ".join(missing))
        if hit:
            reasons.append("excluded by " + ", ".join(hit))
        return "; ".join(reasons) if reasons else "conditions met"

    def to_dict(self) -> dict:
        return {"id": self.id, "phase": self.phase, "family": self.family,
                "title": self.title, "prompt": self.prompt, "refs": self.refs,
                "when": self.when, "accounts": self.accounts,
                "account_kind": self.account_kind, "tools": self.tools, "sets": self.sets}


@dataclass
class ChainContext:
    """What the chain has learned so far — the only memory a step's prompt carries."""

    target: str
    notes: str = ""                       # what the person asked for, verbatim
    flags: dict = field(default_factory=dict)          # FLAG_VOCABULARY keys -> bool
    understanding: str = ""               # the code-analysis synthesis, Phase 00's product
    findings: list[dict] = field(default_factory=list) # {"title","severity","evidence","step"}
    summaries: list[str] = field(default_factory=list) # one line per completed step
    credentials: list[dict] = field(default_factory=list)  # {"kind","username","password","notes"}
    spend_cents: float = 0.0

    def set_flag(self, key: str, value: bool = True) -> None:
        if key not in FLAG_VOCABULARY:
            raise ChainError(f"unknown flag '{key}' — the vocabulary is fixed, see FLAG_VOCABULARY")
        self.flags[key] = bool(value)

    def add_finding(self, finding: dict, step_id: str) -> None:
        title = str(finding.get("title", "")).strip()
        if not title:
            return
        if any(f.get("title") == title for f in self.findings):
            return                     # a fact said twice is still one fact
        self.findings.append({"title": title,
                              "severity": str(finding.get("severity", "info")),
                              "evidence": str(finding.get("evidence", ""))[:2000],
                              "confidence": str(finding.get("confidence", "unknown")),
                              "step": step_id})

    def known_credentials(self, kind: str = "") -> list[dict]:
        return [c for c in self.credentials
                if not kind or not c.get("kind") or c.get("kind") == kind]

    def digest(self, last_n: int = 12) -> str:
        """The compact history a prompt carries: what was learned, what was found."""
        lines: list[str] = []
        active = [k for k, v in self.flags.items() if v]
        lines.append("Established facts (flags): " + (", ".join(active) if active else "none yet"))
        if self.understanding:
            lines.append("Code understanding so far: " + self.understanding[:1500])
        if self.findings:
            for f in self.findings[-15:]:
                lines.append(f"Finding [{f['severity']}]: {f['title']}")
        tail = self.summaries[-last_n:]
        if tail:
            lines.append("Recent steps: " + " | ".join(tail))
        if self.credentials:
            kinds = ", ".join(sorted({c.get("kind", "?") for c in self.credentials}))
            lines.append(f"Credentials available: {kinds} ({len(self.credentials)} set(s)) — "
                         "do not ask for these again")
        return "\n".join(lines)


@dataclass
class StepRecord:
    """The run's own ledger row for one step — status is a fact, never a claim."""

    id: str
    phase: int
    family: str
    title: str
    status: str = "pending"        # pending|running|done|skipped|failed|blocked_scope
    why: str = ""                  # why skipped/blocked/failed — the record explains itself
    summary: str = ""
    ts: str = field(default_factory=lambda: time.strftime("%Y-%m-%dT%H:%M:%S%z"))
    findings: int = 0
    cost_cents: float = 0.0

    def to_dict(self) -> dict:
        return {"id": self.id, "phase": self.phase, "family": self.family,
                "title": self.title, "status": self.status, "why": self.why,
                "summary": self.summary[:500], "ts": self.ts,
                "findings": self.findings, "cost_cents": round(self.cost_cents, 4)}


@dataclass
class ChainRunState:
    """The whole run's state: where the chain is, what it decided, what it needs."""

    run_id: str
    target: str
    status: str = "queued"         # queued|running|awaiting_credentials|completed|failed|canceled
    phase: str = ""                # current phase name
    cursor: int = 0                # index into the run plan
    plan_size: int = 0
    steps: list[StepRecord] = field(default_factory=list)
    needs: str = ""                # when awaiting_credentials: exactly what is needed
    waiting_step: str = ""         # the step id that stopped the run
    stopped_because: str = ""
    error: str = ""
    events: list[dict] = field(default_factory=list)

    def to_dict(self, include_steps: bool = True) -> dict:
        out = {"run_id": self.run_id, "target": self.target, "status": self.status,
               "phase": self.phase, "cursor": self.cursor, "plan_size": self.plan_size,
               "needs": self.needs, "waiting_step": self.waiting_step,
               "stopped_because": self.stopped_because, "error": self.error,
               "done": sum(1 for s in self.steps if s.status == "done"),
               "skipped": sum(1 for s in self.steps if s.status == "skipped"),
               "failed": sum(1 for s in self.steps if s.status == "failed"),
               "events": self.events[-30:]}
        if include_steps:
            out["steps"] = [s.to_dict() for s in self.steps]
        return out


@dataclass
class StepOutcome:
    """What an executor reports after running one step. `data` is parsed, `raw` is kept."""

    ok: bool
    summary: str = ""
    data: dict = field(default_factory=dict)
    raw: str = ""
    cost_cents: float = 0.0
    error: str = ""
