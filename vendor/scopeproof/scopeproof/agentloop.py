"""The agent loop: plan, call a tool, read the result, decide again.

A brain decides the next action. The action runs as a tool: a full HTTP client,
a shell inside the isolated worker, or headless Chrome for pages that need
JavaScript. The result goes back into the transcript, the brain sees it, and the
loop continues until the brain says it has what it needs or the step budget ends.

Two brains ship here:

  * `ModelBrain` - a local model (Ollama or any OpenAI-compatible server on
    loopback) chooses each tool call as JSON. This is the intended driver.
  * `PolicyBrain` - a result-driven policy that walks the same tools. It exists
    because a machine with no local model still has to be able to run an
    assessment, and because a deterministic brain is what a test can pin down.

Both talk to the same tools, the same egress gate and the same evidence store.
Approval is at the engagement: the authorization reference is checked when the
engagement is loaded, and from then on the agent works inside the scope the
egress proxy enforces on every connection.
"""
from __future__ import annotations

import json
import urllib.parse

from . import active
from . import checks, planner
from .evidence import EvidenceError

TOOL_SCHEMA = [
    {"name": "http",
     "description": "Send one HTTP request to a URL in scope. Any method, headers, body.",
     "args": {"method": "GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS", "url": "absolute URL",
              "headers": "object, optional", "body": "string, optional",
              "follow": "bool, optional", "use_cookies": "bool, optional"}},
    {"name": "shell",
     "description": "Run a shell command inside the isolated worker. Its only network is "
                    "the egress proxy.",
     "args": {"command": "shell command", "timeout": "seconds, optional"}},
    {"name": "browser",
     "description": "Render a URL in headless Chrome and return the DOM.",
     "args": {"url": "absolute URL"}},
    {"name": "finding",
     "description": "Record a finding. Needs evidence ids from earlier steps and a literal "
                    "quote that appears in that evidence.",
     "args": {"title": "...", "severity": "high|medium|low|info", "fact": "...",
              "inference": "...", "remediation": "...", "quote": "...",
              "evidence_ids": ["id"], "url": "optional"}},
    {"name": "finish",
     "description": "Stop and summarise what was established.",
     "args": {"summary": "..."}},
]

SYSTEM = (
    "You are an authorized security tester working inside an engagement whose scope a proxy "
    "enforces on every connection; you cannot leave it. Tools: http, shell, browser, finding, "
    "finish. Work in small steps and read each result before choosing the next action. Record "
    "a finding only when the evidence you cite contains the quote you give. Reply with one "
    "JSON object: {\"thought\": str, \"tool\": str, \"args\": {...}}."
)


def _excerpt(text: str, limit: int = 1200) -> str:
    text = text or ""
    return text if len(text) <= limit else text[:limit] + f"... [{len(text)} bytes]"


class Agent:
    def __init__(self, engagement, store, audit, egress, worker, brain, task: str,
                 max_steps: int = 40, verbose=None):
        self.engagement = engagement
        self.store = store
        self.audit = audit
        self.egress = egress
        self.worker = worker
        self.brain = brain
        self.task = task
        self.max_steps = max_steps
        self.transcript = []
        self.findings = []
        #: findings the evidence store refused, kept so the run can report them
        self.refused = []
        self.verbose = verbose or (lambda line: None)
        self.stopped = ""
        self._by_key = {}

    # ---- tools --------------------------------------------------------
    def _tool_http(self, args: dict) -> dict:
        record = self.egress.fetch(
            args.get("method", "GET"), args.get("url", ""), headers=args.get("headers"),
            body=args.get("body"), follow=bool(args.get("follow")),
            use_cookies=args.get("use_cookies", True))
        if record.get("blocked"):
            return {"blocked": True, "reason": record.get("reason"), "url": args.get("url")}
        passive = checks.run_checks(record) if 200 <= record["status"] < 300 else []
        for finding in passive:
            self._record_finding(finding)
        return {
            "status": record["status"], "url": record["url"],
            "final_url": record.get("final_url"), "evidence_id": record["evidence_id"],
            "headers": [f"{k}: {v}" for k, v in record["resp_headers"]][:25],
            "tls": record.get("tls") or {}, "elapsed_ms": record.get("elapsed_ms"),
            "body_bytes": record.get("body_bytes"), "body": _excerpt(record.get("resp_body")),
            "passive_findings": [f["check_id"] for f in passive],
            "note": record.get("note", ""),
        }

    def _tool_shell(self, args: dict) -> dict:
        return self.worker.shell(args.get("command", "true"), int(args.get("timeout") or 30))

    def _tool_browser(self, args: dict) -> dict:
        result = self.worker.browser(args.get("url", ""))
        return {"exit_code": result.get("exit_code"), "url": result.get("url"),
                "dom": _excerpt(result.get("stdout", ""), 4000),
                "duration_ms": result.get("duration_ms"),
                "error": result.get("error", "")}

    def _tool_finding(self, args: dict) -> dict:
        finding = {
            "check_id": args.get("check_id") or "agent-finding",
            "title": args.get("title", ""), "severity": args.get("severity", "info"),
            "fact": args.get("fact", ""), "inference": args.get("inference", ""),
            "description": args.get("inference", ""), "remediation": args.get("remediation", ""),
            "quote": args.get("quote", ""), "proof_level": "recorded_activity",
            "source": "agent:finding",
            "url": args.get("url") or self._last_url(),
            "evidence_ids": [int(i) for i in (args.get("evidence_ids") or [])],
        }
        try:
            stored = self._record_finding(finding)
        except Exception as exc:  # noqa: BLE001 - the refusal is the answer to the brain
            return {"recorded": False, "refused": str(exc)}
        return {"recorded": True, "id": stored}

    def _last_url(self) -> str:
        for entry in reversed(self.transcript):
            result = entry.get("result") or {}
            if result.get("url"):
                return result["url"]
        return ""

    def _record_finding(self, finding: dict) -> str:
        """One finding per issue per host; a second sighting appends a version."""
        host = urllib.parse.urlsplit(finding.get("url") or "").hostname or ""
        key = (finding.get("check_id"), host, finding.get("title"))
        existing = self._by_key.get(key)
        if existing:
            versions = self.store.finding_versions(existing)
            if versions:
                latest = versions[-1]
                affected = json.loads(latest["affected"] or "[]")
                url = finding.get("url")
                if url and url not in affected:
                    self.store.revise_finding(existing, latest["version"],
                                              {"affected": json.dumps(affected + [url])})
            return existing
        try:
            stored = self.store.add_finding(self.engagement.id, finding)
        except EvidenceError as exc:
            self.refused.append({"check_id": finding.get("check_id"),
                                 "url": finding.get("url"), "reason": str(exc)})
            self.audit.append({"event": "finding_refused",
                               "check": finding.get("check_id"),
                               "url": finding.get("url"), "reason": str(exc)})
            return None
        self._by_key[key] = stored
        finding["id"] = stored
        self.findings.append(finding)
        self.audit.append({"event": "finding", "id": stored, "check": finding.get("check_id"),
                           "severity": finding.get("severity"), "url": finding.get("url")})
        return stored

    # ---- loop ---------------------------------------------------------
    def run(self) -> dict:
        self.audit.append({"event": "agent_start", "task": self.task,
                           "brain": getattr(self.brain, "name", "unknown"),
                           "engagement": self.engagement.id})
        step = 0
        for step in range(1, self.max_steps + 1):
            action = self.brain.next_action(self.transcript, self)
            if not action:
                self.stopped = "the brain had no next step"
                break
            tool = action.get("tool", "")
            args = action.get("args") or {}
            thought = action.get("thought", "")
            self.verbose(f"[{step:02d}] {tool:8} {json.dumps(args)[:180]}")
            if tool == "finish":
                self.stopped = args.get("summary") or "finished"
                self.transcript.append({"step": step, "thought": thought, "tool": "finish",
                                        "args": args, "result": {"summary": self.stopped}})
                self.audit.append({"event": "agent_finish", "step": step,
                                   "summary": self.stopped})
                break
            handler = {"http": self._tool_http, "shell": self._tool_shell,
                       "browser": self._tool_browser, "finding": self._tool_finding}.get(tool)
            if handler is None:
                result = {"error": f"unknown tool {tool!r}"}
            else:
                try:
                    result = handler(args)
                except Exception as exc:  # noqa: BLE001 - a tool error is a result, not a crash
                    result = {"error": f"{type(exc).__name__}: {exc}"}
            self.transcript.append({"step": step, "thought": thought, "tool": tool,
                                    "args": args, "result": result})
            self.audit.append({"event": "agent_step", "step": step, "tool": tool,
                               "args": {k: v for k, v in args.items() if k != "body"},
                               "ok": "error" not in result})
        else:
            self.stopped = f"step budget of {self.max_steps} reached"
        self.audit.append({"event": "agent_stop", "reason": self.stopped,
                           "steps": len(self.transcript), "findings": len(self.findings)})
        return {"task": self.task, "steps": self.transcript, "findings": self.findings,
                "stopped": self.stopped, "brain": getattr(self.brain, "name", "unknown"),
                "egress": self.egress.stats(), "worker": self.worker.describe()}


# ---- brains ------------------------------------------------------------
class PolicyBrain:
    """A result-driven policy over the same tools, for a machine with no model."""

    name = "policy (no local model configured)"

    def __init__(self, seeds, max_pages: int = 10):
        self.seeds = list(seeds)
        self.host = urllib.parse.urlsplit(self.seeds[0]).hostname or ""
        self.queue = list(seeds)
        self.seen = set()
        self.probes = []           # [(test_id, surface, requests, note)]
        self.pending = []          # probe results to analyze: [(test_id, surface, request)]
        self.pages = 0
        self.max_pages = max_pages
        self.used_shell = False
        self.used_browser = False
        self.used_options = False
        self.used_post = False
        self.used_soft404 = False
        self.planned = False
        self.observed = []

    # -- helpers
    def _absorb(self, transcript, agent) -> None:
        """Analyze anything that came back since the last call."""
        while self.pending:
            test_id, surface, request = self.pending[0]
            entry = next((e for e in reversed(transcript)
                          if e.get("tool") == "http"
                          and (e.get("result") or {}).get("url") == request["url"]), None)
            if entry is None:
                return
            self.pending.pop(0)
            result = entry.get("result") or {}
            if result.get("blocked") or not result.get("evidence_id"):
                continue
            record = agent.store.exchange(result["evidence_id"])
            if not record:
                continue
            record["evidence_id"] = result["evidence_id"]
            pairs = [{"request": request, "record": record}]
            for finding in active.analyze(test_id, pairs):
                finding["source"] = f"agent:{test_id}"
                agent._record_finding(finding)
            self.observed.append(active.summary_text("en", test_id, active.summarize(test_id, pairs)))

    def _learn(self, transcript, agent) -> None:
        """Pages read so far: queue their in-scope links and their probes."""
        for entry in transcript:
            if entry.get("tool") != "http":
                continue
            result = entry.get("result") or {}
            if result.get("blocked") or not result.get("evidence_id"):
                continue
            url = result.get("url") or ""
            if url in self.seen:
                continue
            self.seen.add(url)
            self.pages += 1
            record = agent.store.exchange(result["evidence_id"])
            if not record:
                continue
            record["evidence_id"] = result["evidence_id"]
            surface = planner.analyze(record)
            for link in surface.links:
                if link in self.seen or link in self.queue:
                    continue
                if not agent.egress.gate.check(link, "GET").allowed:
                    continue
                self.queue.append(link)
            facts = planner.hints(surface)
            for test_id in ("param-reflection", "param-sqli-error", "open-redirect",
                            "cors-origin", "sensitive-paths"):
                test = active.BY_ID[test_id]
                if not test.applies(surface, facts):
                    continue
                requests = test.build(surface, facts)
                for request in requests:
                    self.probes.append((test_id, surface, request))

    def _soft404(self, agent):
        """All well-known paths came back 200 with the same bytes as the page we
        started from: the server answers unknown paths with its home page."""
        by_url = {}
        for entry in agent.transcript:
            result = entry.get("result") or {}
            if entry.get("tool") != "http" or not result.get("evidence_id"):
                continue
            if not (200 <= (result.get("status") or 0) < 300):
                continue          # a 405 for OPTIONS is not the page body
            by_url.setdefault(result.get("url"), result["evidence_id"])
        seed_id = next((eid for url, eid in by_url.items() if url == self.seeds[0]), None)
        checked = [(url, eid) for url, eid in by_url.items()
                   if any(part in url for part in ("/.git/config", "/.env", "/server-status",
                                                   "/backup.zip"))]
        if not seed_id or len(checked) < 2:
            return None
        seed = agent.store.exchange(seed_id) or {}
        seed_body = seed.get("resp_body") or ""
        same = [url for url, eid in checked
                if (agent.store.exchange(eid) or {}).get("resp_body") == seed_body]
        if len(same) < 2:
            return None
        title = ""
        lowered = seed_body.lower()
        for tag in ("<title>", "<h1"):
            index = lowered.find(tag)
            if index >= 0:
                title = seed_body[index:index + 120].split(">", 1)[-1].split("<")[0].strip()
                break
        quote = (title or seed_body.strip()[:80])[:120]
        if len(quote) < 12:
            return None
        return {"thought": f"{len(same)} unknown paths returned the home page byte for byte; "
                           "that is a soft 404 worth writing down",
                "tool": "finding",
                "args": {
                    "title": "Unknown paths answer 200 with the home page",
                    "severity": "low",
                    "fact": f"{len(same)} paths that do not exist ({', '.join(same[:3])}) "
                            "returned the same body as the home page.",
                    "inference": "A missing page cannot be told from a real one by status code, "
                                 "so monitoring, caching and crawlers treat junk URLs as content, "
                                 "and a future file with the same name would be hard to spot.",
                    "remediation": "Return 404 for paths the application does not serve, and keep "
                                   "the single-page fallback to known routes only.",
                    "quote": quote,
                    "url": same[0],
                    "evidence_ids": [seed_id] + [eid for url, eid in checked if url in same][:2],
                }}

    # -- the decision
    def next_action(self, transcript, agent):
        self._absorb(transcript, agent)
        self._learn(transcript, agent)
        if self.queue and self.pages < self.max_pages:
            url = self.queue.pop(0)
            return {"thought": f"read {url} and learn what it offers",
                    "tool": "http", "args": {"method": "GET", "url": url}}
        if self.probes:
            test_id, surface, request = self.probes.pop(0)
            self.pending.append((test_id, surface, request))
            return {"thought": f"{test_id} on {surface.url}: {request.get('note', '')}",
                    "tool": "http",
                    "args": {"method": request["method"], "url": request["url"],
                             "headers": request.get("headers") or {}}}
        if not self.used_shell:
            self.used_shell = True
            return {"thought": "see how the site answers the worker's own client, for comparison",
                    "tool": "shell",
                    "args": {"command": f"curl -sS -o /dev/null -D - -m 15 "
                                        f"https://{self.host}/ | head -25"}}
        if not self.used_options:
            self.used_options = True
            return {"thought": "ask what methods the host allows before trying any",
                    "tool": "http", "args": {"method": "OPTIONS", "url": self.seeds[0]}}
        if not self.used_post:
            self.used_post = True
            return {"thought": "does a static page accept a POST body, or refuse it cleanly?",
                    "tool": "http", "args": {"method": "POST", "url": self.seeds[0],
                                             "headers": {"Content-Type":
                                                         "application/x-www-form-urlencoded"},
                                             "body": "spx_probe=1"}}
        if not self.used_soft404:
            self.used_soft404 = True
            finding = self._soft404(agent)
            if finding:
                return finding
        if not self.used_browser:
            self.used_browser = True
            return {"thought": "render the first page so JavaScript-rendered content is covered",
                    "tool": "browser", "args": {"url": self.seeds[0]}}
        return {"thought": "report what was established",
                "tool": "finish",
                "args": {"summary": f"read {self.pages} pages and ran "
                                    f"{len(self.seen)} distinct URLs through the tools; "
                                    f"probes: {'; '.join(self.observed[-6:]) or 'none'}"}}


class ModelBrain:
    """A local model picks the next tool call. Same tools, same boundary."""

    def __init__(self, model, max_context_chars: int = 12000):
        self.model = model
        self.name = f"local model ({model.model})"
        self.max_context_chars = max_context_chars

    def next_action(self, transcript, agent):
        if not self.model.available():
            raise RuntimeError("no local model is answering on this machine")
        history = []
        for entry in transcript[-12:]:
            history.append({
                "tool": entry["tool"], "args": entry.get("args"),
                "result": {k: v for k, v in (entry.get("result") or {}).items()
                           if k in ("status", "url", "blocked", "reason", "exit_code",
                                    "stdout", "stderr", "body", "dom", "headers", "recorded")},
            })
        prompt = (f"Task: {agent.task}\n"
                  f"Authorized scope: {[e.host for e in agent.engagement.scope]}\n"
                  f"Tools: {json.dumps(TOOL_SCHEMA)}\n"
                  f"Steps so far: {json.dumps(history)[:self.max_context_chars]}\n"
                  "What is the next single tool call? JSON only.")
        raw = self.model.chat(SYSTEM, prompt)
        return _parse_action(raw)


def _parse_action(raw: str):
    text = (raw or "").strip()
    if text.startswith("```"):
        text = text.split("```")[1] if "```" in text[3:] else text.strip("`")
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < 0:
        return {"thought": "the model did not return JSON", "tool": "finish",
                "args": {"summary": "model returned no action"}}
    try:
        action = json.loads(text[start:end + 1])
    except ValueError:
        return {"thought": "unparseable model output", "tool": "finish",
                "args": {"summary": "model output was not JSON"}}
    if not isinstance(action, dict) or "tool" not in action:
        return {"thought": "model output had no tool", "tool": "finish",
                "args": {"summary": "model output had no tool"}}
    return action
