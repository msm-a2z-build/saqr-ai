"""Research tools the planned agents were waiting for: variants, code audit, bounded fuzzing.

Each one is honest about what it is:

  * cve_variants  reads a CVE record from the knowledge base and derives variant probes from the
                  record's own words — paths it names, parameters it names, and the probe classes
                  its CWE implies. It derives hypotheses; an exchange proves one.
  * code_scan     a pattern audit over the run's work directory: declared vulnerable shapes
                  (injection sinks, hardcoded credentials, disabled TLS) with the file and line
                  that matched. It is not taint analysis, and it says so in every answer.
  * fuzz_probe    a bounded, same-origin, GET-only probe set sent through the egress guard, one
                  exchange per request, with anomalies named against the baseline. No coverage
                  guidance, no crash triage — a bounded probe, stated as one.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

from .base import CallContext, ToolCall, ToolResult, ToolSpec

#: CWE id -> the probe classes the weakness class implies. Each entry is derived from the
#: weakness's own definition, not from a hunch; the tool names the CWE it reasoned from.
CWE_PROBES = {
    "CWE-79": [{"class": "reflection", "how": "send a harmless marker as the parameter and look "
                "for it in the response body, then look for it unescaped"}],
    "CWE-89": [{"class": "error-based", "how": "append a single quote to the parameter and read "
                "the error surface; a database error quoting the input is a signal"}],
    "CWE-22": [{"class": "traversal", "how": "depth variants of ../ against the parameter and "
                "look for a file body instead of the app's answer"}],
    "CWE-639": [{"class": "reference swap", "how": "substitute a neighbouring identifier in the "
                "parameter and compare the two answers; needs two accounts and a person"}],
    "CWE-918": [{"class": "ssrf", "how": "point the URL parameter at a host the run controls and "
                "watch for the fetch; a Collaborator-style listener is a person's job"}],
    "CWE-614": [{"class": "cookie scope", "how": "read Set-Cookie on the insecure origin and look "
                "for a missing host restriction"}],
    "CWE-98": [{"class": "header injection", "how": "CRLF sequences in parameters that land in "
                "response headers, read from the exchange"}],
}
DEFAULT_PROBE = [{"class": "behavioural", "how": "compare the parameter's answer under harmless "
                 "mutations (type changes, extra characters) and name what actually changed"}]

#: the pattern audit's own rule set. A row is a shape a person checks, with the CWE it implies;
#: it is never a verdict on its own.
CODE_PATTERNS = [
    {"name": "hardcoded-aws-key", "cwe": "CWE-798", "severity": "critical",
     "pattern": re.compile(r"AKIA[0-9A-Z]{16}")},
    {"name": "hardcoded-private-key", "cwe": "CWE-321", "severity": "critical",
     "pattern": re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")},
    {"name": "password-literal", "cwe": "CWE-798", "severity": "high",
     "pattern": re.compile(r"(?i)(password|passwd|secret)\s*[=:]\s*[\"'][^\"']{6,}[\"']")},
    {"name": "sql-string-concat", "cwe": "CWE-89", "severity": "high",
     "pattern": re.compile(r"(?i)(SELECT|INSERT|UPDATE|DELETE)[^;\n]{0,120}?(\+\s*\w|\%\s*\(|\bf\"\s*SELECT|\$\{\w+\})")},
    {"name": "shell-true", "cwe": "CWE-78", "severity": "high",
     "pattern": re.compile(r"shell\s*=\s*True")},
    {"name": "eval-exec", "cwe": "CWE-95", "severity": "high",
     "pattern": re.compile(r"(?<![\w.])((?:os\.)?system\s*\(|eval\s*\(|exec\s*\()")},
    {"name": "unsafe-deserialization", "cwe": "CWE-502", "severity": "high",
     "pattern": re.compile(r"(pickle\.loads|yaml\.load\s*\((?![^)]*Loader))")},
    {"name": "tls-verification-off", "cwe": "CWE-295", "severity": "high",
     "pattern": re.compile(r"verify\s*=\s*False|InsecureRequestWarning")},
    {"name": "weak-hash-for-password", "cwe": "CWE-327", "severity": "medium",
     "pattern": re.compile(r"(?i)(hashlib\.(md5|sha1)|MD5\()\s*\(*\s*(password|passwd|pwd)")},
    {"name": "innerHTML-assignment", "cwe": "CWE-79", "severity": "medium",
     "pattern": re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML")},
    {"name": "random-as-token", "cwe": "CWE-338", "severity": "medium",
     "pattern": re.compile(r"(?i)(random\.random|Math\.random)[^\n]{0,60}(token|secret|session|key)")},
]
SCAN_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".php", ".rb", ".java", ".go",
                 ".yaml", ".yml", ".json", ".env", ".sh", ".html")
#: the bounded probe set: seven classes, each a harmless shape a real fuzzer would send first.
FUZZ_CLASSES = [
    ("format-string", "%s%s%s%n"),
    ("oversize", "A" * 256),
    ("special-chars", "'\";<>;&"),
    ("traversal", "../../etc/passwd"),
    ("template-inject", "{{7*7}}"),
    ("null-byte", "%00"),
    ("unicode", "\\u0000\\uffff"),
]


def _kb_record(cve_id: str):
    from ..knowledge.store import KnowledgeStore

    root = Path(__file__).resolve().parents[4]
    path = Path(os.environ.get("SAQR_KB_PATH", "") or (root / "data" / "knowledge" / "kb.sqlite"))
    if not path.is_file():
        return None, "no knowledge base at " + str(path)
    store = KnowledgeStore(path)
    try:
        return store.get_cve(cve_id), None
    finally:
        store.close()


class CveVariantsTool:
    spec = ToolSpec(
        name="cve_variants",
        description="Read one CVE's record from the local knowledge base and derive the variant "
                    "probes its own words and CWE imply: named paths, named parameters, and the "
                    "probe classes the weakness class carries. Hypotheses, each marked as one.",
        capabilities=frozenset({"memory.read"}),
        parameters={"type": "object", "properties": {
            "cve_id": {"type": "string", "description": "the CVE id, e.g. CVE-2024-1234"},
            "url": {"type": "string", "description": "optional: the live URL the plan aims at; "
                    "when given, named paths and parameters are rendered against it"},
        }, "required": ["cve_id"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        cve_id = str(call.args.get("cve_id") or "").strip().upper()
        if not cve_id.startswith("CVE-"):
            return ToolResult(ok=False, error="the id must look like CVE-YYYY-NNNN")
        record, error = _kb_record(cve_id)
        if error:
            return ToolResult(ok=False, error=error)
        if record is None:
            return ToolResult(ok=False, error=cve_id + " is not in the local corpus; absence "
                              "in the store is not evidence of absence in the world")

        text = record["description"] or ""
        # a path-shaped string anywhere in the record's words: the record may say "on the
        # /admin/export path" or "the /admin/export endpoint", so the order is not assumed
        paths = sorted({m for m in re.findall(r"(?<![\w.])(/[A-Za-z0-9_][A-Za-z0-9_\-./]{1,60})", text)
                        if not m.endswith(".")})
        params = sorted({m.lower() for m in re.findall(
            r"(?i)(?:parameter|param|field|argument)\s+[\"'`]?([a-zA-Z_][a-zA-Z0-9_]{1,30})",
            text)} | {m.lower() for m in re.findall(
            r"(?i)[\"'`]?([a-zA-Z_][a-zA-Z0-9_]{1,30})[\"'`]?\s+(?:parameter|param|field|argument)",
            text)})
        cwes = record.get("cwe_ids") or []
        probe_plan = []
        for cwe in cwes[:4]:
            for entry in CWE_PROBES.get(cwe.upper(), DEFAULT_PROBE):
                probe_plan.append({"class": entry["class"], "how": entry["how"],
                                   "cwe": cwe, "basis": "the weakness class's own definition"})
        if not probe_plan:
            probe_plan = [{"class": e["class"], "how": e["how"], "cwe": None,
                           "basis": "no CWE mapping on the record; the generic behavioural set"}
                          for e in DEFAULT_PROBE]

        live_url = str(call.args.get("url") or "").rstrip("/")
        aims = []
        if live_url:
            for named in paths[:12]:
                aims.append(live_url + named)
        return ToolResult(ok=True, output={
            "cve": cve_id, "known_exploited": record.get("known_exploited", False),
            "severity": record.get("severity"), "cvss_score": record.get("cvss_score"),
            "cwe_ids": cwes,
            "named_paths": paths, "named_parameters": params,
            "probe_plan": probe_plan,
            "candidate_urls": aims,
            "note": "derived from the record's own words and CWE mapping; a variant is a "
                    "hypothesis until an exchange in the run's evidence proves it",
        })


class CodeScanTool:
    spec = ToolSpec(
        name="code_scan",
        description="Pattern audit over the run's work directory: declared vulnerable shapes "
                    "(hardcoded credentials, injection sinks, disabled TLS, weak hashing) with "
                    "the file, line and snippet that matched, each carrying the CWE it implies. "
                    "A pattern row is a shape to check, not a verdict.",
        capabilities=frozenset({"fs.read"}),
        parameters={"type": "object", "properties": {
            "path": {"type": "string", "description": "a directory or file inside the run's "
                     "work directory (default: the whole workdir)"},
            "max_files": {"type": "integer", "description": "cap on files read (default 200)"},
        }},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        root = (ctx.workdir / str(call.args.get("path") or "")).resolve() \
            if call.args.get("path") else Path(ctx.workdir).resolve()
        # the audit reads the run's own workdir and nothing else: a repository outside it is
        # outside the run, whatever the arguments say
        workdir = Path(ctx.workdir).resolve()
        if not str(root).startswith(str(workdir)):
            return ToolResult(ok=False, error="the scan reads the run's work directory only; "
                              + str(root) + " is outside it")
        if not root.exists():
            return ToolResult(ok=False, error="nothing to scan at " + str(root))

        max_files = max(1, min(int(call.args.get("max_files") or 200), 1000))
        rows, files_scanned, truncated = [], 0, False
        candidates = sorted(root.rglob("*")) if root.is_dir() else [root]
        for path in candidates:
            if files_scanned >= max_files:
                truncated = True
                break
            if not path.is_file() or path.suffix.lower() not in SCAN_SUFFIXES:
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            files_scanned += 1
            for number, line in enumerate(lines, start=1):
                for spec in CODE_PATTERNS:
                    match = spec["pattern"].search(line)
                    if match:
                        rows.append({
                            "file": str(path.relative_to(workdir)),
                            "line": number,
                            "pattern": spec["name"],
                            "cwe": spec["cwe"], "severity": spec["severity"],
                            "snippet": line.strip()[:160],
                        })
        rows.sort(key=lambda row: (row["file"], row["line"]))
        by_severity: dict[str, int] = {}
        for row in rows:
            by_severity[row["severity"]] = by_severity.get(row["severity"], 0) + 1
        return ToolResult(ok=True, output={
            "scanned_root": str(root.relative_to(workdir)) if root != workdir else ".",
            "files_scanned": files_scanned, "matches": rows, "match_count": len(rows),
            "by_severity": by_severity, "truncated": truncated,
            "patterns": len(CODE_PATTERNS),
            "note": "a pattern audit, not taint analysis: a row says a shape a person checks "
                    "exists at that line; whether it is reachable decides nothing here",
        })


class FuzzProbeTool:
    spec = ToolSpec(
        name="fuzz_probe",
        description="Bounded same-origin GET probing: send a fixed set of harmless payload "
                    "classes at one URL's parameter through the egress guard, one exchange per "
                    "request, and name what answered differently from the baseline. No coverage "
                    "guidance and no crash triage; a bounded probe, stated as one.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {
            "url": {"type": "string"},
            "param": {"type": "string", "description": "the query parameter to vary"},
            "max_requests": {"type": "integer", "description": "cap on probes (1-14, default 8)"},
        }, "required": ["url", "param"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from urllib.parse import urlencode, urlsplit, urlunsplit, parse_qsl

        if ctx.egress is None:
            return ToolResult(ok=False, error="no egress guard in context")
        url = str(call.args["url"])
        param = str(call.args["param"])
        if ctx.scope is None:
            return ToolResult(ok=False, error="probing sends traffic, so it needs the run's "
                              "signed scope in context")

        parts = urlsplit(url)
        if not parts.scheme or not parts.hostname:
            return ToolResult(ok=False, error="the url must be absolute")
        existing = parse_qsl(parts.query, keep_blank_values=True)
        if param not in [k for k, _v in existing]:
            existing.append((param, ""))

        def render(value: str) -> str:
            query = urlencode([(k, value if k == param else v) for k, v in existing])
            return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))

        def send(probe_url: str) -> tuple[dict | None, str | None]:
            # the funnel saw one call, so the scope's own rules are re-checked per request,
            # the same contract the skill tool honours
            p = urlsplit(probe_url)
            host = (p.hostname or "").lower()
            port = p.port or (443 if p.scheme == "https" else 80)
            ok, why = ctx.scope.permits(host=host, port=port, method="GET", url=probe_url)
            if not ok:
                return None, "the scope refused: " + why
            counted, rate_why = ctx.scope.note_request()
            if not counted:
                return None, "the scope's rate limit refused: " + rate_why
            resp = ctx.egress.fetch("GET", probe_url)
            exchange_id = None
            if ctx.evidence is not None:
                exchange_id = ctx.evidence.record_exchange(
                    run_id=ctx.run_id, method="GET", url=probe_url,
                    status=resp.status if resp.ok else 0, headers=resp.headers,
                    body=resp.text, refused_reason=resp.refused_reason)
            if not resp.ok:
                return None, "no response: " + str(resp.refused_reason or "the request did not answer")
            return {"status": resp.status, "bytes": len(resp.text), "body": resp.text,
                    "exchange_id": exchange_id}, None

        baseline, refused = send(render("saqr-baseline-1"))
        if refused:
            return ToolResult(ok=False, error=refused)
        if baseline is None:
            return ToolResult(ok=False, error="the baseline did not answer, so there is nothing "
                              "to compare against")

        cap = max(1, min(int(call.args.get("max_requests") or 8), 14))
        rows = []
        for name, payload in FUZZ_CLASSES[:cap]:
            probe_url = render(payload)
            answer, why = send(probe_url)
            row = {"payload_class": name, "url": probe_url, "exchange_id": None,
                   "anomaly": "", "note": why or ""}
            if answer is not None:
                row["exchange_id"] = answer["exchange_id"]
                row["status"] = answer["status"]
                row["bytes"] = answer["bytes"]
                anomalies = []
                if answer["status"] >= 500:
                    anomalies.append("server error " + str(answer["status"]))
                if answer["bytes"] > 2 * max(baseline["bytes"], 1):
                    anomalies.append("body grew beyond twice the baseline")
                if payload in answer["body"]:
                    anomalies.append("payload echoed verbatim in the body")
                if name == "template-inject" and "49" in answer["body"] \
                        and "{{7*7}}" not in answer["body"]:
                    anomalies.append("template expression evaluated (7*7 became 49)")
                row["anomaly"] = "; ".join(anomalies)
            rows.append(row)

        found = [row for row in rows if row["anomaly"]]
        return ToolResult(ok=True, output={
            "url": url, "param": param,
            "baseline": {"status": baseline["status"], "bytes": baseline["bytes"],
                         "exchange_id": baseline["exchange_id"]},
            "probes": rows, "probe_count": len(rows),
            "anomalies": found,
            "note": "bounded harmless probing through the egress guard; an anomaly is a "
                    "difference a person reads, not a confirmed vulnerability",
        })
