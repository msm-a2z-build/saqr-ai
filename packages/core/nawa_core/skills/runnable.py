"""Runnable skills: a skill that is a procedure the engine runs, not prose it reads.

The imported corpus is text with a licence: 1,923 skills, almost none of which declare what they
may do, so the gate refuses to run them. A runnable skill is the other thing: a small file that
declares its inputs, the steps it takes, the tools it may use, and the condition that proves it ran.
`lint()` refuses a skill that names a tool it did not declare, a step that reads an input it did not
declare, a step with no tool, or a skill with no proof condition.

Two things this module will not do:

  * it will not run a step that touches a target without the scope gate: an `http` step is executed
    through the caller's gated fetch, so a skill cannot reach outside the signed scope any more than
    a payload can;
  * it will not call a finding a finding unless the comparison behind it is recorded. A bypass is
    raised only when a variant's status is below 400 and the baseline was 400 or above, and the
    finding quotes both responses, so a reader can check the claim against the exchanges.
"""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
#: placeholders the dispatcher fills in for its own steps (the shipped nuclei templates); a skill
#: may name them, and the runner leaves them for the dispatcher rather than failing the render
RESERVED = ("nuclei_templates",)
#: tools that leave the machine and are therefore only reachable through the scope gate
NETWORK_TOOLS = ("nmap", "httpx", "nuclei", "subfinder")
STEP_TOOLS = ("http", "web3_intel") + NETWORK_TOOLS
#: the methods an http step may name; the scope gate decides whether the engagement permits it
HTTP_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE")


class Refused(Exception):
    """The gate refused a step. It is a refusal of this skill's step, recorded, not a crash."""


class SkillRunError(Exception):
    pass


@dataclass
class RunnableSkill:
    name: str
    version: str
    description: str
    inputs: list
    steps: list
    proof: dict
    allowed_tools: list
    domain: str = ""
    notes: str = ""
    rule: dict = field(default_factory=dict)
    eval: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"name": self.name, "version": self.version, "description": self.description,
                "domain": self.domain, "inputs": self.inputs, "steps": self.steps,
                "proof": self.proof, "allowed_tools": self.allowed_tools, "notes": self.notes,
                "eval": self.eval}


def load(path) -> RunnableSkill:
    import yaml

    path = Path(path)
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise SkillRunError(str(path) + " is not a skill file")
    skill = RunnableSkill(
        name=str(data.get("name") or ""), version=str(data.get("version") or ""),
        description=str(data.get("description") or ""),
        inputs=list(data.get("inputs") or []), steps=list(data.get("steps") or []),
        proof=data.get("proof") or {}, allowed_tools=list(data.get("allowed_tools") or []),
        domain=str(data.get("domain") or ""), notes=str(data.get("notes") or ""),
        rule=data.get("rule") or {}, eval=data.get("eval") or {})
    problems = lint(skill)
    if problems:
        raise SkillRunError(str(path) + ": " + "; ".join(problems))
    return skill


def lint(skill: RunnableSkill) -> list:
    """Every reason this skill cannot run as written. An empty list means it can."""
    problems = []
    where = skill.name or "(skill with no name)"
    if not re.match(r"^[a-z0-9][a-z0-9-]{1,62}$", skill.name or ""):
        problems.append(where + ": the name must be lowercase letters, digits and dashes")
    if not skill.description.strip():
        problems.append(where + ": no description of what the skill does")
    if not skill.steps:
        problems.append(where + ": no step, so nothing runs")
    if not skill.proof or not skill.proof.get("kind"):
        problems.append(where + ": no proof condition, so nothing could show it ran")
    elif skill.proof.get("kind") == "records" and not (skill.proof.get("record_kind") and
                                                       int(skill.proof.get("min") or 0) >= 1):
        problems.append(where + ": a records proof needs a record_kind and a min of 1")
    declared = {str(item.get("name") or "") for item in skill.inputs}
    for item in skill.inputs:
        name = str(item.get("name") or "")
        if not PLACEHOLDER.fullmatch("{" + name + "}"):
            problems.append(where + ": input name " + repr(name) + " is not usable in a step")
    allowed = {str(tool) for tool in skill.allowed_tools}
    for step in skill.steps:
        tool = str((step or {}).get("tool") or "")
        if not tool:
            problems.append(where + ": a step names no tool")
            continue
        if tool not in STEP_TOOLS:
            problems.append(where + ": step tool " + repr(tool) + " is not one this runner executes (" +
                            ", ".join(STEP_TOOLS) + ")")
        if tool not in allowed:
            problems.append(where + ": step uses " + tool + ", which allowed_tools does not declare")
        if tool == "http":
            args = (step or {}).get("args") or {}
            unknown = sorted(set(args) - {"url", "headers", "method"})
            if unknown:
                problems.append(where + ": an http step names " + ", ".join(unknown) +
                                ", and this runner sends url, headers and method only")
            method = str(args.get("method") or "GET").upper()
            if method not in HTTP_METHODS:
                problems.append(where + ": method " + repr(method) + " is not one this runner sends")
        for value in _strings((step or {}).get("args") or {}):
            for used in PLACEHOLDER.findall(value):
                if used in RESERVED:
                    continue
                if used not in declared:
                    problems.append(where + ": a step reads {" + used + "}, which inputs does not "
                                    "declare")
    if not skill.allowed_tools:
        problems.append(where + ": allowed_tools is empty, so the skill declares no capability")
    rule = skill.rule or {}
    if rule:
        steps = {str((step or {}).get("id") or "") for step in skill.steps}
        for key in ("baseline", "variant"):
            named = str(rule.get(key) or "")
            if named and named not in steps:
                problems.append(where + ": the rule's " + key + " step " + repr(named) +
                                " is not a step of this skill")
        if str(rule.get("kind") or "") in ("header_reflect", "body_reflect") and not rule.get("marker"):
            problems.append(where + ": a reflection rule needs the marker it looks for")
        if str(rule.get("kind") or "") == "header_reflect" and not rule.get("header"):
            problems.append(where + ": a header reflection rule needs the header it reads")
        if str(rule.get("kind") or "") == "body_marker" and not (
                rule.get("marker") or rule.get("markers")):
            problems.append(where + ": a body marker rule needs the marker it looks for")
        if str(rule.get("kind") or "") == "body_marker":
            for value in rule.get("statuses") or []:
                if not isinstance(value, int):
                    problems.append(where + ": a body marker rule names status " + repr(value) +
                                    ", which is not a number")
        if str(rule.get("kind") or "") == "cookie_flags" and not rule.get("flags"):
            problems.append(where + ": a cookie rule names no flag to require")
        if str(rule.get("kind") or "") == "header_check":
            if not rule.get("headers") and not rule.get("header"):
                problems.append(where + ": a header check rule names no header")
            if str(rule.get("mode") or "absent") not in HEADER_MODES:
                problems.append(where + ": a header check mode of " + repr(rule.get("mode")) +
                                " is not one this runner evaluates")
            if str(rule.get("mode") or "absent") == "contains" and not rule.get("values") and not any(
                    isinstance(item, dict) and item.get("values") for item in rule.get("headers") or []):
                problems.append(where + ": a contains rule names no value to look for")
    return problems


def _strings(value):
    """Every string inside a nested args structure."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def render(value, inputs: dict):
    """Substitute {input} placeholders in a nested structure, and refuse an unfilled one."""
    if isinstance(value, str):
        def replace(match):
            key = match.group(1)
            if key in RESERVED:
                return match.group(0)
            if key not in inputs:
                raise SkillRunError("the step needs {" + key + "}, which this run was not given")
            return str(inputs[key])
        return PLACEHOLDER.sub(replace, value)
    if isinstance(value, dict):
        return {key: render(item, inputs) for key, item in value.items()}
    if isinstance(value, list):
        return [render(item, inputs) for item in value]
    return value


def required_inputs(skill: RunnableSkill, given: dict) -> tuple:
    """The inputs this skill needs and the run does not have."""
    missing = []
    for item in skill.inputs:
        name = str(item.get("name") or "")
        if str(given.get(name) or "").strip():
            continue
        if "default" in item:
            # an input whose default is the empty string is still an input the steps can render:
            # a path that defaults to "" is how a skill takes the site root when nothing else is given
            given[name] = item.get("default")
            continue
        if item.get("required", True):
            missing.append(name)
    return missing, []


def run(skill: RunnableSkill, inputs: dict, fetch=None, dispatch=None, emit=print,
        tool_dispatch=None, audit=None) -> dict:
    """Run the skill's steps in order, then evaluate its proof.

    `fetch(url, headers)` is the caller's gated fetch and `tool_dispatch(entry, step)` is the
    playbook dispatcher, which asks the scope gate before a tool runs. The runner never opens a
    socket and never starts a process itself, so a step cannot reach a target the gate would refuse,
    and a refusal is written to the audit chain as a refusal of this skill's step.
    """
    missing, _ = required_inputs(skill, inputs)
    if missing:
        raise SkillRunError("this skill needs " + ", ".join(missing))
    rows, records, findings = [], [], []
    for index, step in enumerate(skill.steps, start=1):
        step = step or {}
        tool = str(step.get("tool") or "")
        args = render(step.get("args") or {}, inputs)
        label = str(step.get("id") or ("step-" + str(index)))
        if tool == "http":
            if fetch is None:
                raise SkillRunError("this skill sends requests, so it needs a gated fetch")
            url = str(args.get("url") or "")
            method = str(args.get("method") or "GET").upper()
            headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items()}
            try:
                response = fetch(url, headers, method)
            except Refused as exc:
                why = str(exc)
                rows.append({"id": label, "tool": "http", "ok": False, "records": 0,
                             "findings": [], "why": why[:300]})
                _record_step(audit, skill, label, "http", False, why, {})
                emit("  " + label + "  refused: " + why[:160])
                continue
            if not response.get("status"):
                # a transport error, a timeout or a refused connection: the server said nothing, so
                # the step did not happen and there is nothing to compare
                why = "no response: " + str(response.get("note") or "the request did not answer")
                rows.append({"id": label, "tool": "http", "ok": False, "records": 0,
                             "findings": [], "why": why[:300]})
                _record_step(audit, skill, label, "http", False, why, {})
                emit("  " + label + "  did not answer: " + why[:160])
                continue
            record = {"kind": "http", "data": {
                "step": label, "url": url, "method": method, "headers": headers,
                "status": response.get("status"), "bytes": response.get("body_bytes"),
                "resp_headers": {str(name).lower(): str(value)
                                 for name, value in (response.get("resp_headers") or [])},
                "set_cookie": [str(value) for name, value in
                               (response.get("resp_headers") or [])
                               if str(name).lower() == "set-cookie"],
                "exchange_id": response.get("evidence_id"),
                "response_sha256": response.get("body_sha256"),
                "body_head": str(response.get("resp_body") or "")[:400],
                "final_url": response.get("final_url"),
                "redirect_blocked": response.get("redirect_blocked"),
                "note": ("one " + method + " sent inside the signed scope, recorded as an "
                         "exchange"),
            }}
            records.append(record)
            rows.append({"id": label, "tool": "http", "ok": True, "records": 1, "findings": [],
                         "why": "HTTP " + str(response.get("status"))})
            emit("  " + label + "  " + method + " " + str(response.get("status")) + " " + url)
            continue
        if tool in NETWORK_TOOLS:
            if tool_dispatch is None:
                raise SkillRunError("this skill runs " + tool + ", so it needs the tool dispatcher "
                                    "and a signed scope")
            outcome = tool_dispatch(None, {"tool": tool, "args": args}) or {}
            ok = bool(outcome.get("ok"))
            why = str(outcome.get("why") or "")
            records.extend(outcome.get("records") or [])
            for finding in outcome.get("findings") or []:
                # a tool's own output is a tool run in this store, not an HTTP exchange, and the
                # finding says so instead of pointing at a quote that does not exist
                finding.setdefault("source", "tool_run:" + tool)
                finding.setdefault("no_traffic_reason",
                                   "produced by the " + tool + " tool run recorded in this store; "
                                   "a tool's own output is not an HTTP exchange")
                findings.append(finding)
            rows.append({"id": label, "tool": tool, "ok": ok,
                         "records": len(outcome.get("records") or []),
                         "findings": outcome.get("findings") or [], "why": why[:300]})
            _record_step(audit, skill, label, tool, ok, why, outcome)
            emit("  " + label + "  " + tool + " " + ("ran" if ok else "did not run") + ": " +
                 (why[:160] or str(len(outcome.get("records") or [])) + " record(s)"))
            continue
        if tool == "web3_intel":
            if dispatch is None:
                raise SkillRunError("this skill reads web3 intel, so it needs the web3 dispatcher")
            outcome = dispatch({"tool": "web3_intel", "args": args}, str(inputs.get("target") or ""))
            ok = bool(outcome.get("ok"))
            records.extend(outcome.get("records") or [])
            findings.extend(outcome.get("findings") or [])
            _record_step(audit, skill, label, tool, ok, str(outcome.get("why") or ""), outcome)
            rows.append({"id": label, "tool": "web3_intel", "ok": ok,
                         "records": len(outcome.get("records") or []),
                         "findings": outcome.get("findings") or [],
                         "why": str(outcome.get("why") or "")[:300]})
            emit("  " + label + "  " + ("ran" if ok else "did not run") + ": " +
                 str(outcome.get("why") or "")[:160])
            continue
        raise SkillRunError("step " + label + " names tool " + repr(tool) +
                            ", which this runner does not execute")

    comparison = compare(skill, records, inputs)
    findings.extend(comparison["findings"])
    met, why = proof_met(skill, records, findings, rows)
    result = {"skill": skill.name, "version": skill.version, "inputs": inputs,
              "steps": rows, "records": records, "findings": findings,
              "proof_met": met, "proof_why": why, "compare_why": comparison["why"],
              "ran": len([row for row in rows if row["ok"]]), "total_steps": len(rows)}
    emit("  proof " + ("met" if met else "not met") + ": " + why)
    return result


def _record_step(audit, skill: RunnableSkill, label: str, tool: str, ok: bool, why: str,
                 outcome: dict) -> None:
    """One event per tool step: ran, refused, or did not run, with the reason it gave."""
    if audit is None:
        return
    refused = (not ok) and ("refused" in why.lower() or "ToolRefused" in why)
    audit.append({"event": "skill_refused" if refused else ("skill_step" if ok else "skill_failed"),
                  "skill": skill.name, "version": skill.version, "step": label, "tool": tool,
                  "records": len(outcome.get("records") or []),
                  "findings": len(outcome.get("findings") or []), "why": why[:300]})


def proof_met(skill: RunnableSkill, records: list, findings: list, rows: list) -> tuple:
    proof = skill.proof or {}
    if proof.get("kind") != "records":
        return False, "this runner only evaluates a records proof"
    if any(not row["ok"] for row in rows):
        return False, "a step did not run, so the procedure is not covered"
    wanted = str(proof.get("record_kind"))
    count = len([record for record in records if str(record.get("kind")) == wanted])
    floor = int(proof.get("min") or 1)
    return count >= floor, str(count) + " " + wanted + " record(s), floor " + str(floor)


#: what a status comparison needs: a baseline the server refused and a variant it did not
BASELINE_STATUS = 400
BYPASS_STATUS = 400
#: product and version in a header value: "Apache/2.4.49", "nginx/1.18.0", "PHP/7.4.3"
#: the header-check modes the runner can evaluate. A rule naming another one would run and
#: prove nothing, which reads as a clean result, so it is refused at load instead.
HEADER_MODES = ("absent", "contains", "banner")

BANNER_RE = re.compile(r"\b([A-Za-z][A-Za-z0-9._+-]{1,30})/(\d+(?:\.\d+){1,3})\b")

DEFAULT_RULE = {"kind": "status_bypass", "baseline": "baseline"}


def _http_records(records: list) -> list:
    return [record["data"] for record in records if record.get("kind") == "http"]


def _by_step(records: list, step: str):
    return next((row for row in _http_records(records) if str(row.get("step")) == step), None)


def compare(skill: RunnableSkill, records: list, inputs: dict = None) -> dict:
    """The comparison behind a finding, decided by the rule the skill declares."""
    rule = dict(DEFAULT_RULE)
    rule.update(render(skill.rule or {}, inputs or {}))
    kind = str(rule.get("kind") or "status_bypass")
    baseline = _by_step(records, str(rule.get("baseline") or "baseline"))
    if not baseline:
        return {"findings": [], "why": "no baseline request, so no comparison is possible"}
    if not baseline.get("status"):
        return {"findings": [], "why": "the baseline request never answered, so there is nothing to "
                                       "compare against"}
    if kind == "status_bypass":
        return _compare_status(rule, baseline, records)
    if kind in ("header_reflect", "body_reflect"):
        return _compare_reflection(rule, baseline, records, kind)
    if kind == "header_check":
        return _compare_header(rule, records)
    if kind == "body_marker":
        return _compare_body_marker(rule, baseline, records)
    if kind == "cookie_flags":
        return _compare_cookies(rule, records)
    if kind == "plain_http":
        return _compare_plain_http(rule, baseline, records)
    return {"findings": [], "why": "the rule " + repr(kind) + " is not one this runner evaluates"}


def _compare_plain_http(rule: dict, baseline: dict, records: list) -> dict:
    """A site that answers on plain HTTP and does not move the visitor to HTTPS.

    The quote is the URL the exchange recorded, which is in the record verbatim. What a network
    observer could read or change is stated in the inference, and the finding stops there: this is
    a transport observation, not a claim that a specific credential leaked.
    """
    url = str(baseline.get("url") or "")
    final = str(baseline.get("final_url") or url)
    if not url.lower().startswith("http://"):
        return {"findings": [], "why": "the target answered over TLS, so nothing is served in clear"}
    if final.lower().startswith("https://"):
        return {"findings": [], "why": "the plain request was moved to https at " + final}
    if int(baseline.get("status") or 0) >= 400:
        return {"findings": [], "why": "the plain request answered " + str(baseline.get("status")) +
                                       ", so nothing was served in clear"}
    return {"findings": [{
        "check_id": rule.get("check_id") or "web-plain-http",
        "title": "The site answers on plain HTTP and stays there",
        "severity": rule.get("severity") or "medium",
        "fact": "the recorded request to " + url + " was answered " + str(baseline.get("status"))
                + " over http and was not redirected to https",
        "inference": "anyone on the path between the visitor and this host can read the page and "
                     "the credentials typed into it, and can change what the visitor receives",
        "remediation": "serve the site over TLS only and redirect http to https with HSTS",
        "url": url,
        "quote": url,
        "evidence": {"step": baseline.get("step"), "url": url},
        "evidence_ids": [int(baseline["exchange_id"])] if baseline.get("exchange_id") else [],
    }], "why": ""}


QUOTE_MIN = 12      # the store refuses a quote shorter than this
QUOTE_CAP = 80      # a quote is a line of proof, not an excerpt


def _bypass_quote(row: dict) -> str:
    """A line that proves this response without carrying a credential.

    The head of the body is the honest proof, but a bypass can land on a file whose first lines are
    exactly the secrets the finding is about: an .env head carries the database password. So the
    quote is the first line that proves the response and does not carry a value shaped like a
    credential, then a response header, then the status line the store also accepts. The store keeps
    whatever is chosen verbatim, which is why the choice has to be safe before it is stored.
    """
    try:
        from scopeproof.active import SECRET_NAME_RE, SECRET_VALUE_RE, _carries_a_secret
    except Exception:  # noqa: BLE001 - the vendor tree is beside us; never assume its internals
        SECRET_NAME_RE = SECRET_VALUE_RE = None
        _carries_a_secret = None
    body = str(row.get("body_head") or "")
    for line in body.splitlines():
        text = line.strip()
        if len(text) < QUOTE_MIN:
            continue
        if _carries_a_secret is not None and _carries_a_secret(text):
            continue
        name = text.partition("=")[0]
        if SECRET_NAME_RE is not None and SECRET_NAME_RE.search(name):
            continue
        if SECRET_VALUE_RE is not None and SECRET_VALUE_RE.search(text):
            continue
        return text[:QUOTE_CAP]
    # nothing but secrets in the body: the variable name and its equals sign proves the file's
    # shape without the value, and it is a literal piece of the body, which is what the store wants
    for line in body.splitlines():
        name, sep, value = line.partition("=")
        if sep and value.strip() and len(name) + 1 >= QUOTE_MIN:
            return (name + "=")[:QUOTE_CAP]
    headers = row.get("headers")
    pairs = headers.items() if isinstance(headers, dict) else (headers or [])
    for name, value in pairs:
        line = str(name) + ": " + str(value)
        if len(line) >= QUOTE_MIN:
            return line[:QUOTE_CAP]
    return (str(row.get("method") or "GET") + " " + str(row.get("url") or "") + " HTTP " +
            str(row.get("status") or ""))


def _compare_status(rule: dict, baseline: dict, records: list) -> dict:
    base_status = int(baseline.get("status") or 0)
    if base_status < BASELINE_STATUS:
        return {"findings": [], "why": "the baseline answered " + str(base_status) +
                                       ", so there is no refusal to bypass"}
    wanted = [int(value) for value in (rule.get("statuses") or [])]
    findings = []
    for row in _http_records(records):
        if row is baseline or not row.get("status"):
            continue
        status = int(row.get("status") or 0)
        if (status in wanted) if wanted else (0 < status < BYPASS_STATUS):
            path = urllib.parse.urlsplit(str(row.get("url") or "")).path or str(row.get("url"))
            findings.append({
                "check_id": str(rule.get("check_id") or "web-access-bypass"),
                "title": (str(row.get("method") or "GET") + " " + path + " answered " + str(status) +
                          " where the baseline answered " + str(base_status)),
                "severity": str(rule.get("severity") or "high"), "matched_at": row.get("url"),
                "evidence": {"step": row.get("step"), "variant_url": row.get("url"),
                             "variant_headers": row.get("headers"),
                             "variant_status": status, "baseline_status": base_status,
                             "baseline_url": baseline.get("url"),
                             "exchange_id": row.get("exchange_id")},
                "evidence_ids": [int(row["exchange_id"])] if row.get("exchange_id") else [],
                "quote": _bypass_quote(row),
                "fact": ("GET " + str(row.get("url")) + " answered " + str(status) + " with the "
                         "variant, and the same path answered " + str(base_status) +
                         " without it"),
            })
    counted = ("status " + ", ".join(str(value) for value in wanted)) if wanted else (
        "a status below " + str(BYPASS_STATUS))
    return {"findings": findings,
            "why": str(len(findings)) + " variant(s) answered with " + counted +
                   " where the baseline answered " + str(base_status)}


def _compare_header(rule: dict, records: list) -> dict:
    """Read the headers one recorded response answered with, and raise what the rule names.

    `mode: absent` raises each header the rule names that did not come back. `mode: contains`
    raises each header whose value lists one of the rule's values. A header that only means
    something over TLS says so with `schemes`, so an http target is not reported for missing HSTS.
    """
    step = str(rule.get("step") or rule.get("baseline") or "baseline")
    row = _by_step(records, step)
    if not row or not row.get("status"):
        return {"findings": [], "why": "no " + step + " response, so there are no headers to read"}
    mode = str(rule.get("mode") or "absent")
    scheme = str(urllib.parse.urlsplit(str(row.get("url") or "")).scheme).lower()
    answered = {str(name).lower(): str(value)
                for name, value in (row.get("resp_headers") or {}).items()}
    named = rule.get("headers") or ([{"name": rule.get("header")}] if rule.get("header") else [])
    findings, skipped = [], []
    for item in named:
        item = {"name": item} if isinstance(item, str) else dict(item or {})
        name = str(item.get("name") or "").lower()
        if not name:
            continue
        only = [str(value).lower() for value in (item.get("schemes") or [])]
        if only and scheme not in only:
            skipped.append(name + " only counts over " + "/".join(only) + " and this was " +
                           (scheme or "no scheme"))
            continue
        seen = str(answered.get(name) or "")
        values = [str(value) for value in (item.get("values") or rule.get("values") or [])]
        if mode == "banner":
            # the value names the software and the exact version, which is what an attacker reads
            # before choosing which published bug applies. A header that names no version (a CDN
            # name, a bare product) is not a banner finding, so the pattern decides, not the header.
            match = BANNER_RE.search(seen)
            if not match:
                continue
            product, version = match.group(1), match.group(2)
            title = "The " + name + " header names " + product + " " + version
            fact = ("the " + step + " response answered " + name + ": " + seen[:160] +
                    ", which names the software and the exact version it runs")
        elif mode == "contains":
            matched = [value for value in values if seen and value.lower() in seen.lower()]
            if not matched:
                continue
            title = "The " + name + " header lists " + ", ".join(matched)
            fact = ("the " + step + " response answered " + name + ": " + seen[:160] +
                    ", which lists " + ", ".join(matched))
        else:
            if seen.strip():
                continue
            title = "No " + name + " header in the response"
            fact = "the " + step + " response answered no " + name + " header at all"
        # A quote has to be something the record actually holds. A header that is missing cannot be
        # quoted, so the quote is the response's own request line: the exchange that carried no such
        # header. A header that is present is quoted by its value.
        request_line = (str(row.get("method") or "GET") + " " + str(row.get("url")) +
                        " HTTP " + str(row.get("status")))
        findings.append({
            "check_id": str(rule.get("check_id") or "web-header-check"),
            "title": title, "severity": str(item.get("severity") or rule.get("severity") or "low"),
            "matched_at": row.get("url"),
            "evidence": {"step": row.get("step"), "url": row.get("url"),
                         "header": name, "value": seen[:400], "mode": mode,
                         "request_line": request_line,
                         "exchange_id": row.get("exchange_id")},
            "evidence_ids": [int(row["exchange_id"])] if row.get("exchange_id") else [],
            "quote": (seen[:80] if seen else request_line), "fact": fact,
        })
    why = str(len(findings)) + " header finding(s) from " + str(len(answered)) + " answered header(s)"
    if skipped:
        why += "; not checked: " + "; ".join(skipped)
    return {"findings": findings, "why": why}


def _compare_body_marker(rule: dict, baseline: dict, records: list) -> dict:
    """A string in a body that means something is exposed, and that the control did not carry.

    The marker is not something the client sent, so this is not a reflection: it is the server's own
    words, such as a directory index title. The quote is the line the marker sits on, which is in the
    record verbatim.
    """
    markers = [str(value) for value in (rule.get("markers") or []) if str(value)]
    if not markers and rule.get("marker"):
        markers = [str(rule.get("marker"))]
    if not markers:
        return {"findings": [], "why": "the rule names no marker to look for"}
    step = str(rule.get("step") or "")
    wanted = [int(value) for value in (rule.get("statuses") or [])]
    base_body = str(baseline.get("body_head") or "")
    findings, seen_steps, off_status = [], [], []
    for row in _http_records(records):
        if row is baseline or not row.get("status"):
            continue
        if step and str(row.get("step")) != step:
            continue
        status = int(row.get("status") or 0)
        # A marker in the body of a refusal is not an exposure. Plenty of servers answer every
        # unknown path with the same page, and one that mentions the marker would otherwise make
        # every path in the skill look like a hit, so the status decides first.
        if wanted and status not in wanted:
            off_status.append(str(row.get("step")) + " " + str(status))
            continue
        if not wanted and not 200 <= status < 300:
            off_status.append(str(row.get("step")) + " " + str(status))
            continue
        body = str(row.get("body_head") or "")
        seen_steps.append(str(row.get("step")))
        marker = next((value for value in markers if value.lower() in body.lower()), "")
        if not marker:
            continue
        if any(value.lower() in base_body.lower() for value in markers):
            continue
        line = next((part.strip() for part in body.splitlines() if marker.lower() in part.lower()),
                    marker)
        findings.append({
            "check_id": str(rule.get("check_id") or "web-body-marker"),
            "title": str(rule.get("title") or ("The response carries " + repr(marker))),
            "severity": str(rule.get("severity") or "medium"), "matched_at": row.get("url"),
            "evidence": {"step": row.get("step"), "url": row.get("url"), "marker": marker,
                         "status": row.get("status"), "exchange_id": row.get("exchange_id")},
            "evidence_ids": [int(row["exchange_id"])] if row.get("exchange_id") else [],
            "quote": line[:120], "fact": ("GET " + str(row.get("url")) + " answered " +
                                          str(row.get("status")) + " with " + repr(marker) +
                                          " in the body, and the control did not"),
        })
    why = (str(len(findings)) + " response(s) carried " +
           " or ".join(repr(value) for value in markers) + " out of " +
           str(len(seen_steps)) + " checked")
    if off_status:
        why += "; not checked, answered " + ", ".join(off_status)
    return {"findings": findings, "why": why}


def _compare_cookies(rule: dict, records: list) -> dict:
    """Each cookie the response set, and the flags it did not set on it.

    A cookie's value is a credential, so the quote is the header name and the cookie's own name with
    its flags, never the value.
    """
    step = str(rule.get("step") or rule.get("baseline") or "baseline")
    row = _by_step(records, step)
    if not row or not row.get("status"):
        return {"findings": [], "why": "no " + step + " response, so there are no cookies to read"}
    scheme = str(urllib.parse.urlsplit(str(row.get("url") or "")).scheme).lower()
    cookies = [str(value) for value in (row.get("set_cookie") or [])]
    if not cookies:
        return {"findings": [], "why": "the " + step + " response set no cookie"}
    findings, skipped = [], []
    for cookie in cookies:
        parts = [part.strip() for part in cookie.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        flags = {part.lower() for part in parts[1:]}
        for wanted in rule.get("flags") or []:
            wanted = {"name": wanted} if isinstance(wanted, str) else dict(wanted or {})
            flag = str(wanted.get("name") or "").lower()
            if not flag:
                continue
            only = [str(value).lower() for value in (wanted.get("schemes") or [])]
            if only and scheme not in only:
                skipped.append(flag + " only counts over " + "/".join(only) +
                               " and this was " + (scheme or "no scheme"))
                continue
            if any(part.startswith(flag) for part in flags):
                continue
            findings.append({
                "check_id": str(rule.get("check_id") or "web-cookie-flags"),
                "title": ("The " + name + " cookie is set without " + flag),
                "severity": str(wanted.get("severity") or rule.get("severity") or "low"),
                "matched_at": row.get("url"),
                "evidence": {"step": row.get("step"), "url": row.get("url"), "cookie": name,
                             "flag": flag, "flags_present": sorted(flags),
                             "exchange_id": row.get("exchange_id")},
                "evidence_ids": [int(row["exchange_id"])] if row.get("exchange_id") else [],
                # the quote is the header name and the cookie's own name, which is in the record
                # verbatim; the value and the flags are not quoted because a quote has to be a
                # substring of what was recorded, and the flags travel in the evidence instead
                "quote": "Set-Cookie: " + name + "=",
                "fact": ("the " + step + " response set " + name + " without " + flag +
                         " (it set: " + ("; ".join(parts[1:]) or "no attributes") + ")"),
            })
    why = (str(len(findings)) + " cookie flag finding(s) from " + str(len(cookies)) +
           " cookie(s)")
    if skipped:
        why += "; not checked: " + "; ".join(sorted(set(skipped)))
    return {"findings": findings, "why": why}


def _compare_reflection(rule: dict, baseline: dict, records: list, kind: str) -> dict:
    """A marker the client sent coming back: in a named header, or in the body."""
    marker = str(rule.get("marker") or "")
    if not marker:
        return {"findings": [], "why": "the rule names no marker to look for"}
    header = str(rule.get("header") or "").lower()
    variant = _by_step(records, str(rule.get("variant") or "variant"))
    if not variant or not variant.get("status"):
        return {"findings": [], "why": "the rule names variant " + repr(rule.get("variant")) +
                                       ", which did not answer"}
    if kind == "header_reflect":
        seen = str((variant.get("resp_headers") or {}).get(header) or "")
        seen_before = str((baseline.get("resp_headers") or {}).get(header) or "")
        hit = marker.lower() in seen.lower()
        where = "the " + header + " header answered " + repr(seen[:120])
    else:
        seen = str(variant.get("body_head") or "")
        seen_before = str(baseline.get("body_head") or "")
        hit = marker.lower() in seen.lower()
        where = "the body carried " + repr(marker)
    if not hit:
        return {"findings": [], "why": marker + " did not come back in the variant's " +
                                       ("header " + header if kind == "header_reflect" else "body")}
    if marker.lower() in seen_before.lower():
        return {"findings": [], "why": marker + " was already there in the baseline, so this is "
                                                "not the request's doing"}
    finding = {
        "check_id": str(rule.get("check_id") or "web-reflection"),
        "title": str(rule.get("title") or ("The value the client sent came back: " + where)),
        "severity": str(rule.get("severity") or "medium"), "matched_at": variant.get("url"),
        "evidence": {"step": variant.get("step"), "variant_url": variant.get("url"),
                     "variant_headers": variant.get("headers"), "marker": marker,
                     "header": header, "exchange_id": variant.get("exchange_id")},
        "evidence_ids": [int(variant["exchange_id"])] if variant.get("exchange_id") else [],
        "quote": str(seen)[:80],
        "fact": ("the request sent " + repr(marker) + " and " + where),
    }
    return {"findings": [finding], "why": "1 reflection: " + where}


def discover(directory) -> list:
    """Every runnable skill in a directory, sorted, with the file that holds it."""
    out = []
    for path in sorted(Path(directory).glob("*.yaml")):
        try:
            skill = load(path)
        except SkillRunError as exc:
            out.append({"path": str(path), "skill": None, "problem": str(exc)})
            continue
        out.append({"path": str(path), "skill": skill, "problem": ""})
    return out
