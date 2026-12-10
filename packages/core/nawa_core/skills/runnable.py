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
from dataclasses import dataclass, field
from pathlib import Path

PLACEHOLDER = re.compile(r"\{([a-z_][a-z0-9_]*)\}")
#: placeholders the dispatcher fills in for its own steps (the shipped nuclei templates); a skill
#: may name them, and the runner leaves them for the dispatcher rather than failing the render
RESERVED = ("nuclei_templates",)
#: tools that leave the machine and are therefore only reachable through the scope gate
NETWORK_TOOLS = ("nmap", "httpx", "nuclei", "subfinder")
STEP_TOOLS = ("http", "web3_intel") + NETWORK_TOOLS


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
        eval=data.get("eval") or {})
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
        for value in _strings((step or {}).get("args") or {}):
            for used in PLACEHOLDER.findall(value):
                if used in RESERVED:
                    continue
                if used not in declared:
                    problems.append(where + ": a step reads {" + used + "}, which inputs does not "
                                    "declare")
    if not skill.allowed_tools:
        problems.append(where + ": allowed_tools is empty, so the skill declares no capability")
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
        if item.get("required", True) and not str(given.get(name) or "").strip():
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
            headers = {str(k): str(v) for k, v in (args.get("headers") or {}).items()}
            response = fetch(url, headers)
            record = {"kind": "http", "data": {
                "step": label, "url": url, "method": "GET", "headers": headers,
                "status": response.get("status"), "bytes": response.get("body_bytes"),
                "exchange_id": response.get("evidence_id"),
                "response_sha256": response.get("body_sha256"),
                "body_head": str(response.get("resp_body") or "")[:400],
                "note": "one GET sent inside the signed scope, recorded as an exchange",
            }}
            records.append(record)
            rows.append({"id": label, "tool": "http", "ok": True, "records": 1, "findings": [],
                         "why": "HTTP " + str(response.get("status"))})
            emit("  " + label + "  HTTP " + str(response.get("status")) + " " + url)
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

    comparison = compare(skill, records)
    findings.extend(comparison["findings"])
    met, why = proof_met(skill, records, findings, rows)
    result = {"skill": skill.name, "version": skill.version, "inputs": inputs,
              "steps": rows, "records": records, "findings": findings,
              "proof_met": met, "proof_why": why,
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


#: what a bypass comparison needs: a baseline the server refused and a variant it did not
BASELINE_STATUS = 400
BYPASS_STATUS = 400


def compare(skill: RunnableSkill, records: list) -> dict:
    """The comparison behind a bypass finding: a variant answered below 400 where the baseline did not.

    Nothing is raised when either side is missing, because "the baseline was never taken" is not a
    bypass and a skill that guesses one would be inventing a finding.
    """
    http = [record["data"] for record in records if record.get("kind") == "http"]
    baseline = next((row for row in http if str(row.get("step")) == "baseline"), None)
    if not baseline:
        return {"findings": [], "why": "no baseline request, so no comparison is possible"}
    base_status = int(baseline.get("status") or 0)
    if base_status < BASELINE_STATUS:
        return {"findings": [], "why": "the baseline answered " + str(base_status) +
                                       ", so there is no refusal to bypass"}
    findings = []
    for row in http:
        if str(row.get("step")) == "baseline":
            continue
        status = int(row.get("status") or 0)
        if 0 < status < BYPASS_STATUS:
            findings.append({
                "check_id": "web-access-bypass",
                "title": ("A request variant answered " + str(status) + " where the baseline "
                          "answered " + str(base_status)),
                "severity": "high", "matched_at": row.get("url"),
                "evidence": {"step": row.get("step"), "variant_url": row.get("url"),
                             "variant_headers": row.get("headers"),
                             "variant_status": status, "baseline_status": base_status,
                             "baseline_url": baseline.get("url"),
                             "exchange_id": row.get("exchange_id")},
                "evidence_ids": [int(row["exchange_id"])] if row.get("exchange_id") else [],
                "quote": str(row.get("body_head") or "")[:80],
                "fact": ("GET " + str(row.get("url")) + " answered " + str(status) + " with the "
                         "variant, and the same path answered " + str(base_status) +
                         " without it"),
            })
    return {"findings": findings,
            "why": str(len(findings)) + " variant(s) answered below " + str(BYPASS_STATUS) +
                   " where the baseline answered " + str(base_status)}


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
