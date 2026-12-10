"""Playbooks: numbered techniques that run in order, each with a proof condition.

A playbook entry is a technique a hunter would try, written so a machine can run it and a reader can
check it: what it does, what it looks for, how you know it is done, and when it applies. The
catalogue is data (YAML), so a domain can grow to hundreds of entries without touching code.

Four rules this module enforces, because they are the difference between a playbook and a list:

  * an entry with no technique, no proof condition or no step is rejected by `lint()`, so "be more
    thorough" cannot pad the count;
  * a proof condition is machine-checkable (a record kind and a floor, a finding check id, a tool
    exit), so "ran and proved nothing" is a distinct result from "ran and found something";
  * an entry that does not apply to a target is recorded as not applicable with the reason, an entry
    that applies and was not run is recorded as not run with the reason, and neither is counted as
    coverage;
  * entries run in order and each one carries its own result, so a chain that stops at entry 7 says
    which six ran and why it stopped.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

ENTRY_ID = re.compile(r"^[a-z0-9]+-[a-z0-9]+-\d{3}$")
PROOF_KINDS = ("records", "finding", "exit")
#: words that describe an intention rather than a technique. An entry whose technique is only these
#: is the padding this layer exists to keep out.
EMPTY_TECHNIQUE = re.compile(
    r"^(be|go|try|do)\b.*\b(better|harder|deeper|stronger|more|thorough|aggressive|everything)$",
    re.IGNORECASE)


class PlaybookError(Exception):
    pass


@dataclass
class Entry:
    id: str
    domain: str
    title: str
    technique: str
    looks_for: str
    proof: dict
    steps: list
    selector: dict = field(default_factory=dict)
    severity_hint: str = "info"
    source: str = ""
    notes: str = ""
    #: entries whose records this entry reads. A chain is only a chain if a later entry can use
    #: what an earlier one found; an entry that names a producer which never ran is recorded as not
    #: run rather than run against nothing.
    inputs_from: list = field(default_factory=list)
    #: checks that report the same fact more specifically. When one of them produced a finding for
    #: the same target, this entry's finding is not reported: a reader must not have to choose
    #: between two severities for one fact.
    superseded_by: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"id": self.id, "domain": self.domain, "title": self.title,
                "technique": self.technique, "looks_for": self.looks_for,
                "proof": self.proof, "steps": self.steps, "selector": self.selector,
                "severity_hint": self.severity_hint, "source": self.source,
                "notes": self.notes, "inputs_from": list(self.inputs_from),
                "superseded_by": list(self.superseded_by)}


def load(path) -> list:
    """Read a playbook file. Every entry is checked before any of it runs."""
    import yaml

    path = Path(path)
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    raw_entries = payload.get("entries") if isinstance(payload, dict) else payload
    if not isinstance(raw_entries, list) or not raw_entries:
        raise PlaybookError(str(path) + " has no entries")
    entries = []
    for raw in raw_entries:
        entries.append(Entry(
            id=str(raw.get("id") or ""), domain=str(raw.get("domain") or ""),
            title=str(raw.get("title") or ""), technique=str(raw.get("technique") or ""),
            looks_for=str(raw.get("looks_for") or ""), proof=raw.get("proof") or {},
            steps=list(raw.get("steps") or []), selector=raw.get("selector") or {},
            severity_hint=str(raw.get("severity_hint") or "info"),
            source=str(raw.get("source") or ""), notes=str(raw.get("notes") or ""),
            inputs_from=list(raw.get("inputs_from") or []),
            superseded_by=list(raw.get("superseded_by") or [])))
    problems = lint(entries)
    if problems:
        raise PlaybookError(str(path) + " has " + str(len(problems)) + " problem(s): " +
                            "; ".join(problems[:5]))
    return entries


def lint(entries) -> list:
    """Every reason an entry cannot be counted as a technique. An empty list means the set is usable."""
    problems, seen = [], set()
    for entry in entries:
        where = entry.id or "(entry with no id)"
        if not ENTRY_ID.match(entry.id or ""):
            problems.append(where + ": id must read domain-name-000")
        if entry.id in seen:
            problems.append(where + ": id appears twice")
        seen.add(entry.id)
        if len(entry.technique.strip()) < 20 or EMPTY_TECHNIQUE.match(entry.technique.strip()):
            problems.append(where + ": technique is a wish, not a technique")
        if len(entry.looks_for.strip()) < 10:
            problems.append(where + ": looks_for does not say what it looks for")
        kind = (entry.proof or {}).get("kind")
        if kind not in PROOF_KINDS:
            problems.append(where + ": proof needs a kind of " + ", ".join(PROOF_KINDS))
        elif kind == "records" and not (entry.proof.get("record_kind") and
                                        int(entry.proof.get("min") or 0) >= 1):
            problems.append(where + ": a records proof needs a record_kind and a min of 1")
        elif kind == "finding" and not entry.proof.get("check_id"):
            problems.append(where + ": a finding proof needs a check_id")
        if not entry.steps:
            problems.append(where + ": no step, so nothing runs")
        for step in entry.steps:
            if not str((step or {}).get("tool") or ""):
                problems.append(where + ": a step names no tool")
    return problems


def applies(entry, facts: dict) -> tuple:
    """Whether this entry applies to a target, and the reason either way."""
    selector = entry.selector or {}
    for key in ("target_kind", "technology", "port", "manifest", "scheme"):
        wanted = selector.get(key)
        if not wanted:
            continue
        wanted = wanted if isinstance(wanted, list) else [wanted]
        have = facts.get(key)
        have = have if isinstance(have, list) else ([] if have in (None, "") else [have])
        have = [str(item).lower() for item in have]
        if key == "port":
            have = [str(item) for item in have]
        if not any(str(item).lower() in have for item in wanted):
            return False, ("needs " + key + " in " + ", ".join(str(w) for w in wanted) +
                           "; this target has " + (", ".join(have) or "none"))
    return True, ""


def select(entries, facts: dict) -> list:
    """The applicable entries in order, plus a row for each one that does not apply."""
    rows = []
    for entry in entries:
        ok, why = applies(entry, facts)
        rows.append({"entry": entry, "applicable": ok, "why": why})
    return rows


def proof_met(entry, result: dict) -> tuple:
    """Whether the entry's own proof condition holds for what its steps returned."""
    proof = entry.proof or {}
    kind = proof.get("kind")
    if kind == "records":
        wanted = str(proof.get("record_kind"))
        count = sum(1 for record in result.get("records") or []
                    if str((record or {}).get("kind")) == wanted)
        floor = int(proof.get("min") or 1)
        return count >= floor, (str(count) + " " + wanted + " record(s), floor " + str(floor))
    if kind == "finding":
        wanted = str(proof.get("check_id"))
        hits = [finding for finding in result.get("findings") or []
                if str((finding or {}).get("check_id")) == wanted]
        return bool(hits), (str(len(hits)) + " finding(s) with check id " + wanted)
    if kind == "exit":
        return result.get("ok") is True, ("the step exited " + str(result.get("exit_code")))
    return False, "no proof condition"


def run(entries, facts: dict, dispatch, emit=print, stop_on_failure: bool = False) -> dict:
    """Run the applicable entries in order, one result per entry, and never merge two entries' rows.

    `dispatch(entry, step)` runs one step and returns {"ok", "records", "findings", "exit_code",
    "why"}. The chain continues while entries remain; a step that fails ends that entry with the
    reason and the next entry still runs, unless stop_on_failure is set.
    """
    rows, ran, not_run, not_applicable = [], 0, 0, 0
    produced = {}
    for row in select(entries, facts):
        entry = row["entry"]
        if not row["applicable"]:
            not_applicable += 1
            rows.append({"id": entry.id, "title": entry.title, "status": "not_applicable",
                         "why": row["why"], "proof_met": None, "records": 0, "findings": [],
                         "elapsed_ms": 0})
            continue
        missing = [name for name in entry.inputs_from if name not in produced]
        if missing:
            not_run += 1
            rows.append({"id": entry.id, "title": entry.title, "status": "not_run",
                         "why": "needs records from " + ", ".join(missing) +
                                ", which did not run",
                         "proof_met": None, "records": 0, "findings": [], "elapsed_ms": 0})
            if emit:
                emit("  " + entry.id + "  not run: needs " + ", ".join(missing))
            if stop_on_failure:
                break
            continue
        context = {"produced": produced, "rows": rows}
        records, findings, why, ok, exit_code, elapsed = [], [], "", True, None, 0
        for step in entry.steps:
            outcome = dispatch(entry, step, context) or {}
            elapsed += int(outcome.get("elapsed_ms") or 0)
            exit_code = outcome.get("exit_code", exit_code)
            records.extend(outcome.get("records") or [])
            findings.extend(outcome.get("findings") or [])
            if not outcome.get("ok", False):
                ok = False
                why = str(outcome.get("why") or "the step did not run")
                break
        if not ok:
            not_run += 1
            rows.append({"id": entry.id, "title": entry.title, "status": "not_run", "why": why,
                         "proof_met": None, "records": len(records), "findings": findings,
                         "elapsed_ms": elapsed})
            if emit:
                emit("  " + entry.id + "  not run: " + why[:160])
            if stop_on_failure:
                break
            continue
        met, proof_why = proof_met(entry, {"records": records, "findings": findings,
                                           "ok": ok, "exit_code": exit_code})
        produced[entry.id] = records
        ran += 1
        rows.append({"id": entry.id, "title": entry.title, "status": "ran", "why": "",
                     "proof_met": met, "proof_why": proof_why, "records": len(records),
                     "findings": findings, "elapsed_ms": elapsed})
        if emit:
            emit("  " + entry.id + "  ran, proof " + ("met" if met else "not met") + ": " +
                 proof_why)
    return {"entries": len(entries), "ran": ran, "not_run": not_run,
            "not_applicable": not_applicable, "rows": rows}
