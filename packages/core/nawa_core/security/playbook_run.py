"""Run a playbook: pick the entries that apply, chain them, and keep one result per entry.

The dispatcher is the only place a step meets a tool, and it meets it the way everything else does:
the module's registry decides the permission, the worker registry decides where it runs, the scope
gate decides whether this target may be touched at all, and a person approves each call. An entry
whose step cannot run is recorded as not run with the reason the tool gave, never as an entry that
found nothing.
"""
from __future__ import annotations

import ipaddress
import time
import urllib.parse
from pathlib import Path

PLAYBOOKS = Path(__file__).resolve().parents[4] / "playbooks"


def facts_for(target: str, extra: dict | None = None) -> dict:
    """What the selectors are matched against: what kind of thing this target is."""
    facts = dict(extra or {})
    from . import web3 as web3_intel

    if web3_intel.is_address_target(target):
        chain, _address = web3_intel.parse_target(target)
        facts["target_kind"] = ["address"]
        facts["chain"] = [str(chain)]
        return facts
    if target.lower().endswith(".apk"):
        facts.setdefault("target_kind", ["apk"])
        return facts
    parts = urllib.parse.urlsplit(target if "//" in target else "//" + target)
    kinds = ["url"]
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if host:
            kinds.append("domain")
    facts["target_kind"] = kinds
    if parts.port:
        facts.setdefault("port", [str(parts.port)])
    if parts.scheme:
        facts.setdefault("scheme", [parts.scheme])
    return facts


def _findings_from(records) -> list:
    """A vulnerability record becomes a finding row keyed by the template that matched."""
    out = []
    for record in records or []:
        if (record or {}).get("kind") != "vulnerability":
            continue
        data = record.get("data") or {}
        out.append({"check_id": data.get("template") or "", "title": data.get("name") or "",
                    "severity": data.get("severity") or "info",
                    "matched_at": data.get("matched_at") or ""})
    return out



def _index_path(data_dir: str) -> Path:
    """Where the local CVE index lives: the run's data directory first, then the user's default."""
    candidates = [Path(data_dir or ".").expanduser() / "intel.db",
                  Path.home() / ".nawa" / "intel" / "nvd.db"]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return candidates[0]


def _cpe_step(entry, context, data_dir: str, store=None) -> dict:
    """Look up the product and version an earlier entry saw, in the local index.

    A lead is not a finding: it is recorded with the lead kind so nothing downstream can report it as
    something observed on the target, and the row says how it was matched and when the index row was
    fetched. A product the index has no CPE mapping for is recorded as unmapped.

    A version is only looked up when the evidence store holds the record that produced it. A lead
    built on a version nothing kept is a claim with nothing behind it, which is the one kind of row
    this product must never write, so those pairs are named in the answer and never asked about.
    """
    import sys

    root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scopeproof import intel

    produced = (context or {}).get("produced") or {}
    ports = []
    for name in entry.inputs_from:
        for record in produced.get(name) or []:
            if (record or {}).get("kind") == "port":
                ports.append(record.get("data") or {})
    pairs, seen = [], set()
    for port in ports:
        product, version = port.get("product") or "", port.get("version") or ""
        if not product or not version:
            continue
        if (product, version) in seen:
            continue
        seen.add((product, version))
        pairs.append((product, version))
    if not pairs:
        return {"ok": False,
                "why": ("no port record carried a product and a version, so there is nothing to look "
                        "up; nmap reports them when it can identify the service")}
    skipped = []
    if store is None:
        # fail closed: with no store there is no record to resolve a version against, and a lead
        # built on a version nothing kept is the one row this product must never write
        return {"ok": False,
                "why": ("this run has no evidence store, so no version can be backed by a kept "
                        "record and nothing was looked up")}
    if store is not None:
        from . import tool_records

        engagement_id = str(getattr(store, "engagement_id", "") or "")
        backed, unbacked = tool_records.versions_backed(store, engagement_id, pairs)
        skipped = [{"product": product, "version": version,
                    "why": ("the evidence store does not hold the record that produced this "
                            "version, so it was not looked up")}
                   for product, version in unbacked]
        if not backed:
            return {"ok": False, "skipped": skipped,
                    "why": ("the store does not hold the record behind " + str(len(pairs)) +
                            " product and version pair(s), so nothing was looked up; a lead from a "
                            "version no record backs is not a lead")}
        pairs = backed
    index = _index_path(data_dir)
    records = []
    for product, version in pairs:
        answer = intel.cpe_leads(str(index), product, version)
        for row in answer["rows"]:
            records.append({"kind": "lead", "data": {
                "product": product, "version": version, "adv_id": row["adv_id"],
                "severity": row["severity"], "cvss": row["cvss"], "matched_by": row["matched_by"],
                "url": row["url"], "exploited": row["exploited"],
                "index_row_fetched_at": row["fetched_at"], "index": str(index),
                "note": "retrieved lead: a CVE that names this product and version, not a finding "
                        "on this host",
            }})
        if not answer["matched"]:
            records.append({"kind": "lead", "data": {
                "product": product, "version": version, "adv_id": "",
                "matched": False, "why": answer["why"], "index": str(index),
                "note": "the lookup answered and found nothing to attach",
            }})
    return {"ok": True, "records": records, "exit_code": 0, "skipped": skipped}


def _skill_step(skill_name: str, step: dict, target: str, gate=None, store=None, audit=None,
                emit=print, dispatch=None) -> dict:
    """Run one runnable skill as a playbook step, sharing this run's gate, store and engagement."""
    from ..skills import runnable

    root = Path(__file__).resolve().parents[4]
    path = root / "skills" / "runnable" / (skill_name if skill_name.endswith(".yaml")
                                           else skill_name + ".yaml")
    if not path.exists():
        return {"ok": False, "why": "no runnable skill at " + str(path)}
    try:
        skill = runnable.load(path)
    except runnable.SkillRunError as exc:
        return {"ok": False, "why": type(exc).__name__ + ": " + str(exc)[:200]}
    if gate is None or store is None:
        return {"ok": False, "why": "a skill step needs the playbook's gate and store"}
    from scopeproof.audit import AuditLog  # noqa: F401  (the audit chain is passed in already)
    from scopeproof.httpclient import Blocked, GatedClient

    engagement = getattr(gate, "engagement", None)
    if engagement is None:
        return {"ok": False, "why": "the gate carries no engagement, so evidence cannot be filed"}
    client = GatedClient(engagement, gate, store, audit)

    def fetch(url: str, headers: dict, method: str = "GET") -> dict:
        try:
            return client.fetch(url, method, extra_headers=headers or None)
        except Blocked as exc:
            decision = getattr(exc, "decision", None)
            raise runnable.Refused("the gate refused " + method + " " + url + ": " +
                                   str(getattr(decision, "reason", "") or exc))

    # the skills build their own paths ("{target}/.env"), so a target that already ends in a slash
    # would produce "//.env": a different URL string from the one another entry reported, which is
    # how two entries end up describing one fact and the coverage rule cannot see they are the same
    site = str(target).rstrip("/") or str(target)
    inputs = {"target": site}
    for key, value in (step.get("args") or {}).items():
        if isinstance(value, str):
            inputs[key] = value.replace("{target}", site)
        else:
            inputs[key] = value
    try:
        result = runnable.run(skill, inputs, fetch=fetch, dispatch=dispatch,
                              tool_dispatch=dispatch, audit=audit, emit=emit)
    except runnable.SkillRunError as exc:
        return {"ok": False, "why": type(exc).__name__ + ": " + str(exc)[:200]}
    return {"ok": True, "records": result.get("records") or [],
            "findings": result.get("findings") or [],
            "proof_met": bool(result.get("proof_met")),
            "why": str(result.get("proof_why") or "")[:200]}


def merge_step_args(args: dict, step: dict) -> dict:
    """The arguments the run needs for a tool to work, with the step's own added to them.

    A list argument is appended, never replaced: the step asks for what it wants to learn, while the
    run adds what the tool needs to start at all (nmap's own data directory, for a build that cannot
    find it). Replacing one with the other drops a flag silently, and the entry then fails for a
    reason a reader cannot see in the playbook.
    """
    merged = dict(args)
    for key, value in (step.get("args") or {}).items():
        if isinstance(value, list):
            parts = [str(part).replace("{nuclei_templates}",
                                       str(Path(__file__).resolve().parent / "nuclei_templates"))
                     for part in value]
            merged[key] = list(merged.get(key) or []) + parts
        else:
            merged[key] = value
    return merged


def make_dispatch(target: str, data_dir: str = "", approver=None, gate=None, store=None,
                  audit=None, emit=print):
    """One dispatcher for every step kind, shared by playbooks and skills.

    The step meets the tool in exactly one place: the module's registry decides the permission, the
    worker registry decides where it runs, the scope gate decides whether this target may be touched
    at all, and a person approves each call. A step that cannot run comes back with the reason, never
    as a step that found nothing.
    """
    import sys

    root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scopeproof import tools as module_tools

    from ..security import installer, workers

    registry = module_tools.Registry(permissions={name: "ask" for name in ("nmap", "httpx",
                                                                          "nuclei", "subfinder")})
    registry.workers = workers.declared(data_dir)
    runner = module_tools.Runner(registry, gate=gate, audit=audit, store=store, approver=approver,
                                 timeout=180)

    def dispatch(entry, step, context=None):
        name = str(step.get("tool") or "")
        if name == "mobile_audit":
            # a package audit is a file read, so it needs no scope gate, but it does go through the
            # same funnel: the policy decides, an approval names the file, the call is recorded
            from ..errors import ApprovalRequired, PolicyDenied
            from ..policy import Policy
            from ..tools.base import CallContext, ToolCall
            from ..tools.mobile_tool import MobileAuditTool
            from ..tools.registry import ToolRegistry

            ctx = CallContext(run_id="playbook", scope=None,
                              workdir=Path(data_dir or ".").expanduser(), approval=approver)
            try:
                result = ToolRegistry([MobileAuditTool()]).dispatch(
                    ToolCall(tool="mobile_audit", args={"path": target}), ctx, Policy())
            except (PolicyDenied, ApprovalRequired) as exc:
                return {"ok": False, "why": type(exc).__name__ + ": " + str(exc)[:200]}
            if not result.ok:
                return {"ok": False, "why": (result.error or "the audit returned nothing")[:200]}
            report = result.output or {}
            return {"ok": True, "exit_code": 0,
                    "records": [{"kind": "file", "data": {"package": report.get("package"),
                                                          "sha256": report.get("sha256"),
                                                          "bytes": report.get("bytes")}}],
                    "findings": report.get("findings") or []}
        if name == "intel_cpe":
            return _cpe_step(entry, context, data_dir, store=store)
        if name == "web3_intel":
            from . import web3 as web3_intel

            return web3_intel.run_step(step, target, context)
        if step.get("skill"):
            # a step that runs a runnable skill, inside the engagement this playbook already holds:
            # the skill's requests go through this run's gate and its findings land in this run's
            # store, so the report resolves them. A skill run that built its own engagement would
            # put the evidence in another engagement, which is the defect this tree already fixed.
            return _skill_step(str(step.get("skill")), step, target, gate=gate, store=store,
                               audit=audit, emit=emit, dispatch=dispatch)
        if name not in ("nmap", "httpx", "nuclei", "subfinder"):
            return {"ok": False, "why": "this dispatcher cannot run " + (name or "an unnamed tool")}
        # the gate is asked before anything is arranged: a step aimed outside the signed scope is
        # refused here, so a missing worker, a missing binary or an approval prompt can never be
        # the thing that decides whether a target outside the scope gets touched
        if gate is not None:
            decision = gate.check(target)
            if not getattr(decision, "allowed", False):
                reason = str(getattr(decision, "reason", "") or "the gate refused this target")
                if audit is not None:
                    audit.append({"event": "step_refused", "tool": name, "target": target,
                                  "reason": reason})
                return {"ok": False, "why": "scope refused: " + reason}
        found = installer.probe(name)
        identified, why_not = installer.identity_ok(name, found)
        if found["present"] and not identified:
            return {"ok": False, "why": why_not}
        from .runner import _skip_reason, _tool_args

        skipped = _skip_reason(name, target)
        if skipped:
            return {"ok": False, "why": skipped}
        args = merge_step_args(_tool_args(name, target), step)
        try:
            picked = workers.pick(name, data_dir)
        except workers.NoWorker as exc:
            return {"ok": False, "why": str(exc)}
        started = time.time()
        try:
            result = runner.run(name, args, target=args["target"], gate_target=target,
                                engagement_id=str(getattr(store, "engagement_id", "") or ""),
                                worker_id=picked["worker"])
        except module_tools.ToolError as exc:
            return {"ok": False, "why": type(exc).__name__ + ": " + str(exc)[:200],
                    "elapsed_ms": int((time.time() - started) * 1000)}
        records = result.get("records") or []
        kept = {"tool_run_id": 0, "kept": 0, "why": "no store on this run"}
        if store is not None and records:
            # the records are kept against the run that produced them, so a version in a later step
            # resolves to this command instead of to a number somebody remembered
            from . import tool_records

            kept = tool_records.record_run(store, str(getattr(store, "engagement_id", "") or ""),
                                           name, records,
                                           tool_run_id=int(result.get("tool_run_id") or 0))
        return {"ok": True, "records": records,
                "findings": _findings_from(result.get("records")),
                "kept": kept,
                "exit_code": result.get("exit_code"),
                "elapsed_ms": int((time.time() - started) * 1000)}



    return dispatch


def drop_superseded(rows: list, entries: list) -> list:
    """Drop a general check's finding when a specific check reported the same fact for that target.

    Two checks reporting one fact at two severities leave a reader to decide which to believe, and
    that decision is what this product is supposed to remove. The rule is about the fact, not the
    entry that happened to produce it: one scan answers several entries, so the general check id is
    suppressed wherever it appears, as long as the specific check reported that fact for that target.
    The specific check owns the severity; the general one says it is not reporting, and why, in the
    place its finding would have appeared.
    """
    generic = {}
    for entry in entries:
        check_id = str((getattr(entry, "proof", {}) or {}).get("check_id") or "")
        owners = [str(item) for item in (getattr(entry, "superseded_by", []) or [])]
        if check_id and owners:
            generic.setdefault(check_id, []).extend(name for name in owners if name != check_id)
    if not generic:
        return rows
    by_url = {}
    for row in rows:
        for finding in row.get("findings") or []:
            url = str(finding.get("matched_at") or finding.get("url") or "")
            by_url.setdefault(url, set()).add(str(finding.get("check_id")))
    for row in rows:
        kept, not_reported = [], list(row.get("not_reported") or [])
        for finding in row.get("findings") or []:
            check_id = str(finding.get("check_id") or "")
            url = str(finding.get("matched_at") or finding.get("url") or "")
            covering = [name for name in generic.get(check_id, [])
                        if name in by_url.get(url, set())]
            if covering:
                not_reported.append({
                    "check_id": check_id,
                    "why": "covered by " + ", ".join(covering) +
                           ", which reports the same fact more specifically",
                    "url": url})
            else:
                kept.append(finding)
        row["findings"] = kept
        if not_reported:
            row["not_reported"] = not_reported
    return rows


def run_playbook(path, target: str, data_dir: str = "", approver=None, emit=print,
                 gate=None, store=None, audit=None) -> dict:
    """Load one playbook file and run it against one target."""
    import sys

    root = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scopeproof import playbook as engine

    entries = engine.load(path)
    facts = facts_for(target)
    dispatch = make_dispatch(target, data_dir=data_dir, approver=approver, gate=gate,
                             store=store, audit=audit, emit=emit)
    # the engine prints one line per entry as it runs, before anything knows which findings will be
    # suppressed, so its lines are held and released after the rule has had its say: a line reading
    # "proof met: 1 finding" beside a finding that never reached the report is the same class of
    # defect as a count that hides a refusal
    said = []
    result = engine.run(entries, facts, dispatch, emit=said.append)
    # one fact, one report: a general check does not report beside a specific one that found it
    result["rows"] = drop_superseded(result.get("rows") or [], entries)
    if emit is not None:
        for line in _honest_lines(said, result.get("rows") or []):
            emit(line)
    if store is not None:
        # a playbook that prints a finding and leaves the store empty is a report that says nothing
        # was found while the console says something was: the findings go in with the evidence the
        # entry recorded, and a finding the store refuses is reported rather than dropped
        result["stored"] = store_findings(store, str(getattr(store, "engagement_id", "") or ""),
                                          result.get("rows") or [])
        # what each entry did, kept beside the findings: a report that lists three findings and
        # cannot say how many checks were attempted is a list of results, not a coverage record
        try:
            result["coverage_rows"] = store.add_coverage(
                str(getattr(store, "engagement_id", "") or ""),
                [{"check_id": row.get("id"), "title": row.get("title"),
                  "status": row.get("status"), "reason": row.get("why")}
                 for row in result.get("rows") or []])
        except Exception as exc:  # noqa: BLE001 - an older store without the table says so
            result["coverage_rows"] = 0
            result["coverage_why"] = type(exc).__name__ + ": " + str(exc)[:200]
    return result


def _honest_lines(lines: list, rows: list) -> list:
    """The engine's lines, with a superseded entry's status line telling the truth."""
    covered = {}
    for row in rows:
        entries = row.get("not_reported") or []
        if not entries:
            continue
        names = sorted({str(item.get("check_id")) for item in entries})
        owners = sorted({str(item.get("why") or "").split("covered by ", 1)[-1].split(",")[0].strip()
                         for item in entries})
        covered[str(row.get("id"))] = ("found " + ", ".join(names) + ", not reported (covered by " +
                                      ", ".join(owners) + ")")
    if not covered:
        return list(lines)
    out = []
    for line in lines:
        text = str(line)
        replaced = False
        for row_id, replacement in covered.items():
            if text.strip().startswith(row_id + "  ") and "proof" in text:
                out.append("  " + row_id + "  " + replacement)
                replaced = True
                break
        if not replaced:
            out.append(text)
    return out


def finding_lines(rows: list) -> list:
    """The lines a person reads for what a playbook found, or could not have stored.

    A count is how three defects stayed invisible: "1 finding(s) with check id x" reads the same
    whether the store holds the finding or refused it. These lines name the finding, and name a
    refusal in the same place the finding would have been shown.
    """
    lines = []
    seen = set()
    for row in rows or []:
        for finding in row.get("findings") or []:
            # the same finding can be reached by more than one entry, and the store keeps one row
            # for it: a person should not count six lines and believe there are six findings
            key = (finding.get("check_id"), finding.get("severity"), finding.get("title"),
                   str(finding.get("matched_at") or ""))
            if key in seen:
                continue
            seen.add(key)
            lines.append("    finding " + str(finding.get("check_id") or "") + " (" +
                         str(finding.get("severity") or "info") + "): " +
                         str(finding.get("title") or "") +
                         (" - " + str(finding.get("matched_at")) if finding.get("matched_at")
                          else ""))
        for entry in row.get("not_reported") or []:
            lines.append("    not reported " + str(entry.get("check_id")) + " from " +
                         str(row.get("id")) + ": " + str(entry.get("why")))
        for entry in row.get("unreportable") or []:
            lines.append("    UNREPORTABLE " + str(entry.get("check_id") or "") +
                         " from " + str(row.get("id")) + ": the store refused it (" +
                         str(entry.get("why"))[:160] + ")")
    return lines


def store_findings(store, engagement_id: str, rows: list) -> list:
    """Every finding a playbook entry produced, into the evidence store, with its evidence.

    A finding a tool produced is sourced from the tool run that produced it, so the store can back it
    by that run. A finding the store still refuses is marked unreportable on the row it came from,
    because the one thing this must never do is print a finding and leave the report unable to show
    it: the run says so where the finding would have been.
    """
    stored = []
    seen = set()
    for row in rows or []:
        row.setdefault("unreportable", [])
        tool_run_id = int((row.get("kept") or {}).get("tool_run_id") or 0)
        for finding in row.get("findings") or []:
            # `evidence` is the step's own detail; `evidence_ids` is the link the store resolves,
            # so a finding from a skill step keeps its exchange link instead of losing it here
            entry = {key: value for key, value in finding.items() if key != "evidence"}
            # one scan answers several entries, and each entry's row carries every match the scan
            # made: the same finding must not be stored three times for one host. Two findings from
            # one check id are two facts (two headers), so the identity is the finding, not the id.
            identity = (str(entry.get("check_id") or ""),
                        str(finding.get("matched_at") or entry.get("url") or ""),
                        str(entry.get("severity") or ""),
                        str(entry.get("title") or ""))
            if identity in seen:
                continue
            seen.add(identity)
            entry["evidence_detail"] = finding.get("evidence") or {}
            entry.setdefault("url", str(finding.get("matched_at") or ""))
            entry.setdefault("proof_level", "recorded_activity")
            entry.setdefault("description", str(finding.get("title") or ""))
            if tool_run_id and not entry.get("source"):
                entry["source"] = "tool_run:" + str(tool_run_id)
            if not entry.get("source"):
                # the engine's row does not carry the run id, so the record the scanner emitted is
                # what resolves the finding: it names the template, and the record names its run
                from . import tool_records

                resolved = tool_records.run_for_template(store, str(entry.get("check_id") or ""))
                if resolved:
                    entry["source"] = "tool_run:" + str(resolved)
            try:
                stored.append(store.add_finding(engagement_id, entry))
            except Exception as exc:  # noqa: BLE001 - a refusal is reported, never dropped
                why = type(exc).__name__ + ": " + str(exc)[:160]
                stored.append("refused: " + why)
                row["unreportable"].append({"check_id": entry.get("check_id"), "why": why})
    return stored
