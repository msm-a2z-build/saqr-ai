"""Command line entry point: python3 -m scopeproof <command>."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import urllib.parse

from . import i18n, plans as plans_mod, report, skills as skills_mod
from .agent import ModelClient, narrative
from .audit import AuditLog
from .config import Engagement
from .evidence import Store
from .scanner import Scanner


def _session(args):
    engagement = Engagement.load(args.engagement)
    base = args.data_dir or os.path.join(os.path.dirname(os.path.abspath(args.engagement)), "data",
                                         engagement.id)
    store = Store(os.path.join(base, "evidence.db"))
    audit = AuditLog(os.path.join(base, "audit.log"))
    model = ModelClient(backend=args.model_backend, model=args.model, base_url=args.model_url,
                        allow_remote=args.allow_remote_model)
    return engagement, store, audit, Scanner(engagement, store, audit, model), model


def cmd_demo(args):
    from .demo import run_demo

    return run_demo(args.out)


def cmd_intel(args):
    """Build, inspect and query the local vulnerability index."""
    from . import intel

    if args.action == "update":
        report = intel.update(args.db, sources=tuple(args.source), nvd_days=args.nvd_days,
                              ghsa_pages=args.ghsa_pages, packages=args.package,
                              nvd_pages=args.nvd_pages)
        for name, row in report["sources"].items():
            print(name + ": " + str(row["rows"]) + " rows")
        stats = report["stats"]
        print("entries {entries}  {mb} MB  last update {last_update}  "
              "exploited {exploited}".format(**stats))
        return 0
    if args.action in ("catalogue", "weakness"):
        from . import catalogue
        if args.action == "catalogue":
            if not args.cwe and not args.capec:
                print("nothing to load: pass --cwe and/or --capec", file=sys.stderr)
                return 2
            if args.cwe:
                row = catalogue.load_cwe(args.db, args.cwe)
                print("cwe: {weaknesses} weaknesses, {edges} relationships, fetched "
                      "{fetched_at}".format(**row))
            if args.capec:
                row = catalogue.load_capec(args.db, args.capec)
                print("capec: {patterns} patterns, {targets} weakness links, "
                      "{techniques} technique links, fetched {fetched_at}".format(**row))
            print("stored: " + str(catalogue.stats(args.db)))
            return 0
        if not args.cwe_id:
            print("pass --cwe-id", file=sys.stderr)
            return 2
        found = catalogue.weakness(args.db, args.cwe_id)
        if not found:
            print("CWE-" + str(args.cwe_id) + " is not in the catalogue", file=sys.stderr)
            return 1
        print("CWE-{cwe_id}  {name}  ({abstraction}, {status})".format(**found))
        print("parents " + str(found["parents"]) + "  children " + str(found["children"]))
        if found["consequence"]:
            print("consequence " + found["consequence"][:300])
        if found["mitigation"]:
            print("mitigation " + found["mitigation"][:300])
        for pattern in found["patterns"]:
            print("  CAPEC-{capec_id}  {name}".format(**pattern))
        return 0

    index = intel.Index(args.db)
    if args.action == "stats":
        stats = index.stats()
        print("path {path}\nentries {entries}\nmb {mb}\nlast_update {last_update}\n"
              "exploited {exploited}\nby_source {by_source}".format(**stats))
        return 0
    hits = index.match(tech=args.tech, packages=args.package, limit=args.limit)
    for hit in hits:
        print("{adv_id}  {severity:<9} {source:<5} exploited={exploited}  {title}".format(**hit))
    print(str(len(hits)) + " matches")
    return 0


def cmd_stop(args):
    """Engage the stop switch for a run directory."""
    from . import killswitch

    run_dir = args.data_dir or "data"
    path = killswitch.engage(run_dir, args.reason or "")
    print("stop switch engaged: " + path)
    print("every outbound request from this run directory is now refused, before it leaves")
    return 0


def cmd_resume(args):
    """Release the stop switch."""
    from . import killswitch

    run_dir = args.data_dir or "data"
    if killswitch.release(run_dir):
        print("stop switch released for " + run_dir)
        return 0
    print("no stop switch was engaged for " + run_dir)
    return 1


def cmd_stats(args):
    """Numbers read from the database, not from memory."""
    engagement, store, audit, _scanner, _model = _session(args)
    exchanges = store.exchanges(engagement.id, limit=100000)
    findings = store.findings(engagement.id)
    plans = store.plans(engagement.id)
    rows = audit.read()
    by_sev = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    by_plan = {}
    for p in plans:
        by_plan[p["status"]] = by_plan.get(p["status"], 0) + 1
    print("engagement " + engagement.id)
    print("exchanges " + str(len(exchanges)))
    print("findings " + str(len(findings)) + " " + str(by_sev))
    print("plans " + str(len(plans)) + " " + str(by_plan))
    print("audit rows " + str(len(rows)))
    print("audit head " + (rows[-1]["hash"][:32] if rows else "none"))
    verdicts = store.latest_verdicts(engagement.id)
    by_verdict = {}
    for row in verdicts.values():
        name = row.get("verdict") or "unrecorded"
        by_verdict[name] = by_verdict.get(name, 0) + 1
    print("verified findings " + str(len(verdicts)) + " of " + str(len(findings)) + " "
          + str(by_verdict))
    runs = store.tool_runs(engagement.id, limit=100000)
    print("tool runs " + str(len(runs)) + " ok " + str(sum(1 for r in runs if r["ok"]))
          + " failed or refused " + str(sum(1 for r in runs if not r["ok"])))
    from . import intel as intel_mod
    for candidate in ("intel/cve.db", os.path.join(os.path.dirname(os.path.abspath(
            args.engagement)), "intel", "cve.db")):
        if os.path.exists(candidate):
            stats = intel_mod.Index(candidate).stats()
            print("intel index " + str(stats["entries"]) + " rows " + str(stats["mb"]) + " MB "
                  + str(stats["by_source"]) + " last update " + stats["last_update"])
            break
    from . import killswitch as ks
    print("stop switch " + ("ENGAGED: " + ks.reason(ks.data_dir_for_store(store))
                            if ks.engaged(ks.data_dir_for_store(store)) else "clear"))
    return 0


def cmd_bounty(args):
    """Shape a finding for HackerOne or Bugcrowd and hold it to the quality gate."""
    from . import bounty as bounty_mod
    from . import verify as verify_mod
    from .scope import ScopeGate

    engagement, store, audit, _scanner, _model = _session(args)
    findings = store.findings(engagement.id)
    if args.finding:
        wanted = set(args.finding)
        findings = [f for f in findings if f["id"] in wanted]
    if not findings:
        print("no findings in engagement " + engagement.id)
        return 0
    gate = ScopeGate(engagement)
    all_findings = store.findings(engagement.id)
    reviews = []
    for finding in findings:
        claim = verify_mod.claim_from_store(store, finding["id"])
        claim["severity"] = finding.get("severity") or claim.get("severity") or "info"
        if args.cvss:
            claim["cvss"] = args.cvss
        if args.redact:
            claim = bounty_mod.redact_finding(claim)
        result = bounty_mod.review(claim, platform=args.platform, others=all_findings,
                                   in_scope=gate)
        result["markdown"] = bounty_mod.to_markdown(claim, args.platform)
        reviews.append(result)
        print(finding["id"] + "  " + result["verdict"] + "  " + args.platform + "  "
              + (claim.get("title") or ""))
        for blocker in result["blockers"]:
            print("    blocked: " + blocker)
        for warning in result["warnings"]:
            print("    warning: " + warning)
    ready = sum(1 for r in reviews if r["verdict"] == "ready")
    print("reports ready " + str(ready) + " of " + str(len(reviews)))
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"engagement": engagement.id, "platform": args.platform,
                       "reviews": reviews}, fh, indent=2, ensure_ascii=False)
        print("written to " + args.out)
    if args.markdown:
        chosen = [r for r in reviews if r["verdict"] == "ready"]
        if not chosen:
            print("nothing is ready to paste: fix the blockers above", file=sys.stderr)
            return 2
        text = "\n\n---\n\n".join(r["markdown"] for r in chosen)
        with open(args.markdown, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("markdown for " + str(len(chosen)) + " ready report(s) written to "
              + args.markdown)
    return 0 if ready == len(reviews) else 1


def cmd_tools(args):
    """The tool registry: what exists here, what it may do, and the history of runs."""
    from . import tools as tools_mod

    if getattr(args, "action_name", ""):
        args.action = args.action_name
    registry = tools_mod.Registry()
    if getattr(args, "workers_file", ""):
        try:
            registry.load_workers(args.workers_file)
        except (OSError, ValueError) as exc:
            print("cannot read the worker declarations: " + str(exc), file=sys.stderr)
            return 2
    if args.action == "list":
        payload = registry.describe()
        for row in payload["tools"]:
            print("{name:<12} {category:<8} {perm:<5} {state:<9} {parser}".format(
                name=row["name"], category=row["category"], perm=row["permission"],
                state="present" if row["present"] else "absent", parser=row["parser"]))
        print("default for anything unlisted: " + payload["default"])
        return 0
    if args.action == "discover":
        if getattr(args, "json", False):
            print(json.dumps(registry.manifest(), indent=2, ensure_ascii=False))
            return 0
        found = registry.discover()
        print("present " + str(found["present_count"]) + ": " +
              (", ".join(sorted(found["present"])) or "none"))
        print("absent " + str(found["absent_count"]) + ": " +
              (", ".join(sorted(found["absent"])) or "none"))
        return 0
    if args.action == "health":
        names = [args.tool] if args.tool else registry.names()
        for name in names:
            probe = registry.probe(name)
            detail = (probe.get("reason") or probe.get("version")
                      or probe.get("install_hint", ""))
            print("{name:<12} {state:<9} {version}".format(
                name=name, state="healthy" if probe.get("healthy") else "not usable",
                version=detail))
        return 0
    if args.action == "show":
        if not args.tool:
            print("name a tool to show")
            return 2
        print(json.dumps(registry.get(args.tool).to_dict(), indent=2, ensure_ascii=False))
        print("permission: " + registry.permission(args.tool))
        print("present: " + str(registry.present(args.tool)))
        return 0
    if args.action == "parse":
        if not (args.tool and args.file):
            print("parse needs --tool and --file")
            return 2
        with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        result = tools_mod.Runner(registry).normalize(args.tool, text)
        print(result["tool"] + " via " + result["parser"] + ": " +
              str(result["record_count"]) + " records " + str(result["by_kind"]))
        for record in result["records"][:args.limit]:
            print("  " + record["kind"] + "  " + json.dumps(record["data"],
                                                            ensure_ascii=False)[:160])
        if args.out:
            with open(args.out, "w", encoding="utf-8") as fh:
                json.dump(result, fh, ensure_ascii=False, indent=2)
            print("written to " + args.out)
        return 0
    if args.action == "history":
        if not args.engagement:
            print("history needs --engagement")
            return 2
        engagement, store, _audit, _scanner, _model = _session(args)
        rows = store.tool_runs(engagement.id, tool=args.tool or None)
        if not rows:
            print("no tool runs recorded for " + engagement.id)
            return 0
        for row in rows:
            print("{ts}  {tool:<12} {worker:<8} {state:<6} {count} records  {reason}".format(
                ts=row["ts"], tool=row["tool"], worker=row.get("worker") or "-",
                state="ok" if row["ok"] else "failed",
                count=row["record_count"] or 0, reason=row["reason"] or ""))
        return 0
    print("unknown action " + args.action)
    return 2


def cmd_verify(args):
    """Re-check each finding independently and record a verdict per finding."""
    from . import verify as verify_mod
    from .httpclient import GatedClient
    from .scope import ScopeGate

    engagement, store, audit, _scanner, _model = _session(args)
    gate = ScopeGate(engagement)
    seed_pages = {}
    for exchange in store.exchanges(engagement.id, limit=200):
        if exchange.get("status") == 200:
            path = urllib.parse.urlsplit(exchange.get("url") or "").path or "/"
            seed_pages.setdefault(path, exchange.get("body_sha256")
                                  or verify_mod.body_hash(exchange.get("resp_body") or ""))
    verifier = verify_mod.Verifier(engagement, gate, store, agent_id=args.verifier,
                                   seed_pages=seed_pages)
    findings = store.findings(engagement.id)
    if args.finding:
        wanted = set(args.finding)
        findings = [f for f in findings if f["id"] in wanted]
    if not findings:
        print("no findings in engagement " + engagement.id + " to verify")
        return 0
    # A read the approval already covered is re-sent by default. The exposed-path check is one
    # plain GET of a well-known path: it changes no state, sends no payload, and the verifier's
    # "not re-sent" refusal is otherwise an artefact of --live being off rather than anything
    # about the check. Anything that writes, submits or carries a payload still needs --live.
    replay_by_default = verify_mod.REPLAY_BY_DEFAULT
    client = GatedClient(engagement, gate, store, audit) if (args.live or replay_by_default) \
        else None
    replay_headers = []
    for name in args.repro_header_env or []:
        raw = os.environ.get(name) or ""
        header, _, value = raw.partition(":")
        if not header.strip() or not value.strip():
            print("no replay header in " + name + ", so the re-run stays anonymous")
            continue
        replay_headers.append((header.strip(), value.strip()))
        print("replaying with the session header from " + name)
    verdicts = []
    for finding in findings:
        claim = verify_mod.claim_from_store(store, finding["id"])
        repro = None
        note = ""
        replay = args.live or claim.get("check_id") in verify_mod.REPLAY_BY_DEFAULT
        if replay and client is not None:
            # The replay sends the request again when it can. When it cannot, it reads what the
            # record holds for this url: a response the run already captured, or the recorded
            # failure of an attempt that produced nothing. A fresh send is the only thing that
            # counts as reproduction; a record read back is reported as what it is.
            rec, replay_source = None, ""
            if not args.live:
                print("    re-running " + (claim.get("check_id") or "") +
                      ": a read the approval already covered")
            try:
                rec = client.fetch(claim["url"], "GET",
                                   extra_headers=replay_headers or None)
                replay_source = "fresh request"
                if not (rec.get("status") or 0):
                    note = rec.get("note") or "no response was recorded"
                    rec = None
            except Exception as exc:  # noqa: BLE001
                note = type(exc).__name__ + ": " + str(exc)[:160]
            if rec is not None:
                repro = {
                    "url": claim["url"],
                    "status": rec.get("status"),
                    "body_sha256": verify_mod.body_hash(rec.get("resp_body") or ""),
                    "final_url": rec.get("final_url"),
                    "exchange_id": rec.get("evidence_id"),
                    "replay_source": replay_source,
                    "session_headers": [h for h, _ in replay_headers],
                }
            else:
                stored = store.latest_exchange_for(engagement.id, claim["url"])
                if stored and (stored.get("status") or 0):
                    repro = {
                        "url": claim["url"],
                        "status": stored.get("status"),
                        "body_sha256": stored.get("body_sha256") or verify_mod.body_hash(
                            stored.get("resp_body") or ""),
                        "final_url": stored.get("final_url"),
                        "exchange_id": stored.get("id"),
                        "replay_source": "recorded exchange " + str(stored.get("id")),
                        "session_headers": [h for h, _ in replay_headers],
                    }
                    print("    the re-send produced nothing, so the replay reads the exchange "
                          "already recorded (" + str(stored.get("id")) + ")")
                elif stored:
                    reason = stored.get("note") or "no status was recorded"
                    repro = {
                        "url": claim["url"],
                        "status": stored.get("status") or 0,
                        "body_sha256": verify_mod.body_hash(stored.get("resp_body") or ""),
                        "final_url": stored.get("final_url"),
                        "exchange_id": stored.get("id"),
                        "failed": True,
                        "note": reason,
                        "session_headers": [h for h, _ in replay_headers],
                    }
                    print("    the attempt for " + (claim.get("check_id") or "") +
                          " produced no response: " + reason)
        try:
            verdict = verifier.verify(claim, repro=repro)
        except verify_mod.VerificationRefused as exc:
            print(claim["id"] + "  REFUSED  " + str(exc))
            continue
        if note:
            verdict["requires_manual"].append("re-run failed: " + note)
        store.add_verification(engagement.id, {**verdict, "finding_version": claim["version"]})
        audit.append({"event": "verify", "finding": claim["id"], "verdict": verdict["verdict"],
                      "confidence": verdict["confidence"], "verifier": args.verifier,
                      "live": bool(client)})
        verdicts.append(verdict)
        print(claim["id"] + "  " + verdict["verdict"] + "  " + verdict["confidence"]
              + "  " + (claim.get("url") or ""))
        for reason in verdict["reasons"]:
            print("    why: " + reason)
        for item in verdict["requires_manual"]:
            print("    manual: " + item)
    counts = verify_mod.summarize(verdicts)
    print("verdicts " + str(counts["total"]) + "  " + str(counts["by_verdict"]))
    print("reportable " + str(counts["reportable"]) + "  needs manual " + str(counts["needs_manual"]))
    if args.out:
        payload = {"engagement": engagement.id, "live": bool(client),
                   "summary": counts, "verdicts": verdicts}
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        print("written to " + args.out)
    return 0


def cmd_hunt(args):
    """Drive a real browser, map the app, and run the two-session check."""
    from . import browser as browser_mod
    from .scope import ScopeGate

    engagement, store, audit, scanner, _model = _session(args)
    gate = ScopeGate(engagement)
    account_a = browser_mod.credentials(args.account_a_env)
    account_b = browser_mod.credentials(args.account_b_env)
    if args.cross_session and not (account_a["present"] and account_b["present"]):
        print("two sessions need credentials for both accounts: set "
              + args.account_a_env + "_USER/" + args.account_a_env + "_PASS and "
              + args.account_b_env + "_USER/" + args.account_b_env + "_PASS "
              "in the environment (the vault fills them; they are never read from a file)")
        return 2
    seeds = list(args.seed or [])
    report = {"engagement": engagement.id, "seeds": seeds}
    loop = browser_mod.BrowserLoop(engagement, gate, store, audit, headless=not args.headed).start()
    try:
        session = loop.new_session("A")
        report["flows"] = loop.map_flows(session, seeds, max_pages=args.max_pages)
        if args.cross_session:
            a = session
            if account_a["present"]:
                report["login_a"] = a.login(seeds[0], account_a["user"], account_a["password"],
                                            args.user_selector, args.pass_selector,
                                            args.submit_selector)
                a.visit(args.object_url or seeds[0])
            anon = loop.new_session("anon")
            b = loop.new_session("B")
            report["login_b"] = b.login(seeds[0], account_b["user"], account_b["password"],
                                        args.user_selector, args.pass_selector,
                                        args.submit_selector)
            report["cross_session"] = browser_mod.cross_session(
                loop, a, b, marker=args.marker or account_a["user"], baseline=anon)
            for hit in report["cross_session"]["findings"]:
                quote = (hit.get("quote") or "")
                body = store.exchange(hit["evidence_id"]) or {}
                text = body.get("resp_body") or ""
                if not quote:
                    candidate = (args.marker or account_a["user"])
                    if candidate and candidate in text:
                        quote = text[text.index(candidate):][:60]
                    else:
                        quote = text[:60]
                try:
                    finding_id = store.add_finding(engagement.id, {
                        "check_id": "bola-cross-session",
                        "title": "Object read across accounts (IDOR/BOLA)",
                        "severity": "high",
                        "fact": ("Replaying " + hit["url"] + " from the second account returned "
                                 "200 with the first account's data."),
                        "inference": ("The endpoint does not check that the object belongs to the "
                                      "caller, so any signed-in user can read another user's data "
                                      "by changing the object id."),
                        "remediation": ("Authorize the object against the caller's identity on "
                                        "the server, and return 403 rather than the object when "
                                        "it is not theirs."),
                        "url": hit["url"],
                        "evidence": [{"id": hit["evidence_id"], "role": "proof"},
                                     {"id": hit["a_evidence_id"], "role": "supporting"}],
                        "quote": quote,
                        "source": "browser two-session check",
                        "skill": "WSTG-ATHZ-01 / API1 BOLA",
                        "proof_level": "recorded_activity",
                    })
                    hit["finding_id"] = finding_id
                except Exception as exc:  # noqa: BLE001
                    hit["store_error"] = type(exc).__name__ + ": " + str(exc)[:120]
    finally:
        loop.stop()
    out = browser_mod.write_json(report, args.out)
    counts = report["flows"]["counts"]
    print("hunt report written to " + out)
    print("pages {pages}  forms {forms}  endpoints {endpoints}  refused {refused}".format(**counts))
    if "cross_session" in report:
        summary = report["cross_session"]["summary"]
        print("cross-session checked {checked}  findings {findings}  clean {clean}  "
              "public {public}  refused {refused}".format(**summary))
        for hit in report["cross_session"]["findings"]:
            print("  BOLA " + hit["url"] + "  evidence " + str(hit["evidence_id"])
                  + ("  finding " + hit["finding_id"] if hit.get("finding_id") else ""))
    return 0


def cmd_ports(args):
    """Connect-scan the ports the engagement named, on the hosts the gate allows."""
    from . import ports as ports_mod

    engagement, store, audit, scanner, _model = _session(args)
    hosts = list(args.host or []) or [entry.host for entry in engagement.scope]
    if not engagement.scan_ports:
        print("refused: this engagement names no scan_ports, so no scan is attempted. "
              "Add the ports the client authorized to the engagement.", file=sys.stderr)
        return 2
    by_host = {entry.host: entry for entry in engagement.scope}
    per_host, refused_ports = {}, []
    for host in hosts:
        entry = by_host.get(host)
        allowed, refused = ports_mod.allowed_ports(getattr(entry, "ports", []) if entry else [],
                                                   engagement.scan_ports)
        per_host[host] = allowed
        for row in refused:
            refused_ports.append(dict(row, host=host))
            audit.append({"event": "port_scan_refused", "host": host, "port": row["port"],
                          "reason": row["reason"]})
    for row in refused_ports:
        print("{host}:{port}  refused  {reason}".format(**row))
    result = ports_mod.scan(hosts, sorted({p for ports_ in per_host.values() for p in ports_}),
                            gate=scanner.gate, audit=audit,
                            timeout=args.timeout, min_interval_ms=engagement.min_interval_ms,
                            banner=not args.no_banner, budget=engagement.max_port_attempts)
    result["refused_ports"] = refused_ports
    for row in result["open"]:
        print("{host}:{port}  open  {service}  {banner}".format(**row))
    for row in result["refused"]:
        print("{host}:{port}  refused  {reason}".format(**row))
    if result.get("refused_reason"):
        print("refused: " + result["refused_reason"])
    counts = result["counts"]
    print("attempted {attempted}  open {open}  closed {closed}  filtered {filtered}  "
          "refused {refused}  not scanned {skipped}".format(**counts))
    out = ports_mod.write(result, args.out)
    print("written to " + out)
    return 0


def cmd_program(args):
    """Import a program's policy, bind a task to it, and keep the change history."""
    from . import program

    def load_profile():
        if args.file:
            try:
                with open(args.file, encoding="utf-8") as fh:
                    return json.load(fh)
            except (OSError, ValueError) as exc:
                print("cannot read the profile: " + str(exc), file=sys.stderr)
                return None
        if not args.handle:
            print("give --file for a profile or --handle to read the stored one", file=sys.stderr)
            return None
        profile = store.latest_program_profile(args.handle)
        if profile is None:
            print("no profile is stored for " + args.handle, file=sys.stderr)
            return None
        return profile

    store = None
    if args.store or not args.file:
        store = Store(os.path.join(args.data_dir or "data", "evidence.db"))

    if args.action == "import":
        try:
            with open(args.policy, encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            print("cannot read the policy text: " + str(exc), file=sys.stderr)
            return 2
        profile = program.parse_policy(text, source=args.source, handle=args.handle,
                                       platform=args.platform)
        print("program {handle}  {in_scope} in scope  {out_of_scope} out of scope  "
              "{accepted_classes} accepted classes  {excluded_classes} excluded".format(
                  handle=profile["handle"] or "(unnamed)", **profile["counts"]))
        print("rate limit per minute: " + str(profile["rate_limit_per_minute"] or "not stated"))
        print("automation prohibited: " + str(profile["automation_prohibited"]))
        if profile["not_stated"]:
            print("not stated in this policy: " + ", ".join(profile["not_stated"]))
        for row in profile["in_scope"][:10]:
            print("  in  {type:<8} {asset:<40} {line}".format(
                type=row["type"], asset=row["asset"][:40], line=row["line"][:60]))
        for row in profile["out_of_scope"][:10]:
            print("  out {type:<8} {asset:<40} {line}".format(
                type=row["type"], asset=row["asset"][:40], line=row["line"][:60]))
        if args.out:
            program_write(profile, args.out)
            print("profile written to " + args.out)
        if args.store:
            previous = store.latest_program_profile(args.handle)
            store.add_program_profile(args.handle, profile)
            print("stored profile for " + args.handle)
            if previous is not None:
                changes = program.diff_profiles(previous, profile)
                store.add_program_change(args.handle, changes)
                print("change since the last import: " + changes["summary"])
                for key in ("added_in_scope", "removed_in_scope", "added_out_of_scope",
                            "removed_out_of_scope"):
                    for kind, asset in changes[key]:
                        print("  " + key.replace("_", " ") + ": " + kind + " " + asset)
                if changes["rate_limit"]["old"] != changes["rate_limit"]["new"]:
                    print("  rate limit " + str(changes["rate_limit"]["old"]) + " -> "
                          + str(changes["rate_limit"]["new"]))
            else:
                print("first import for this program, so there is nothing to compare")
        return 0

    if args.action == "show":
        profile = load_profile()
        if profile is None:
            return 2
        print("program " + (profile.get("handle") or "(unnamed)")
              + "  imported " + profile.get("imported_at", "")
              + "  digest " + profile.get("digest", "")[:12])
        print("counts " + json.dumps(profile["counts"], sort_keys=True))
        print("rate limit per minute: " + str(profile.get("rate_limit_per_minute") or "not stated"))
        print("automation prohibited: " + str(profile.get("automation_prohibited")))
        print("not stated: " + (", ".join(profile.get("not_stated", [])) or "nothing"))
        for name in ("rate", "accounts", "data", "window", "automation"):
            for row in profile["constraints"].get(name, []):
                print("  {name:<11} {line}".format(name=name, line=row["line"][:100]))
        for row in profile.get("accepted_classes", [])[:10]:
            print("  accepted    " + row["line"][:100])
        for row in profile.get("excluded_classes", [])[:10]:
            print("  excluded    " + row["line"][:100])
        if args.out:
            program_write(profile, args.out)
        return 0

    if args.action == "validate":
        profile = load_profile()
        if profile is None:
            return 2
        report = program.validate_task(profile, args.target, methods=args.method or (),
                                       automation=args.automation,
                                       uses_accounts=args.uses_accounts)
        for row in report["targets"]:
            print("{verdict:<6} {target:<50} {why}".format(
                verdict="in" if row["in_scope"] else "OUT", target=row["target"][:50],
                why=row.get("reason") or row.get("matched", "")))
        for hit in report["constraint_hits"]:
            print("constraint  {constraint:<11} {line}".format(
                constraint=hit["constraint"], line=(hit.get("line") or hit["reason"])[:100]))
        print("verdict: " + report["verdict"] + "  checked " + str(report["checked"])
              + "  refused " + str(len(report["refused"])))
        if args.out:
            program_write(report, args.out)
            print("scope validation report written to " + args.out)
        return 0 if report["ok"] else 1

    if args.action == "diff":
        try:
            with open(args.old, encoding="utf-8") as fh:
                old = json.load(fh)
            with open(args.new, encoding="utf-8") as fh:
                new = json.load(fh)
        except (OSError, ValueError) as exc:
            print("cannot read both profiles: " + str(exc), file=sys.stderr)
            return 2
        changes = program.diff_profiles(old, new)
        print(changes["summary"])
        for key in ("added_in_scope", "removed_in_scope", "added_out_of_scope",
                    "removed_out_of_scope"):
            for kind, asset in changes[key]:
                print("  " + key.replace("_", " ") + ": " + kind + " " + asset)
        print("material: " + str(changes["material"]))
        return 0

    if args.action in ("coverage", "paths", "priority", "plan"):
        from . import research

        profile = load_profile()
        if profile is None:
            return 2
        inventory = {}
        if args.inventory:
            try:
                with open(args.inventory, encoding="utf-8") as fh:
                    inventory = json.load(fh)
            except (OSError, ValueError) as exc:
                print("cannot read the inventory: " + str(exc), file=sys.stderr)
                return 2
        else:
            print("no inventory given: every in-scope asset will read as uncovered",
                  file=sys.stderr)
        findings, plans = [], []
        if args.engagement:
            engagement = Engagement.load(args.engagement)
            base = args.data_dir or os.path.join(os.path.dirname(os.path.abspath(args.engagement)),
                                                 "data", engagement.id)
            store = Store(os.path.join(base, "evidence.db"))
            findings = store.findings(engagement.id)
            plans = store.plans(engagement.id)
        if args.action == "coverage":
            report = research.coverage(profile, inventory, findings, plans)
            print("in scope {in_scope}  covered {covered}  gaps {gaps}".format(
                **report["counts"]))
            for name, row in sorted(report["by_type"].items()):
                print("  {name:<9} {covered}/{total} covered".format(name=name, **row))
            for row in report["gaps"][:15]:
                print("  gap  {type:<8} {asset}".format(type=row["type"], asset=row["asset"]))
            if args.out:
                program_write(report, args.out)
        elif args.action == "paths":
            rows = research.paths(inventory, profile)
            print("research paths " + str(len(rows)))
            for row in rows[:20]:
                print("  {path:<24} {asset:<45} {why}".format(
                    path=row["path"], asset=row["asset"][:45], why=row["why"][:70]))
            if args.out:
                program_write(rows, args.out)
        elif args.action == "priority":
            ranked = research.priority(profile, inventory)
            print("priorities " + str(ranked["count"]) + "  uncovered assets "
                  + str(len(ranked["uncovered_assets"])))
            for row in ranked["rows"][:12]:
                print("  {score:>3}  {path:<24} {assets}".format(
                    score=row["score"], path=row["path"],
                    assets=", ".join(row["assets"][:3])[:60]))
                for reason in row["reasons"][:3]:
                    print("        " + reason)
            if args.out:
                program_write(ranked, args.out)
        else:
            built = research.plan(profile, inventory, findings, plans)
            print("plan for " + (built["program"] or "the program") + ": "
                  + str(built["counts"]["tasks"]) + " tasks, "
                  + str(built["counts"]["uncovered_assets"]) + " uncovered assets")
            for line in built["constraints"]:
                print("  constraint  " + line)
            for task in built["tasks"]:
                print("  {order:>2}. {task}".format(order=task["order"], task=task["task"]))
                print("      why: " + task["why"][:110])
                for reason in task["reasons"][:2]:
                    print("      because " + reason)
            if args.out:
                program_write(built, args.out)
                print("plan written to " + args.out)
        return 0

    if args.action == "engagement":
        profile = load_profile()
        if profile is None:
            return 2
        if not args.authorization_ref:
            print("refused: an engagement needs a written authorization reference",
                  file=sys.stderr)
            return 2
        engagement = program.to_engagement(profile, args.id or "eng-" + (args.handle or "program"),
                                          client=args.handle, authorized_by=args.authorized_by,
                                          authorization_ref=args.authorization_ref)
        program_write(engagement, args.out or "engagement.json")
        print("engagement written to " + (args.out or "engagement.json")
              + "  scope entries " + str(len(engagement["scope"]))
              + "  min interval ms " + str(engagement["min_interval_ms"]))
        return 0

    print("unknown action " + args.action, file=sys.stderr)
    return 2


def program_write(payload, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return path


def cmd_assets(args):
    """Build the asset inventory: one row per asset, with its source and discovery date."""
    from . import inventory

    engagement, store, audit, scanner, _model = _session(args)
    try:
        with open(args.surface, encoding="utf-8") as fh:
            surface = json.load(fh)
    except (OSError, ValueError) as exc:
        print("cannot read the surface file: " + str(exc), file=sys.stderr)
        return 2
    files = []
    if args.fetch:
        hosts = sorted({row.get("host") for row in surface.get("hosts", []) if row.get("host")})
        if not hosts:
            print("the surface names no host to fetch from", file=sys.stderr)
            return 2
        files = inventory.files_of_record(hosts, scanner.client, audit)
        for entry in files:
            verdict = "ok   "
            if entry.get("soft_200"):
                verdict = "soft "
            elif entry.get("status") != 200:
                verdict = "skip "
            print(verdict + entry.get("url", "") + "  status " + str(entry.get("status"))
                  + ("  " + entry["blocked"] if entry.get("blocked") else "")
                  + ("  " + entry["note"] if entry.get("note") else ""))
    exchange_times = {row["id"]: row.get("ts") for row in
                      store.exchanges(engagement.id, limit=100000) if row.get("ts")}
    built = inventory.build(surface, files, exchange_times=exchange_times)
    if getattr(args, "history", False):
        snapshots = store.inventory_snapshots(engagement.id)
        print("stored inventories " + str(len(snapshots)))
        for row in snapshots:
            print("  {id:>3}  {generated_at}  {total} assets".format(**row))
    previous = None
    if args.previous == "latest":
        previous = store.inventory_snapshot(engagement.id)
        if previous is None:
            print("no inventory is stored for this engagement yet", file=sys.stderr)
            return 2
    elif args.previous:
        try:
            with open(args.previous, encoding="utf-8") as fh:
                previous = json.load(fh)
        except (OSError, ValueError) as exc:
            print("cannot read the previous inventory: " + str(exc), file=sys.stderr)
            return 2
    if previous is not None:
        diff = inventory.compare(previous, built)
        built["diff"] = {k: v for k, v in diff.items() if k != "added" and k != "removed"}
        built["diff"]["added_count"] = len(diff["added"])
        built["diff"]["removed_count"] = len(diff["removed"])
        for row in diff["added"]:
            print("new      " + row["kind"] + "  " + row["value"])
        for row in diff["removed"]:
            print("gone     " + row["kind"] + "  " + row["value"])
        print("added " + str(len(diff["added"])) + "  removed " + str(len(diff["removed"]))
              + "  unchanged " + str(diff["unchanged"]))
    if getattr(args, "evidence_check", False):
        known = [row["id"] for row in store.exchanges(engagement.id, limit=100000)]
        built["evidence"] = inventory.evidence_check(built, known)
        print("evidence backed {backed}  unbacked {unbacked}  without evidence "
              "{without_evidence}  of {checked}".format(**built["evidence"]))
    if getattr(args, "orphans", False):
        built["orphans"] = inventory.orphans(built)
        print("orphans " + str(built["orphans"]["count"]))
        for row in built["orphans"]["orphans"][:10]:
            print("  {kind:<10} {value:<50} {note}".format(**row))
    if getattr(args, "endpoints", False):
        built["endpoints"] = inventory.endpoints(built)
        summary = built["endpoints"]
        print("endpoints {count}  with parameters {with_parameters}  parameters {parameters}".format(
            count=summary["count"], with_parameters=summary["with_parameters"],
            parameters=", ".join(summary["parameters"]) or "none"))
        for row in summary["endpoints"][:15]:
            print("  {method:<5} {path:<45} params {params}  sources {sources}".format(
                method=row["method"], path=row["path"][:45],
                params=",".join(row["parameters"]) or "-", sources=",".join(row["sources"])))
    if getattr(args, "store", False):
        snapshot_id = store.add_inventory_snapshot(engagement.id, built)
        built["snapshot_id"] = snapshot_id
        print("stored as inventory snapshot " + str(snapshot_id))
    if getattr(args, "graph", False):
        built["graph"] = inventory.graph(built)
        print("graph " + str(built["graph"]["counts"]))
    if getattr(args, "score", False):
        from . import fingerprint
        leads = {}
        intel_db = _catalogue_db(args.engagement)
        if intel_db:
            for row in fingerprint.bind_versions(surface.get("products", []), intel_db):
                leads[row["product"].lower()] = row["leads"]
        built["priority"] = inventory.score(built, leads)
        print("scored " + str(built["priority"]["counts"]))
        for row in built["priority"]["top"][:8]:
            print("  {priority:>3}  {kind:<10} {value:<50} {why}".format(
                priority=row["priority"], kind=row["kind"], value=row["value"][:50],
                why="; ".join(row["reasons"])))
    out = inventory.write(built, args.out)
    print("inventory written to " + out)
    print("assets " + str(built["total"]) + "  " + str(built["counts"]))
    return 0


def _catalogue_db(engagement_path: str) -> str:
    """The local index that carries the weakness catalogue, or "" when there is none."""
    for candidate in ("intel/cve.db", os.path.join(os.path.dirname(os.path.abspath(
            engagement_path)), "intel", "cve.db")):
        if os.path.exists(candidate):
            return candidate
    return ""


def cmd_recon(args):
    """Map the surface inside the authorized scope: hosts, tech, endpoints, js, secrets."""
    from . import recon

    engagement, store, audit, scanner, _model = _session(args)
    seeds = list(args.seed or [])
    surface = recon.run(engagement, scanner.client, audit, seeds,
                        max_pages=args.max_pages, max_js=args.max_js)
    if args.subdomains:
        for entry in engagement.scope:
            host = entry.host.lstrip("*.")
            parts = host.split(".")
            root = ".".join(parts[-2:]) if len(parts) >= 2 else host
            found = recon.passive_subdomains_all(root, audit, engagement.passive_sources)
            in_scope = [n for n in found.get("names", [])
                        if scanner.gate.check("https://" + n + "/", "GET").allowed]
            found["in_scope"] = in_scope
            found["outside_scope"] = len(found.get("names", [])) - len(in_scope)
            surface.setdefault("subdomains", []).append(found)
    if getattr(args, "tools", False):
        from . import tools as tools_mod
        registry = tools_mod.Registry()
        for name in (args.tool_allow or []):
            registry.set(name, tools_mod.ALLOW)
        runner = tools_mod.Runner(registry, gate=scanner.gate, audit=audit, store=store)
        root = engagement.scope[0].host.lstrip("*.") if engagement.scope else ""
        domain = args.domain or ".".join(root.split(".")[-2:])
        hosts = sorted({row.get("host") for row in surface.get("hosts", []) if row.get("host")})
        pass_result = recon.tool_pass(hosts, domain, runner, audit,
                                      ports=engagement.scan_ports)
        recon.merge_tool_records(surface, pass_result["records"])
        surface["tool_coverage"] = pass_result["coverage"]
        for row in pass_result["coverage"]:
            print("tool {tool:<10} {status:<8} {detail}".format(
                tool=row["tool"], status=row["status"],
                detail=("records " + str(row.get("records", 0))) if row["status"] == "ran"
                else row.get("reason", "")))
        print("tool pass: " + str(pass_result["counts"]))
    out = recon.write(surface, args.out)
    counts = surface["counts"]
    print("surface written to " + out)
    print("pages {pages}  hosts {hosts}  endpoints {endpoints}  forms {forms}  "
          "parameters {parameters}  js {js_files}  secrets {secrets}  "
          "blocked {blocked}".format(**counts))
    for sub in surface.get("subdomains", []):
        print("subdomains under " + sub.get("domain", "?") + ": " + str(len(sub.get("names", [])))
              + " found, " + str(len(sub.get("in_scope", []))) + " inside the scope")
        for row in sub.get("sources", []):
            print("  " + row["source"] + ": " + str(len(row.get("names", []))) + " names"
                  + ("  " + row["note"] if row.get("note") else "")
                  + ("  " + row["skipped"] if row.get("skipped") else ""))
    return 0


def cmd_scan(args):
    engagement, store, audit, scanner, _model = _session(args)
    urls = list(args.url or [])
    if args.urls_file:
        with open(args.urls_file, encoding="utf-8") as fh:
            urls += [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    if not urls:
        print("no urls given: pass --url or --urls-file", file=sys.stderr)
        return 2
    result = scanner.scan(urls, method=args.method, follow_links=args.follow_links)
    for item in result["blocked"]:
        print(f"BLOCKED {item['url']}: {item['reason']}")
    for finding in result["findings"]:
        print(f"{finding['severity'].upper():8} {finding['title']}  [{finding['url']}]")
    print(f"\n{result['requests_allowed']} requests allowed, "
          f"{result['requests_blocked']} blocked, {len(result['findings'])} findings")
    return 0


def cmd_report(args):
    engagement, store, audit, _scanner, model = _session(args)
    findings = store.findings(engagement.id)
    exchanges = store.exchanges(engagement.id, limit=1000)
    rows = audit.read()
    source = {}
    text = narrative(findings, engagement, model, args.lang, source)
    note = (i18n.label(args.lang, "note_local_model") + " " + model.model
            if source.get("source") == "model"
            else i18n.label(args.lang, "note_templates"))
    out = args.out or os.path.join(os.path.dirname(os.path.abspath(args.engagement)),
                                   "report.html" if args.lang == "en" else f"report.{args.lang}.html")
    plans = store.plans(engagement.id)
    transcript = []
    tpath = os.path.join(os.path.dirname(os.path.abspath(args.engagement)),
                         "agent-transcript.json")
    if os.path.exists(tpath):
        try:
            with open(tpath, encoding="utf-8") as fh:
                transcript = json.load(fh).get("steps") or []
        except (ValueError, OSError):
            transcript = []
    try:
        report.write(engagement, findings, exchanges, rows, text, out, note, args.lang,
                     store.integrity(engagement.id), plans, transcript,
                     _catalogue_db(args.engagement))
    except report.ReportRefused as exc:
        print(f"report refused: {exc}", file=sys.stderr)
        return 2
    json_out = os.path.splitext(out)[0] + ".json"
    with open(json_out, "w", encoding="utf-8") as fh:
        json.dump(report.to_json(engagement, findings, exchanges, rows, text, plans,
                                 _catalogue_db(args.engagement)), fh,
                  indent=2, ensure_ascii=False)
    print(f"report: {out}\njson:   {json_out}")
    return 0


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _transcript_for(engagement_file: str) -> list:
    path = os.path.join(os.path.dirname(os.path.abspath(engagement_file)),
                        "agent-transcript.json")
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh).get("steps") or []
    except (ValueError, OSError):
        return []


def _find_browser() -> str:
    for name in ("google-chrome", "chromium", "chromium-browser", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return ""


def _render_pdf(browser: str, html_path: str, pdf_path: str) -> bool:
    try:
        subprocess.run([browser, "--headless", "--disable-gpu", "--no-sandbox",
                        "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}",
                        "file://" + os.path.abspath(html_path)],
                       check=True, capture_output=True, timeout=180)
    except (subprocess.SubprocessError, OSError):
        return False
    return os.path.exists(pdf_path) and os.path.getsize(pdf_path) > 0


def cmd_export(args):
    """Write the client deliverable: HTML, JSON and a PDF per language, plus a manifest."""
    engagement, store, audit, _scanner, model = _session(args)
    findings = store.findings(engagement.id)
    exchanges = store.exchanges(engagement.id, limit=1000)
    rows = audit.read()
    plans = store.plans(engagement.id)
    transcript = _transcript_for(args.engagement)
    verdicts = store.latest_verdicts(engagement.id)
    blocked = [(fid, row) for fid, row in verdicts.items() if not row.get("reportable")]
    if blocked:
        for finding_id, row in blocked:
            print("export refused: " + finding_id + " is " + str(row.get("verdict")) +
                  ", which is not a reportable class; run scopeproof verify --live or fix "
                  "the finding", file=sys.stderr)
        return 2
    unchecked = [f["id"] for f in findings if f["id"] not in verdicts]
    if unchecked:
        print("note: " + str(len(unchecked)) + " finding(s) carry no verification verdict yet",
              file=sys.stderr)
    out_dir = os.path.abspath(args.out or "export")
    os.makedirs(out_dir, exist_ok=True)
    langs = ["en", "ar"] if args.lang == "both" else [args.lang]
    browser = "" if args.no_pdf else _find_browser()
    written = []
    for lang in langs:
        source = {}
        text = narrative(findings, engagement, model, lang, source)
        note = (i18n.label(lang, "note_local_model") + " " + model.model
                if source.get("source") == "model"
                else i18n.label(lang, "note_templates"))
        html_path = os.path.join(out_dir, f"report-{lang}.html")
        try:
            report.write(engagement, findings, exchanges, rows, text, html_path, note, lang,
                         store.integrity(engagement.id), plans, transcript,
                         _catalogue_db(args.engagement))
        except report.ReportRefused as exc:
            print(f"report refused: {exc}", file=sys.stderr)
            return 2
        json_path = os.path.join(out_dir, f"report-{lang}.json")
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(report.to_json(engagement, findings, exchanges, rows, text, plans,
                                     _catalogue_db(args.engagement)), fh,
                      indent=2, ensure_ascii=False)
        written += [html_path, json_path]
        if browser:
            pdf_path = os.path.join(out_dir, f"report-{lang}.pdf")
            if _render_pdf(browser, html_path, pdf_path):
                written.append(pdf_path)
            else:
                print(f"no pdf for {lang}: {browser} did not produce one; the html is written",
                      file=sys.stderr)
    manifest = {
        "engagement": engagement.id,
        "client": engagement.client,
        "authorization_ref": engagement.authorization_ref,
        "languages": langs,
        "audit_head": rows[-1]["hash"] if rows else "",
        "findings": len(findings),
        "exchanges": len(exchanges),
        "plans": {p["id"]: p["status"] for p in plans},
        "files": [{"path": os.path.basename(p),
                   "sha256": _sha256_file(p),
                   "bytes": os.path.getsize(p)} for p in written],
    }
    manifest_path = os.path.join(out_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, ensure_ascii=False)
    for path in written:
        print(f"{path}  {os.path.getsize(path)} bytes")
    print(f"{manifest_path}  audit head {manifest['audit_head'][:16] or '-'}")
    if not browser:
        print("no pdf: no headless browser on this machine (install chrome/chromium, or pass "
              "--no-pdf to say the html is enough)", file=sys.stderr)
    return 0


def cmd_agent(args):
    from .agentloop import Agent, ModelBrain, PolicyBrain
    from .egress import Egress
    from .worker import Worker, has_unshare

    engagement, store, audit, _scanner, model = _session(args)
    if not has_unshare():
        print("this machine cannot isolate a worker (no user namespaces): refusing to run the "
              "agent without a boundary", file=sys.stderr)
        return 2
    egress = Egress(engagement, store, audit)
    worker = Worker(egress, os.path.join(args.data_dir or os.path.dirname(
        os.path.abspath(args.engagement)), "worker"))
    seeds = list(args.seed or [])
    if not seeds:
        print("give at least one --seed url inside the authorized scope", file=sys.stderr)
        return 2
    if args.brain == "model":
        brain = ModelBrain(model, max_context_chars=args.model_context_chars)
        if not model.available():
            print("no local model is answering; run with --brain policy or start the model",
                  file=sys.stderr)
            return 2
    else:
        brain = PolicyBrain(seeds, max_pages=args.max_pages)
    agent = Agent(engagement, store, audit, egress, worker, brain, args.task,
                  max_steps=args.max_steps, verbose=lambda line: print(line, flush=True))
    result = agent.run()
    print(f"\nsteps: {len(result['steps'])}  findings: {len(result['findings'])}  "
          f"stopped: {result['stopped']}")
    for finding in result["findings"]:
        print(f"  {finding['severity'].upper():8} {finding.get('title')}  [{finding.get('url')}]")
    print(f"egress: {result['egress']}")
    out = args.transcript or os.path.join(os.path.dirname(os.path.abspath(args.engagement)),
                                          "agent-transcript.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False, default=str)
    print(f"transcript: {out}")
    return 0


def _plan_line(item) -> str:
    return (f'{item["id"]}  {item["test_id"]:18} {item["request_count"]} req  '
            f'{item["status"]:9} {item["target"]}')


def cmd_plan(args):
    engagement, store, audit, scanner, _model = _session(args)
    result = plans_mod.build(engagement, store, audit, scanner.client, args.url or None)
    for item in result["blocked"]:
        print(f'BLOCKED {item["url"]}: {item["reason"]}')
    print(f'pages read: {len(result["pages"])}  proposed: {len(result["added"])} new '
          f'of {len(result["proposals"])}')
    for item in result["plans"]:
        print(_plan_line(item))
        print(f'    why: {item["why"]}')
        print(f'    sends: {item["request_count"]} request(s), risk {item["risk"]}, '
              f'changes state: {"yes" if item["changes_state"] else "no"}')
        for request in item["requests"]:
            print(f'      {request["method"]} {request["url"]}   ({request.get("note", "")})')
    if result["manual_notes"]:
        print("\nhanded to a person instead of run:")
        for note in result["manual_notes"]:
            print(f'  {note["title"]}  [{note["url"]}]')
    print("\nnothing above has been sent. approve one with: scopeproof approve --plan <id> "
          "--by <name> --ref <reference>")
    return 0


def cmd_plans(args):
    engagement, store, _audit, _scanner, _model = _session(args)
    items = store.plans(engagement.id)
    if not items:
        print("no test plans for this engagement yet: run scopeproof plan")
        return 0
    for item in items:
        print(_plan_line(item))
        if item.get("decided_by"):
            print(f'    {item["status"]} by {item["decided_by"]} '
                  f'ref {item["decision_ref"]} at {item["decided_at"]}')
        if item.get("run_summary"):
            from . import active as active_mod

            print(f'    result: {active_mod.summary_text("en", item["test_id"], item["run_summary"])}'
                  f' ({item["findings_count"]} findings)')
    counts = {}
    for item in items:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    print("\n" + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())))
    return 0


def cmd_decide(args, decision):
    engagement, store, audit, _scanner, _model = _session(args)
    plan = store.plan(args.plan)
    if not plan:
        print(f"no plan {args.plan}", file=sys.stderr)
        return 2
    print(f'{plan["id"]}  {plan["test_id"]}  {plan["request_count"]} request(s) on {plan["target"]}')
    for request in plan["requests"]:
        print(f'  {request["method"]} {request["url"]}   ({request.get("note", "")})')
    try:
        store.decide_plan(args.plan, decision, args.by, args.ref, args.reason)
    except Exception as exc:  # noqa: BLE001 - reported, not swallowed
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    audit.append({"event": f"plan_{decision}", "plan": plan["id"], "test": plan["test_id"],
                  "by": args.by, "ref": args.ref, "reason": args.reason})
    detail = f'ref {args.ref}' if args.ref else f'reason: {args.reason}'
    print(f'\n{decision}: {plan["id"]} by {args.by} ({detail})')
    if decision == "approved":
        print("the request list is now frozen; run it with: scopeproof run-plan")
    return 0


def cmd_approve(args):
    return cmd_decide(args, "approved")


def cmd_reject(args):
    return cmd_decide(args, "rejected")


def cmd_run_plan(args):
    engagement, store, audit, scanner, _model = _session(args)
    result = plans_mod.run_approved(engagement, store, audit, scanner.client, args.plan or None)
    for item in result["run"]:
        if item["status"] == "refused":
            print(f'REFUSED {item["plan_id"]}: {item["reason"]}')
            continue
        print(f'{item["plan_id"]}  {item["test_id"]:18} {item["requests_sent"]} sent  '
              f'{item["summary"]}')
        for finding in item["findings"]:
            print(f'  {finding["severity"].upper():7} {finding["title"]}  [{finding["url"]}]')
        for miss in item.get("refused_findings") or []:
            print(f'  REFUSED BY THE STORE {miss["url"]}: {miss["reason"]}')
        for miss in item.get("failed") or []:
            print(f'  NO RESPONSE {miss["url"]}: {miss["reason"]}')
        for block in item.get("refused") or []:
            print(f'  BLOCKED {block["url"]}: {block["reason"]}')
    print(f'\nrequests sent: {result["requests_sent"]}  '
          f'approved and run: {len(result["run"])}  '
          f'still waiting for approval: {result["not_approved"]}')
    if result["not_approved"]:
        print("not run (no approval): " + ", ".join(result["not_approved_tests"]))
    return 0


def cmd_serve(args):
    from .server import Session, serve

    engagement = Engagement.load(args.engagement) if args.engagement else None
    model = ModelClient(backend=args.model_backend, model=args.model, base_url=args.model_url,
                        allow_remote=args.allow_remote_model)
    session = Session(args.data_dir or os.getcwd(), engagement, model)
    httpd = serve(session, host=args.host, port=args.port)
    host, port = httpd.server_address[:2]
    print(f"ScopeProof console on http://{host}:{port}")
    print(f"session token in {os.path.join(session.base_dir, 'session-token.txt')}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


def cmd_skills(args):
    root = args.root
    if args.action == "catalog":
        tiers = {}
        for pair in args.tier or []:
            name, _, tier = pair.partition("=")
            if tier:
                tiers[name] = tier
        manifest = skills_mod.build_manifest(root, tiers=tiers)
        path = os.path.join(root, "manifest.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2)
        print(f"wrote {path} with {len(manifest['skills'])} pins")
        return 0
    if args.action == "verify":
        catalog = skills_mod.Catalog(root, allow_tiers=skills_mod.TIERS)
        issues = catalog.verify()
        for issue in issues:
            print(f"ISSUE {issue}")
        print(f"{len(issues)} issue(s)")
        return 0 if not issues else 1
    allowed = ("core", "verified", "community") if args.allow_community else skills_mod.DEFAULT_ALLOWED
    catalog = skills_mod.Catalog(root, allow_tiers=allowed).load()
    if args.action == "list":
        for name, skill in sorted(catalog.skills.items()):
            print(f"{name:14} v{skill.version:8} {skill.tier:9} {skill.sha256[:12]}  {skill.description}")
        for entry in catalog.quarantined:
            print(f"QUARANTINED {entry['name']}: {entry['reason']}")
        return 0
    if args.action == "show":
        print(catalog.get(args.name).body)
        return 0
    print("unknown action", file=sys.stderr)
    return 2


def cmd_audit(args):
    engagement = Engagement.load(args.engagement)
    base = args.data_dir or os.path.join(os.path.dirname(os.path.abspath(args.engagement)), "data",
                                         engagement.id)
    audit = AuditLog(os.path.join(base, "audit.log"))
    ok, count, message = audit.verify()
    print(f"entries: {count}\nchain:   {'intact' if ok else 'BROKEN'}\nhead:    {audit.head}\n{message}")
    return 0 if ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="scopeproof",
                                     description="Authorized passive security assessment.")
    sub = parser.add_subparsers(dest="command", required=True)

    demo = sub.add_parser("demo", help="run the offline end-to-end demo against a local fixture")
    demo.add_argument("--out", default="out")
    demo.set_defaults(func=cmd_demo)

    it = sub.add_parser("intel", help="build and query the local CVE index")
    it.add_argument("action", choices=["update", "stats", "match", "catalogue",
                                       "weakness"])
    it.add_argument("--db", default="intel/cve.db")
    it.add_argument("--source", action="append",
                    choices=["kev", "nvd", "ghsa", "osv"],
                    default=["kev", "nvd", "ghsa"])
    it.add_argument("--nvd-days", type=int, default=30)
    it.add_argument("--nvd-pages", type=int, default=10)
    it.add_argument("--ghsa-pages", type=int, default=5)
    it.add_argument("--package", action="append", default=[],
                    help="name:ecosystem, for osv lookups and matching")
    it.add_argument("--tech", action="append", default=[])
    it.add_argument("--limit", type=int, default=20)
    it.add_argument("--cwe", help="path to the MITRE CWE catalogue (xml or the shipped zip)")
    it.add_argument("--capec", help="path to the MITRE CAPEC catalogue xml")
    it.add_argument("--cwe-id", type=int, help="weakness to look up")
    it.set_defaults(func=cmd_intel)

    pt = sub.add_parser("ports", help="connect-scan the ports the engagement named")
    pt.add_argument("--engagement", required=True)
    pt.add_argument("--host", action="append", default=[],
                    help="host to scan; defaults to every host in the scope")
    pt.add_argument("--out", default="ports.json")
    pt.add_argument("--timeout", type=float, default=2.0)
    pt.add_argument("--no-banner", action="store_true")
    pt.add_argument("--data-dir", default="")
    pt.add_argument("--model-backend", default="none", choices=["none", "ollama", "openai"])
    pt.add_argument("--model", default="")
    pt.add_argument("--model-url", default="")
    pt.add_argument("--allow-remote-model", action="store_true")
    pt.set_defaults(func=cmd_ports)

    prg = sub.add_parser("program", help="read a bug bounty program's policy and hold to it")
    prg.add_argument("action", choices=["import", "show", "validate", "diff", "engagement",
                                        "coverage", "paths", "priority", "plan"])
    prg.add_argument("--policy", default="", help="the policy text file to import")
    prg.add_argument("--file", default="", help="a profile JSON file to read")
    prg.add_argument("--handle", default="", help="the program handle, e.g. hackerone")
    prg.add_argument("--platform", default="", help="hackerone, bugcrowd, or the program's own")
    prg.add_argument("--source", default="", help="where the policy text came from")
    prg.add_argument("--out", default="", help="write the result here")
    prg.add_argument("--target", action="append", default=[], help="a target to validate")
    prg.add_argument("--method", action="append", default=[], help="a method the task will use")
    prg.add_argument("--automation", action="store_true",
                     help="the task uses automated tools or high-volume traffic")
    prg.add_argument("--uses-accounts", dest="uses_accounts", action="store_true",
                     help="the task needs accounts on the target")
    prg.add_argument("--inventory", default="", help="an inventory JSON file to plan against")
    prg.add_argument("--engagement", default="",
                     help="read findings and plans for this engagement as coverage")
    prg.add_argument("--old", default="", help="the older profile for diff")
    prg.add_argument("--new", default="", help="the newer profile for diff")
    prg.add_argument("--id", default="", help="the engagement id to write")
    prg.add_argument("--authorized-by", dest="authorized_by", default="")
    prg.add_argument("--authorization-ref", dest="authorization_ref", default="")
    prg.add_argument("--store", action="store_true", help="keep the profile and its changes")
    prg.add_argument("--data-dir", default="")
    prg.set_defaults(func=cmd_program)

    asr = sub.add_parser("assets", help="build the asset inventory with provenance")
    asr.add_argument("--engagement", required=True)
    asr.add_argument("--surface", default="recon.json")
    asr.add_argument("--out", default="inventory.json")
    asr.add_argument("--previous", default="",
                     help='an inventory file, or "latest" for the newest one stored here')
    asr.add_argument("--store", action="store_true",
                     help="keep this inventory in the database for a later re-scan to compare")
    asr.add_argument("--history", action="store_true",
                     help="list the inventories stored for this engagement")
    asr.add_argument("--endpoints", action="store_true",
                     help="write the endpoint inventory: method, parameters, sources, dates")
    asr.add_argument("--fetch", action="store_true",
                     help="also fetch robots.txt, sitemap.xml and security.txt through the gate")
    asr.add_argument("--evidence-check", dest="evidence_check", action="store_true",
                     help="check every asset's evidence id against the exchanges the store holds")
    asr.add_argument("--orphans", action="store_true",
                     help="list assets nothing the crawl reached links to")
    asr.add_argument("--graph", action="store_true",
                     help="also write the asset relationship graph")
    asr.add_argument("--score", action="store_true",
                     help="also score each asset for hunting priority, with the reasons")
    asr.add_argument("--data-dir", default="")
    asr.add_argument("--model-backend", default="none", choices=["none", "ollama", "openai"])
    asr.add_argument("--model", default="")
    asr.add_argument("--model-url", default="")
    asr.add_argument("--allow-remote-model", action="store_true")
    asr.set_defaults(func=cmd_assets)

    sk = sub.add_parser("skills", help="inspect or verify the skill catalog")
    sk.add_argument("action", choices=["list", "verify", "catalog", "show"])
    sk.add_argument("name", nargs="?", default="")
    sk.add_argument("--root", default="skills")
    sk.add_argument("--tier", action="append", default=[],
                    help="name=tier pins for 'catalog', e.g. headers=verified")
    sk.add_argument("--allow-community", action="store_true")
    sk.set_defaults(func=cmd_skills)

    for name, func, helptext in (
        ("scan", cmd_scan, "fetch and check pages inside the authorized scope"),
        ("recon", cmd_recon, "map the surface inside the scope: hosts, tech, endpoints, js, secrets"),
        ("hunt", cmd_hunt, "drive a real browser: map flows and run the two-session check"),
        ("stop", cmd_stop, "engage the stop switch for a run directory"),
        ("resume", cmd_resume, "release the stop switch"),
        ("stats", cmd_stats, "numbers read from the evidence database"),
        ("verify", cmd_verify, "re-check each finding independently and record a verdict"),
        ("tools", cmd_tools, "tool registry: what exists here, its permissions, its history"),
        ("bounty", cmd_bounty, "shape a finding for HackerOne or Bugcrowd and gate it"),
        ("report", cmd_report, "write the client report for an engagement"),
        ("audit", cmd_audit, "verify the audit chain of an engagement"),
        ("agent", cmd_agent, "run the agent loop against the authorized scope"),
        ("plan", cmd_plan, "propose tests for recorded pages, send nothing"),
        ("plans", cmd_plans, "list proposed, approved and run tests"),
        ("approve", cmd_approve, "approve one proposed test"),
        ("reject", cmd_reject, "decline one proposed test"),
        ("run-plan", cmd_run_plan, "run only the approved tests"),
        ("export", cmd_export, "write the client deliverable: html, json and pdf per language"),
        ("serve", cmd_serve, "run the local console"),
    ):
        p = sub.add_parser(name, help=helptext)
        p.set_defaults(func=func)
        if name in ("stop", "resume"):
            p.add_argument("--reason", default="")
        elif name not in ("serve", "tools"):
            p.add_argument("--engagement", required=True)
        else:
            p.add_argument("--engagement", default="")
        p.add_argument("--data-dir", default="")
        p.add_argument("--model-backend", default="none", choices=["none", "ollama", "openai"])
        p.add_argument("--model", default="")
        p.add_argument("--model-url", default="")
        p.add_argument("--allow-remote-model", action="store_true")
        if name == "hunt":
            p.add_argument("--seed", action="append", default=[])
            p.add_argument("--out", default="hunt.json")
            p.add_argument("--max-pages", type=int, default=10)
            p.add_argument("--headed", action="store_true")
            p.add_argument("--cross-session", action="store_true")
            p.add_argument("--object-url", default="")
            p.add_argument("--marker", default="")
            p.add_argument("--account-a-env", default="SP_ACCOUNT_A")
            p.add_argument("--account-b-env", default="SP_ACCOUNT_B")
            p.add_argument("--user-selector", default="")
            p.add_argument("--pass-selector", default="")
            p.add_argument("--submit-selector", default="")
        if name == "recon":
            p.add_argument("--seed", action="append", default=[])
            p.add_argument("--out", default="recon.json")
            p.add_argument("--max-pages", type=int, default=25)
            p.add_argument("--max-js", type=int, default=25)
            p.add_argument("--subdomains", action="store_true",
                           help="also ask the engagement's listed passive sources for names")
            p.add_argument("--tools", action="store_true",
                           help="run the external tools the registry reports present and allowed")
            p.add_argument("--domain", default="", help="the domain to enumerate")
            p.add_argument("--tool-allow", action="append", default=[],
                           help="allow this tool for the run by name; nothing is allowed otherwise")
        if name == "scan":
            p.add_argument("--url", action="append", default=[])
            p.add_argument("--urls-file", default="")
            p.add_argument("--method", default="GET")
            p.add_argument("--follow-links", type=int, default=0,
                           help="also scan up to N in-scope links found on the pages read")
        if name == "agent":
            p.add_argument("--task", required=True)
            p.add_argument("--seed", action="append", default=[])
            p.add_argument("--brain", default="policy", choices=["policy", "model"])
            p.add_argument("--max-steps", type=int, default=40)
            p.add_argument("--max-pages", type=int, default=10)
            p.add_argument("--model-context-chars", type=int, default=12000,
                           help="how much of the step history a local model is shown")
            p.add_argument("--transcript", default="")
        if name == "export":
            p.add_argument("--out", default="export")
            p.add_argument("--lang", default="both", choices=["en", "ar", "both"])
            p.add_argument("--no-pdf", action="store_true",
                           help="write the html and json only, even if a browser is present")
        if name == "plan":
            p.add_argument("--url", action="append", default=[],
                           help="also fetch and plan these urls (still inside the scope gate)")
        if name == "bounty":
            p.add_argument("--finding", action="append", default=[])
            p.add_argument("--platform", default="hackerone", choices=["hackerone", "bugcrowd"])
            p.add_argument("--cvss", default="",
                           help="CVSS v3.1 vector to score this report with")
            p.add_argument("--markdown", default="",
                           help="write the ready reports as markdown here, ready to paste")
            p.add_argument("--redact", action="store_true",
                           help="mask personal data and credentials before the gate sees them")
            p.add_argument("--out", default="")
        if name == "tools":
            p.add_argument("--action", default="list",
                           choices=["list", "show", "discover", "health", "parse", "history"])
            p.add_argument("--tool", default="")
            p.add_argument("--file", default="")
            p.add_argument("--limit", type=int, default=20)
            p.add_argument("--out", default="")
            p.add_argument("--json", action="store_true",
                           help="with discover: print the capability manifest a control plane reads")
            p.add_argument("--workers", dest="workers_file", default="",
                           help="json file of worker declarations: {\"w1\": [\"nmap\"]}")
            p.add_argument("action_name", nargs="?", default="",
                           help="list, show, discover, health, parse or history")
        if name == "verify":
            p.add_argument("--finding", action="append", default=[],
                           help="verify only these finding ids")
            p.add_argument("--live", action="store_true",
                           help="re-send each finding's request through the scope gate and compare")
            p.add_argument("--verifier", default="verifier",
                           help="identity of the verifying agent; must differ from the producer")
            p.add_argument("--repro-header-env", action="append", default=[],
                           help="name of an env var holding 'Header: value' to replay with, "
                                "for a finding that needs the session that recorded it")
            p.add_argument("--out", default="", help="write the verdicts as json here")
        if name in ("approve", "reject"):
            p.add_argument("--plan", required=True)
            p.add_argument("--by", required=True, help="the person approving")
            p.add_argument("--ref", default="", help="ticket, email or message id")
            p.add_argument("--reason", default="", help="why it was declined")
        if name == "run-plan":
            p.add_argument("--plan", action="append", default=[],
                           help="run only these approved plans (default: all approved)")
        if name == "report":
            p.add_argument("--out", default="")
            p.add_argument("--lang", default="en", choices=list(i18n.LANGS))
        if name == "serve":
            p.add_argument("--host", default="127.0.0.1")
            p.add_argument("--port", type=int, default=8787)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
