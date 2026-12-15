"""`saqr`: the product as a terminal.

One command does the work: `saqr run https://example.com` signs a scope for that host and its ports, plans
the tests the module proposes, shows each one with what it will send and to what, takes a yes or no per
proposal in the terminal, runs what was approved, verifies every finding, and prints the coverage record
and the reportable set. A refusal is recorded with its reason and shows up in the coverage record, and a
run that finds nothing ends normally: the exit condition is coverage, not severity.

`--benchmark` runs a list of targets without a person at the keyboard, and it is the only mode that
approves anything on its own. Its policy is narrow and printed: a proposal is auto-approved only when
every request it would send is a read (GET or HEAD), and anything else is refused with the reason and
recorded in that target's coverage record. What was auto-approved and why is printed and written to the
result file, so a benchmark run cannot quietly approve more than it says.

The module's own subcommands are passed through rather than wrapped thin, and the command is printed
before it runs, so anyone using this can see exactly what executed.

`--account ROLE[:HEADER]` makes the run ask, in the terminal, for a session credential for that role. The
request names the role and what it would test, the value is typed without echo, it is held for that run
only, and it is dropped when the run ends. It is never written to the audit chain, the evidence store or
the run record, and the header it travels in is one the module redacts before it stores a request. Two
accounts are two requests.
"""
from __future__ import annotations

import argparse
import getpass
import json
import time
import os
import subprocess
import sys
import urllib.parse
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[4]
VENDOR = ROOT / "vendor" / "scopeproof"
READ_METHODS = ("GET", "HEAD")


def _module_path() -> None:
    for path in (str(ROOT / "packages" / "core"), str(VENDOR)):
        if path not in sys.path:
            sys.path.insert(0, path)


def _ports(text: str) -> tuple[int, ...]:
    ports = []
    for piece in str(text).replace(",", " ").split():
        port = int(piece)
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError("a port is between 1 and 65535")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError("name at least one port")
    return tuple(sorted(ports))


def _load_scope(path: str):
    """A scope someone signed earlier, read back from the JSON the signer saved."""
    _module_path()
    from nawa_core.scope import Scope

    data = json.loads(Path(path).read_text(encoding="utf-8"))
    scope = Scope.from_dict(data)
    if not scope.is_active():
        raise SystemExit("that scope is not signed or has expired: " + str(path))
    return scope


def _save_scope(scope, path: str) -> None:
    data = {"id": scope.id, "name": scope.name, "kind": scope.kind,
            "status": scope.status, "signed_by": scope.signed_by,
            "signed_at": scope.signed_at.isoformat() if scope.signed_at else None,
            "expires_at": scope.expires_at.isoformat() if scope.expires_at else None,
            "max_requests_per_minute": scope.max_requests_per_minute,
            "max_requests_total": scope.max_requests_total, "notes": scope.notes,
            # the dual consent travels with the document: a scope signed with
            # --allow-private that loses that word on disk is not the scope
            # that was signed, and a reload would refuse it at the gate
            "allow_private": bool(getattr(scope, "allow_private", False)),
            "targets": [{"kind": t.kind, "pattern": t.pattern, "ports": list(t.ports),
                         "methods": list(t.methods)} for t in scope.targets]}
    Path(path).write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _scope_for(url: str, ports: tuple[int, ...], minutes: int, methods: tuple[str, ...] = ("GET", "HEAD")):
    _module_path()
    from nawa_core.scope import Scope, ScopeTarget

    parts = urlsplit(url if "://" in url else "https://" + url)
    host = parts.hostname or ""
    if not host:
        raise SystemExit("that is not a URL with a host in it: " + url)
    if parts.port and parts.port not in ports:
        ports = tuple(sorted(set(ports) | {parts.port}))
    scope = Scope(id="scope-" + uuid.uuid4().hex[:12],
                  name="terminal run for " + host, kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern=host, ports=ports,
                                       methods=tuple(methods))])
    who = os.environ.get("USER") or getpass.getuser()
    scope.sign(who, datetime.now(timezone.utc) + timedelta(minutes=minutes))
    return scope, host


def _print_plan(index: int, total: int, plan: dict) -> None:
    print()
    print(f"[{index}/{total}] {plan.get('test_id')} on {plan.get('target')}")
    if plan.get("why"):
        print("    why: " + str(plan["why"]))
    for request in plan.get("requests") or []:
        print("    send: " + str(request.get("method") or "GET") + " " + str(request.get("url")))
        for name, value in (request.get("headers") or {}).items():
            print("          " + str(name) + ": " + str(value))
    print(f"    requests: {len(plan.get('requests') or [])}")


def _ask_terminal(plan: dict) -> tuple[bool, str]:
    while True:
        answer = input("    approve this test? [y/N] ").strip().lower()
        if answer in ("y", "yes"):
            return True, "approved at the terminal prompt"
        if answer in ("", "n", "no"):
            return False, "declined at the terminal prompt"
        print("    answer y or n")


def read_only_approver(plan: dict) -> tuple[bool, str]:
    """The benchmark policy: a proposal is approved only when every request it sends is a read."""
    methods = {str(request.get("method") or "GET").upper() for request in plan.get("requests") or []}
    if not methods:
        return False, "benchmark policy: the proposal sends no request, so there is nothing to approve"
    beyond = sorted(methods - set(READ_METHODS))
    if beyond:
        return False, ("benchmark policy: refused because it would send " + ", ".join(beyond) +
                       ", which is not a read")
    return True, ("benchmark policy: approved because every request it sends is a read (" +
                  ", ".join(sorted(methods)) + ")")


class _SessionClient:
    """The module's client with a session header merged into every request it sends.

    The header is held in memory for the length of the run. It is never written into a proposal, so an
    approval still freezes exactly the requests the person was shown, and it never appears in the run
    record: the header name is one the module redacts before it stores an exchange.
    """

    def __init__(self, inner, headers: dict):
        self._inner = inner
        self._headers = dict(headers or {})

    def fetch(self, url: str, method: str = "GET", extra_headers=None):
        merged = dict(self._headers)
        merged.update(extra_headers or {})
        return self._inner.fetch(url, method, merged or None)


def _account_specs(specs) -> list[tuple[str, str]]:
    """`--account ROLE[:HEADER]`, once per account. Two accounts are two requests."""
    _module_path()
    from nawa_core.security import sessions

    out = []
    for spec in specs or []:
        role, _, header = str(spec).partition(":")
        role = role.strip()
        if not role:
            raise SystemExit("an account request needs a role, given as --account ROLE[:HEADER]")
        try:
            header = sessions.check_header(header.strip() or "Cookie")
        except ValueError as exc:
            raise SystemExit(str(exc)) from exc
        out.append((role, header))
    return out


def _account_what(target: str, object_paths=()) -> str:
    """What an account session would be used for, in the words the coverage record keeps."""
    what = ("the proposals planned against " + target + ", each sent with the signed-in view of that "
            "account")
    if object_paths:
        what += ("; and the cross-account check on " + ", ".join(str(path) for path in object_paths))
    return what


def _ask_account(role: str, header: str, target: str, request_id: str) -> bool:
    """Ask for one account's credential in the terminal, without echo. True when a session was stored."""
    _module_path()
    from nawa_core.security import sessions

    print()
    print("account request")
    print("  role: " + role)
    print("  what it would test: the proposals this run plans against " + target + ", each sent with the "
          "signed-in view of that account instead of the signed-out one")
    print("  how it is sent: " + header + " on each approved request, in addition to the headers printed "
          "with the proposal")
    print("  this session only: the value is held for this run, it is not written to the audit chain, the "
          "evidence store or the run record, and it is dropped when the run ends")
    print("  the module redacts " + header + " before it stores a request, so the value cannot reach the "
          "evidence database")
    try:
        value = getpass.getpass("  " + header + " value (hidden, blank to run without an account): ")
    except (EOFError, KeyboardInterrupt):
        value = ""
    if not value.strip():
        print("  nothing entered: the run continues without a session, so every test sees the signed-out "
              "view")
        return False
    try:
        sessions.put(request_id, header, value.strip())
    except ValueError as exc:
        print("  not stored: " + str(exc))
        return False
    print("  stored in the vault for this run only")
    return True


def _ask_tool(tool: str, args: dict) -> bool:
    """One approval per external tool the worker registry would dispatch, in the terminal."""
    print("    tool pass: " + str(tool) + " would run against " + str(args.get("target") or "") +
          " on a worker that declared it")
    try:
        answer = input("    approve this tool? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        # nothing typed means no: an unanswered tool prompt is a refusal, not a yes
        print("    no answer, so " + str(tool) + " does not run")
        return False
    return answer in ("y", "yes")


def _drop_sessions(opened) -> None:
    """Forget every session this process opened. Safe to call twice, and safe when none were opened."""
    _module_path()
    from nawa_core.security import sessions

    for request_id in list(opened or ()):
        sessions.drop(request_id)


def _guard_sessions(opened: list) -> None:
    """Drop the session when this process ends, including on Ctrl-C, SIGTERM and a closed terminal.

    A SIGKILL cannot be caught, which is why every run also sweeps what an earlier process left behind
    (`sessions.sweep`) before it asks for a credential of its own.
    """
    import atexit
    import signal

    atexit.register(_drop_sessions, opened)
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        number = getattr(signal, name, None)
        if number is None:
            continue
        previous = signal.getsignal(number)

        def handler(signum, frame, previous=previous):
            _drop_sessions(opened)
            if callable(previous):
                previous(signum, frame)
            raise SystemExit(128 + signum)

        try:
            signal.signal(number, handler)
        except (ValueError, OSError):
            continue


def _load_program(spec: str, handle: str = "") -> dict:
    """A program's published policy, from a file or a URL, parsed into a profile.

    The handle is the researcher's own username on the platform the program lives
    on: policies like Corporate Tools' require it on every HTTP request
    (X-HackerOne-Handle), so the profile carries it and the scope enforces it."""
    _module_path()
    from scopeproof import program as program_mod

    if "://" in spec:
        import urllib.request

        with urllib.request.urlopen(spec, timeout=30) as response:  # noqa: S310 - the user gave the URL
            text = response.read().decode("utf-8", "replace")
        return program_mod.parse_policy(text, source=spec, handle=handle,
                                        platform=urlsplit(spec).hostname or "")
    path = Path(spec)
    if not path.is_file():
        raise SystemExit("no program policy at " + spec)
    return program_mod.parse_policy(path.read_text(encoding="utf-8"), source=str(path), handle=handle)


def _bind_handle(scope, handle: str, emit=print) -> None:
    """Put the researcher's handle into the signed scope's required headers.

    EgressGuard puts the scope's required headers on every request, so one line
    here is the whole policy rule: all HTTP traffic carries X-HackerOne-Handle."""
    handle = (handle or "").strip()
    if not handle:
        return
    headers = dict(getattr(scope, "required_headers", None) or {})
    headers["X-HackerOne-Handle"] = handle
    scope.required_headers = headers
    emit("handle bound: every request carries X-HackerOne-Handle: " + handle)


def _require_handle(args, emit=print) -> bool:
    """A program run without the researcher's handle stops before any traffic.

    The account gate, applied to the program's own rule: a policy that requires
    its correlation header on every request is not runnable anonymously, and a
    run that would send anonymous traffic is refused here, with the reason."""
    if not getattr(args, "program", ""):
        return True
    if (getattr(args, "handle", "") or "").strip():
        return True
    emit("SAQR: السياسة بتاعة البرنامج بتطلب هيدر X-HackerOne-Handle على كل طلب HTTP "
         "- محتاج الهاندل بتاعك على HackerOne عشان أشغّل التارجت ده")
    emit("  ابعته كده: --handle اسم-الهاندل  (مثال: --handle yamlasuna)")
    emit("  مفيش أي طلب اتبعت: الفحص وقف عند بوابة الحساب قبل أي traffic")
    return False


def _check_program(profile: dict, target: str, emit=print) -> bool:
    """Validate the target against the published policy before any traffic. False means stop."""
    _module_path()
    from scopeproof import program as program_mod

    rate = profile.get("rate_limit_per_minute")
    emit("program: " + str(profile.get("handle") or profile.get("source") or "unnamed policy"))
    emit(f"  in-scope assets: {len(profile.get('in_scope') or [])}, "
         f"excluded classes: {len(profile.get('excluded_classes') or [])}, "
         f"automation prohibited: {bool(profile.get('automation_prohibited'))}, "
         f"rate limit: {str(rate) + ' per minute' if rate else 'not stated'}")
    not_stated = profile.get("not_stated") or []
    if not_stated:
        emit("  the policy never states: " + ", ".join(str(item) for item in not_stated))
    report = program_mod.validate_task(profile, [target], methods=("GET", "HEAD"), automation=True)
    row = (report.get("targets") or [{}])[0]
    if not report.get("ok"):
        if row.get("in_scope"):
            emit("  scope validation: the target is in scope"
                 + (" (matched " + str(row.get("matched")) + ")" if row.get("matched") else "")
                 + ", but the policy refuses this kind of task:")
        else:
            detail = row.get("refused_by") or row.get("reason") or "refused"
            emit("  scope validation: REFUSED - " + str(detail))
        for hit in report.get("constraint_hits") or []:
            emit("  constraint: " + str(hit.get("reason")) +
                 (" (" + str(hit.get("line")) + ")" if hit.get("line") else ""))
        emit("  nothing was sent: the policy check runs before any traffic")
        return False
    emit("  scope validation: inside the program's terms"
         + (" - matched " + str(row.get("matched")) if row.get("matched") else "")
         + (" (" + str(row.get("line")) + ")" if row.get("line") else ""))
    for found in program_mod.conflicts(profile, {"targets": [target],
                                                 "methods": ("GET", "HEAD"),
                                                 "automation": True}):
        emit("  conflict: " + str(found.get("kind")) + " - " + str(found.get("detail")) +
             " (" + str(found.get("resolution")) + ")")
    return True


def _execute_target(scope, host: str, url: str, approver, data_dir: str = "", quiet: bool = False,
                    emit=print, session_headers: dict | None = None, accounts: list | None = None,
                    tool_pass_enabled: bool = False, account_headers: list | None = None,
                    object_paths=(), run_ref: dict | None = None) -> dict:
    """Plan, approve, run, verify and record coverage for one signed scope."""
    _module_path()
    from scopeproof import plans
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store
    from scopeproof.httpclient import Blocked, GatedClient
    from scopeproof.scope import ScopeGate

    from nawa_core.security.bridge import evidence_path
    from nawa_core.security import cross_account
    from nawa_core.security.runner import (coverage_record, engagement_from_scope, engine_tool_pass,
                                           recon_pass, verify_engagement)

    run_id = "cli-" + uuid.uuid4().hex[:10]
    engagement = engagement_from_scope(scope, run_id)
    path = Path(data_dir) / "evidence.db" if data_dir else Path(evidence_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    store = Store(str(path))
    audit = AuditLog(str(path.parent / "audit.jsonl"))
    gate = ScopeGate(engagement)
    client = GatedClient(engagement, gate, store, audit)
    if session_headers:
        client = _SessionClient(client, session_headers)
        emit("session: every request this run sends carries " +
             ", ".join(sorted(session_headers)) + " (value redacted everywhere it is recorded)")
    emit(f"evidence {path}")
    emit(f"engagement {engagement.id}, scope entries {', '.join(e.host for e in engagement.scope)}")

    from nawa_core import runs as run_registry

    if run_ref is not None:
        # the row goes in before the first request, so a run that dies still shows on the console
        run_ref["id"] = run_registry.start(
            kind="run", name="engagement " + host, target=url, data_dir=str(path.parent),
            engagement_id=engagement.id, scope_id=scope.id,
            store=_recorded_store(path), audit=str(path.parent / "audit.jsonl"))
        emit("run " + run_ref["id"])

    try:
        built = plans.build(engagement, store, audit, client, urls=[url])
    except Blocked as exc:
        emit("the scope gate refused the starting URL: " + str(exc)[:300])
        if run_ref is not None and run_ref.get("id"):
            run_registry.finish(run_ref["id"], "refused",
                                note=("the scope gate refused the starting URL: " +
                                      str(exc)[:180]))
        return {"target": url, "host": host, "scope": scope.id, "error": str(exc)[:300],
                "exit": "refused", "complete": False, "nothing_found": True,
                "tested": [], "skipped": [{"what": url, "why": str(exc)[:300]}],
                "reportable": [], "verdicts": [], "decisions": []}
    emit(f"planned {len(built.get('proposals', []))} proposal(s), "
         f"{len(built.get('pages', []))} page(s) recorded")
    for blocked in built.get("blocked") or []:
        emit("  not proposed: " + json.dumps(blocked, ensure_ascii=False)[:300])

    proposed = store.plans(engagement.id, status="proposed")
    approved, declined, decisions = [], [], []
    for index, plan in enumerate(proposed, start=1):
        if not quiet:
            _print_plan(index, len(proposed), plan)
        allowed, why = approver(plan)
        decisions.append({"plan": plan["id"], "test": plan.get("test_id"),
                          "target": plan.get("target"), "approved": bool(allowed), "why": why})
        if quiet:
            emit(f"  {'approve' if allowed else 'refuse '} {plan.get('test_id')} on "
                 f"{plan.get('target')}: {why}")
        if allowed:
            store.decide_plan(plan["id"], "approved", by="terminal:" + str(scope.signed_by),
                              ref="cli:" + run_id)
            approved.append(plan["id"])
        else:
            store.decide_plan(plan["id"], "rejected", by="terminal:" + str(scope.signed_by),
                              ref="cli:" + run_id, reason=why)
            declined.append(plan["id"])

    outcome = {"run": [], "approved": approved, "declined": declined}
    if approved:
        emit(f"\nrunning {len(approved)} approved test(s)")
        outcome = plans.run_approved(engagement, store, audit, client, plan_ids=approved)
        outcome["declined"] = declined
        for result in (outcome.get("run") or outcome.get("results") or []):
            emit(f"  {result.get('test_id')} on {result.get('target')}: {result.get('status')}, "
                 f"{result.get('requests_sent')} request(s) sent, "
                 f"{len(result.get('findings') or [])} finding(s)")
    else:
        emit("\nnothing approved, so nothing ran")

    # Two accounts are what a cross-account test needs: the same object fetched as the account that owns
    # it and as one that does not. The finding goes into the engine's store, so the engine judges it.
    cross_rows = []
    if object_paths:
        emit("\ncross-account check")
        for path in object_paths:
            row = cross_account.check(engagement, store, audit, gate,
                                      urllib.parse.urljoin(url, path),
                                      account_headers[0], account_headers[1], emit=emit)
            cross_rows.append(row)
            if not row["finding"]:
                emit("  " + str(row["url"]) + ": " + str(row["why"]))

    tool_rows = None
    if tool_pass_enabled:
        emit("\ntool pass: the platform's recon tools through the funnel, then the engine's external "
             "tools through the worker registry")
        tool_rows = recon_pass(scope, [url], run_id, workdir=path.parent, emit=emit)
        tool_rows += engine_tool_pass(engagement, url, data_dir=data_dir or str(path.parent),
                                      emit=emit, approver=_ask_tool, gate=gate, store=store,
                                      audit=audit)
    else:
        emit("\ntool pass: not run. The recon tools and the engine's external tools send requests the "
             "proposals did not show, so they run only when --tool-pass is given.")

    # A live re-run is traffic, so it is on only when every approved request is a read the approval
    # already covered. That is what turns a finding whose claim holds into Confirmed instead of
    # "the request was not re-sent", and it is stated in the terminal either way.
    reads_only = bool(approved) and all(
        str(request.get("method") or "GET").upper() in READ_METHODS
        for plan in proposed if plan["id"] in approved
        for request in (plan.get("requests") or []))
    emit("\nverification: " + ("live re-run on, because every approved request is a read the approval "
                                "already covered" if reads_only else
                                "no live re-run, because a re-send would be traffic the approval never "
                                "saw"))
    verification = verify_engagement(engagement, store, audit, gate, client, run_id, live=reads_only)
    coverage = coverage_record(engagement, store, built, proposed, approved, declined, outcome,
                              verification, scope=scope, accounts=accounts, tool_pass=tool_rows,
                              cross_account=cross_rows)

    emit("\nfindings")
    if not verification["verdicts"]:
        emit("  none reached the verifier")
    for verdict in verification["verdicts"]:
        emit(f"  {verdict['finding_id']}  {verdict['verdict']}  {verdict['confidence']}  "
             f"{verdict['reason']}")
        for item in verdict["requires_manual"]:
            emit("      manual: " + str(item))

    emit("\nreportable set")
    if not verification["report_set"]:
        emit("  empty")
    for finding_id in verification["report_set"]:
        emit("  " + finding_id)
    for refused in verification["refused"]:
        emit(f"  refused: {refused['finding_id']}  {refused['verdict']}  {refused['reason']}")

    emit("\ncoverage record")
    emit("  " + coverage["plain"])
    emit(f"  exit: {coverage['exit']}, complete: {coverage['complete']}, "
         f"nothing found: {coverage['nothing_found']}")
    for row in coverage["tested"]:
        emit(f"  ran: {row['test']} on {row['target']} ({row['requests_sent']} request(s))")
    for row in coverage["skipped"]:
        emit(f"  skipped: {row['what']} - {row['why']}")
    emit(f"  budget: {coverage['budget']['requests_sent']} request(s) sent, "
         f"budget {coverage['budget']['requests_budget']}")
    for row in coverage.get("accounts") or []:
        emit("  account: role " + str(row["role"]) + " - would test " + str(row["what"]) + "; " +
             ("supplied, used for this run only" if row["supplied"] else
              "declined, so this run saw the signed-out view"))
    if coverage["note"]:
        emit("  " + coverage["note"])

    if run_ref is not None and run_ref.get("id"):
        sensitive, sensitive_why = _sensitivity(store, engagement.id)
        run_status = ("refused" if str(coverage["exit"]) == "refused" else
                      ("completed" if coverage["complete"] else "unproven"))
        run_registry.finish(run_ref["id"], run_status,
                            steps=len(coverage["tested"]) + len(coverage["skipped"]),
                            steps_ran=len(coverage["tested"]),
                            findings=len(verification["report_set"]),
                            proof_met=bool(coverage["complete"]),
                            note=str(coverage.get("plain") or "")[:200],
                            sensitive=sensitive, sensitive_why=sensitive_why)
        emit("run " + run_ref["id"] + " recorded as " + run_status)
    return {"target": url, "host": host, "scope": scope.id, "engagement": engagement.id,
            "evidence": str(path), "exit": coverage["exit"], "complete": coverage["complete"],
            "nothing_found": coverage["nothing_found"], "tested": coverage["tested"],
            "skipped": coverage["skipped"], "budget": coverage["budget"],
            "report": coverage["report"], "reportable": verification["report_set"],
            "refused": verification["refused"], "verdicts": verification["verdicts"],
            "accounts": accounts or [], "cross_account": cross_rows, "decisions": decisions}


def cmd_run(args) -> int:
    if args.benchmark:
        if args.account:
            print("benchmark mode cannot answer an account request: drop --account, or run without "
                  "--benchmark so the terminal can ask", file=sys.stderr)
            return 2
        return _benchmark(args)
    _module_path()
    from nawa_core.security import sessions

    scope, host = _scope_for(args.url, _ports(args.ports), args.minutes)
    print(f"saqr: {host} on ports {', '.join(str(p) for p in scope.targets[0].ports)}")
    print(f"scope {scope.id} signed by {scope.signed_by}, expires {scope.expires_at.isoformat()}")
    if args.allow_private:
        print("allow-private: the module's public-address rule is relaxed for this scope entry "
              "because --allow-private was given")
    if args.allow_private:
        _relax_private(scope)
    if args.program:
        if not _require_handle(args):
            return 2
        profile = _load_program(args.program, handle=(args.handle or "").strip())
        if not _check_program(profile, args.url if "://" in args.url else "https://" + args.url):
            return 3
        _bind_handle(scope, args.handle)
    approver = (lambda plan: (True, "approved by --yes, which approves every proposal"))
    if not args.yes:
        approver = _ask_terminal
    target = args.url if "://" in args.url else "https://" + args.url
    stale = sessions.sweep()
    if stale:
        print("swept " + str(len(stale)) + " session(s) an earlier run left behind: " +
              ", ".join(stale))
    session_headers, accounts, opened, account_headers = {}, [], [], []
    _guard_sessions(opened)
    args_paths = list(args.object_path)
    for role, header in _account_specs(args.account):
        request_id = "acct_" + uuid.uuid4().hex[:8]
        if args.yes:
            print("account request for role " + role + " skipped: --yes approves proposals but cannot "
                  "answer an account request, so run without --yes to give a session")
            accounts.append({"role": role, "header": header, "supplied": False,
                             "what": _account_what(target, args_paths)})
            continue
        supplied = _ask_account(role, header, target, request_id)
        if supplied:
            headers = sessions.headers(request_id)
            session_headers.update(headers)
            account_headers.append(headers)
            opened.append(request_id)
        accounts.append({"role": role, "header": header, "supplied": supplied,
                         "what": _account_what(target, args_paths)})
    if args.object_path and len(account_headers) < 2:
        print("a cross-account test needs two sessions: give --account twice, one per account, so the "
              "same object can be fetched as the account that owns it and as one that does not",
              file=sys.stderr)
        _drop_sessions(opened)
        return 2
    run_ref = {}
    try:
        result = _execute_target(scope, host, target, approver, data_dir=args.data_dir,
                                 session_headers=session_headers, accounts=accounts,
                                 tool_pass_enabled=args.tool_pass, account_headers=account_headers,
                                 object_paths=args.object_path, run_ref=run_ref)
    except BaseException as exc:
        if run_ref.get("id"):
            from nawa_core import runs as run_registry

            run_registry.finish(run_ref["id"], "failed",
                                note=type(exc).__name__ + ": " + str(exc)[:200])
        raise
    finally:
        for request_id in opened:
            sessions.drop(request_id)
        if opened:
            print("session dropped: " + ", ".join(row["role"] for row in accounts if row["supplied"]))
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def _sensitivity(store, engagement_id: str) -> tuple:
    """Whether this run stored anything that must not be shown on a screen, and why."""
    from nawa_core.security import sensitive as sensitive_scan

    try:
        return sensitive_scan.scan(store, engagement_id)
    except Exception as exc:  # a scan that fails must not turn into a silent "not sensitive"
        return True, ("could not tell whether this run stored a secret (" +
                      type(exc).__name__ + "), so it is treated as sensitive")


def _skill_methods(args) -> tuple:
    """The methods the run authorises: GET and HEAD always, plus whatever the operator names."""
    methods = ["GET", "HEAD"]
    for name in str(getattr(args, "method", "") or "").split(","):
        name = name.strip().upper()
        if name and name not in methods:
            methods.append(name)
    return tuple(methods)


def _relax_private(scope) -> None:
    """Record the relaxation on the scope itself so the engagement built from it carries it."""
    scope.allow_private = True


def cmd_verify(args) -> int:
    """`saqr verify <target>`: the whole confirmation line, one command.

    Read the target's code (when a root is given), take every sink as a
    candidate with its CWE, take every CVE the knowledge base holds against the
    read stack, execute each through the exploit engine inside the signed
    scope, and write the submission pack: one directory per confirmed finding
    with its Bugcrowd, HackerOne and platform renders and its PoC."""
    _module_path()
    from nawa_core.egress import EgressGuard
    from nawa_core.exploit import (candidates_from_codemap, cve_candidates_for_stack,
                                   verify_all)
    from nawa_core.report.pack import build_pack
    from nawa_core.understanding import understand
    from nawa_core.evidence.store import EvidenceStore

    methods = ("GET", "POST")
    scope, host = _scope_for(args.url, _ports(args.ports), args.minutes,
                             methods=methods)
    if args.allow_private:
        _relax_private(scope)
    print(f"saqr verify: {host} on ports {', '.join(str(p) for p in scope.targets[0].ports)}")
    print(f"scope {scope.id} signed by {scope.signed_by}, expires {scope.expires_at.isoformat()}")
    _bind_handle(scope, getattr(args, "handle", ""))
    target = args.url if "://" in args.url else "https://" + args.url

    candidates = []
    if args.code_root:
        root = Path(args.code_root).resolve()
        if not root.is_dir():
            print("no such code root: " + str(root), file=sys.stderr)
            return 2
        cm = understand(root)
        candidates += candidates_from_codemap(cm)
        print(f"code read: {cm.files_scanned} files, {len(candidates)} sink candidates "
              f"with their CWEs")
        kb_path = Path(os.environ.get("SAQR_KB_PATH", "") or
                       (Path(__file__).resolve().parents[3] / "data" / "knowledge" / "kb.sqlite"))
        if kb_path.is_file():
            from nawa_core.knowledge.store import KnowledgeStore
            kb = KnowledgeStore(kb_path)
            cve_candidates = cve_candidates_for_stack(kb, cm.stack)
            candidates += cve_candidates
            print(f"knowledge base: {len(cve_candidates)} CVE candidates against the read stack")
        else:
            print("knowledge base: none at " + str(kb_path) + " (scripts/kb_refresh.py builds it)")
    else:
        # the honest fallback the payload bank itself uses: the universal five,
        # unaimed, with the note carried in every ledger row
        from nawa_core.exploit import Candidate
        families = (("sqli", "CWE-89"), ("xss", "CWE-79"), ("cmdi", "CWE-78"),
                    ("ssti", "CWE-1336"), ("traversal", "CWE-22"))
        candidates = [Candidate(title=f"{fam} (unaimed: no code root given)",
                                family=fam, cwe_id=cwe, place="query", param="q",
                                note="no --code-root: the universal five go out unaimed")
                      for fam, cwe in families]
        print("no --code-root given: the universal five families go out unaimed, "
              "stated as such in the ledger")

    run_id = "verify-" + time.strftime("%Y%m%d-%H%M%S")
    evidence_root = Path.home() / ".nawa" / "runs" / run_id / "evidence"
    store = EvidenceStore(root=evidence_root)
    guard = EgressGuard(scope, user_agent="SAQR-AI/1.0 (+authorized-scan)",
                        allow_private=bool(getattr(scope, "allow_private", False)))
    ledger = verify_all(candidates, base_url=target, egress=guard, evidence=store,
                        run_id=run_id, max_attempts=args.max_attempts,
                        max_candidates=args.max_candidates,
                        stop_on_first_confirmed=args.first)
    print()
    print("LEDGER: " + ledger.summary())
    for row in ledger.rows:
        marker = "[CONFIRMED]" if row.verdict == "Confirmed" else \
            ("[strong]    " if row.verdict == "Strong Evidence" else "[manual]    ")
        line = f"  {marker} {row.title[:90]}"
        if row.file:
            line += f"  ({row.file}:{row.line})"
        print(line)
        print(f"              {row.reason[:150]}")

    pack = build_pack(store, ledger.confirmations, run_id=run_id)
    out_dir = Path(args.out or ("saqr-report-" + time.strftime("%Y%m%d-%H%M%S")))
    out_dir.mkdir(parents=True, exist_ok=True)
    flushed = store.flush(evidence_root / "engine-evidence.json")
    (out_dir / "ledger.json").write_text(
        json.dumps({**ledger.to_dict(), "pack_summary": pack.summary()}, indent=1, default=str),
        encoding="utf-8")

    index = ["# SAQR submission pack - " + host, "",
             f"run: {run_id}", f"scope: {scope.id} (signed by {scope.signed_by}, "
             f"expires {scope.expires_at.isoformat()})", "",
             ledger.summary(), "",
             "| # | verdict | category | target | finding |", "|---|---------|----------|--------|---------|"]
    for i, item in enumerate(pack.items, 1):
        index.append(f"| {i} | {item.verdict} | {item.category} | {item.target[:60]} | {item.finding_id} |")
    if pack.skipped:
        index += ["", "## Not submitted", "",
                  "These candidates ran the battery and did not land; the ledger.json holds "
                  "every attempt and reason:", ""]
        for s in pack.skipped:
            index.append(f"- {s['title'][:90]} — {s['reason'][:140]}")
    (out_dir / "README.md").write_text("\n".join(index) + "\n", encoding="utf-8")

    import re as _re
    for i, item in enumerate(pack.items, 1):
        slug = _re.sub(r"[^A-Za-z0-9]+", "-", (item.category or item.title))[:40].strip("-").lower() \
            or f"finding-{i}"
        d = out_dir / f"{i:02d}-{slug}"
        d.mkdir(parents=True, exist_ok=True)
        (d / "bugcrowd.md").write_text(item.bugcrowd, encoding="utf-8")
        (d / "hackerone.md").write_text(item.hackerone, encoding="utf-8")
        (d / "report.md").write_text(item.platform, encoding="utf-8")
        (d / "poc.json").write_text(json.dumps(item.poc, indent=1, ensure_ascii=False),
                                    encoding="utf-8")
    print()
    print(f"evidence chain: {flushed}")
    print(f"submission pack: {out_dir} ({len(pack.items)} submittable, "
          f"{len(pack.skipped)} skipped)")
    for i, item in enumerate(pack.items, 1):
        print(f"  {i}. [{item.priority} {item.severity_rating}] {item.title[:80]}")
    return 0


def _benchmark(args) -> int:
    targets = Path(args.targets)
    if not targets.is_file():
        print("benchmark mode needs --targets with one URL per line", file=sys.stderr)
        return 2
    urls = [line.strip() for line in targets.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")]
    if not urls:
        print("the target list is empty", file=sys.stderr)
        return 2
    print(f"benchmark mode: {len(urls)} target(s) from {targets}")
    print("policy: a proposal is auto-approved only when every request it sends is a read "
          "(GET or HEAD); anything else is refused and recorded in that target's coverage record")
    results = []
    for url in urls:
        print()
        print("=" * 78)
        print("target " + url)
        try:
            scope, host = _scope_for(url, _ports(args.ports), args.minutes)
        except SystemExit as exc:
            print("  skipped: " + str(exc))
            results.append({"target": url, "error": str(exc), "exit": "refused",
                            "complete": False, "nothing_found": True, "tested": [], "skipped": [],
                            "reportable": [], "verdicts": [], "decisions": []})
            continue
        if args.allow_private:
            _relax_private(scope)
        if getattr(args, "handle", ""):
            _bind_handle(scope, args.handle, emit=lambda row: print("  " + str(row)))
        results.append(_execute_target(scope, host, url, read_only_approver,
                                       data_dir=args.data_dir, quiet=True))
    approved_total = sum(1 for row in results for d in row.get("decisions", []) if d["approved"])
    refused_total = sum(1 for row in results for d in row.get("decisions", []) if not d["approved"])
    print()
    print("=" * 78)
    print(f"benchmark summary: {len(results)} target(s), {approved_total} proposal(s) auto-approved "
          f"as reads, {refused_total} refused by the read-only policy")
    for row in results:
        reportable = len(row.get("reportable") or [])
        print(f"  {row['target']}: exit {row.get('exit')}, complete {row.get('complete')}, "
              f"{len(row.get('tested') or [])} test(s) ran, {reportable} reportable")
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as handle:
            for row in results:
                handle.write(json.dumps(row, ensure_ascii=False) + "\n")
        print(f"written: {out} ({len(results)} line(s), one per target)")
    return 0


PASSTHROUGH = {
    "recon": "recon", "assets": "assets", "verify": "verify", "intel": "intel",
    "tools": "tools", "report": "report", "plans": "plans", "scan": "scan",
}


def _ask_app(path: str) -> bool:
    """The approval for reading one package, in the terminal, naming the exact file."""
    print("    mobile audit: read " + path + " and report what it ships")
    try:
        answer = input("    approve reading this package? [y/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print("    no answer, so the package is not read")
        return False
    return answer in ("y", "yes")


def cmd_app(args) -> int:
    """Audit one mobile package: the decoded manifest, its configs, its strings and its findings."""
    _module_path()
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store

    from nawa_core.security import mobile_run

    package = Path(args.path).expanduser()
    if not package.exists():
        print("not found: " + str(package))
        return 2
    data_dir = Path(args.data_dir or Path.home() / ".nawa" / "app-audit")
    data_dir.mkdir(parents=True, exist_ok=True)
    db = data_dir / "evidence.db"
    store = Store(str(db))
    audit = AuditLog(str(data_dir / "audit.jsonl"))
    # the registry calls an approver with (call, reason, action_hash), so the callback takes those
    def approver(call, reason: str, action_hash: str) -> bool:
        if args.yes:
            return True
        return _ask_app(str((call.args or {}).get("path") or package))
    print("saqr app: " + str(package))
    print("evidence " + str(db))
    result = mobile_run.audit_app(str(package), str(data_dir), store=store, audit=audit,
                                 approval=approver, emit=print)
    if not result["ran"]:
        print("the audit did not run: " + result["why"])
        return 3
    report = result["report"]
    facts = report["facts"]
    application = facts.get("application") or {}
    print()
    print("package " + (report.get("package") or "?") + "  version " +
          str(facts.get("version_name") or "?") + " (" + str(facts.get("version_code") or "?") + ")")
    print("sha256 " + result["sha256"] + "  " + str(report.get("bytes")) + " bytes")
    print("minSdk " + str(facts.get("min_sdk")) + "  targetSdk " + str(facts.get("target_sdk")) +
          "  debuggable " + str(application.get("debuggable")) +
          "  allowBackup " + str(application.get("allow_backup")))
    print("permissions " + str(len(facts.get("permissions") or [])) + ", components " +
          str(len(facts.get("components") or [])) + ", dex " +
          str(len((report.get("inventory") or {}).get("dex") or [])) + ", native libraries " +
          str(len((report.get("inventory") or {}).get("native_libraries") or [])))
    network = report.get("network_config") or {}
    print("network security config: " + ("present, base cleartext " + str(network.get("base_cleartext"))
                                         if network.get("present") else "not shipped"))
    rule = report.get("backup_rule") or {}
    print("backup rule: " + (rule.get("kind", "none") + ", " + str(len(rule.get("excludes") or [])) +
                             " exclude(s)" if rule.get("present") else "not shipped"))
    print("strings read from dex " + str(report.get("strings_read")) + ", credential-shaped leads " +
          str(len(report.get("leads") or [])))
    print()
    print("findings")
    if not result["findings"]:
        print("  none: nothing this audit checks for is present in the package")
    for finding, stored in zip(result["findings"], result["stored"]):
        print("  " + (stored.get("id") or "(not stored)") + "  " + finding["severity"].upper() +
              "  " + finding["check_id"])
        print("    " + finding["title"])
        print("    fact: " + finding["fact"])
        print("    why it matters: " + finding["impact"])
        if stored.get("refused"):
            print("    the store refused this row: " + stored["refused"])
    print()
    print("coverage: " + str(len(result["findings"])) + " check(s) raised a finding from " +
          str(report.get("xml_entries_read")) + " XML resource(s) and " +
          str(report.get("strings_read")) + " string(s); a check that found nothing is not listed")
    if args.json:
        print(json.dumps({"package": report.get("package"), "sha256": result["sha256"],
                          "findings": result["findings"], "stored": result["stored"]},
                         ensure_ascii=False, indent=2))
    return 0


def cmd_playbook(args) -> int:
    """Run one playbook against one target, one result row per entry."""
    _module_path()
    from nawa_core.security import playbook_run, workers

    path = Path(args.playbook)
    if not path.is_absolute():
        path = Path.cwd() / path
    if not path.exists():
        print("no playbook at " + str(path))
        return 2
    data_dir = Path(args.data_dir or Path.home() / ".nawa" / "playbook")
    data_dir.mkdir(parents=True, exist_ok=True)
    if args.worker:
        tools = [name.strip() for name in args.worker.split(",") if name.strip()]
        workers.register(args.worker_id, tools, str(data_dir),
                         note="declared on the command line for this run")

    def approver(*asked) -> bool:
        # two callers ask for approval in this command: the module's runner asks with
        # (tool name, its arguments) and the platform registry asks with (call, reason, hash)
        if len(asked) == 2:
            tool, tool_args = asked
        else:
            call = asked[0]
            tool, tool_args = call.tool, call.args
        if args.yes:
            return True
        print("    " + str(tool) + " would run " + str(tool_args))
        try:
            answer = input("    approve this call? [y/N] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return False
        return answer in ("y", "yes")

    gate = None
    if not args.target.lower().endswith(".apk"):
        # a playbook sends traffic, so it runs under a signed scope like everything else; the gate
        # is what refuses a step whose target is outside it
        from scopeproof.scope import ScopeGate

        from nawa_core.security.runner import engagement_from_scope

        try:
            ports = tuple(int(part) for part in args.ports.split(",") if part.strip())
            scope, host = _scope_for(args.target, ports, args.minutes)
        except Exception as exc:
            print("cannot sign a scope for " + args.target + ": " + str(exc)[:200])
            return 2
        if args.allow_private:
            _relax_private(scope)
        engagement = engagement_from_scope(scope, "playbook-" + uuid.uuid4().hex[:8])
        gate = ScopeGate(engagement)
        print("scope " + scope.id + " signed for " + ", ".join(
            entry.host for entry in engagement.scope) + ", expires " + str(scope.expires_at))

    print("saqr playbook " + path.name + " against " + args.target)
    # the playbook keeps what its steps find: the evidence store holds the exchanges, the tool runs
    # and the parsed records, which is what lets a later entry ask the store to back a version
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store

    store = Store(str(data_dir / "evidence.db"))
    audit = AuditLog(str(data_dir / "audit.jsonl"))
    if gate is not None:
        store.engagement_id = engagement.id
    # the console reads its run rows from the run registry, so a playbook that is not written there
    # is invisible to it however much evidence it kept: the row carries the store, so the console can
    # open the same store the report is built from
    from nawa_core import runs as run_registry

    run_id = run_registry.start(kind="playbook", name=path.stem, target=args.target,
                                data_dir=str(data_dir),
                                engagement_id=str(getattr(engagement, "id", "")) if gate else "",
                                scope_id=str(getattr(scope, "id", "")) if gate else "",
                                store=_recorded_store(data_dir / "evidence.db"),
                                audit=str(data_dir / "audit.jsonl"))
    print("run " + run_id)
    try:
        result = playbook_run.run_playbook(path, args.target, data_dir=str(data_dir),
                                           approver=approver, emit=print, gate=gate,
                                           store=store, audit=audit)
    except BaseException as exc:
        run_registry.finish(run_id, "failed", note=type(exc).__name__ + ": " + str(exc)[:200])
        raise
    stored_ok = [row for row in (result.get("stored") or [])
                 if not str(row).startswith("refused")]
    proven_ids = [row["id"] for row in result["rows"]
                  if row["status"] == "ran" and row["proof_met"]]
    run_registry.finish(run_id,
                        "completed" if stored_ok else ("unproven" if result["ran"] else "failed"),
                        steps=result["entries"], steps_ran=result["ran"],
                        findings=len(stored_ok), proof_met=bool(proven_ids),
                        note=(str(result["ran"]) + " ran, " + str(result["not_run"]) + " not run, " +
                              str(len(stored_ok)) + " finding(s) stored"))
    print()
    print("entries " + str(result["entries"]) + ", ran " + str(result["ran"]) + ", not run " +
          str(result["not_run"]) + ", not applicable " + str(result["not_applicable"]))
    # an entry whose only findings were covered by a more specific check did not put anything in
    # the report, so it is not listed as proved: the count must match what a reader can go and see
    proven = [row["id"] for row in result["rows"]
              if row["status"] == "ran" and row["proof_met"]
              and not (row.get("not_reported") and not row.get("findings"))]
    print("proved: " + (", ".join(proven) if proven else "nothing, and that is a result"))
    for row in result["rows"]:
        if row["status"] == "ran" and not row["proof_met"]:
            print("  ran and proved nothing: " + row["id"] + " (" + str(row.get("proof_why")) + ")")
        elif row["status"] == "ran" and row.get("not_reported") and not row.get("findings"):
            print("  " + row["id"] + " found " + ", ".join(sorted({str(item.get("check_id"))
                  for item in row["not_reported"]})) + ", not reported (covered)")
        elif row["status"] != "ran":
            print("  " + row["status"] + ": " + row["id"] + " - " + str(row["why"])[:160])
    # what the entries found, by name: a count reads the same whether the store holds the finding
    # or refused it, which is how three defects stayed invisible
    for line in playbook_run.finding_lines(result["rows"]):
        print(line)
    if args.json:
        print(json.dumps({"entries": result["entries"], "ran": result["ran"],
                          "not_run": result["not_run"],
                          "not_applicable": result["not_applicable"],
                          "rows": [{key: value for key, value in row.items() if key != "findings"}
                                   for row in result["rows"]]}, ensure_ascii=False, indent=2))
    return 0


def _store_payload_findings(store, engagement_id: str, rows: list, entries: list) -> tuple:
    """Every payload that proved its signal becomes a finding, or the reason the store refused it.

    The store is what a report is built from. A payload result that lives only in the terminal is a
    report that says nothing was found while the run found something, which is the failure this
    whole audit was about.
    """
    by_id = {entry.id: entry for entry in entries}
    stored, refused = [], []
    for row in rows or []:
        if row.get("status") != "sent" or not row.get("proof_met"):
            continue
        entry = by_id.get(row["id"])
        finding = {"check_id": row["id"],
                   "severity": str(getattr(entry, "severity", "info") or "info"),
                   "title": str(row.get("title") or ""),
                   "description": str(getattr(entry, "technique", "") or "").strip(),
                   "matched_at": row.get("url"), "url": row.get("url"),
                   "proof_level": "recorded_activity",
                   "evidence": ([{"id": row["exchange_id"], "role": "proof"}]
                                if row.get("exchange_id") else []),
                   "quote": str(row.get("signal_quote") or "")}
        try:
            stored.append(store.add_finding(engagement_id, finding))
        except Exception as exc:  # a refusal is named, never dropped quietly
            refused.append({"id": row["id"], "why": type(exc).__name__ + ": " + str(exc)[:200]})
    return stored, refused


def cmd_payload(args) -> int:
    """Send the library's payloads inside a signed scope, or refuse them and say so."""
    _module_path()
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store
    from scopeproof.httpclient import GatedClient
    from scopeproof.scope import ScopeGate
    from scopeproof import payloads as library

    from nawa_core.security.runner import engagement_from_scope

    path = Path(args.library)
    if not path.is_absolute():
        path = Path.cwd() / path
    if not path.exists():
        print("no payload library at " + str(path))
        return 2
    entries = library.load(path)
    if args.id:
        wanted = {name.strip() for name in args.id.split(",") if name.strip()}
        entries = [entry for entry in entries if entry.id in wanted]
        if not entries:
            print("none of those ids are in " + path.name)
            return 2

    if args.scope:
        scope = _load_scope(args.scope)
        print("scope " + scope.id + " loaded from " + args.scope + ", signed for " +
              ", ".join(e.pattern if hasattr(e, "pattern") else str(e) for e in scope.targets))
    else:
        scope, _host = _scope_for(args.target, (args.port,), args.minutes)
        print("scope " + scope.id + " signed for " + args.target +
              " by this run, which is why a target outside it can only be refused when a scope is "
              "loaded with --scope")
    # the consent is set before the document is written, so what is saved on
    # disk is the scope that was actually signed, private space included
    if args.allow_private:
        _relax_private(scope)
    if args.save_scope:
        _save_scope(scope, args.save_scope)
        print("scope written to " + args.save_scope)
    engagement = engagement_from_scope(scope, "payload-" + uuid.uuid4().hex[:8])
    data_dir = Path(args.data_dir or Path.home() / ".nawa" / "payload")
    data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(str(data_dir / "evidence.db"))
    audit = AuditLog(str(data_dir / "audit.jsonl"))
    gate = ScopeGate(engagement)
    client = GatedClient(engagement, gate, store, audit)
    from nawa_core import runs as run_registry

    run_id = run_registry.start(kind="payload", name=path.stem, target=args.target,
                                data_dir=str(data_dir), engagement_id=engagement.id,
                                scope_id=scope.id, store=_recorded_store(data_dir / "evidence.db"),
                                audit=str(data_dir / "audit.jsonl"))
    print("library " + path.name + ", " + str(len(entries)) + " entr(y/ies) against " + args.target)
    print("run " + run_id)
    rows = []
    try:
        for entry in entries:
            rows.append(library.send(entry, args.target, gate, client, store=store, audit=audit,
                                     emit=print))
    except BaseException as exc:
        run_registry.finish(run_id, "failed", note=type(exc).__name__ + ": " + str(exc)[:200])
        raise
    stored_findings, unreportable = _store_payload_findings(store, engagement.id, rows, entries)
    sent = [row for row in rows if row["status"] == "sent"]
    refused = [row for row in rows if row["status"] == "refused"]
    failed = [row for row in rows if row["status"] == "failed"]
    proved = [row for row in sent if row["proof_met"]]
    print()
    print("sent " + str(len(sent)) + ", refused " + str(len(refused)) + ", failed " +
          str(len(failed)) + ", proved " + str(len(proved)))
    for row in refused:
        print("  refused: " + row["id"] + " - " + row["why"][:160])
    for row in failed:
        print("  failed: " + row["id"] + " - " + row["why"][:160])
    for row in sent:
        if not row["proof_met"]:
            print("  sent and proved nothing: " + row["id"] + " (" + row["signal_why"] + ")")
    print("stored " + str(len(stored_findings)) + " finding(s) with their evidence")
    for entry_row in unreportable:
        print("  UNREPORTABLE " + entry_row["id"] + ": the store refused it (" +
              entry_row["why"] + ")")
    payload_status = ("refused" if rows and len(refused) == len(rows) else
                      ("completed" if proved else "unproven"))
    sensitive, sensitive_why = _sensitivity(store, engagement.id)
    run_registry.finish(run_id, payload_status, steps=len(rows), steps_ran=len(sent),
                        findings=len(stored_findings), sensitive=sensitive,
                        sensitive_why=sensitive_why,
                        note=("sent " + str(len(sent)) + ", refused " + str(len(refused)) +
                              ", failed " + str(len(failed)) + ", proved " + str(len(proved))))
    print("run " + run_id + " recorded as " + payload_status)
    print("evidence " + str(data_dir / "evidence.db") + ", audit " + str(data_dir / "audit.jsonl"))
    if args.json:
        print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 3 if rows and len(refused) == len(rows) else 0


def _store_findings(store, engagement_id: str, findings: list) -> list:
    """Every finding into the evidence store, or the reason the store refused it."""
    stored = []
    for finding in findings or []:
        row = {key: value for key, value in finding.items() if key != "evidence"}
        row["evidence_detail"] = finding.get("evidence") or {}
        row.setdefault("url", str(finding.get("matched_at") or ""))
        row.setdefault("proof_level", "recorded_activity")
        row.setdefault("description", str(finding.get("title") or ""))
        try:
            stored.append(store.add_finding(engagement_id, row))
        except Exception as exc:  # a refused finding is reported, never dropped quietly
            stored.append("refused: " + type(exc).__name__ + ": " + str(exc)[:160])
    return stored


def cmd_export(args) -> int:
    """Export the client-facing report from an evidence store, in English or Arabic."""
    _module_path()
    from nawa_core import report_export

    store_path = Path(args.store).expanduser()
    if not store_path.exists():
        print("no evidence store at " + str(store_path))
        return 2
    report = report_export.build(str(store_path), engagement=args.engagement or None,
                                 lang=args.lang)
    body = (report_export.to_html(report) if args.format == "html"
            else report_export.to_markdown(report))
    if args.out:
        out = Path(args.out).expanduser()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(body, encoding="utf-8")
        print("written " + str(out) + " (" + str(len(body)) + " characters, " + args.lang +
              ", " + args.format + ")")
    else:
        print(body)
    integrity = report["integrity"]
    if integrity["ok"]:
        print("integrity ok")
    else:
        detail = []
        if not integrity["chain_ok"]:
            detail.append("audit chain: " + str(integrity["why"]))
        if integrity["broken_links"]:
            detail.append("findings whose evidence does not resolve: " +
                          ", ".join(str(item) for item in integrity["broken_links"]))
        print("integrity NOT ok: " + "; ".join(detail))
    print("findings with evidence " + str(len(report["findings"])) +
          ", recorded without traffic " + str(len(report["unbacked"])) +
          ", exchanges " + str(report["exchanges"]))
    return 0 if report["integrity"]["ok"] else 1


def cmd_skill(args) -> int:
    """Run a runnable skill, or list the ones this build can run."""
    _module_path()
    from nawa_core.skills import runnable

    directory = Path(args.directory)
    if not directory.is_absolute():
        directory = Path.cwd() / directory
    if args.action == "list":
        rows = runnable.discover(directory)
        if not rows:
            print("no runnable skills in " + str(directory))
            return 1
        for row in rows:
            if row["skill"] is None:
                print("  " + Path(row["path"]).name + "  refuses to load: " + row["problem"])
                continue
            skill = row["skill"]
            print("  " + skill.name + "  v" + skill.version + "  tools: " +
                  ", ".join(skill.allowed_tools) + "  inputs: " +
                  ", ".join(str(item.get("name")) for item in skill.inputs))
            print("      " + skill.description.strip().splitlines()[0][:150])
        return 0

    target = args.target
    path = Path(args.skill)
    if not path.exists():
        path = directory / (args.skill if args.skill.endswith(".yaml") else args.skill + ".yaml")
    if not path.exists():
        print("no skill at " + str(path))
        return 2
    try:
        skill = runnable.load(path)
    except runnable.SkillRunError as exc:
        print("this skill cannot run: " + str(exc))
        return 2
    if not target:
        print("this skill needs a target: " + skill.name + " takes " +
              ", ".join(str(item.get("name")) for item in skill.inputs))
        return 2

    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store

    data_dir = Path(args.data_dir or (Path.home() / ".nawa" / "skills"))
    data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(str(data_dir / "evidence.db"))
    audit = AuditLog(str(data_dir / "audit.jsonl"))
    engagement_id = "eng-skill-" + uuid.uuid4().hex[:8]
    inputs = {"target": target}
    say = (lambda *parts: None) if args.json else print

    from nawa_core.skills.runnable import NETWORK_TOOLS

    fetch = None
    gate = None
    needs_scope = "http" in skill.allowed_tools or bool(set(skill.allowed_tools) & set(NETWORK_TOOLS))
    if needs_scope:
        from scopeproof.httpclient import Blocked, GatedClient
        from scopeproof.scope import ScopeGate

        from nawa_core.security.runner import engagement_from_scope

        if args.scope:
            scope = _load_scope(args.scope)
            say("scope " + scope.id + " loaded from " + args.scope)
        else:
            scope, _host = _scope_for(target, (args.port,), args.minutes, _skill_methods(args))
            say("scope " + scope.id + " signed for " + target + " by this run")
            say("methods this run authorises: " + ", ".join(scope.targets[0].methods))
        if args.save_scope:
            _save_scope(scope, args.save_scope)
            say("scope written to " + args.save_scope)
        if args.allow_private:
            _relax_private(scope)
        engagement = engagement_from_scope(scope, "skill-" + uuid.uuid4().hex[:8])
        # the gate writes its exchanges under the engagement it was built with, so the findings of
        # this run have to be stored under the same id, or every evidence link points at an exchange
        # in another engagement and the report cannot resolve it
        engagement_id = engagement.id
        gate = ScopeGate(engagement)
        client = GatedClient(engagement, gate, store, audit)

        def fetch(url: str, headers: dict, method: str = "GET") -> dict:
            try:
                return client.fetch(url, method, extra_headers=headers or None)
            except Blocked as exc:
                decision = getattr(exc, "decision", None)
                raise runnable.Refused("the gate refused " + method + " " + url + ": " +
                                       str(getattr(decision, "reason", "") or exc))

    tool_dispatch = None
    if set(skill.allowed_tools) & set(NETWORK_TOOLS):
        from nawa_core.security import playbook_run, workers

        if args.worker:
            declared = [name.strip() for name in args.worker.split(",") if name.strip()]
            workers.register(args.worker_id, declared, str(data_dir),
                             note="declared on the command line for this skill run")

        def approver(*asked) -> bool:
            # the module's runner asks with (tool, args); the platform registry asks with a call
            if len(asked) == 2:
                tool, tool_args = asked
            else:
                call = asked[0]
                tool, tool_args = call.tool, call.args
            if args.yes:
                return True
            say("    " + str(tool) + " would run " + str(tool_args))
            try:
                answer = input("    approve this call? [y/N] ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return False
            return answer in ("y", "yes")

        tool_dispatch = playbook_run.make_dispatch(target, data_dir=str(data_dir),
                                                   approver=approver, gate=gate, store=store,
                                                   audit=audit, emit=say)

    dispatch = None
    if "web3_intel" in skill.allowed_tools:
        from nawa_core.security import web3 as web3_intel

        def record(rec: dict) -> int:
            exchange_id = store.add_exchange(engagement_id, rec)
            audit.append({"event": "web3_read", "url": rec.get("url"),
                          "method": rec.get("method"), "status": rec.get("status"),
                          "exchange": exchange_id, "engagement": engagement_id})
            return exchange_id

        web3_intel.RECORDER = record
        # the CLI's own gate goes with the module: no gate, no bytes, the same
        # contract the tool layer honors
        web3_intel.EGRESS = client

        def dispatch(step: dict, target_text: str) -> dict:
            return web3_intel.run_step(step, target_text)

    from nawa_core import runs as run_registry

    run_id = run_registry.start(
        kind="skill", name=skill.name, target=target, data_dir=str(data_dir),
        engagement_id=engagement_id, scope_id=str(getattr(scope, "id", "") or "") if gate else "",
        store=_recorded_store(data_dir / "evidence.db"),
        audit=str(data_dir / "audit.jsonl"))

    say("skill " + skill.name + " v" + skill.version + " against " + target)
    say("tools it may use: " + ", ".join(skill.allowed_tools))
    say("run " + run_id)
    say()
    try:
        result = runnable.run(skill, inputs, fetch=fetch, dispatch=dispatch,
                              tool_dispatch=tool_dispatch, audit=audit, emit=say)
    except BaseException as exc:
        # a run that crashed is on the record as crashed, with the reason it gave
        run_registry.finish(run_id, "failed",
                            note=type(exc).__name__ + ": " + str(exc)[:200])
        raise
    finally:
        if dispatch is not None:
            from nawa_core.security import web3 as web3_intel

            web3_intel.RECORDER = None
            web3_intel.EGRESS = None
    stored = _store_findings(store, engagement_id, result["findings"])
    say()
    say("steps " + str(result["ran"]) + " of " + str(result["total_steps"]) + " ran")
    say("proof " + ("met" if result["proof_met"] else "not met") + ": " + result["proof_why"])
    say("comparison: " + str(result.get("compare_why") or ""))
    for finding in result["findings"]:
        say("  finding " + str(finding.get("check_id")) + " (" + str(finding.get("severity")) +
            "): " + str(finding.get("title")))
    say("stored " + str(len([row for row in stored if not str(row).startswith("refused")])) +
        " finding(s) with their evidence")
    for row in stored:
        if str(row).startswith("refused"):
            say("  " + str(row))
    stored_ok = [row for row in stored if not str(row).startswith("refused")]
    refused_steps = [row for row in result["steps"]
                     if str(row.get("why") or "").startswith("the gate refused")]
    status = ("refused" if refused_steps else
              ("completed" if result["proof_met"] else "unproven"))
    sensitive, sensitive_why = _sensitivity(store, engagement_id)
    run_registry.finish(run_id, status, steps=result["total_steps"], steps_ran=result["ran"],
                        findings=len(stored_ok), proof_met=result["proof_met"],
                        note=str(result.get("compare_why") or "")[:200],
                        sensitive=sensitive, sensitive_why=sensitive_why)
    say("run " + run_id + " recorded as " + status)
    say("evidence " + str(data_dir / "evidence.db") + ", audit " + str(data_dir / "audit.jsonl"))
    if args.json:
        print(json.dumps({"skill": skill.to_dict(), "result": result, "stored": stored},
                         ensure_ascii=False, indent=2, default=str))
    return 0 if result["proof_met"] else 1


def cmd_web3(args) -> int:
    """Run the web3 playbook against one contract address: what the chain and the source say."""
    _module_path()
    from nawa_core.security import web3 as web3_intel
    from nawa_core.security.playbook_run import run_playbook

    try:
        chain, address = web3_intel.parse_target(args.target)
    except web3_intel.Web3Error as exc:
        print(str(exc))
        return 2
    path = Path(args.playbook)
    if not path.is_absolute():
        path = Path.cwd() / path
    if not path.exists():
        print("no web3 playbook at " + str(path))
        return 2
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store

    say = (lambda *parts: None) if args.json else print
    data_dir = Path(args.data_dir or (Path.home() / ".nawa" / "web3"))
    data_dir.mkdir(parents=True, exist_ok=True)
    store = Store(str(data_dir / "evidence.db"))
    audit = AuditLog(str(data_dir / "audit.jsonl"))
    engagement_id = "eng-web3-" + uuid.uuid4().hex[:8]

    def record(rec: dict) -> int:
        """Every read this run makes goes into the evidence store, and its hash into the chain."""
        exchange_id = store.add_exchange(engagement_id, rec)
        audit.append({"event": "web3_read", "url": rec.get("url"), "method": rec.get("method"),
                      "status": rec.get("status"), "exchange": exchange_id,
                      "engagement": engagement_id})
        return exchange_id

    from nawa_core import runs as run_registry

    run_id = run_registry.start(kind="web3", name=path.stem, target=args.target,
                                data_dir=str(data_dir), engagement_id=engagement_id,
                                store=_recorded_store(data_dir / "evidence.db"),
                                audit=str(data_dir / "audit.jsonl"))
    say("chain " + str(chain) + ", address " + address)
    say("reads: public JSON-RPC " + str(web3_intel.RPC.get(chain, "none configured for this chain")))
    say("       Sourcify " + web3_intel.SOURCIFY.format(chain=chain, address=address))
    say()
    web3_intel.RECORDER = record
    try:
        result = run_playbook(path, args.target, data_dir=args.data_dir, approver=None, emit=say)
    except BaseException as exc:
        run_registry.finish(run_id, "failed", note=type(exc).__name__ + ": " + str(exc)[:200])
        raise
    finally:
        web3_intel.RECORDER = None
    stored = []
    for row in result["rows"]:
        for finding in row.get("findings") or []:
            # the store reads `evidence` as a list of links; this module's `evidence` is the
            # detail of what was read, so it travels beside the ids rather than in their place
            row_finding = {key: value for key, value in finding.items() if key != "evidence"}
            row_finding["evidence_detail"] = finding.get("evidence") or {}
            row_finding.setdefault("url", str(finding.get("matched_at") or ""))
            row_finding.setdefault("proof_level", "recorded_activity")
            row_finding.setdefault("description", str(finding.get("title") or ""))
            try:
                stored.append(store.add_finding(engagement_id, row_finding))
            except Exception as exc:  # a finding the store refuses is reported, never dropped quietly
                stored.append("refused: " + type(exc).__name__ + ": " + str(exc)[:120])
    findings = []
    for row in result["rows"]:
        for finding in row.get("findings") or []:
            findings.append(dict(finding, entry=row["id"]))
    say()
    say("entries " + str(result["entries"]) + ": ran " + str(result["ran"]) +
        ", not run " + str(result["not_run"]) +
        ", not applicable " + str(result["not_applicable"]))
    proved = [row for row in result["rows"] if row.get("proof_met")]
    say("proved " + str(len(proved)) + " of " + str(result["ran"]) + " that ran")
    for finding in findings:
        say("  finding " + str(finding.get("check_id")) + " (" +
            str(finding.get("severity")) + "): " + str(finding.get("title")))
    say("stored " + str(len([row for row in stored if not str(row).startswith("refused")])) +
        " finding(s) with their evidence, " + str(len(stored)) + " total")
    for row in stored:
        if str(row).startswith("refused"):
            say("  " + str(row))
    stored_ok = [row for row in stored if not str(row).startswith("refused")]
    web3_status = "completed" if proved and len(proved) == result["ran"] else "unproven"
    sensitive, sensitive_why = _sensitivity(store, engagement_id)
    run_registry.finish(run_id, web3_status, steps=result["entries"], steps_ran=result["ran"],
                        findings=len(stored_ok), sensitive=sensitive, sensitive_why=sensitive_why,
                        proof_met=bool(proved) and len(proved) == result["ran"],
                        note=("proved " + str(len(proved)) + " of " + str(result["ran"]) +
                              " that ran"))
    say("run " + run_id + " recorded as " + web3_status)
    say("evidence " + str(data_dir / "evidence.db") + ", audit " + str(data_dir / "audit.jsonl"))
    if args.json:
        print(json.dumps({"result": result, "findings": findings}, ensure_ascii=False,
                         indent=2, default=str))
    return 0 if result["not_run"] == 0 else 1


def cmd_chat(args) -> int:
    from nawa_core.cli.chat import cmd_chat as run_chat

    _module_path()
    return run_chat(args)


def cmd_dashboard(args) -> int:
    """Start the dashboard and print the one link that opens it.

    One command, no second step: the owner account is created here if the machine has none, a
    one-time link is printed, and the server binds to loopback so the shell is allowed to run.
    """
    import secrets as _secrets

    _module_path()
    from nawa_core.db.accounts import Accounts
    from nawa_core.db.store import open_database

    db = open_database(args.db or None)
    accounts = Accounts(db)
    owner = accounts.by_email(args.email)
    created_password = ""
    if owner is None:
        created_password = _secrets.token_urlsafe(18)
        owner = accounts.create_user(args.email, created_password, "owner")
        print("created the owner account: " + owner.email)
    elif getattr(owner, "role", "") != "owner":
        print("this account is not an owner: " + owner.email)
        return 2
    host = args.host
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("the dashboard binds to 127.0.0.1 only; refusing " + host)
        return 2
    port = args.port
    token = accounts.login_link(owner, ttl_seconds=args.link_minutes * 60)
    url = "http://" + ("127.0.0.1" if host == "localhost" else host) + ":" + str(port)
    print("")
    # flushed as it is printed, so the link is readable at the moment it exists: this line is the one
    # thing a person needs from the command, and it is printed while the server keeps running
    print("Saqr AI dashboard: " + url + "/api/login/link?token=" + token, flush=True)
    print("  the link opens the dashboard once and then stops working; the owner login is below it",
          flush=True)
    if created_password:
        print("  owner login: " + owner.email + " / " + created_password)
        print("  (the shell needs this login on top of the link; it is shown once and not stored)")
    else:
        print("  owner login: " + owner.email + " (the password you set earlier)")
    print("")
    os.environ["SAQR_BIND_HOST"] = host
    router = None
    try:
        from nawa_core.gateway.factory import build_failover_router

        router = build_failover_router(args.config or None)
    except Exception as exc:  # noqa: BLE001 - no model is a valid state, and the page says so
        print("no model connected yet: " + str(exc)[:160])
    import uvicorn

    from nawa_core.api.app import create_app

    uvicorn.run(create_app(db, router=router), host=host, port=port, log_level="warning")
    return 0


def cmd_passthrough(args) -> int:
    command = [sys.executable, "-m", "scopeproof", args.command] + list(args.rest)
    print("running: " + " ".join(command))
    env = dict(os.environ)
    env["PYTHONPATH"] = str(VENDOR) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return subprocess.call(command, env=env)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="saqr",
        description="Saqr AI from the terminal: scope, plan, approve, run, verify, report coverage.")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="sign a scope for one target, plan, approve and run in the terminal")
    run.add_argument("url", nargs="?", default="", help="the target, for example https://example.com")
    run.add_argument("--ports", default="443", help="ports the scope is signed for, default 443")
    run.add_argument("--minutes", type=int, default=120, help="how long the authorisation lasts")
    run.add_argument("--yes", action="store_true", help="approve every proposal without prompting")
    run.add_argument("--data-dir", default="", help="where the evidence database lives")
    run.add_argument("--allow-private", action="store_true",
                     help="allow a loopback or private address, which the module refuses by default")
    run.add_argument("--json", action="store_true",
                     help="also print the coverage record and verdicts as JSON")
    run.add_argument("--program", default="",
                     help="a bug bounty program's published policy, a file or a URL, checked before "
                          "any traffic")
    run.add_argument("--object-path", action="append", default=[], metavar="PATH",
                     help="with two --account sessions, fetch this object path as each and record a finding "
                          "when the second account reads the first's")
    run.add_argument("--tool-pass", action="store_true",
                     help="also run the platform's recon tools and dispatch the engine's external tools "
                          "through the worker registry; they send requests the proposals did not show")
    run.add_argument("--account", action="append", default=[], metavar="ROLE[:HEADER]",
                     help="ask in the terminal for a session credential for this role, used for this run "
                          "only (repeat once per account); HEADER defaults to Cookie and must be one the "
                          "module redacts")
    run.add_argument("--handle", default="",
                     help="your own username on the program's platform; policies that require "
                          "X-HackerOne-Handle on every request make this mandatory")
    run.add_argument("--benchmark", action="store_true",
                     help="benchmark mode: run a list of targets with the read-only approval policy")
    run.add_argument("--targets", default="", help="benchmark mode: a file with one URL per line")
    run.add_argument("--out", default="", help="benchmark mode: write one JSON line per target here")
    run.set_defaults(func=cmd_run)

    vf = sub.add_parser("confirm", help="the whole confirmation line: read the code, execute every "
                                       "candidate, write the submission pack")
    vf.add_argument("url", nargs="?", default="", help="the target, for example https://example.com")
    vf.add_argument("--code-root", default="", help="the target's source tree to read first "
                                                    "(sinks become candidates with their CWEs)")
    vf.add_argument("--ports", default="443", help="ports the scope is signed for, default 443")
    vf.add_argument("--minutes", type=int, default=120, help="how long the authorisation lasts")
    vf.add_argument("--allow-private", action="store_true",
                    help="allow a loopback or private address, which the module refuses by default")
    vf.add_argument("--max-attempts", type=int, default=60,
                    help="battery cap per candidate (default 60)")
    vf.add_argument("--handle", default="",
                    help="your own username on the program's platform; bound as the "
                         "X-HackerOne-Handle every request carries")
    vf.add_argument("--max-candidates", type=int, default=0,
                    help="cap on candidates verified; zero means the whole list")
    vf.add_argument("--first", action="store_true",
                    help="stop at the first confirmed exploit instead of verifying the whole list")
    vf.add_argument("--out", default="", help="where the submission pack is written "
                                              "(default: saqr-report-<timestamp>/)")
    vf.set_defaults(func=cmd_verify)

    pay = sub.add_parser("payload", help="send payload library entries inside a signed scope")
    pay.add_argument("target", help="the URL the payloads are aimed at")
    pay.add_argument("--library", default="playbooks/payloads.yaml", help="the payload library file")
    pay.add_argument("--id", default="", help="only these entry ids, comma separated")
    pay.add_argument("--port", type=int, default=443, help="the port the scope is signed for")
    pay.add_argument("--minutes", type=int, default=30, help="how long the authorisation lasts")
    pay.add_argument("--allow-private", action="store_true",
                     help="allow a loopback or private address, which the module refuses by default")
    pay.add_argument("--scope", default="",
                     help="a signed scope saved as JSON; targets outside it are refused and recorded")
    pay.add_argument("--save-scope", default="",
                     help="write the scope this run signs to this JSON file, to load later with --scope")
    pay.add_argument("--data-dir", default="", help="where the evidence database and audit chain live")
    pay.add_argument("--json", action="store_true", help="also print every row as JSON")
    pay.set_defaults(func=cmd_payload)

    ex = sub.add_parser("export", help="export the client-facing report from an evidence store")
    ex.add_argument("store", help="the evidence database, for example ~/.nawa/web3/evidence.db")
    ex.add_argument("--engagement", default="", help="only this engagement")
    ex.add_argument("--lang", choices=["en", "ar"], default="en", help="report language")
    ex.add_argument("--format", choices=["md", "html"], default="md", help="markdown or a page")
    ex.add_argument("--out", default="", help="write here instead of printing")
    ex.set_defaults(func=cmd_export)

    sk = sub.add_parser("skill", help="list or run a runnable skill")
    sk.add_argument("action", choices=["list", "run"], help="list the skills, or run one")
    sk.add_argument("skill", nargs="?", default="", help="the skill name or its file")
    sk.add_argument("target", nargs="?", default="", help="the target the skill runs against")
    sk.add_argument("--directory", default="skills/runnable", help="where runnable skills live")
    sk.add_argument("--port", type=int, default=443, help="the port the scope is signed for")
    sk.add_argument("--minutes", type=int, default=30, help="how long the authorisation lasts")
    sk.add_argument("--allow-private", action="store_true",
                    help="allow a loopback or private address, which the module refuses by default")
    sk.add_argument("--scope", default="", help="a signed scope saved as JSON")
    sk.add_argument("--save-scope", default="", help="write the scope this run signs to this file")
    sk.add_argument("--data-dir", default="", help="where the evidence database and audit chain live")
    sk.add_argument("--worker-id", default="local", help="the worker id the tools are declared under")
    sk.add_argument("--worker", default="nmap,httpx,nuclei,subfinder",
                    help="comma-separated tools to declare for that worker")
    sk.add_argument("--yes", action="store_true", help="approve every tool call without prompting")
    sk.add_argument("--method", default="",
                    help="extra HTTP methods this run authorises beyond GET and HEAD, comma "
                         "separated; a step using a method the scope does not authorise is refused")
    sk.add_argument("--json", action="store_true", help="also print every row as JSON")
    sk.set_defaults(func=cmd_skill)

    w3 = sub.add_parser("web3", help="read a contract: chain facts and verified source, no API key")
    w3.add_argument("target", help="the address, as 1:0x…, base:0x… or a bare 0x… for chain 1")
    w3.add_argument("--playbook", default="playbooks/web3.yaml", help="the web3 playbook file")
    w3.add_argument("--data-dir", default="", help="where the run keeps its worker registry")
    w3.add_argument("--json", action="store_true", help="also print every row as JSON")
    w3.set_defaults(func=cmd_web3)

    book = sub.add_parser("playbook", help="run a playbook against one target, one row per entry")
    book.add_argument("playbook", help="the playbook file, for example playbooks/network.yaml")
    book.add_argument("target", help="the URL or package path the playbook runs against")
    book.add_argument("--data-dir", default="", help="where the worker registry lives")
    book.add_argument("--worker-id", default="local", help="the worker id these tools are declared under")
    book.add_argument("--worker", default="nmap,httpx,nuclei,subfinder",
                      help="comma-separated tools to declare for that worker")
    book.add_argument("--yes", action="store_true", help="approve every step without prompting")
    book.add_argument("--ports", default="443", help="ports the scope is signed for, default 443")
    book.add_argument("--minutes", type=int, default=60, help="how long the authorisation lasts")
    book.add_argument("--allow-private", action="store_true",
                      help="allow a loopback or private address, which the module refuses by default")
    book.add_argument("--json", action="store_true", help="also print the per-entry rows as JSON")
    book.set_defaults(func=cmd_playbook)

    app = sub.add_parser("app", help="audit one mobile package and store its findings")
    app.add_argument("path", help="the .apk to read")
    app.add_argument("--data-dir", default="", help="where the evidence database lives")
    app.add_argument("--yes", action="store_true", help="approve reading the package without prompting")
    app.add_argument("--json", action="store_true", help="also print the findings as JSON")
    app.set_defaults(func=cmd_app)

    board = sub.add_parser("dashboard", help="start the dashboard and print the one link that opens it")
    board.add_argument("--host", default="127.0.0.1",
                       help="the address to bind; only a loopback address is accepted")
    board.add_argument("--port", type=int, default=8000, help="the port to listen on")
    board.add_argument("--db", default="", help="the database to use, default the product's own")
    board.add_argument("--email", default="owner@localhost", help="the owner account's email")
    board.add_argument("--config", default="", help="the gateway configuration file")
    board.add_argument("--link-minutes", type=int, default=10,
                       help="how long the printed link stays usable, in minutes")
    board.set_defaults(func=cmd_dashboard)

    chat = sub.add_parser("chat", help="talk to the model in the terminal; a sentence cannot run a tool")
    chat.add_argument("--model", default="gpt-4o-mini", help="the model this session starts with")
    chat.add_argument("--provider", default="openai", help="which configured provider to use")
    chat.add_argument("--base-url", default="",
                      help="an OpenAI-compatible endpoint to use directly, for a local model")
    chat.add_argument("--config", default="", help="the gateway configuration file")
    chat.add_argument("--record", default="", help="where the session record is written")
    chat.add_argument("--workdir", default="", help="the directory a tool call the model proposes may use")
    chat.set_defaults(func=cmd_chat)

    for name, help_text in PASSTHROUGH.items():
        child = sub.add_parser(name, help=f"the module's own `{help_text}` command, passed through")
        child.add_argument("rest", nargs=argparse.REMAINDER)
        child.set_defaults(func=cmd_passthrough)
    return parser


def _recorded_store(path) -> str:
    """Where this run's evidence actually went, which is not a file when a database is configured."""
    from nawa_core.security.bridge import evidence_target_for_row

    return evidence_target_for_row(str(path))


def main(argv=None) -> int:
    # one setting decides where every store keeps its rows; applying it here means a command uses
    # the configured engine, not only the library a test imports
    from nawa_core.db import wiring

    wiring.apply()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "run" and not args.benchmark and not args.url:
        parser.error("run needs a target URL, or --benchmark with --targets")
    # A tool this machine installed outside PATH has to be reachable by the module that runs it, and
    # by every child process this command starts. The probe finds it either way; this is what lets a
    # run use it. Deliberately here and not in the probe: a question should not change the process.
    try:
        from nawa_core.security import installer

        installer.ensure_path()
    except Exception:  # noqa: BLE001 - a missing tool directory is not a reason to fail a command
        pass
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
