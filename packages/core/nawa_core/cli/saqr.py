"""`saqr`: the product as a terminal.

One command does the work: `saqr run https://example.com` signs a scope for that host and its ports, plans
the tests the module proposes, shows each one with what it will send and to what, takes a yes or no per
proposal in the terminal, runs what was approved, verifies every finding, and prints the coverage record
and the reportable set. A refusal is recorded with its reason and shows up in the coverage record, and a
run that finds nothing ends normally: the exit condition is coverage, not severity.

The module's own subcommands are passed through rather than wrapped thin, and the command is printed
before it runs, so anyone using this can see exactly what executed.
"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[4]
VENDOR = ROOT / "vendor" / "scopeproof"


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


def _scope_for(url: str, ports: tuple[int, ...], minutes: int):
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
                                       methods=("GET", "HEAD"))])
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


def _ask_terminal(plan: dict) -> bool:
    while True:
        answer = input("    approve this test? [y/N] ").strip().lower()
        if answer in ("y", "yes"):
            return True
        if answer in ("", "n", "no"):
            return False
        print("    answer y or n")


def cmd_run(args) -> int:
    _module_path()
    from scopeproof import plans
    from scopeproof.audit import AuditLog
    from scopeproof.evidence import Store
    from scopeproof.httpclient import Blocked, GatedClient
    from scopeproof.scope import ScopeGate

    from nawa_core.security.bridge import evidence_path
    from nawa_core.security.runner import (coverage_record, engagement_from_scope,
                                           verify_engagement)

    scope, host = _scope_for(args.url, _ports(args.ports), args.minutes)
    run_id = "cli-" + uuid.uuid4().hex[:10]
    print(f"saqr {run_id}: {host} on ports {', '.join(str(p) for p in scope.targets[0].ports)}")
    print(f"scope {scope.id} signed by {scope.signed_by}, expires {scope.expires_at.isoformat()}")

    if args.allow_private:
        print("allow-private: the module's public-address rule is relaxed for this scope entry "
              "because --allow-private was given")
    engagement = engagement_from_scope(scope, run_id, allow_private=args.allow_private)
    path = Path(args.data_dir) / "evidence.db" if args.data_dir else Path(evidence_path())
    path.parent.mkdir(parents=True, exist_ok=True)
    store = Store(str(path))
    audit = AuditLog(str(path.parent / "audit.jsonl"))
    gate = ScopeGate(engagement)
    client = GatedClient(engagement, gate, store, audit)
    print(f"evidence {path}")
    print(f"engagement {engagement.id}, scope entries {', '.join(e.host for e in engagement.scope)}")

    starts = [args.url if "://" in args.url else "https://" + args.url]
    try:
        built = plans.build(engagement, store, audit, client, urls=starts)
    except Blocked as exc:
        print("the scope gate refused the starting URL: " + str(exc)[:300], file=sys.stderr)
        return 2
    print(f"planned {len(built.get('proposals', []))} proposal(s), "
          f"{len(built.get('pages', []))} page(s) recorded")
    for blocked in built.get("blocked") or []:
        print("  not proposed: " + json.dumps(blocked, ensure_ascii=False)[:300])

    proposed = store.plans(engagement.id, status="proposed")
    approved, declined = [], []
    for index, plan in enumerate(proposed, start=1):
        _print_plan(index, len(proposed), plan)
        allowed = True if args.yes else _ask_terminal(plan)
        if allowed:
            store.decide_plan(plan["id"], "approved", by="terminal:" + str(scope.signed_by),
                              ref="cli:" + run_id)
            approved.append(plan["id"])
        else:
            store.decide_plan(plan["id"], "rejected", by="terminal:" + str(scope.signed_by),
                              ref="cli:" + run_id, reason="declined at the terminal prompt")
            declined.append(plan["id"])

    outcome = {"results": [], "approved": approved, "declined": declined}
    if approved:
        print(f"\nrunning {len(approved)} approved test(s)")
        outcome = plans.run_approved(engagement, store, audit, client, plan_ids=approved)
        outcome["declined"] = declined
        for result in (outcome.get("run") or outcome.get("results") or []):
            print(f"  {result.get('test_id')} on {result.get('target')}: {result.get('status')}, "
                  f"{result.get('requests_sent')} request(s) sent, "
                  f"{len(result.get('findings') or [])} finding(s)")
    else:
        print("\nnothing approved, so nothing ran")

    verification = verify_engagement(engagement, store, audit, gate, client, run_id)
    coverage = coverage_record(engagement, store, built, proposed, approved, declined, outcome,
                              verification, scope=scope)

    print("\nfindings")
    if not verification["verdicts"]:
        print("  none reached the verifier")
    for verdict in verification["verdicts"]:
        print(f"  {verdict['finding_id']}  {verdict['verdict']}  {verdict['confidence']}  "
              f"{verdict['reason']}")
        for item in verdict["requires_manual"]:
            print("      manual: " + str(item))

    print("\nreportable set")
    if not verification["report_set"]:
        print("  empty")
    for finding_id in verification["report_set"]:
        print("  " + finding_id)
    for refused in verification["refused"]:
        print(f"  refused: {refused['finding_id']}  {refused['verdict']}  {refused['reason']}")

    print("\ncoverage record")
    print("  " + coverage["plain"])
    print(f"  exit: {coverage['exit']}, complete: {coverage['complete']}, "
          f"nothing found: {coverage['nothing_found']}")
    for row in coverage["tested"]:
        print(f"  ran: {row['test']} on {row['target']} ({row['requests_sent']} request(s))")
    for row in coverage["skipped"]:
        print(f"  skipped: {row['what']} - {row['why']}")
    print(f"  budget: {coverage['budget']['requests_sent']} request(s) sent, "
          f"budget {coverage['budget']['requests_budget']}")
    if coverage["note"]:
        print("  " + coverage["note"])
    if args.json:
        print(json.dumps({"coverage": coverage, "verification": verification}, ensure_ascii=False,
                         indent=2))
    return 0


PASSTHROUGH = {
    "recon": "recon", "assets": "assets", "verify": "verify", "intel": "intel",
    "tools": "tools", "report": "report", "plans": "plans", "scan": "scan",
}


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
    run.add_argument("url", help="the target, for example https://example.com")
    run.add_argument("--ports", default="443", help="ports the scope is signed for, default 443")
    run.add_argument("--minutes", type=int, default=120, help="how long the authorisation lasts")
    run.add_argument("--yes", action="store_true", help="approve every proposal without prompting")
    run.add_argument("--data-dir", default="", help="where the evidence database lives")
    run.add_argument("--allow-private", action="store_true",
                     help="allow a loopback or private address, which the module refuses by default")
    run.add_argument("--json", action="store_true", help="also print the coverage record and verdicts as JSON")
    run.set_defaults(func=cmd_run)

    for name, help_text in PASSTHROUGH.items():
        child = sub.add_parser(name, help=f"the module's own `{help_text}` command, passed through")
        child.add_argument("rest", nargs=argparse.REMAINDER)
        child.set_defaults(func=cmd_passthrough)
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
