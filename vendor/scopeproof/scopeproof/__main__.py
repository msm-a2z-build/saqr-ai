"""Command line entry point: python3 -m scopeproof <command>."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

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
                     store.integrity(engagement.id), plans, transcript)
    except report.ReportRefused as exc:
        print(f"report refused: {exc}", file=sys.stderr)
        return 2
    json_out = os.path.splitext(out)[0] + ".json"
    with open(json_out, "w", encoding="utf-8") as fh:
        json.dump(report.to_json(engagement, findings, exchanges, rows, text, plans), fh,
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
                         store.integrity(engagement.id), plans, transcript)
        except report.ReportRefused as exc:
            print(f"report refused: {exc}", file=sys.stderr)
            return 2
        json_path = os.path.join(out_dir, f"report-{lang}.json")
        with open(json_path, "w", encoding="utf-8") as fh:
            json.dump(report.to_json(engagement, findings, exchanges, rows, text, plans), fh,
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
        if name != "serve":
            p.add_argument("--engagement", required=True)
        else:
            p.add_argument("--engagement", default="")
        p.add_argument("--data-dir", default="")
        p.add_argument("--model-backend", default="none", choices=["none", "ollama", "openai"])
        p.add_argument("--model", default="")
        p.add_argument("--model-url", default="")
        p.add_argument("--allow-remote-model", action="store_true")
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
