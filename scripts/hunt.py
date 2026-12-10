"""The hunter's first ten minutes: recon on one asset, then submissions you can paste.

  python3 scripts/hunt.py --lab
  python3 scripts/hunt.py --target https://staging.example.com --i-am-authorized "program X, in scope"

The --i-am-authorized text is required for a real target, and it is written into the audit
chain. The product does not decide whether you are allowed to test something; it makes you
say it once, in the record, so the run cannot be an accident later.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.audit import AuditChain                        # noqa: E402
from nawa_core.engine.plan import Plan, Task                  # noqa: E402
from nawa_core.engine.run import RunEngine                     # noqa: E402
from nawa_core.evidence.store import EvidenceStore             # noqa: E402
from nawa_core.gateway.messages import Brain, Completion       # noqa: E402
from nawa_core.gateway.router import ModelRouter               # noqa: E402
from nawa_core.policy import Policy                            # noqa: E402
from nawa_core.report.submission import from_finding, render_all  # noqa: E402
from nawa_core.scope import Scope, ScopeTarget                 # noqa: E402
from nawa_core.tools.http_tool import HttpGetTool              # noqa: E402
from nawa_core.tools.recon_tool import CrtshTool, ExposureProbeTool, HeaderAuditTool  # noqa: E402
from nawa_core.tools.registry import ToolRegistry              # noqa: E402

LAB_PAGE = b"""<!doctype html><html><head><title>Acme staging</title></head><body>
<h1>Acme staging</h1><p>build 4171</p></body></html>"""
LAB_GIT = b"""[core]
\trepositoryformatversion = 0
\tfilemode = true
[remote "origin"]
\turl = https://github.com/acme/staging.git
"""
LAB_ENV = b"APP_KEY=base64:q2FkZWFkYmVlZg==\nDB_PASSWORD=hunter2\n"

# one rule table, printed with every finding so nobody thinks the severity was a judgement call
VECTORS = {
    "exposed_secret_file": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            "a file anyone on the internet can read, containing credentials or source"),
    "missing_security_headers": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N",
                                 "defence in depth: many programs rate this informational"),
    "server_banner": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                      "version disclosure; useful in recon, rarely payable on its own"),
}


class LabHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/.git/config":
            body, status = LAB_GIT, 200
        elif self.path == "/.env":
            body, status = LAB_ENV, 200
        else:
            body, status = LAB_PAGE, 200
        self.send_response(status)
        self.send_header("content-type", "text/html; charset=utf-8")
        self.send_header("server", "nginx/1.18.0")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


class ReconVerifier:
    """The honest check for recon: an answer, and at least one exchange with a file-level hash."""

    def check(self, task, result, evidence) -> tuple[bool, str]:
        if not result.output.strip():
            return False, "no final answer"
        if not evidence.exchanges:
            return False, "no response was recorded as evidence"
        if evidence.verify_chain()[0] is not True:
            return False, "the evidence chain does not verify"
        return True, f"{len(evidence.exchanges)} exchanges recorded"


class HunterBrain(Brain):
    """Recon in the order a hunter does it. Reads the asset from the task, not from a guess."""

    name = "hunter brain (closed menu)"
    provider = "local"

    def __init__(self, target: str, assets: list[str] | None = None) -> None:
        self.target = target
        self.assets = assets or [target]
        self.audit: dict = {}
        self.steps = 0
        self.queue: list[tuple[str, str]] = []
        for asset in self.assets:
            self.queue.append(("header_audit", asset))
            self.queue.append(("exposure_probe", asset))

    def complete(self, messages, tools, role: str = "work") -> Completion:  # type: ignore[override]
        self.steps += 1
        last = next((m for m in reversed(messages) if m.role == "tool"), None)
        if last is not None:
            try:
                self.audit[f"step{self.steps}"] = json.loads(last.content)
            except Exception:
                pass
        if self.queue:
            tool, asset = self.queue.pop(0)
            return Completion(tool_calls=[{"id": f"s{self.steps}", "tool": tool, "args": {"url": asset}}])
        return Completion(text=f"recon finished on {len(self.assets)} asset(s): "
                               f"{len(self.audit)} checks recorded")


def run_hunt(target: str, out_root: Path, authorization: str, allow_private: bool,
             port: int | None = None, assets: list[str] | None = None) -> dict:
    authority = target.split("//", 1)[-1].split("/")[0]
    host = authority.split(":")[0]
    if port is None:
        port = int(authority.split(":")[1]) if ":" in authority else (443 if target.startswith("https://") else 80)
    assets = assets or [target]
    pairs: set[tuple[str, int]] = set()
    for asset in assets + [target]:
        authority = asset.split("//", 1)[-1].split("/")[0]
        asset_host = authority.split(":")[0]
        asset_port = int(authority.split(":")[1]) if ":" in authority else (
            443 if asset.startswith("https://") else 80)
        pairs.add((asset_host, asset_port))
    if port is not None:
        pairs.add((host, port))
    scope = Scope(id="hunt-1", name="authorized test of " + host, kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern=pat, ports=(p,), methods=("GET",))
                           for pat, p in sorted(pairs)])
    scope.sign("operator", datetime.now(timezone.utc) + timedelta(hours=6))
    if allow_private:
        # dual consent: the lab runs on loopback, so the scope itself declares private space,
        # the same way the CLI's --allow-private records it on the scope
        scope.allow_private = True
    run_id = "hunt-" + datetime.now().strftime("%Y%m%d-%H%M%S")
    evidence = EvidenceStore(out_root / run_id / "evidence")
    audit = AuditChain()
    audit.append("authorization", "human", "operator",
                 {"statement": authorization, "target": target,
                  "note": "the operator asserted this; the product recorded it, it did not verify it"})
    brain = HunterBrain(target, assets)
    registry = ToolRegistry([HttpGetTool(), HeaderAuditTool(), ExposureProbeTool(), CrtshTool()])
    engine = RunEngine(router=ModelRouter({"default": brain}), registry=registry,
                       policy=Policy(allow_private=allow_private),
                       evidence=evidence, audit=audit, workdir=out_root / run_id,
                       allow_private=allow_private, verifier=ReconVerifier())
    plan = Plan(goal="Recon " + host,
                tasks=[Task("t1", "Recon " + host, "answer with every check recorded")])
    result = engine.execute(run_id, plan.goal, plan, scope)

    submissions = []
    for key, data in brain.audit.items():
        if not isinstance(data, dict):
            continue
        if data.get("missing_security_headers"):
            exchange = data.get("exchange_id")
            quote = (data.get("title") or data.get("server") or "response recorded")[:200]
            fact = evidence.add_fact(run_id, "missing security headers on " + data.get("url", target),
                                     kind="fact", source_exchange_id=exchange, proof_level="observed")
            evidence.bind_evidence(fact, exchange, "support", quote if len(quote) >= 12 else quote + " (response)")
            asset_host = data.get("url", target)
            finding = evidence.add_finding(
                run_id, "Missing security headers on " + asset_host, "low",
                "absent: " + ", ".join(data["missing_security_headers"]), [fact])
            submissions.append((finding, "missing_security_headers", asset_host))
        for exposed in data.get("exposed", []) or []:
            quote = (exposed.get("preview") or exposed["marker"])[:200]
            fact = evidence.add_fact(run_id, exposed["path"] + " is publicly readable",
                                     kind="fact", source_exchange_id=exposed["exchange_id"],
                                     proof_level="observed")
            evidence.bind_evidence(fact, exposed["exchange_id"], "support", quote)
            finding = evidence.add_finding(
                run_id, exposed["path"] + " is publicly readable on " + data.get("base_url", target),
                "high",
                exposed["path"] + " returned 200 and the body contains " + exposed["marker"],
                [fact])
            submissions.append((finding, "exposed_secret_file", data.get("base_url", target)))

    rendered = []
    for finding_id, kind, asset in submissions:
        vector, why = VECTORS[kind]
        submission = from_finding(evidence, finding_id, vector=vector, asset=asset,
                                  category=kind.replace("_", " "),
                                  impact="Anyone who can reach " + asset + " can " + (
                                      "read a file that should be private." if kind == "exposed_secret_file"
                                      else "rely on the browser's defaults alone."),
                                  remediation=("Remove the file from the web root and rotate anything "
                                               "it exposed." if kind == "exposed_secret_file"
                                               else "Send the missing headers from the web server or CDN."),
                                  references=["https://owasp.org/www-project-secure-headers/"])
        out = out_root / run_id / "submissions" / finding_id
        out.mkdir(parents=True, exist_ok=True)
        for name, text in render_all(submission).items():
            (out / (name + ".md")).write_text(text, encoding="utf-8")
        rendered.append({"finding": finding_id, "title": submission.title,
                         "severity": submission.severity.rating, "score": submission.severity.score,
                         "vector": vector, "why": why, "dir": str(out)})

    summary = {
        "run_id": run_id, "target": target, "status": result.status,
        "steps": result.tasks[0].steps if result.tasks else 0,
        "exchanges": len(evidence.exchanges), "facts": len(evidence.facts),
        "findings": len(evidence.findings), "submissions": rendered,
        "evidence_chain": evidence.verify_chain()[0], "audit_chain": audit.verify()[0],
        "out": str(out_root / run_id),
    }
    (out_root / run_id / "run.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False),
                                                encoding="utf-8")
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Recon one authorized asset and write submissions.")
    parser.add_argument("--target", help="https://host you are authorized to test")
    parser.add_argument("--i-am-authorized", dest="authorization", default="",
                        help="one line saying who authorized this and which program covers it")
    parser.add_argument("--lab", action="store_true", help="run against a local lab server, no network")
    parser.add_argument("--assets", default="",
                        help="comma-separated extra assets to check in the same run")
    parser.add_argument("--out", default=str(Path.home() / "nawa" / "runs"))
    args = parser.parse_args()
    out_root = Path(args.out)

    if args.lab:
        server = HTTPServer(("127.0.0.1", 0), LabHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        target = f"http://127.0.0.1:{server.server_address[1]}/"
        summary = run_hunt(target, out_root, "local lab server on this machine, no real target",
                           True, port=server.server_address[1])
        server.shutdown()
    else:
        if not args.target:
            parser.error("give --target, or --lab to try it with no network")
        if not args.authorization.strip():
            parser.error("--i-am-authorized is required: say who authorized this test. "
                         "It goes into the audit record.")
        extra = [a.strip() for a in args.assets.split(",") if a.strip()]
        summary = run_hunt(args.target, out_root, args.authorization, False,
                           assets=[args.target] + extra)

    print(json.dumps({k: v for k, v in summary.items() if k != "submissions"}, indent=1))
    for item in summary["submissions"]:
        print(f"- {item['severity']} {item['score']} {item['title']}  -> {item['dir']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
