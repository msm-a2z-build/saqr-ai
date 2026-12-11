"""Assemble the chain catalog: import every phase module, validate hard, write YAML.

Validation refuses duplicate ids, unknown flags, and empty prompts — a broken
methodology must fail here, at build time, not halfway through a run. The build
prints the honest counts; the numbers it prints are the numbers that load.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import yaml

from p00_intake import PHASE_DEF as P00
from p01_recon import PHASE_DEF as P01
from p02_content import PHASE_DEF as P02
from p03_auth import PHASE_DEF as P03
from p04_injection import PHASE_DEF as P04
from p05_logic import PHASE_DEF as P05
from p06_api import PHASE_DEF as P06
from p07_cloud import PHASE_DEF as P07
from p08_client import PHASE_DEF as P08
from p09_chaining import PHASE_DEF as P09
from p10_report import PHASE_DEF as P10

PHASES = [P00, P01, P02, P03, P04, P05, P06, P07, P08, P09, P10]

OUT_DIR = Path("data/chains/phases")

# the flag vocabulary the catalog may reference — must match the engine's
VOCAB = {
    "webapp", "code", "api", "api_docs", "graphql", "websocket", "grpc", "auth",
    "auth_jwt", "auth_oauth", "auth_saml", "accounts", "mfa", "forms", "upload",
    "search", "admin_panel", "cms_wordpress", "cms_generic", "framework", "spa",
    "js_files", "subdomains", "endpoints", "params", "database_error", "waf",
    "rate_limit", "cloud", "ci_cd", "mail", "payment", "sso", "cookies", "cache",
    "mail_feature", "docs", "mobile_api", "webhook",
}


def validate(phases: list[dict]) -> list[str]:
    problems: list[str] = []
    seen: dict[str, str] = {}
    for phase in phases:
        number, name = phase["phase"], phase["name"]
        if not phase["steps"]:
            problems.append(f"phase {number} ({name}) has no steps")
        for step in phase["steps"]:
            sid = step["id"]
            if sid in seen:
                problems.append(f"duplicate id {sid} in {name} (also in {seen[sid]})")
            seen[sid] = name
            if not step["title"].strip() or not step["prompt"].strip():
                problems.append(f"{sid}: empty title or prompt")
            for key in (step["when"].get("flags") or {}):
                if key not in VOCAB:
                    problems.append(f"{sid}: unknown flag '{key}' in when.flags")
            for key in (step["when"].get("unless") or {}):
                if key not in VOCAB:
                    problems.append(f"{sid}: unknown flag '{key}' in when.unless")
            for flag in step["sets"]:
                if flag not in VOCAB:
                    problems.append(f"{sid}: unknown flag '{flag}' in sets")
            if step["accounts"] and not step["account_kind"]:
                problems.append(f"{sid}: accounts=True without account_kind")
    numbers = [p["phase"] for p in phases]
    if numbers != sorted(numbers) or numbers != list(range(len(numbers))):
        problems.append(f"phase numbers not contiguous: {numbers}")
    return problems


def main() -> int:
    problems = validate(PHASES)
    if problems:
        for problem in problems:
            print("PROBLEM:", problem)
        return 1

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    total = 0
    for phase in PHASES:
        number = phase["phase"]
        payload = {"phase": number, "name": phase["name"], "goal": phase["goal"],
                   "steps": phase["steps"]}
        out = OUT_DIR / f"phase_{number:02d}.yaml"
        out.write_text(yaml.safe_dump(payload, allow_unicode=True,
                                      sort_keys=False, width=100),
                       encoding="utf-8")
        accounts = sum(1 for s in phase["steps"] if s["accounts"])
        total += len(phase["steps"])
        print(f"phase {number:02d} {phase['name']}: {len(phase['steps'])} steps "
              f"({accounts} need accounts) -> {out}")
    print(f"TOTAL: {total} steps across {len(PHASES)} phases")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
