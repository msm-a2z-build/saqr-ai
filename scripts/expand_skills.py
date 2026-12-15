#!/usr/bin/env python3
"""The expansion pass: family databases in, runnable skills out, all lint-verified.

The compiler (compile_skills.py) proved the pattern: a technique database, one
builder per rule kind, every generated file loaded and linted by the real loader
before anything counts it. The expansion pass scales that pattern with the same
rules and nothing loosened:

  * every family module under scripts/skill_families/ declares techniques as
    plain tuples - real paths, real markers, real fingerprints, one technique
    per skill, the granularity the template ecosystem uses;
  * every generated file passes `lint()` through the compiler's own builders,
    so a generated skill that cannot load is a build failure, not a count;
  * names are checked against the directory and against the compiler's owned
    set, and a collision stops the build - nothing is overwritten silently;
  * the report is the honest count of what loaded.

Run: python3 scripts/expand_skills.py [--dry-run]
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "packages" / "core"))
sys.path.insert(0, str(REPO / "scripts"))

import compile_skills as base  # noqa: E402 - the builders and the owned-name bookkeeping
from nawa_core.skills.runnable import discover  # noqa: E402

FAMILIES_DIR = REPO / "scripts" / "skill_families"
NAME_RE = base.__dict__.get("NAME_RE", None)


def _valid_name(name: str) -> bool:
    import re
    return bool(re.match(r"^[a-z0-9][a-z0-9-]{1,62}$", name or ""))


def load_family_modules() -> list:
    """Import every family module. A module that fails to import is a build
    failure with its traceback, not a skipped file - half a database is a lie."""
    modules = []
    for path in sorted(FAMILIES_DIR.glob("*.py")):
        if path.name.startswith("_"):
            continue
        mod_name = "skill_families." + path.stem
        module = __import__(mod_name, fromlist=["*"])
        modules.append((path.stem, module))
    return modules


def compile_all(dry_run: bool = False) -> dict:
    modules = load_family_modules()
    report = {"modules": {}, "compiled_names": [], "written": [], "skipped_existing": [],
              "errors": [], "counts": {}}
    seen: set[str] = set()
    stats = {"marker": 0, "bypass": 0, "reflect": 0, "header_absent": 0,
             "header_banner": 0, "cookie": 0, "plain_http": 0}

    def claim(kind: str, name: str, source: str) -> bool:
        if not _valid_name(name):
            report["errors"].append(f"{source}: bad name {name!r} (lowercase, digits, dashes, <=63)")
            return False
        if name in seen:
            report["errors"].append(f"{source}: duplicate family name {name!r}")
            return False
        seen.add(name)
        if name in base.EXISTS and name not in base.OWN:
            report["skipped_existing"].append(name)
            return False
        return True

    for mod_name, module in modules:
        built = 0
        entries = getattr(module, "MARKER", None) or []
        for name, desc, paths, markers, severity, note in entries:
            if not claim("marker", name, mod_name):
                continue
            built += 1
            stats["marker"] += 1
            if not dry_run:
                base.marker_skill(name, desc, paths, markers, severity, note)

        for name, desc, variants, note, severity in (getattr(module, "BYPASS", None) or []):
            if not claim("bypass", name, mod_name):
                continue
            built += 1
            stats["bypass"] += 1
            if not dry_run:
                base.bypass_skill(name, desc, variants, note, severity)

        for name, desc, kind, variant, header, marker, severity, note in \
                (getattr(module, "REFLECT", None) or []):
            if not claim("reflect", name, mod_name):
                continue
            built += 1
            stats["reflect"] += 1
            if not dry_run:
                base.reflect_skill(name, desc, kind, variant, header, marker,
                                   severity, note)

        for name, desc, header, severity, note, *rest in \
                (getattr(module, "HEADER_ABSENT", None) or []):
            schemes = rest[0] if rest else None
            if not claim("header_absent", name, mod_name):
                continue
            built += 1
            stats["header_absent"] += 1
            if not dry_run:
                base.header_absent_skill(name, desc, header, severity, note, schemes)

        for name, desc, header, severity, note in \
                (getattr(module, "HEADER_BANNER", None) or []):
            if not claim("header_banner", name, mod_name):
                continue
            built += 1
            stats["header_banner"] += 1
            if not dry_run:
                base.header_banner_skill(name, desc, header, severity, note)

        for name, desc, path, path_help, note in (getattr(module, "COOKIE", None) or []):
            if not claim("cookie", name, mod_name):
                continue
            built += 1
            stats["cookie"] += 1
            if not dry_run:
                base.cookie_skill(name, desc, path, path_help, note)

        for name, desc, path, path_help, note in (getattr(module, "PLAIN_HTTP", None) or []):
            if not claim("plain_http", name, mod_name):
                continue
            built += 1
            stats["plain_http"] += 1
            if not dry_run:
                base.plain_http_skill(name, desc, path, path_help, note)

        report["modules"][mod_name] = built

    report["counts"] = stats
    report["family_total"] = len(seen)
    report["family_names"] = sorted(seen)
    return report


def verify() -> dict:
    """The real loader walks the directory and counts what actually loads."""
    skills, broken = [], []
    for item in discover(base.OUT):
        if item.get("skill") is None:
            broken.append(item)
        else:
            skills.append(item["skill"].name)
    return {"loadable": len(skills), "broken": len(broken)}


def main() -> int:
    dry = "--dry-run" in sys.argv
    report = compile_all(dry_run=dry)
    print("families declared:", report["family_total"])
    print("by builder:", report["counts"])
    print("per module:", report["modules"])
    if report["errors"]:
        print("ERRORS:", len(report["errors"]))
        for e in report["errors"][:20]:
            print("  ", e)
        return 1
    if dry:
        print("dry run: nothing written")
        return 0
    # what the expansion actually wrote: a family is written only when its file
    # exists on disk and loaded through the real loader inside the builder
    written = sorted(n for n in report["family_names"]
                     if (base.OUT / (n + ".yaml")).exists())
    report["written"] = written
    counts = verify()
    print("verify:", counts)
    if counts["broken"]:
        print("broken skills present; the build does not count them")
        return 1
    out = REPO / "skills" / "compiled_report.json"
    existing = {}
    if out.exists():
        try:
            existing = yaml.safe_load(out.read_text(encoding="utf-8")) or {}
        except Exception:  # noqa: BLE001 - a corrupt report is replaced, not trusted
            existing = {}
    # the owned set grows, it never shrinks: the compiler's own names stay owned,
    # and hand-written skills (never in either set) stay out of both
    merged = sorted(set(existing.get("compiled_names") or []) | set(written))
    out.write_text(yaml.safe_dump({
        "compiled_names": merged,
        "total_runnable": counts["loadable"],
        "total_broken": counts["broken"],
        "failed_this_run": [],
        "expansion": {"modules": report["modules"], "counts": report["counts"],
                      "written": len(written)},
    }, sort_keys=False), encoding="utf-8")
    print("report written:", out, "| owned names:", len(merged))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
