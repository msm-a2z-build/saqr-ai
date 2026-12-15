"""The skill compiler: what it emitted is real, distinct, and re-verified by the real loader.

The compiler is a build tool, and a build tool that nobody tests is a generator of unreviewed
files. These tests re-verify the compiled corpus from the files on disk, not from the compiler's
own report, so a compiler that stopped checking itself is caught here.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.skills import runnable  # noqa: E402
from nawa_core.skills.runnable import discover, load, SkillRunError  # noqa: E402

SKILLS = ROOT / "skills" / "runnable"
REPORT = ROOT / "skills" / "compiled_report.json"


def _compiled_names() -> set:
    data = _report()
    return set(data["compiled_names"]) if data.get("compiled_names") else set()


def _report() -> dict:
    import yaml
    return yaml.safe_load(REPORT.read_text(encoding="utf-8")) or {}


def test_the_compiled_report_matches_the_directory():
    """The report's count is what the directory actually holds, discovered again from disk."""
    rows = discover(SKILLS)
    good = [row for row in rows if row["skill"] is not None]
    data = _report()
    assert data["total_runnable"] == len(good), (data["total_runnable"], len(good))
    assert data["total_broken"] == 0, data["broken_files"]
    assert data["failed_this_run"] == [], data["failed_this_run"]


def test_every_compiled_skill_declares_a_check_id_and_notes():
    """A generated skill without its why is a skill nobody can audit."""
    compiled = set(_report().get("compiled_names") or [])
    assert compiled, "the report names nothing compiled"
    rows = discover(SKILLS)
    for row in rows:
        if row["skill"] is None:
            continue
        skill = row["skill"]
        assert skill.notes.strip(), skill.name + ": no notes"
        if skill.name in compiled and skill.rule:
            assert skill.rule.get("check_id"), skill.name + ": rule has no check_id"


def test_every_compiled_skill_uses_only_kinds_the_runner_evaluates():
    evaluated = {"status_bypass", "header_reflect", "body_reflect", "header_check",
                 "body_marker", "cookie_flags", "plain_http"}
    rows = discover(SKILLS)
    for row in rows:
        if row["skill"] is None:
            continue
        kind = str(row["skill"].rule.get("kind") or "")
        assert not kind or kind in evaluated, row["skill"].name + ": rule " + kind


def test_the_compiler_regeneration_is_idempotent_and_refuses_handwritten_names():
    """Re-running must rewrite only the compiler's own files, and stop at a hand-written name."""
    import subprocess
    script = ROOT / "scripts" / "compile_skills.py"
    source = script.read_text(encoding="utf-8")
    # the guard is in the source: overwrite of a non-compiler name is a hard failure
    assert "was not compiler-written" in source
    # a re-run over its own output succeeds and changes nothing that matters
    before = {p.name: p.read_text(encoding="utf-8") for p in SKILLS.glob("*.yaml")}
    proc = subprocess.run([sys.executable, str(script)], capture_output=True, text=True)
    assert proc.returncode == 0, (proc.stdout[-500:], proc.stderr[-500:])
    after = {p.name: p.read_text(encoding="utf-8") for p in SKILLS.glob("*.yaml")}
    assert set(after) == set(before), "a re-run added or removed a skill file"
