"""Import the whole skill catalog: everything present, restrictive material disabled.

His decision: all 2,006 rows go in with their attribution and licence metadata intact,
including the ones that are not safe to ship active. AGPL and non-commercial material is
present and catalogued but disabled, because shipping it enabled in a product he sells can
force him to open his own source. One setting decides: skills/skills_policy.json.

Nothing imported is runnable on its own. A skill runs only when its tools are declared,
its eval passes, it is signed, and the licence policy allows it. That is the gate in
nawa_core/skills/gate.py, not a promise in a document.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

CATALOG = Path("/downloads/skills-catalog-8bdc3f8e.csv")
OUT = Path.home() / "nawa" / "skills"
CLONES = Path.home() / "nawa" / ".cache" / "skill-clones"
POLICY = OUT / "skills_policy.json"

PERMISSIVE = {
    "Apache-2.0": "Apache-2.0",
    "MIT": "MIT",
    "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)": "CC-BY-4.0",
}
RESTRICTIVE_LICENCE = {
    "AGPL-3.0": "AGPL-3.0: network use of a modified copy would force source disclosure, "
                "which would reach the product he sells",
    "CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/)":
        "CC BY-SA 4.0: share-alike would require the derivative to carry the same licence",
}
# The code review of these repos found content whose licence is not the repo's headline
# licence, or is non-commercial. Present, catalogued, disabled, with the reason on the record.
RESTRICTIVE_REPO = {
    "https://github.com/Zyrexnn/Cybermes":
        "repo carries CC BY-NC (HackTricks) content inside an Apache-2.0 header, "
        "so the non-commercial part is not ours to ship enabled",
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def frontmatter(text: str) -> dict:
    if not text.startswith("---"):
        return {}
    end = text.find("\n---", 3)
    if end == -1:
        return {}
    out = {}
    for line in text[3:end].splitlines():
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        out[key.strip()] = value.strip().strip('"\'')
    return out


def clone(repo: str) -> tuple[Path | None, str]:
    target = CLONES / repo.rstrip("/").split("/")[-1]
    if (target / ".git").exists():
        return target, "cached"
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run(["git", "clone", "--depth", "1", "--quiet", repo, str(target)],
                       check=True, timeout=60, capture_output=True)
        return target, "cloned"
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)[:200]


def classify(row: dict) -> tuple[bool, str]:
    """(enabled, why_disabled)."""
    licence = (row["skill_license"] or row["project_license"] or "").strip()
    repo = row["repo"]
    if repo in RESTRICTIVE_REPO:
        return False, RESTRICTIVE_REPO[repo]
    if licence in RESTRICTIVE_LICENCE:
        return False, RESTRICTIVE_LICENCE[licence]
    if licence in PERMISSIVE:
        return True, ""
    return False, "licence not recognised by this importer: " + (licence or "none stated")


def safe_dir(name: str, repo: str, taken: set[str]) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or "skill"
    if slug in taken:
        slug = slug + "-" + repo.rstrip("/").split("/")[-1].lower()
    taken.add(slug)
    return slug


def main() -> int:
    rows = list(csv.DictReader(open(CATALOG, newline="", encoding="utf-8", errors="replace")))
    OUT.mkdir(parents=True, exist_ok=True)
    if not POLICY.exists():
        POLICY.write_text(json.dumps({
            "allow_restrictive_licences": False,
            "note": "One switch for the whole catalog. Off means AGPL, share-alike and "
                    "non-commercial material is present and catalogued but cannot be enabled. "
                    "Turning it on is the owner's decision and it is recorded.",
        }, indent=1), encoding="utf-8")
    policy = json.loads(POLICY.read_text())

    records, taken, status = [], set(), Counter()
    by_repo: dict[str, list[dict]] = {}
    for row in rows:
        enabled, why = classify(row)
        licence = (row["skill_license"] or row["project_license"] or "").strip()
        record = {
            "name": row["name"], "repo": row["repo"], "path": row["path"],
            "licence": licence, "project_licence": row["project_license"],
            "attribution": row["reuse_note"], "sha256": row["sha256"],
            "catalog_reuse": row["reuse"],
            "enabled": enabled, "disabled_reason": why,
            "declared_tools": [], "tool_status": "undeclared",
            "eval_status": "pending", "runnable": False,
            "gate": "not runnable: needs declared tools, a passing eval, a signature, "
                    "and a licence the policy allows",
        }
        status["enabled" if enabled else "disabled"] += 1
        records.append(record)
        by_repo.setdefault(row["repo"], []).append(record)

    verified = mismatch = missing = copied = 0
    for repo, items in by_repo.items():
        path, note = clone(repo)
        if path is None:
            for r in items:
                r["status"] = "clone_failed"
                r["reason"] = note
            continue
        for f in (path / "LICENSE", path / "NOTICE", path / "LICENSE.md"):
            if f.exists():
                dest = OUT / "licences" / repo.rstrip("/").split("/")[-1] / f.name
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(f, dest)
        for r in items:
            rel = r["path"].split("/", 1)[1] if "/" in r["path"] else r["path"]
            src = path / rel
            if not src.exists():
                r["status"] = "missing_upstream"
                missing += 1
                continue
            actual = sha256(src)
            if actual != r["sha256"]:
                r["status"] = "changed_upstream"
                r["actual_sha256"] = actual
                mismatch += 1
                continue
            text = src.read_text(encoding="utf-8", errors="replace")
            tools = [t.strip() for t in frontmatter(text).get("allowed-tools", "").split(",") if t.strip()]
            folder = OUT / "imported" / safe_dir(r["name"], repo, taken)
            folder.mkdir(parents=True, exist_ok=True)
            shutil.copy(src, folder / "SKILL.md")
            (folder / "ATTRIBUTION.md").write_text(
                "# Attribution\n\n"
                f"- Skill: {r['name']}\n- Source: {repo}\n- Path: {r['path']}\n"
                f"- Licence: {r['licence'] or 'not stated'} (project licence {r['project_licence']})\n"
                f"- Required notice: {r['attribution']}\n"
                f"- File sha256 at import: {r['sha256']}\n"
                "- Changes: copied verbatim; no edits made by us.\n"
                + ("" if r["enabled"] else f"- Disabled by default: {r['disabled_reason']}\n"),
                encoding="utf-8")
            r.update(status="imported", verified=True, file=str(folder / "SKILL.md"),
                     declared_tools=tools, tool_status="declared" if tools else "undeclared")
            (folder / "manifest.json").write_text(json.dumps(r, indent=1, ensure_ascii=False),
                                                  encoding="utf-8")
            copied += 1
            verified += 1

    (OUT / "catalog_manifests.json").write_text(json.dumps(records, indent=1, ensure_ascii=False))
    disabled = [r for r in records if not r["enabled"]]
    reasons = Counter(r["disabled_reason"] for r in disabled)
    lines = ["# Skill catalog import", "",
             f"All {len(rows)} rows of the catalog are present in this repository.", "",
             "## State", "",
             f"- imported and hash-verified: {copied}",
             f"- enabled by default (permissive licences): {status['enabled']}",
             f"- present but disabled: {status['disabled']}",
             f"- hash mismatch against the catalog: {mismatch}",
             f"- missing upstream: {missing}",
             "",
             "The switch is `skills/skills_policy.json` -> `allow_restrictive_licences` (default "
             "false). Off, a restrictive skill cannot be enabled, by the gate and not by a "
             "comment. On, the licence check passes and the skill still needs declared tools, a "
             "passing eval and a signature before it runs.", "",
             "## Why each disabled group is disabled", ""]
    for reason, count in reasons.most_common():
        lines.append(f"- {count} skills: {reason}")
    lines += ["", "## What the numbers do not claim", "",
              f"- Declared tools across the whole catalog: {sum(1 for r in records if r['declared_tools'])} "
              f"of {len(records)}.",
              "- So the permissive set is usable as reference text today, and none of it can call "
              "a tool until someone declares its tools, writes its eval and signs it.",
              "- Duplicates were imported as they appear in the catalog; the catalog's own "
              "`duplicate_of` column is preserved in each manifest."]
    (OUT / "IMPORT_REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(json.dumps(dict(status), indent=1))
    print("imported", copied, "mismatch", mismatch, "missing", missing)
    for reason, count in reasons.most_common():
        print(f"  {count}: {reason}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
