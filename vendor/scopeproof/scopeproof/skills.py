"""Skill catalog: load, verify, quarantine.

A skill is a short methodology note that tells a human reviewer what to check
and what would count as proof. It is never code, it never runs, and the runtime
that loads it has no way to create or edit one: the only writer is the
maintainer command `python3 -m scopeproof skills catalog`, run by a person
outside the agent loop.

Trust tiers and policy:
  core          authored in this repository, reviewed at merge time
  verified      authored here, reviewed by a second person (field: reviewed_by)
  community     imported text; blocked unless a person passes --allow-community
  agent-created never loads, under any flag

Every skill is pinned by SHA-256 in skills/manifest.json. A file whose hash does
not match its pin is quarantined rather than loaded, so a changed skill cannot
quietly change what the product does.
"""
from __future__ import annotations

import hashlib
import json
import os

from . import skilllint

TIERS = ("core", "verified", "community", "agent-created")
NEVER_LOAD = {"agent-created"}
DEFAULT_ALLOWED = ("core", "verified")


class SkillError(Exception):
    pass


def parse_front_matter(text: str) -> tuple:
    """Split a SKILL.md into (front matter dict, body). Front matter is plain
    `key: value` lines; lists are written as [a, b]."""
    if not text.startswith("---"):
        raise SkillError("skill file must start with a front matter block")
    parts = text.split("\n---", 2)
    if len(parts) < 2:
        raise SkillError("unterminated front matter block")
    raw = parts[0][3:]
    body = parts[1].split("\n", 1)[1] if "\n" in parts[1] else ""
    if len(parts) > 2:
        body = body + "\n---" + parts[2]
    front = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            raise SkillError(f"front matter line is not key: value -> {line!r}")
        key, value = line.split(":", 1)
        key, value = key.strip(), value.strip()
        if value.startswith("[") and value.endswith("]"):
            items = [v.strip().strip('"').strip("'") for v in value[1:-1].split(",")]
            front[key] = [v for v in items if v]
        elif value.lower() in ("true", "false"):
            front[key] = value.lower() == "true"
        else:
            front[key] = value.strip('"').strip("'")
    return front, body.lstrip("\n")


class Skill:
    def __init__(self, name, front, body, sha256, path, tier):
        self.name = name
        self.front = front
        self.body = body
        self.sha256 = sha256
        self.path = path
        self.tier = tier

    @property
    def description(self):
        return self.front.get("description", "")

    @property
    def version(self):
        return self.front.get("version", "")

    @property
    def checks(self):
        checks = self.front.get("checks") or []
        return checks if isinstance(checks, list) else [checks]

    @property
    def proof_level(self):
        return self.front.get("proof_level", "recorded_activity")

    def to_dict(self):
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "tier": self.tier,
            "checks": self.checks,
            "sha256": self.sha256,
            "path": self.path,
        }


class Catalog:
    def __init__(self, root: str, allow_tiers=DEFAULT_ALLOWED):
        self.root = os.path.abspath(root)
        self.allow_tiers = tuple(allow_tiers)
        self.manifest_path = os.path.join(self.root, "manifest.json")
        self.skills = {}
        self.quarantined = []
        self._snapshot = {}

    # ---- loading -----------------------------------------------------
    def load(self) -> "Catalog":
        self.skills, self.quarantined = {}, []
        if not os.path.exists(self.manifest_path):
            raise SkillError(f"no manifest at {self.manifest_path}; run 'skills catalog' as a maintainer")
        with open(self.manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        pins = {entry["name"]: entry for entry in manifest.get("skills", [])}
        for dirname in sorted(os.listdir(self.root)):
            path = os.path.join(self.root, dirname, "SKILL.md")
            if not os.path.isfile(path):
                continue
            with open(path, "rb") as fh:
                raw = fh.read()
            digest = hashlib.sha256(raw).hexdigest()
            pin = pins.get(dirname)
            if not pin:
                self.quarantined.append({"name": dirname, "reason": "not pinned in manifest.json"})
                continue
            if pin.get("sha256") != digest:
                self.quarantined.append({
                    "name": dirname,
                    "reason": "hash does not match its pin: the file changed after review",
                })
                continue
            tier = pin.get("tier", "community")
            if tier in NEVER_LOAD:
                self.quarantined.append({"name": dirname, "reason": "agent-created skills never load"})
                continue
            if tier not in self.allow_tiers:
                self.quarantined.append({
                    "name": dirname,
                    "reason": f"tier {tier!r} is not enabled (enabled: {', '.join(self.allow_tiers)})",
                })
                continue
            try:
                front, body = parse_front_matter(raw.decode("utf-8"))
            except (SkillError, UnicodeDecodeError) as exc:
                self.quarantined.append({"name": dirname, "reason": f"unparseable: {exc}"})
                continue
            issues = skilllint.review(front, body)
            if issues:
                self.quarantined.append({"name": dirname, "reason": "; ".join(issues[:3])})
                continue
            if front.get("name") != dirname:
                self.quarantined.append({"name": dirname,
                                         "reason": f"front matter name {front.get('name')!r} does not match folder"})
                continue
            self.skills[dirname] = Skill(dirname, front, body, digest, path, tier)
            self._snapshot[path] = digest
        return self

    # ---- integrity ---------------------------------------------------
    def assert_unchanged(self) -> None:
        """Called before a skill is used: refuses if the file moved under us."""
        for path, digest in self._snapshot.items():
            with open(path, "rb") as fh:
                if hashlib.sha256(fh.read()).hexdigest() != digest:
                    raise SkillError(f"{path} changed after it was loaded")

    def verify(self) -> list:
        """Full catalog check for CI: pins, lint, folder names, duplicates."""
        issues = []
        with open(self.manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        pinned = {e["name"] for e in manifest.get("skills", [])}
        on_disk = {d for d in os.listdir(self.root)
                   if os.path.isfile(os.path.join(self.root, d, "SKILL.md"))}
        for name in sorted(pinned - on_disk):
            issues.append(f"{name}: pinned but no SKILL.md on disk")
        for name in sorted(on_disk - pinned):
            issues.append(f"{name}: on disk but not pinned; run 'skills catalog'")
        for name in sorted(on_disk & pinned):
            with open(os.path.join(self.root, name, "SKILL.md"), "rb") as fh:
                raw = fh.read()
            digest = hashlib.sha256(raw).hexdigest()
            entry = next(e for e in manifest["skills"] if e["name"] == name)
            if entry["sha256"] != digest:
                issues.append(f"{name}: hash does not match its pin")
            front, body = parse_front_matter(raw.decode("utf-8"))
            issues.extend(f"{name}: {issue}" for issue in skilllint.review(front, body))
        return issues

    # ---- lookup ------------------------------------------------------
    def get(self, name: str):
        skill = self.skills.get(name)
        if not skill:
            raise SkillError(f"skill {name!r} is not installed")
        return skill

    def for_check(self, check_id: str):
        for skill in self.skills.values():
            if check_id in skill.checks:
                return skill
        return None

    def index(self) -> list:
        """What the model sees: names and short descriptions, never full text."""
        return [{"name": s.name, "description": s.description} for s in self.skills.values()]


def build_manifest(root: str, tiers=None) -> dict:
    """Maintainer tool: regenerate manifest.json from the files on disk."""
    root = os.path.abspath(root)
    tiers = tiers or {}
    entries = []
    for dirname in sorted(os.listdir(root)):
        path = os.path.join(root, dirname, "SKILL.md")
        if not os.path.isfile(path):
            continue
        with open(path, "rb") as fh:
            raw = fh.read()
        front, _body = parse_front_matter(raw.decode("utf-8"))
        entries.append({
            "name": dirname,
            "version": front.get("version", "0.0.0"),
            "tier": tiers.get(dirname, "core"),
            "license": front.get("license", ""),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "path": f"{dirname}/SKILL.md",
        })
    return {
        "scanner": skilllint.SCANNER_VERSION,
        "note": ("Pins are written by a maintainer with 'python3 -m scopeproof skills catalog'. "
                 "The runtime only reads this file."),
        "skills": entries,
    }
