"""The gate between an imported skill and a running one.

An imported skill is text with a licence. It becomes capability only when two
things are true and provable:

  1. it declares the tools it may call, and every one of those tools exists in the
     registry and is inside the scope the run was signed for;
  2. it has an eval that ran and passed, and the eval's evidence hash is recorded.

The import produced 1,550 legally reusable skills. None of them declares its tools,
because almost none of the upstream bodies do. That is not a bug in the import, it is
the honest state of the corpus, and this gate is why nothing silently runs anyway.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

from ..policy import Policy
from .manifest import SkillManifest, SkillSource


@dataclass
class GateVerdict:
    runnable: bool
    reason: str
    missing: list[str]


def build_manifest(record: dict, capabilities: list[str], allowed_tools: list[str],
                   version: str = "0.0.0+imported") -> SkillManifest:
    """Turn an import record into a manifest. Refuses to invent the two fields that matter."""
    if not allowed_tools:
        raise ValueError("refusing to build a manifest with no declared tools: " + record["name"])
    if not capabilities:
        raise ValueError("refusing to build a manifest with no capabilities: " + record["name"])
    return SkillManifest(
        name=record["name"], version=version,
        description=record.get("description", "")[:200] or record["name"],
        capabilities=capabilities, allowed_tools=allowed_tools,
        source=SkillSource(kind="imported", repo=record["repo"], path=record["path"],
                           licence=record["licence"], attribution=record["attribution"]),
        body_sha256=record.get("sha256", ""), status="draft",
    )


DEFAULT_POLICY = {"allow_restrictive_licences": False}


def load_licence_policy(path) -> dict:
    """The single switch. Missing file means off, never on."""
    import json
    from pathlib import Path
    file = Path(path)
    if not file.exists():
        return dict(DEFAULT_POLICY)
    data = json.loads(file.read_text(encoding="utf-8"))
    return {**DEFAULT_POLICY, **data}


def licence_verdict(record: dict, policy: dict) -> tuple[bool, str]:
    """Whether this skill's licence may be enabled under the current setting.

    Off by default: AGPL, share-alike and non-commercial material is present and catalogued
    but cannot be enabled, because shipping it active in a product he sells can force him to
    open his own source. Turning it on is the owner's decision, and it is recorded.
    """
    if record.get("enabled"):
        return True, "permissive licence: " + str(record.get("licence", ""))
    if policy.get("allow_restrictive_licences"):
        return True, "restrictive licence allowed by the owner setting: " + str(record.get("disabled_reason", ""))
    return False, "disabled licence: " + str(record.get("disabled_reason") or "restricted")


def digest(manifest: SkillManifest) -> str:
    return "sha256:" + hashlib.sha256(manifest.canonical()).hexdigest()


def can_run(manifest: SkillManifest, policy: Policy, registry_tools: set[str],
            eval_result: dict | None, licence: tuple[bool, str] | None = None) -> GateVerdict:
    missing = []
    if licence is not None and not licence[0]:
        missing.append(licence[1])
    if not manifest.allowed_tools:
        missing.append("no declared tools")
    for tool in manifest.allowed_tools:
        if tool not in registry_tools:
            missing.append("tool not in registry: " + tool)
    undeclared = [c for c in manifest.capabilities if c not in policy.capability_rules]
    denied = [c for c in manifest.capabilities if policy.capability_rules.get(c) == "deny"]
    if undeclared:
        missing.append("capabilities with no policy rule: " + ", ".join(sorted(undeclared)))
    if denied:
        missing.append("capabilities the policy denies: " + ", ".join(sorted(denied)))
    if not manifest.signature:
        missing.append("unsigned")
    if not eval_result or eval_result.get("passed") is not True:
        missing.append("no passing eval")
    elif eval_result.get("manifest_sha256") != digest(manifest):
        missing.append("eval was run against a different manifest")
    if missing:
        return GateVerdict(False, missing[0], missing)
    return GateVerdict(True, "declared, allowed by policy, signed, eval passed", [])
