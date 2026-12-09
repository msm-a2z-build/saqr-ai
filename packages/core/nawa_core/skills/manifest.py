"""Skill manifests.

A skill is a signed artifact with a declared capability set. The loader refuses a
manifest that does not declare what the skill may do, because a skill nobody can
constrain is a skill nobody can audit. Of 2,006 skills in the public corpus, one
declares its allowed tools; this schema makes that field mandatory.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


class SkillError(ValueError):
    pass


REQUIRED_FIELDS = ("name", "version", "description", "capabilities", "allowed_tools", "source")


@dataclass
class SkillSource:
    kind: str            # in-house | imported
    repo: str = ""
    path: str = ""
    licence: str = ""
    attribution: str = ""     # author, licence, link: what CC BY and Apache notices need

    def to_dict(self) -> dict:
        return {"kind": self.kind, "repo": self.repo, "path": self.path,
                "licence": self.licence, "attribution": self.attribution}


@dataclass
class SkillManifest:
    name: str
    version: str
    description: str
    capabilities: list[str]
    allowed_tools: list[str]
    source: SkillSource
    requires_scope: bool = True
    requires_evidence: bool = True
    body_sha256: str = ""
    publisher: str = ""
    signature: str = ""
    status: str = "draft"
    extra: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------
    def canonical(self) -> bytes:
        body = {
            "name": self.name, "version": self.version, "description": self.description,
            "capabilities": sorted(self.capabilities), "allowed_tools": sorted(self.allowed_tools),
            "requires_scope": self.requires_scope, "requires_evidence": self.requires_evidence,
            "body_sha256": self.body_sha256, "publisher": self.publisher,
            "source": self.source.to_dict(),
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()

    def to_dict(self) -> dict:
        data = json.loads(self.canonical().decode())
        data.update({"signature": self.signature, "status": self.status})
        return data

    @classmethod
    def from_dict(cls, data: dict) -> "SkillManifest":
        missing = [k for k in REQUIRED_FIELDS if k not in data]
        if missing:
            raise SkillError("manifest missing required fields: " + ", ".join(missing))
        if not NAME_RE.match(str(data["name"])):
            raise SkillError("invalid skill name: " + str(data["name"]))
        caps = data["capabilities"]
        tools = data["allowed_tools"]
        if not isinstance(caps, list) or not caps:
            raise SkillError("skill " + data["name"] + " must declare at least one capability")
        if not isinstance(tools, list) or not tools:
            raise SkillError("skill " + data["name"] + " must declare its allowed tools")
        source_raw = data["source"]
        if isinstance(source_raw, str):
            source = SkillSource(kind=source_raw)
        else:
            source = SkillSource(
                kind=str(source_raw.get("kind", "in-house")),
                repo=str(source_raw.get("repo", "")),
                path=str(source_raw.get("path", "")),
                licence=str(source_raw.get("licence", "")),
                attribution=str(source_raw.get("attribution", "")),
            )
        if source.kind == "imported" and not source.attribution:
            raise SkillError("imported skill " + data["name"] + " needs an attribution string")
        return cls(
            name=str(data["name"]), version=str(data["version"]), description=str(data["description"]),
            capabilities=list(caps), allowed_tools=list(tools), source=source,
            requires_scope=bool(data.get("requires_scope", True)),
            requires_evidence=bool(data.get("requires_evidence", True)),
            body_sha256=str(data.get("body_sha256", "")), publisher=str(data.get("publisher", "")),
            signature=str(data.get("signature", "")), status=str(data.get("status", "draft")),
        )


def hash_body(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()
