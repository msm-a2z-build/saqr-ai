"""Engagement configuration: what we are allowed to touch, and who said so.

Deny by default starts here: an engagement cannot be created without a written
authorization reference, and it cannot contain a method that is not passive.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

PASSIVE_METHODS = ("GET", "HEAD", "OPTIONS")
# An agent engagement keeps the same host/port/path/address rules and widens only
# the method list, because an agent that cannot POST cannot test a login form.
AGENT_METHODS = ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE")


def parse_ports(spec) -> list:
    """Ports from an engagement field: [80, 443, "8000-8100"], in order, no duplicates."""
    out = []
    for item in spec or []:
        if isinstance(item, int):
            if 0 < item < 65536 and item not in out:
                out.append(item)
            continue
        text = str(item).strip()
        if "-" in text:
            low, _, high = text.partition("-")
            try:
                start, end = int(low), int(high)
            except ValueError:
                continue
            for port in range(max(start, 1), min(end, 65535) + 1):
                if port not in out:
                    out.append(port)
        elif text.isdigit():
            port = int(text)
            if 0 < port < 65536 and port not in out:
                out.append(port)
    return out


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class ScopeEntry:
    host: str
    schemes: list = field(default_factory=lambda: ["https"])
    ports: list = field(default_factory=lambda: [443])
    paths: list = field(default_factory=lambda: ["/"])
    allow_private_ip: bool = False
    note: str = ""

    @staticmethod
    def from_dict(d: dict) -> "ScopeEntry":
        schemes = [str(s).lower() for s in d.get("schemes", ["https"])]
        ports = [int(p) for p in d.get("ports", [443 if "https" in schemes else 80])]
        return ScopeEntry(
            host=str(d["host"]).strip(),
            schemes=schemes,
            ports=ports,
            paths=list(d.get("paths", ["/"])),
            allow_private_ip=bool(d.get("allow_private_ip", False)),
            note=str(d.get("note", "")),
        )


@dataclass
class Engagement:
    id: str
    client: str
    name: str
    authorized_by: str
    authorization_ref: str
    scope: list
    created_at: str = field(default_factory=utcnow)
    allow_methods: list = field(default_factory=lambda: list(PASSIVE_METHODS))
    mode: str = "passive"
    max_requests: int = 500
    min_interval_ms: int = 400
    max_body_bytes: int = 200_000
    passive_sources: list = field(default_factory=list)
    #: the ports this engagement authorizes a connect scan on. Empty means no scan at all:
    #: a default range nobody chose is how an authorized test becomes an incident.
    scan_ports: list = field(default_factory=list)
    #: the hard ceiling on connection attempts for a whole scan run, declared by the engagement
    max_port_attempts: int = 0

    # ---- validation -------------------------------------------------
    def validate(self) -> list:
        problems = []
        if not self.client.strip():
            problems.append("client is required")
        if not self.authorization_ref.strip():
            problems.append(
                "authorization_ref is required: no engagement without a written "
                "authorization reference (deny by default)"
            )
        if not self.scope:
            problems.append("scope must contain at least one entry")
        for entry in self.scope:
            if not entry.host.strip():
                problems.append("scope entry without a host")
            for scheme in entry.schemes:
                if scheme not in ("http", "https"):
                    problems.append(f"unsupported scheme in scope: {scheme}")
        allowed = AGENT_METHODS if self.mode == "agent" else PASSIVE_METHODS
        if self.mode not in ("passive", "agent"):
            problems.append(f"unknown mode {self.mode!r}: passive or agent")
        for method in self.allow_methods:
            if method.upper() not in allowed:
                problems.append(
                    f"method {method} refused in {self.mode} mode: allowed methods are "
                    f"{'/'.join(allowed)}"
                )
        return problems

    # ---- serialization ----------------------------------------------
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "client": self.client,
            "name": self.name,
            "authorized_by": self.authorized_by,
            "authorization_ref": self.authorization_ref,
            "created_at": self.created_at,
            "allow_methods": list(self.allow_methods),
            "mode": self.mode,
            "max_requests": self.max_requests,
            "min_interval_ms": self.min_interval_ms,
            "max_body_bytes": self.max_body_bytes,
            "passive_sources": list(self.passive_sources),
            "scan_ports": list(self.scan_ports),
            "max_port_attempts": self.max_port_attempts,
            "scope": [
                {
                    "host": e.host,
                    "schemes": list(e.schemes),
                    "ports": list(e.ports),
                    "paths": list(e.paths),
                    "allow_private_ip": e.allow_private_ip,
                    "note": e.note,
                }
                for e in self.scope
            ],
        }

    @staticmethod
    def from_dict(d: dict) -> "Engagement":
        return Engagement(
            id=d.get("id") or f"eng-{uuid.uuid4().hex[:12]}",
            client=d.get("client", ""),
            name=d.get("name", ""),
            authorized_by=d.get("authorized_by", ""),
            authorization_ref=d.get("authorization_ref", ""),
            scope=[ScopeEntry.from_dict(s) for s in d.get("scope", [])],
            created_at=d.get("created_at", utcnow()),
            allow_methods=[m.upper() for m in d.get("allow_methods", list(PASSIVE_METHODS))],
            mode=d.get("mode", "passive"),
            max_requests=int(d.get("max_requests", 500)),
            min_interval_ms=int(d.get("min_interval_ms", 400)),
            max_body_bytes=int(d.get("max_body_bytes", 200_000)),
            passive_sources=[str(s).lower() for s in d.get("passive_sources", [])],
            scan_ports=parse_ports(d.get("scan_ports") or []),
            max_port_attempts=int(d.get("max_port_attempts") or 0),
        )

    @staticmethod
    def new(client: str, name: str, authorized_by: str, authorization_ref: str,
            scope: list) -> "Engagement":
        return Engagement(
            id=f"eng-{uuid.uuid4().hex[:12]}",
            client=client,
            name=name,
            authorized_by=authorized_by,
            authorization_ref=authorization_ref,
            scope=scope,
        )

    def save(self, path: str) -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2, ensure_ascii=False)

    @staticmethod
    def load(path: str) -> "Engagement":
        with open(path, encoding="utf-8") as fh:
            return Engagement.from_dict(json.load(fh))
