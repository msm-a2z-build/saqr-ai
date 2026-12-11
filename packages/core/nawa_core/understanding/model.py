"""The data model of a code reading. Every fact carries its provenance.

A CodeMap is what a phase-00 reading produces and every later prompt consumes:
the stack the target runs, the endpoints it exposes with the parameters each
actually reads, the places data enters (sources) and the places data becomes
dangerous (sinks). Sinks are matched to endpoints where the path between them
is visible in code; where it is not visible the sink stands alone and says so.
"""
from __future__ import annotations

from dataclasses import dataclass, field

LANG_BY_EXT = {
    ".py": "python", ".php": "php", ".js": "javascript", ".mjs": "javascript",
    ".cjs": "javascript", ".ts": "typescript", ".tsx": "typescript",
    ".jsx": "javascript", ".java": "java", ".go": "go", ".rb": "ruby",
    ".cs": "csharp", ".asp": "asp", ".aspx": "asp", ".jsp": "jsp",
    ".scala": "java", ".kt": "java",
}

LANGS = ("python", "php", "javascript", "typescript", "java", "go", "ruby",
         "csharp", "asp", "jsp")


@dataclass
class Source:
    """Where external data enters the code. `kind` names the mechanism."""
    kind: str          # query | body | cookie | header | file | url_path | env | header_get
    pattern: str       # the code construct seen, verbatim and short
    file: str
    line: int
    language: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "pattern": self.pattern, "file": self.file,
                "line": self.line, "language": self.language}


@dataclass
class Sink:
    """Where data becomes dangerous if it carries an attacker's shape."""
    family: str        # sqli | cmdi | ssti | xss | traversal | ssrf | xxe | upload |
                       # deserialization | ldap | headeri | openredirect | crypto
    pattern: str       # the call or construct seen
    file: str
    line: int
    language: str = ""
    source_kinds: list = field(default_factory=list)   # source kinds seen in the same file
    note: str = ""     # honesty note when the linkage is not proven

    def to_dict(self) -> dict:
        return {"family": self.family, "pattern": self.pattern, "file": self.file,
                "line": self.line, "language": self.language,
                "source_kinds": list(self.source_kinds), "note": self.note}


@dataclass
class Endpoint:
    """A route the code declares, with what it reads and what it touches."""
    method: str
    path: str
    file: str
    line: int
    language: str = ""
    framework: str = ""
    params: list = field(default_factory=list)   # names read from request objects
    sink_families: list = field(default_factory=list)  # sinks in the same file, unproven
    auth: str = ""                               # decorator/middleware seen on the route

    def to_dict(self) -> dict:
        return {"method": self.method, "path": self.path, "file": self.file,
                "line": self.line, "language": self.language,
                "framework": self.framework, "params": list(self.params),
                "sink_families": list(self.sink_families), "auth": self.auth}


@dataclass
class TechStack:
    """What the target is made of, each fact stamped with the file that proves it."""
    languages: list = field(default_factory=list)      # with file counts
    frameworks: list = field(default_factory=list)     # {"name","file","evidence"}
    databases: list = field(default_factory=list)      # mysql | postgres | mongodb | ...
    template_engines: list = field(default_factory=list)
    servers: list = field(default_factory=list)        # gunicorn | nginx hints | ...

    def to_dict(self) -> dict:
        return {"languages": list(self.languages), "frameworks": list(self.frameworks),
                "databases": list(self.databases),
                "template_engines": list(self.template_engines),
                "servers": list(self.servers)}


@dataclass
class CodeMap:
    """The whole reading. This is the object the payload bank and the chain consume."""
    root: str = ""
    files_scanned: int = 0
    files_by_language: dict = field(default_factory=dict)
    stack: TechStack = field(default_factory=TechStack)
    endpoints: list = field(default_factory=list)      # [Endpoint]
    sources: list = field(default_factory=list)        # [Source]
    sinks: list = field(default_factory=list)          # [Sink]
    notes: list = field(default_factory=list)          # honest caveats, verbatim

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "files_by_language": dict(self.files_by_language),
            "stack": self.stack.to_dict(),
            "endpoints": [e.to_dict() for e in self.endpoints],
            "sources": [s.to_dict() for s in self.sources],
            "sinks": [s.to_dict() for s in self.sinks],
            "notes": list(self.notes),
        }

    def families(self) -> list[str]:
        """The sink families this code actually calls for — the payload bank's order."""
        seen: list[str] = []
        for sink in self.sinks:
            if sink.family not in seen:
                seen.append(sink.family)
        return seen

    def synthesis(self) -> str:
        """The prose register Phase 00 hands the chain: short, factual, sourced."""
        lines: list[str] = []
        st = self.stack
        if st.frameworks:
            fw = ", ".join(f.get("name", "?") for f in st.frameworks[:6])
            lines.append(f"frameworks: {fw}")
        if st.databases:
            lines.append("databases: " + ", ".join(st.databases[:6]))
        if st.template_engines:
            lines.append("template engines: " + ", ".join(st.template_engines[:6]))
        lines.append(f"files scanned: {self.files_scanned} across "
                     + ", ".join(f"{k}({v})" for k, v in
                                 sorted(self.files_by_language.items(),
                                        key=lambda kv: -kv[1])[:8]))
        lines.append(f"endpoints declared in code: {len(self.endpoints)}")
        lines.append(f"sinks found: {len(self.sinks)} across families "
                     + (", ".join(self.families()) or "none"))
        for note in self.notes:
            lines.append(f"note: {note}")
        return "\n".join(lines)
