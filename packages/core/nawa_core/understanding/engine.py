"""The reading engine: walk the code, build the CodeMap, hand it to the test.

`understand(root)` is the single entry the tools and the chain call. It walks
every readable source file once, reads each with the analyzer for its language,
and assembles the map: stack facts, endpoints (with the parameters their own
function reads), sources, sinks. A sink and a source in the same file are
linked as `source_kinds` — a linkage with an honesty note, because same-file is
suspect, not proof; proof belongs to the response.

Next.js file routes are resolved from the tree: `app/api/users/route.ts` is
GET/POST /api/users, because the tree is the framework's routing table.
"""
from __future__ import annotations

import re
from pathlib import Path

from .analyzers import (analyze_python, analyze_regex, iter_code_files,
                        sink_families_in, stack_facts)
from .model import CodeMap, Endpoint, Sink, Source, TechStack

NEXT_ROUTE = re.compile(r"(?:^|/)app/(?:\(.*?\)/)?((?:api/)?.*?)/route\.(?:ts|tsx|js|mjs)$")
NEXT_PAGE = re.compile(r"(?:^|/)app/(?:\(.*?\)/)?(.+?)/page\.(?:tsx?|jsx?|mjs)$")


def _resolve_file_route(rel: str, endpoint: Endpoint) -> None:
    """Turn `file-route:GET` into the path the framework itself implies."""
    m = NEXT_ROUTE.match(rel)
    if m and endpoint.path.startswith("file-route:"):
        endpoint.path = "/" + m.group(1).strip("/")
        endpoint.framework = endpoint.framework or "next"
        return
    p = NEXT_PAGE.match(rel)
    if p and endpoint.path.startswith("file-route:"):
        endpoint.path = "/" + p.group(1).strip("/")
        endpoint.framework = endpoint.framework or "next"


def _link_sources_to_sinks(code_map: CodeMap, per_file: dict[str, set[str]]) -> None:
    """A sink inherits the source kinds seen in its own file — labeled as a hint."""
    for sink in code_map.sinks:
        kinds = per_file.get(sink.file)
        if kinds:
            sink.source_kinds = sorted(kinds)
            sink.note = ("source kinds seen in the same file; the path between them "
                         "is not proven — the response decides")


def understand(root, code_map: CodeMap | None = None) -> CodeMap:
    """Read every source file under `root` once. Static only; nothing executes."""
    root = Path(root)
    if not root.exists():
        raise FileNotFoundError(f"code root does not exist: {root}")
    cm = code_map or CodeMap()
    cm.root = str(root)
    stack_seen: set = set()
    per_file_sources: dict[str, set[str]] = {}

    for rel, language, text in iter_code_files(root):
        cm.files_scanned += 1
        cm.files_by_language[language] = cm.files_by_language.get(language, 0) + 1
        stack_facts(text, language, rel, cm.stack, stack_seen)

        if language == "python":
            endpoints, sources, sinks = analyze_python(rel, text)
        else:
            endpoints, sources, sinks = analyze_regex(rel, language, text)
        for ep in endpoints:
            _resolve_file_route(rel, ep)
            ep.sink_families = sink_families_in(text, language)
        if endpoints and sources:
            _endpoint_params(rel, language, text, endpoints)
        cm.endpoints.extend(endpoints)
        cm.sources.extend(sources)
        cm.sinks.extend(sinks)
        kinds = {s.kind for s in sources}
        if kinds:
            per_file_sources[rel] = kinds

    _link_sources_to_sinks(cm, per_file_sources)
    _cap(cm)
    _notes(cm)
    return cm


def _endpoint_params(rel: str, language: str, text: str, endpoints: list) -> None:
    """Fill each endpoint's params from what its own surrounding code reads.

    The window is the text from the route declaration to the next one — crude,
    but honest: it reads what the handler actually reads, not what a caller might.
    """
    from .analyzers import PARAM_HINTS
    hint = PARAM_HINTS.get(language)
    if not hint:
        return
    lines = text.splitlines()
    # each endpoint gets the slice between its declaration and the next one's,
    # capped at 80 lines so a giant file cannot smear params across routes
    windows = []
    for i, ep in enumerate(endpoints):
        start = max(0, ep.line - 1)
        end = min(len(lines), endpoints[i + 1].line - 1 if i + 1 < len(endpoints)
                  else min(len(lines), ep.line + 79))
        windows.append((ep, start, end))
    seen = set()
    for ep, start, end in windows:
        if id(ep) in seen:
            continue
        seen.add(id(ep))
        window = "\n".join(lines[start:end])
        found = set()
        for m in re.finditer(hint, window):
            for g in m.groups():
                if g:
                    found.add(g)
        ep.params = sorted(found)[:12]


def _cap(cm: CodeMap, limit: int = 400) -> None:
    """Keep the map reportable: the most useful facts, not an unbounded dump."""
    if len(cm.endpoints) > limit:
        cm.notes.append(f"endpoints capped to {limit} of {len(cm.endpoints)} "
                        "(all still scanned; the report stays readable)")
        cm.endpoints = cm.endpoints[:limit]
    if len(cm.sources) > limit:
        cm.notes.append(f"sources capped to {limit} of {len(cm.sources)}")
        cm.sources = cm.sources[:limit]
    if len(cm.sinks) > limit:
        cm.notes.append(f"sinks capped to {limit} of {len(cm.sinks)}")
        cm.sinks = cm.sinks[:limit]


def _notes(cm: CodeMap) -> None:
    if cm.files_scanned == 0:
        cm.notes.append("no source files found — the reading is empty and says so; "
                        "a reading without files is not a guess about the stack")
