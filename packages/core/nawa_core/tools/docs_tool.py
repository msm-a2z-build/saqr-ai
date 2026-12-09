"""Document tools: list and read the files a person actually has.

Same shape as every other tool: a declared capability, a jail to the run's work
directory, and a result that carries the sha256 of what was read. The hash is the
reason a report can say "this sentence came from this file, and here is the file".
"""
from __future__ import annotations

import hashlib
from pathlib import Path

from .base import CallContext, ToolCall, ToolResult, ToolSpec


def _jail(ctx: CallContext, raw: str) -> Path:
    root = Path(ctx.workdir).resolve()
    target = Path(raw).resolve() if Path(raw).is_absolute() else (root / raw).resolve()
    if root not in target.parents and target != root:
        raise ValueError(f"path escapes the run workdir: {raw}")
    return target


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class DocListTool:
    spec = ToolSpec(
        name="doc_list",
        description="List the documents in a directory inside the run work directory, with size and sha256.",
        capabilities=frozenset({"fs.read"}),
        parameters={"type": "object", "properties": {"dir": {"type": "string"}}, "required": ["dir"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        folder = _jail(ctx, call.args.get("dir", "."))
        if not folder.is_dir():
            return ToolResult(ok=False, error=f"not a directory: {call.args.get('dir')}")
        docs = []
        for path in sorted(folder.iterdir()):
            if path.is_file() and path.suffix.lower() in {".pdf", ".docx", ".txt", ".md", ".csv", ".xlsx"}:
                docs.append({"path": str(path.relative_to(Path(ctx.workdir).resolve())),
                             "bytes": path.stat().st_size, "sha256": sha256_file(path)})
        return ToolResult(ok=True, output={"count": len(docs), "documents": docs})


class DocReadTool:
    spec = ToolSpec(
        name="doc_read",
        description="Read one document (PDF, DOCX, text) inside the run work directory and return its text.",
        capabilities=frozenset({"fs.read"}),
        parameters={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        path = _jail(ctx, call.args["path"])
        if not path.exists():
            return ToolResult(ok=False, error=f"not found: {call.args['path']}")
        suffix = path.suffix.lower()
        if suffix == ".pdf":
            from pypdf import PdfReader
            reader = PdfReader(str(path))
            text = "\n".join((page.extract_text() or "") for page in reader.pages)
            pages = len(reader.pages)
        elif suffix == ".docx":
            import docx
            document = docx.Document(str(path))
            text = "\n".join(p.text for p in document.paragraphs)
            pages = 1
        else:
            text = path.read_text(encoding="utf-8", errors="replace")
            pages = 1
        return ToolResult(ok=True, output={
            "path": str(path.relative_to(Path(ctx.workdir).resolve())),
            "sha256": sha256_file(path), "pages": pages, "text": text,
        })
