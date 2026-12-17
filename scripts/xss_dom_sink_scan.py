#!/usr/bin/env python3
"""
XSS Stage 2: DOM sink analysis over every JS bundle already pulled
(runs/corporatetools/*.js, nwra-spa-js/, auth-snapshots/).
Flags dangerous sinks + their file:line context for manual review.
Output: runs/corporatetools/xss-dom-sinks.md
"""
import glob, re, os, collections

PATTERNS = {
    "innerHTML":          r"\.innerHTML\s*=",
    "outerHTML":          r"\.outerHTML\s*=",
    "insertAdjacentHTML": r"insertAdjacentHTML\s*\(",
    "document.write":     r"document\.write(ln)?\s*\(",
    "eval":               r"(?<![.\w])eval\s*\(",
    "new Function":       r"new\s+Function\s*\(",
    "setTimeout-str":     r"setTimeout\s*\(\s*[\"']",
    "jQuery-html":        r"\$\([\"'][^\"']*[<]|\$\w*\.html\s*\(",
    "v-html":             r"v-html",
    "ng-bind-html":       r"ng-bind-html|ngHtmlCompile|\$sce\.trustAsHtml",
    "react-dangerous":    r"dangerouslySetInnerHTML",
    "location-assign":    r"(location(\.href|\.src)?\s*=\s*(?![\"'\s/])|location\.assign\s*\(|location\.replace\s*\()",
    "open-redirect":      r"(window\.open\s*\()",
    "postMessage-wild":   r"postMessage\s*\([^,]+,\s*[\"']\*[\"']\s*\)",
    "msg-listener":       r"addEventListener\s*\(\s*[\"']message[\"']",
    "document.referrer":  r"document\.referrer",
    "window.name":        r"window\.name|\.name\b(?=\s*[;=)])",
    "srcdoc":             r"srcdoc|\.srcdoc",
    "document.cookie":    r"document\.cookie",
    "atob":               r"atob\s*\(",
    "html-untrusted":     r"\.html\s*\(\s*[a-zA-Z_$][\w$.]*\s*\)",
    "iframe-src":         r"\.src\s*=\s*(?![\"'])[\w$.]+",
    "script-inject":      r"createElement\s*\(\s*[\"']script[\"']",
}

rows = []
files = sorted(set(glob.glob("*.js") + glob.glob("nwra-spa-js/*.js") +
                   glob.glob("auth-snapshots/*.js")))
for fp in files:
    try:
        src = open(fp, encoding="utf-8", errors="ignore").read()
    except Exception:
        continue
    if "<svg" in src[:200] and len(src) < 2000:  # tiny svg asset, skip
        continue
    for name, pat in PATTERNS.items():
        for m in re.finditer(pat, src):
            line_no = src.count("\n", 0, m.start()) + 1
            line = src[src.rfind("\n", 0, m.start()) + 1: src.find("\n", m.end())]
            line = line.strip()[:200]
            rows.append((fp, name, line_no, line))

counts = collections.Counter(r[1] for r in rows)
with open("xss-dom-sinks.md", "w") as out:
    out.write("# DOM sink analysis — all pulled JS bundles\n\n")
    out.write(f"files scanned: {len(files)}\n\n## sink frequency\n\n| sink | hits |\n|---|---|\n")
    for k, v in counts.most_common():
        out.write(f"| {k} | {v} |\n")
    out.write("\n## hits by file (deduped, first 3 per file+sink)\n\n")
    seen = collections.defaultdict(list)
    for fp, name, ln, line in rows:
        seen[(fp, name)].append((ln, line))
    for (fp, name), items in sorted(seen.items()):
        out.write(f"### {fp} — {name} ({len(items)} hits)\n")
        for ln, line in items[:3]:
            out.write(f"- L{ln}: `{line}`\n")
        out.write("\n")
print(f"files: {len(files)}, total hits: {len(rows)}")
print("top sinks:", counts.most_common(12))
