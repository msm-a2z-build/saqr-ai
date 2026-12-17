#!/usr/bin/env python3
"""
XSS Stage 2b: source->sink flow finder for minified bundles.
Extracts context windows around sinks, and separately around URL/user-data
sources; then reports windows where a source string appears near a sink.
Output: runs/corporatetools/xss-flow-candidates.md
"""
import glob, re

SINKS = {
    "innerHTML":          r"\.innerHTML\s*=",
    "outerHTML":          r"\.outerHTML\s*=",
    "insertAdjacentHTML": r"insertAdjacentHTML\s*\(",
    "document.write":     r"document\.write(ln)?\s*\(",
    "eval":               r"(?<![.\w])eval\s*\(",
    "new Function":       r"new\s+Function\s*\(",
    "jquery-html-var":    r"\.html\s*\(\s*[A-Za-z_$][\w$.]*",
    "trustAsHtml":        r"\$sce\.trustAsHtml|ng-bind-html",
    "location-assign-var": r"location(\.href|\.src)?\s*=\s*[A-Za-z_$][\w$.\[\]\"']*(?!\s*[\"'](?:https?|/))",
    "srcdoc":             r"\.srcdoc\s*=",
    "script-src-var":     r"createElement\s*\(\s*[\"']script[\"'][\s\S]{0,200}?\.src\s*=",
}
SOURCES = [
    r"location\.search", r"location\.hash", r"URLSearchParams", r"window\.location\.hash",
    r"document\.referrer", r"window\.name", r"event\.data", r"e\.data", r"decodeURIComponent",
    r"getParameterBy\w+", r"\.split\([\"']&[\"']\)", r"history\.state", r"\bhash\b.*replace",
]

W = 350
def windows(src, pat, width=W):
    for m in re.finditer(pat, src):
        a, b = max(0, m.start() - width), min(len(src), m.end() + width)
        yield m.start(), src[a:b].replace("\n", " ")

def main():
    files = sorted(set(glob.glob("*.js") + glob.glob("nwra-spa-js/*.js") +
                       glob.glob("auth-snapshots/*.js")))
    n_cand = 0
    with open("xss-flow-candidates.md", "w") as out:
        out.write("# source->sink flow candidates (manual review queue)\n\n")
        for fp in files:
            src = open(fp, encoding="utf-8", errors="ignore").read()
            file_hits = []
            for sname, spat in SINKS.items():
                for pos, wsrc in windows(src, spat):
                    near = [s2 for s2 in SOURCES if re.search(s2, wsrc)]
                    file_hits.append(("SINK", sname, pos, near, wsrc))
            # sources alone: only record the interesting ones (hash/search/referrer/name)
            for spat in SOURCES:
                for pos, wsrc in windows(src, spat, width=200):
                    file_hits.append(("SRC", spat, pos, [], wsrc))
            if not file_hits:
                continue
            file_hits.sort(key=lambda x: x[2])
            # dedupe by position bucket
            seen, bucket = set(), []
            for kind, name, pos, near, wsrc in file_hits:
                key = pos // 120
                if key in seen and kind == "SRC":
                    continue
                seen.add(key)
                bucket.append((kind, name, pos, near, wsrc))
            out.write(f"\n## {fp}\n")
            for kind, name, pos, near, wsrc in bucket:
                tag = f"[{kind}:{name}]" + (f" NEAR:{near}" if near else "")
                if kind == "SINK" or "hash" in name or "search" in name or "referrer" in name or "window.name" in name or "event.data" in name:
                    n_cand += 1
                    out.write(f"- pos {pos} {tag}\n  `{wsrc[:400]}`\n")
    print(f"candidates written: {n_cand}")

if __name__ == "__main__":
    main()
