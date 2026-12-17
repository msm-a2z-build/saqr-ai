#!/usr/bin/env python3
"""
XSS Stage 1: reflection discovery across all live in-scope hosts.
- Pass A: path marker GET /{marker} (404 pages often reflect the path)
- Pass B: query markers on common reflection params + known live params
Marker sqrx7kz is unique and benign. GET-only, 6s timeout, program header on
every request. Results: runs/corporatetools/xss-reflection-sweep.jsonl
"""
import json, re, sys, time, urllib3
import requests

urllib3.disable_warnings()

MARKER = "sqrx7kz"
HDRS = {"X-HackerOne-Handle": "xxssrf", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) SecurityResearch/xxssrf"}
PARAMS = ["q", "s", "search", "query", "redirect", "redirect_uri", "next", "url", "return",
          "returnTo", "callback", "name", "message", "error", "title", "email", "id",
          "state", "login_hint", "tab_id", "client_id", "theme"]
OUT = "runs/corporatetools/xss-reflection-sweep.jsonl"
LIVE = "runs/corporatetools/targets/live-inscope.txt"

def ctx_of(body: str, m: str):
    """Classify the HTML/JS context around each marker occurrence."""
    out = []
    for match in re.finditer(re.escape(m), body):
        i = match.start()
        window = body[max(0, i - 200): i + 200]
        if re.search(r"<script[\s>]", window) and "</script>" in window[i:]:
            ctx = "script"
        elif re.search(r"<[a-zA-Z][^>]*=[\"'][^\"']$", window):
            ctx = "attr"
        elif re.search(r"<[a-zA-Z][^>]*>[^<]*$", window):
            ctx = "text"
        else:
            ctx = "other"
        out.append({"ctx": ctx, "window": window[-120:].replace("\n", " ")[:120]})
    return out

def probe(sess, url, label):
    rec = {"label": label, "url": url, "status": None, "refs": []}
    try:
        r = sess.get(url, headers=HDRS, timeout=6, verify=False, allow_redirects=False)
        rec["status"] = r.status_code
        ctype = r.headers.get("content-type", "")
        rec["ctype"] = ctype
        body = r.text
        if len(body) > 400_000:
            body = body[:400_000]
        variants = {
            "raw": MARKER,
            "plus_decoded": MARKER,
            "url_decoded": urllib3.util.parse_url(url).path if False else None,
        }
        for name, needle in (("raw", MARKER), ("lower", MARKER.lower()), ("upper", MARKER.upper())):
            if needle in body:
                rec["refs"].append({"form": name, "ctxs": ctx_of(body, needle)})
        # reflected-decoded check (marker sent urlencoded in some params)
        for dec in (requests.utils.unquote(url).find(MARKER) >= 0 and MARKER or None,):
            if dec and dec in body and not rec["refs"]:
                rec["refs"].append({"form": "decoded", "ctxs": ctx_of(body, dec)})
        rec["server"] = r.headers.get("server", "")
    except Exception as e:
        rec["error"] = f"{type(e).__name__}: {e}"
    return rec

def main():
    with open(LIVE) as f:
        hosts = [l.strip() for l in f if l.strip()]
    done = set()
    import os
    prog = OUT + ".progress"
    if os.path.exists(prog):
        with open(prog) as f:
            done = set(l.strip() for l in f if l.strip())
    hosts = [h for h in hosts if h not in done]
    print(f"probing {len(hosts)} hosts x 2 passes (resume: {len(done)} already done)")
    sess = requests.Session()
    nref = 0
    mode = "a" if done else "w"
    progf = open(prog, mode)
    with open(OUT, mode) as out:
        for idx, host in enumerate(hosts, 1):
            base = host if "://" in host else f"https://{host}"
            recs = [probe(sess, f"{base}/{MARKER}", "path"),
                    probe(sess, f"{base}/?{urllib3.util.parse_url(base).host.split('.')[0][:0]}" +
                          "&".join(f"{p}={MARKER}" for p in PARAMS[:14]), "params14")]
            for rec in recs:
                if rec.get("refs"):
                    nref += 1
                    out.write(json.dumps({"host": host, **rec}) + "\n")
                    out.flush()
            progf.write(host + "\n")
            progf.flush()
            if idx % 25 == 0:
                print(f"  {idx}/{len(hosts)} done, reflections so far: {nref}", flush=True)
    progf.close()
    print(f"DONE. hosts with reflections: {nref} -> {OUT}")

if __name__ == "__main__":
    main()
