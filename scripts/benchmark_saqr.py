#!/usr/bin/env python3
"""Benchmark Saqr AI on its local lab, scored against the lab's ground truth.

The lab plants exactly what `hunt.LabHandler` serves: a readable /.git/config, a readable
/.env, a response with none of the standard security headers, and a stale nginx banner.
The benchmark runs the real engine with the real tools (the hunter brain's closed menu —
deterministic, so the number reproduces) and scores the submissions against that ground
truth:

- a submission counts as a true positive when its finding names a path the lab actually
  serves or the missing headers the lab actually sends;
- a false positive is a finding that names something the lab does not hold;
- a miss is ground truth no finding names.

Everything else the run reports — chains, exchanges, wall time — is recorded as-is. No
number here is estimated, and nothing is borrowed from another tool.

Comparing against other platforms: this script accepts external scorecards with
`--compare file.json`, shaped like {"name": ..., "true_positives": n, "false_positives": n,
"misses": n}. It prints them beside Saqr's numbers and marks them plainly as external and
self-reported: they were not measured here, and this script cannot vouch for them.

    python3 scripts/benchmark_saqr.py [--out /tmp/bench] [--compare other.json ...]
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from http.server import HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "packages" / "core"))

from hunt import LabHandler, run_hunt  # noqa: E402

#: what the lab actually holds. A finding that names none of this is a false positive.
GROUND_TRUTH_PATHS = ("/.git/config", "/.env")
GROUND_TRUTH_MARKERS = ("missing security headers", "nginx/1.18.0")


def _score(summary: dict) -> dict:
    titles = " ".join(item["title"].lower() for item in summary["submissions"])
    true_positives = sum(1 for path in GROUND_TRUTH_PATHS if path in titles)
    headers_called = "missing security headers" in titles
    if headers_called:
        true_positives += 1
    # a submission that names none of the lab's ground truth
    foreign = sum(1 for item in summary["submissions"]
                  if not any(path in item["title"].lower() for path in GROUND_TRUTH_PATHS)
                  and "missing security headers" not in item["title"].lower()
                  and not any(marker in item["title"].lower() for marker in GROUND_TRUTH_MARKERS))
    planted_total = len(GROUND_TRUTH_PATHS) + 1  # the two files and the header set
    misses = planted_total - true_positives
    return {"true_positives": true_positives, "false_positives": foreign,
            "misses": max(misses, 0), "planted_total": planted_total}


def _markdown(score: dict, summary: dict, seconds: float) -> str:
    lines = [
        "# Saqr AI — local lab benchmark",
        "",
        "| metric | value |",
        "| --- | --- |",
        f"| planted issues | {score['planted_total']} |",
        f"| true positives | {score['true_positives']} |",
        f"| false positives | {score['false_positives']} |",
        f"| misses | {score['misses']} |",
        f"| precision | {_precision(score)} |",
        f"| recall | {_recall(score)} |",
        f"| wall time | {seconds:.2f}s |",
        f"| exchanges recorded | {summary['exchanges']} |",
        f"| facts recorded | {summary['facts']} |",
        f"| evidence chain ok | {summary['evidence_chain']} |",
        f"| audit chain ok | {summary['audit_chain']} |",
        "",
        "The lab plants its issues; the engine's tools found what they found; the chains "
        "verify at scoring time, not from memory.",
    ]
    return "\n".join(lines) + "\n"


def _precision(score: dict) -> str:
    total = score["true_positives"] + score["false_positives"]
    if not total:
        return "n/a (no findings)"
    return f"{score['true_positives'] / total:.2f}"


def _recall(score: dict) -> str:
    if not score["planted_total"]:
        return "n/a"
    return f"{score['true_positives'] / score['planted_total']:.2f}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="/tmp/saqr-benchmark")
    parser.add_argument("--compare", action="append", default=[],
                        help="an external scorecard json to print beside the numbers")
    args = parser.parse_args()

    out_root = Path(args.out)
    out_root.mkdir(parents=True, exist_ok=True)

    server = HTTPServer(("127.0.0.1", 0), LabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{server.server_address[1]}/"
    started = time.time()
    try:
        summary = run_hunt(target, out_root, "benchmark run on the local lab, authorized",
                           True, port=server.server_address[1])
    finally:
        server.shutdown()
    seconds = time.time() - started

    score = _score(summary)
    print(json.dumps({"saqr": {**score, "seconds": round(seconds, 2),
                               "evidence_chain": summary["evidence_chain"],
                               "audit_chain": summary["audit_chain"],
                               "exchanges": summary["exchanges"],
                               "findings": summary["findings"]}}, indent=2))
    report = _markdown(score, summary, seconds)
    (out_root / "benchmark.md").write_text(report, encoding="utf-8")
    print("\n" + report)

    for path in args.compare:
        try:
            external = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - a bad external file is reported, not fatal
            print(f"external {path}: unreadable ({exc})")
            continue
        print(f"external (self-reported, not measured here): {external.get('name', path)} "
              f"TP={external.get('true_positives')} FP={external.get('false_positives')} "
              f"misses={external.get('misses')}")
    return 0 if summary["evidence_chain"] and summary["audit_chain"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
