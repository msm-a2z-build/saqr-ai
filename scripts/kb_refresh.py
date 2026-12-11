#!/usr/bin/env python3
"""Refresh the knowledge base: the official CWE catalog, the NVD CVE corpus, and CISA's
KEV catalog of exploited-in-the-wild vulnerabilities.

Resumable by design: every page commits and records `nvd_next_start`, so re-running
continues where the last run stopped. The public NVD tier's window is honoured; a key in
NVD_API_KEY tightens the wait. The KEV feed is one JSON document, so it lands in one step.

    python3 scripts/kb_refresh.py [--db data/knowledge/kb.sqlite]
                                  [--pages N] [--cwe-only] [--no-cve] [--no-kev]

The store's own status is printed at the end, so a run that stopped early says so and
names the reason.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.knowledge.sources import fetch_cwe_catalog, fetch_kev, fetch_nvd  # noqa: E402
from nawa_core.knowledge.store import KnowledgeStore  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=str(ROOT / "data" / "knowledge" / "kb.sqlite"))
    parser.add_argument("--pages", type=int, default=None,
                        help="stop after N pages this run (default: run to the end)")
    parser.add_argument("--cwe-only", action="store_true")
    parser.add_argument("--no-cwe", action="store_true")
    parser.add_argument("--no-cve", action="store_true")
    parser.add_argument("--no-kev", action="store_true")
    args = parser.parse_args()

    store = KnowledgeStore(args.db)
    started = time.time()

    if args.no_cwe:
        print("cwe: skipped by --no-cwe")
    elif store.get_meta("cwe_count") == "":
        count = fetch_cwe_catalog(store)
        print(f"cwe: {count} weaknesses from the official catalog")
    else:
        print(f"cwe: already loaded ({store.get_meta('cwe_count')} entries), skipping")

    if not args.no_cve and not args.cwe_only:
        api_key = os.environ.get("NVD_API_KEY", "").strip()
        window = "api key" if api_key else "public tier"

        def log(message: str) -> None:
            print(time.strftime("%H:%M:%S") + " " + message, flush=True)

        result = fetch_nvd(store, max_pages=args.pages, api_key=api_key, log=log)
        print(f"cve: {result['records']} records over {result['pages']} pages ({window}), "
              f"stopped because: {result['stopped_because']}")

    if not args.no_kev and not args.cwe_only:
        try:
            kev = fetch_kev(store)
            print(f"kev: {kev['records']} exploited-in-the-wild entries "
                  f"(CISA catalog dated {kev['date_released'] or 'unknown'})")
        except RuntimeError as exc:
            print(f"kev: refused, {exc}")

    status = store.status()
    print(f"store: {status['cve_count']} cves / {status['cwe_count']} cwes / "
          f"{status.get('kev_count', 0)} kev at {status['path']} "
          f"({time.time() - started:.0f}s this run)")
    if not status["complete"]:
        print("resume: run this script again and it continues from page "
              + str(int(status.get("fetched_pages", "0")) + 1))
    store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
