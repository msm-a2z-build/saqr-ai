"""Import what another tool already saw.

TrafficLab (the capture app) exports the requests it recorded; ScopeProof turns
them into an inventory of endpoints to review. Imported URLs are filtered
through the same scope gate, so a capture from a personal browsing session can
never drag an out-of-scope host into the engagement.
"""
from __future__ import annotations

import json


def _iter_items(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("requests", "items", "entries", "data"):
            if isinstance(payload.get(key), list):
                return payload[key]
    raise ValueError("unrecognised export shape: expected a list or {'requests': [...]}")


def load(path: str) -> list:
    with open(path, encoding="utf-8") as fh:
        return _iter_items(json.load(fh))


def normalize(items, gate) -> tuple:
    kept, dropped, duplicates = [], [], []
    seen = set()
    for item in items:
        if not isinstance(item, dict):
            continue
        url = item.get("url") or item.get("request_url") or ""
        if not url:
            continue
        recorded = (item.get("method") or "GET").upper()
        method = recorded if recorded in ("GET", "HEAD", "OPTIONS") else "GET"
        decision = gate.check(url, method)
        if not decision.allowed:
            dropped.append({"url": url, "reason": decision.reason})
            continue
        if url in seen:
            duplicates.append(url)
            continue
        seen.add(url)
        notes = item.get("notes") or item.get("label") or ""
        if recorded != method:
            notes = (notes + " ").strip() + f"[captured as {recorded}; passive review only]"
        kept.append({
            "method": method,
            "url": url,
            "source": item.get("source", "trafficlab"),
            "notes": notes.strip(),
        })
    return kept, dropped, duplicates
