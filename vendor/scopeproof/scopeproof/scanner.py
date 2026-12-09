"""Runs one engagement: fetch what is in scope, check it, record everything."""
from __future__ import annotations

import uuid

import urllib.parse

from . import checks, planner
from .agent import propose_tests
from .httpclient import Blocked, GatedClient
from .scope import ScopeGate
from .evidence import EvidenceError


def consolidate(findings: list) -> list:
    """One finding per issue per host, with every affected URL attached.

    A client does not need the same missing header printed six times; they need
    one line that says what is wrong and where it appears.
    """
    groups = {}
    for f in findings:
        host = urllib.parse.urlsplit(f["url"]).hostname or f["url"]
        groups.setdefault((f["check_id"], f["title"], host), []).append(f)
    merged = []
    for items in groups.values():
        first = dict(items[0])
        first["affected"] = [i["url"] for i in items]
        first["evidence_ids"] = sorted({e for i in items for e in i["evidence_ids"]})
        merged.append(first)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    return sorted(merged, key=lambda f: (order.get(f["severity"], 9), f["title"]))


class Scanner:
    def __init__(self, engagement, store, audit, model=None, catalog=None):
        self.engagement = engagement
        self.store = store
        self.audit = audit
        self.catalog = catalog
        self.gate = ScopeGate(engagement)
        self.client = GatedClient(engagement, self.gate, store, audit)
        self.model = model
        #: findings the evidence store refused, kept so a run can report them
        self.refused = []

    ASSET_SUFFIXES = (".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
                      ".woff", ".woff2", ".ttf", ".map", ".mp4", ".pdf")

    def _follow(self, exchanges, seen: set, limit: int) -> list:
        """Links the recorded pages actually offer, filtered by the gate before
        anything is fetched. The gate decides; this only proposes."""
        picked = []
        for record in exchanges:
            for link in planner.analyze(record).links:
                if link in seen or link.split("?")[0].lower().endswith(self.ASSET_SUFFIXES):
                    continue
                if not self.gate.check(link, "GET").allowed:
                    continue
                seen.add(link)
                picked.append(link)
                if len(picked) >= limit:
                    return picked
        return picked

    def scan(self, urls, method: str = "GET", follow_links: int = 0) -> dict:
        exchanges, blocked, findings = [], [], []
        seen = set(urls)
        queue = list(urls)
        followed = 0
        while queue:
            url = queue.pop(0)
            try:
                rec = self.client.fetch(url, method)
            except Blocked as exc:
                blocked.append({"url": url, "reason": exc.decision.reason})
                continue
            exchanges.append(rec)
            findings.extend(checks.run_checks(rec))
            if follow_links and followed < follow_links:
                extra = self._follow([rec], seen, follow_links - followed)
                followed += len(extra)
                queue.extend(extra)
        raw = len(findings)
        findings = consolidate(findings)
        for finding in findings:
            finding["id"] = f"fnd-{uuid.uuid4().hex[:10]}"
            if self.catalog is not None:
                skill = self.catalog.for_check(finding["check_id"])
                if skill is not None:
                    self.catalog.assert_unchanged()
                    finding["skill"] = skill.name
                    finding["verify"] = skill.front.get("verify", "")
            self.store.add_finding(self.engagement.id, finding)
        for prop in propose_tests(
            [{"url": e["url"]} for e in exchanges] + self.store.inventory(self.engagement.id),
            findings,
            self.engagement,
        ):
            self.store.add_proposal(self.engagement.id, prop)
        return {
            "exchanges": exchanges,
            "findings": findings,
            "blocked": blocked,
            "requests_allowed": self.client.allowed_count,
            "requests_blocked": self.client.blocked_count,
            "raw_findings": raw,
            "followed_links": followed,
        }

    def import_inventory(self, items) -> dict:
        from . import inventory as inv

        kept, dropped, duplicates = inv.normalize(items, self.gate)
        added = self.store.add_inventory(self.engagement.id, kept) if kept else 0
        return {"added": added, "dropped": dropped, "duplicates": duplicates}
