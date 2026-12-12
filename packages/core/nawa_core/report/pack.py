"""The submission pack: every confirmed finding in the run, rendered the way
Bugcrowd and HackerOne take them, with the PoC inside each one.

This is the artifact the operator asked for at the end of an engagement: not a
summary of what was noticed, but the stack of submittable reports — one block
per confirmed exploit, each carrying its own numbered reproduction steps, the
curl that lands it, the marker that proves it, the CWE and CVSS the platform
asks for. Strong-evidence rows render too, clearly labelled as needing the
triager's judgement; rows with no finding in the store render nowhere,
because a report the store cannot back is not ours to write.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .submission import Submission, from_confirmation, render_bugcrowd, \
    render_hackerone, render_platform


@dataclass
class PackItem:
    title: str
    verdict: str
    category: str
    priority: str
    severity_rating: str
    target: str
    finding_id: str
    bugcrowd: str = ""
    hackerone: str = ""
    platform: str = ""
    poc: dict = field(default_factory=dict)
    submittable: bool = True
    note: str = ""

    def to_dict(self) -> dict:
        return {"title": self.title, "verdict": self.verdict, "category": self.category,
                "priority": self.priority, "severity": self.severity_rating,
                "target": self.target, "finding_id": self.finding_id,
                "submittable": self.submittable, "note": self.note,
                "poc": self.poc, "bugcrowd": self.bugcrowd,
                "hackerone": self.hackerone, "platform": self.platform}


@dataclass
class SubmissionPack:
    run_id: str
    items: list = field(default_factory=list)
    skipped: list = field(default_factory=list)

    @property
    def submittable(self) -> list[PackItem]:
        return [i for i in self.items if i.submittable]

    def summary(self) -> str:
        return (f"{len(self.submittable)} submittable report(s), {len(self.skipped)} "
                "candidate(s) left out for having no finding the store backs")

    def to_dict(self) -> dict:
        return {"run_id": self.run_id, "summary": self.summary(),
                "items": [i.to_dict() for i in self.items],
                "skipped": list(self.skipped)}


def build_pack(store, confirmations, *, run_id: str = "") -> SubmissionPack:
    """One pack from the run's confirmations, in the order they were confirmed.

    A confirmation with no finding_id is listed in the pack's skipped list
    with its reason — the honest "we sent the battery, this one did not land" —
    and nothing is invented to fill its report slots."""
    pack = SubmissionPack(run_id=run_id)
    for confirmation in confirmations or []:
        if not getattr(confirmation, "finding_id", ""):
            pack.skipped.append({
                "title": confirmation.candidate_title,
                "verdict": confirmation.verdict,
                "reason": confirmation.reason[:300],
            })
            continue
        try:
            sub = from_confirmation(store, confirmation)
        except Exception as exc:  # noqa: BLE001 - an unrenderable finding says why
            pack.skipped.append({
                "title": confirmation.candidate_title,
                "verdict": confirmation.verdict,
                "reason": "submission refused: " + str(exc)[:200],
            })
            continue
        from ..exploit.poc import build_poc
        pack.items.append(PackItem(
            title=sub.title, verdict=confirmation.verdict,
            category=sub.category, priority=sub.priority,
            severity_rating=sub.severity.rating, target=sub.asset,
            finding_id=sub.finding_id, bugcrowd=render_bugcrowd(sub),
            hackerone=render_hackerone(sub), platform=render_platform(sub),
            poc=build_poc(confirmation),
            submittable=confirmation.verdict in ("Confirmed", "Strong Evidence")))
    return pack
