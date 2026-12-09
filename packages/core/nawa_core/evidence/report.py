"""Report renderer, Arabic and English.

Renders from stored facts only, and refuses rather than guessing: no finding
without a fact, no fact without an exchange, no quote under 12 runes, no report
from a broken chain.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .store import EvidenceStore

SEVERITY_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة", "low": "منخفضة", "info": "معلوماتية"}
SEVERITY_EN = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


@dataclass
class ReportMeta:
    run_id: str
    goal: str
    scope_name: str
    targets: list[str] = field(default_factory=list)
    brain: str = ""
    spend_cents: float = 0.0
    generated_at: str = field(default_factory=lambda: time.strftime("%Y-%m-%d %H:%M %Z"))


def render(store: EvidenceStore, lang: str = "en", meta: ReportMeta | None = None) -> str:
    store.check_renderable()
    meta = meta or ReportMeta(run_id="unknown", goal="", scope_name="")
    return _render_ar(store, meta) if lang == "ar" else _render_en(store, meta)


def _counts(store: EvidenceStore) -> dict:
    severities = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for finding in store.findings.values():
        severities[finding.severity] = severities.get(finding.severity, 0) + 1
    return severities


def _render_en(store: EvidenceStore, meta: ReportMeta) -> str:
    counts = _counts(store)
    lines = [
        "# Security review report",
        "",
        "**Run:** " + meta.run_id + "  ",
        "**Scope:** " + meta.scope_name + " (" + ", ".join(meta.targets) + ")  ",
        "**Generated:** " + meta.generated_at + "  ",
        "**Decision maker:** " + (meta.brain or "not recorded") + "  ",
        "**Cost:** " + str(round(meta.spend_cents, 2)) + " US cents  ",
        "**Chain head:** " + store.to_dict()["chain_head"],
        "",
        "## Summary",
        "",
        "Goal: " + meta.goal,
        "",
        "| Severity | Count |",
        "| --- | --- |",
    ]
    for key in ("critical", "high", "medium", "low", "info"):
        lines.append("| " + SEVERITY_EN[key] + " | " + str(counts.get(key, 0)) + " |")
    lines += ["", "Findings: " + str(len(store.findings)) + " · facts: " + str(len(store.facts)) +
              " · captured exchanges: " + str(len(store.exchanges)), ""]
    lines += ["## Findings", ""]
    if not store.findings:
        lines += ["No finding was recorded in this run.", ""]
    for finding in store.findings.values():
        lines += ["### " + finding.title, "",
                  "**Severity:** " + SEVERITY_EN.get(finding.severity, finding.severity) + "  ",
                  "**Why it matters:** " + finding.reason, ""]
        for fact_id in finding.fact_ids:
            fact = store.facts[fact_id]
            lines.append("- " + fact.statement + "  ")
            lines.append("  - type: " + fact.kind + " (" + fact.proof_level + ", confidence " + fact.confidence + ")")
            for binding in store.evidence_for(fact_id):
                exchange = store.exchanges[binding.exchange_id]
                lines.append("  - evidence (" + binding.role + "): " + exchange.method + " " + exchange.url +
                             " -> " + str(exchange.status) + ", body " + exchange.body_sha256[:20] + "...")
                lines.append("    > " + binding.quote.replace("\n", " ")[:400])
        lines.append("")
    inferences = [f for f in store.facts.values() if f.kind == "inference"]
    if inferences:
        lines += ["## Inferences (not evidence)", ""]
        for fact in inferences:
            lines.append("- " + fact.statement + " (confidence " + fact.confidence + ")")
        lines.append("")
    refused = [e for e in store.exchanges.values() if e.refused_reason]
    lines += ["## Requests the boundary refused", ""]
    if not refused:
        lines += ["None in this run.", ""]
    for exchange in refused:
        lines.append("- " + exchange.method + " " + exchange.url + " · " + str(exchange.refused_reason))
    lines.append("")
    lines += ["## Verification", "",
              "Every fact above points at a captured exchange stored with a SHA-256 body hash.",
              "The evidence chain head is " + store.to_dict()["chain_head"] + ".",
              "Re-check it with `nawa verify --store <path>`; the first broken link is reported with its index.", ""]
    return "\n".join(lines)


def _render_ar(store: EvidenceStore, meta: ReportMeta) -> str:
    counts = _counts(store)
    lines = [
        "# تقرير مراجعة أمنية",
        "",
        "**المهمة:** " + meta.run_id + "  ",
        "**النطاق:** " + meta.scope_name + " (" + ", ".join(meta.targets) + ")  ",
        "**تاريخ التقرير:** " + meta.generated_at + "  ",
        "**الجهة اللي اختارت الخطوات:** " + (meta.brain or "غير مسجل") + "  ",
        "**التكلفة:** " + str(round(meta.spend_cents, 2)) + " سنت دولار  ",
        "**بصمة سلسلة الأدلة:** " + store.to_dict()["chain_head"],
        "",
        "## الملخص",
        "",
        "الهدف: " + meta.goal,
        "",
        "| الخطورة | العدد |",
        "| --- | --- |",
    ]
    for key in ("critical", "high", "medium", "low", "info"):
        lines.append("| " + SEVERITY_AR[key] + " | " + str(counts.get(key, 0)) + " |")
    lines += ["", "عدد النتائج: " + str(len(store.findings)) + " · الحقائق: " + str(len(store.facts)) +
              " · الطلبات المحفوظة: " + str(len(store.exchanges)), ""]
    lines += ["## النتائج", ""]
    if not store.findings:
        lines += ["مفيش نتائج اتسجلت في التشغيل ده.", ""]
    for finding in store.findings.values():
        lines += ["### " + finding.title, "",
                  "**الخطورة:** " + SEVERITY_AR.get(finding.severity, finding.severity) + "  ",
                  "**ليه مهمة:** " + finding.reason, ""]
        for fact_id in finding.fact_ids:
            fact = store.facts[fact_id]
            lines.append("- " + fact.statement + "  ")
            lines.append("  - النوع: " + ("حقيقة" if fact.kind == "fact" else "استنتاج") +
                         " (مستوى الدليل: " + fact.proof_level + "، الثقة: " + fact.confidence + ")")
            for binding in store.evidence_for(fact_id):
                exchange = store.exchanges[binding.exchange_id]
                lines.append("  - الدليل (" + binding.role + "): " + exchange.method + " " + exchange.url +
                             " -> " + str(exchange.status) + "، بصمة الجسم " + exchange.body_sha256[:20] + "...")
                lines.append("    > " + binding.quote.replace("\n", " ")[:400])
        lines.append("")
    inferences = [f for f in store.facts.values() if f.kind == "inference"]
    if inferences:
        lines += ["## استنتاجات (مش أدلة)", ""]
        for fact in inferences:
            lines.append("- " + fact.statement + " (الثقة: " + fact.confidence + ")")
        lines.append("")
    refused = [e for e in store.exchanges.values() if e.refused_reason]
    lines += ["## طلبات رفضها الحد", ""]
    if not refused:
        lines += ["مفيش طلبات مرفوضة في التشغيل ده.", ""]
    for exchange in refused:
        lines.append("- " + exchange.method + " " + exchange.url + " · " + str(exchange.refused_reason))
    lines.append("")
    lines += ["## التحقق", "",
              "كل حقيقة فوق مربوطة بطلب محفوظ وله بصمة SHA-256 للجسم.",
              "بصمة سلسلة الأدلة: " + store.to_dict()["chain_head"] + ".",
              "تقدر تراجعها بـ nawa verify --store <path> وهيقولك أول حلقة مكسورة ورقمها.", ""]
    return "\n".join(lines)
