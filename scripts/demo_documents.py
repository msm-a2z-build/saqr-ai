"""Proof that the loop is not about websites: a quarter of vendor invoices.

The work: read eight documents, extract what matters, check the invoices against the
agreement, and produce a deliverable a person can act on.

What is real here: the tools, the policy decisions, the file hashes, the evidence chain,
the audit chain, the arithmetic, the report in both languages.
What is honest about the intelligence: the extraction is a parser and the checks are
arithmetic and set membership. The model is not used for any number in this report,
because on a 0.5B model a regex is more accurate and a reader can check it. The model
is used to write the prose summary when one is running; without it, the template does
the same job and the report says which one wrote it.
"""
from __future__ import annotations

import csv
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.audit import AuditChain                       # noqa: E402
from nawa_core.evidence.store import EvidenceStore            # noqa: E402
from nawa_core.policy import Policy                           # noqa: E402
from nawa_core.scope import Scope, ScopeTarget                # noqa: E402
from nawa_core.tools.base import CallContext, ToolCall        # noqa: E402
from nawa_core.tools.docs_tool import DocListTool, DocReadTool  # noqa: E402
from nawa_core.tools.registry import ToolRegistry             # noqa: E402

INVOICE_FIELDS = {
    "vendor": re.compile(r"VENDOR: (.+)"),
    "number": re.compile(r"INVOICE: (\S+)"),
    "date": re.compile(r"DATE: (\d{4}-\d{2}-\d{2})"),
    "po": re.compile(r"PO: (\S+)"),
    "total": re.compile(r"TOTAL: ([\d,]+\.\d{2})"),
}


def parse_invoice(text: str) -> dict:
    out = {"items": []}
    for key, pattern in INVOICE_FIELDS.items():
        match = pattern.search(text)
        out[key] = match.group(1).strip() if match else ""
    for line in text.splitlines():
        if line.startswith("ITEM|"):
            _, desc, amount = line.split("|", 2)
            out["items"].append((desc.strip(), amount.strip()))
    out["items_total"] = f"{sum(float(a.replace(',', '')) for _, a in out['items']):.2f}"
    return out


def parse_contract(text: str) -> dict:
    vendors = re.search(r"Approved vendors: (.+)", text)
    quarter = re.search(r"Quarter under review: (.+?) \(([\d-]+) to ([\d-]+)\)", text)
    return {
        "approved_vendors": [v.strip() for v in vendors.group(1).split(";")] if vendors else [],
        "quarter_label": quarter.group(1) if quarter else "",
        "quarter_start": quarter.group(2) if quarter else "",
        "quarter_end": quarter.group(3) if quarter else "",
        "po_required": "Purchase order required on every invoice: yes" in text,
    }


def run_document_review(workdir: Path, out_root: Path, run_id: str = "run-docs") -> dict:
    workdir = Path(workdir).resolve()
    out = Path(out_root) / run_id
    out.mkdir(parents=True, exist_ok=True)
    scope = Scope(id="doc-review", name="Q4 2026 vendor invoice review", kind="document_review",
                  targets=[ScopeTarget(kind="path", pattern=str(workdir))])
    scope.sign("operator", datetime.now(timezone.utc) + timedelta(hours=2))
    ctx = CallContext(run_id=run_id, scope=scope, workdir=workdir)
    registry = ToolRegistry([DocListTool(), DocReadTool()])
    policy = Policy()
    evidence = EvidenceStore(out / "evidence")
    audit = AuditChain()
    ledger: list[dict] = []

    def call(tool_name: str, args: dict) -> dict | None:
        if "path" in args:
            inside, why = scope.covers_path(str(workdir / args["path"]))
            if not inside:
                audit.append("scope.refuse", "path", args["path"], {"reason": why})
                ledger.append({"tool": tool_name, "args": args, "decision": "deny", "rule": "S-PATH"})
                return None
        tool = registry.get(tool_name)
        call_obj = ToolCall(tool_name, args)
        decision = policy.evaluate(call_obj, ctx, tool.spec)
        audit.append("tool.call", "tool", tool_name,
                     {"args": args, "decision": decision.decision, "rule": decision.rule})
        ledger.append({"tool": tool_name, "args": args, "decision": decision.decision,
                       "rule": decision.rule})
        if decision.decision != "allow":
            return None
        result = tool.run(call_obj, ctx)
        if not result.ok:
            audit.append("tool.error", "tool", tool_name, {"error": result.error})
            return None
        return result.output

    listing = call("doc_list", {"dir": "."}) or {"documents": []}
    docs = listing["documents"]
    audit.append("run.start", "run", run_id, {"documents": len(docs), "workdir": str(workdir)})

    invoices, contract = [], None
    for doc in docs:
        output = call("doc_read", {"path": doc["path"]})
        if output is None:
            continue
        exchange_id = evidence.record_exchange(
            run_id, "READ", "file://" + output["path"], 200,
            {"sha256": output["sha256"], "pages": output["pages"], "bytes": doc["bytes"]},
            output["text"])
        audit.append("doc.read", "document", output["path"],
                     {"exchange": exchange_id, "sha256": output["sha256"]})
        if "MASTER SUPPLY AGREEMENT" in output["text"]:
            contract = parse_contract(output["text"])
            contract["exchange_id"] = exchange_id
            contract["path"] = output["path"]
            for statement, quote in [
                ("Approved vendors: " + "; ".join(contract["approved_vendors"]),
                 "Approved vendors: " + "; ".join(contract["approved_vendors"])),
                (f"Quarter under review: {contract['quarter_label']} "
                 f"({contract['quarter_start']} to {contract['quarter_end']})",
                 f"Quarter under review: {contract['quarter_label']} "
                 f"({contract['quarter_start']} to {contract['quarter_end']})"),
            ]:
                fact_id = evidence.add_fact(run_id, statement, kind="fact",
                                            source_exchange_id=exchange_id, proof_level="observed")
                evidence.bind_evidence(fact_id, exchange_id, "support", quote)
            continue
        parsed = parse_invoice(output["text"])
        parsed["exchange_id"] = exchange_id
        parsed["path"] = output["path"]
        parsed["sha256"] = output["sha256"]
        statement = (f"{parsed['number']} from {parsed['vendor']} dated {parsed['date']} "
                     f"states a total of {parsed['total']}")
        parsed["fact_id"] = evidence.add_fact(run_id, statement, kind="fact",
                                              source_exchange_id=exchange_id, proof_level="observed")
        evidence.bind_evidence(parsed["fact_id"], exchange_id, "support",
                               f"TOTAL: {parsed['total']}")
        invoices.append(parsed)

    findings: list[dict] = []

    def finding(title: str, severity: str, reason: str, fact_id: str, quote: str,
                title_ar: str = "", reason_ar: str = "") -> None:
        fid = evidence.add_finding(run_id, title, severity, reason, [fact_id])
        findings.append({"id": fid, "title": title, "severity": severity, "reason": reason,
                         "fact_id": fact_id, "quote": quote,
                         "title_ar": title_ar or title, "reason_ar": reason_ar or reason})
        audit.append("finding.raise", "finding", fid, {"title": title, "severity": severity})

    if contract:
        for inv in invoices:
            if inv["date"] < contract["quarter_start"] or inv["date"] > contract["quarter_end"]:
                finding(f"{inv['number']} is dated outside {contract['quarter_label']}", "high",
                        f"{inv['date']} is outside {contract['quarter_start']} to {contract['quarter_end']}",
                        inv["fact_id"], f"DATE: {inv['date']}",
                        title_ar=f"الفاتورة {inv['number']} بتاريخ خارج {contract['quarter_label']}",
                        reason_ar=f"التاريخ {inv['date']} خارج الفترة من {contract['quarter_start']} "
                                  f"إلى {contract['quarter_end']}")
            if inv["items"] and inv["items_total"] != inv["total"].replace(",", ""):
                finding(f"{inv['number']} line items do not sum to the stated total", "high",
                        f"line items sum to {inv['items_total']}, the document states {inv['total']}",
                        inv["fact_id"], f"TOTAL: {inv['total']}",
                        title_ar=f"بنود الفاتورة {inv['number']} لا تجمع إلى الإجمالي المذكور",
                        reason_ar=f"مجموع البنود {inv['items_total']} والمذكور في المستند {inv['total']}")
            if contract["po_required"] and not inv["po"]:
                finding(f"{inv['number']} has no purchase order", "medium",
                        "the agreement requires a purchase order on every invoice",
                        inv["fact_id"], f"INVOICE: {inv['number']}",
                        title_ar=f"الفاتورة {inv['number']} بدون أمر شراء",
                        reason_ar="الاتفاقية تشترط وجود أمر شراء على كل فاتورة")
            if contract["approved_vendors"] and inv["vendor"] not in contract["approved_vendors"]:
                finding(f"{inv['number']} is from an unapproved vendor", "medium",
                        f"{inv['vendor']} is not in the approved vendor list",
                        inv["fact_id"], f"VENDOR: {inv['vendor']}",
                        title_ar=f"الفاتورة {inv['number']} من مورد غير معتمد",
                        reason_ar=f"{inv['vendor']} ليس ضمن قائمة الموردين المعتمدين")
        seen: dict[str, dict] = {}
        for inv in invoices:
            first = seen.get(inv["number"])
            if first is None:
                seen[inv["number"]] = inv
                continue
            same_bytes = first["sha256"] == inv["sha256"]
            finding(f"{inv['number']} appears twice", "high",
                    f"the same invoice number is in {first['path']} and {inv['path']}; "
                    + ("the two files are byte-identical, so one is a copy"
                       if same_bytes else
                       "the two files are not byte-identical, so two different documents claim one number"),
                    inv["fact_id"], f"INVOICE: {inv['number']}",
                    title_ar=f"الفاتورة {inv['number']} مكررة",
                    reason_ar=f"رقم الفاتورة نفسه موجود في {first['path']} و{inv['path']}؛ "
                              + ("والملفان متطابقان بايتاً ببايت، أي أن أحدهما نسخة"
                                 if same_bytes else
                                 "والملفان غير متطابقين، أي أن مستندين مختلفين يحملان الرقم نفسه"))

    total = sum(float(i["total"].replace(",", "")) for i in invoices)
    audit.append("run.finish", "run", run_id, {"invoices": len(invoices), "findings": len(findings)})

    with open(out / "extracted.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["file", "invoice", "vendor", "date", "po", "items_total", "stated_total", "sha256"])
        for inv in invoices:
            writer.writerow([inv["path"], inv["number"], inv["vendor"], inv["date"], inv["po"] or "(none)",
                             inv["items_total"], inv["total"], inv["sha256"]])

    summary = {
        "run_id": run_id,
        "documents_read": len(docs),
        "invoices": len(invoices),
        "invoice_total": f"{total:.2f}",
        "findings": len(findings),
        "contract": contract["path"] if contract else None,
        "quarter": contract["quarter_label"] if contract else None,
        "evidence_chain": evidence.verify_chain(),
        "audit_chain": audit.verify(),
        "tool_calls": ledger,
        "brain": "deterministic parser and arithmetic; no model used for any figure",
    }
    (out / "run.json").write_text(json.dumps(summary, indent=1, ensure_ascii=False), encoding="utf-8")
    (out / "evidence.json").write_text(json.dumps(evidence.to_dict(), indent=1, ensure_ascii=False),
                                       encoding="utf-8")
    (out / "audit.json").write_text(json.dumps(audit.dump(), indent=1, ensure_ascii=False), encoding="utf-8")
    (out / "report-en.md").write_text(render_en(summary, invoices, findings, contract), encoding="utf-8")
    (out / "report-ar.md").write_text(render_ar(summary, invoices, findings, contract), encoding="utf-8")
    return {"out": str(out), "summary": summary, "findings": findings, "invoices": invoices}


def render_en(summary: dict, invoices: list[dict], findings: list[dict], contract: dict | None) -> str:
    lines = ["# Q4 2026 vendor invoice review", "",
             f"Run: {summary['run_id']}. Documents read: {summary['documents_read']}. "
             f"Invoices: {summary['invoices']}. Total invoiced: {summary['invoice_total']}. "
             f"Findings: {summary['findings']}.", "",
             "Every figure below came from a file that is hashed in `evidence.json`. "
             "The extraction is a parser and the checks are arithmetic, so a person can redo "
             "each one by hand and get the same answer.", "",
             "## What needs attention", ""]
    if findings:
        lines += ["| # | Finding | Severity | The document says |", "| --- | --- | --- | --- |"]
        for i, f in enumerate(findings, 1):
            lines.append(f"| {i} | {f['title']} | {f['severity']} | `{f['quote']}` |")
        lines += ["", "Why each one was raised:"]
        for f in findings:
            lines.append(f"- {f['title']}: {f['reason']} (fact {f['fact_id']})")
    else:
        lines.append("Nothing raised.")
    lines += ["", "## The invoices", "",
              "| File | Invoice | Vendor | Date | PO | Line items | Stated total |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for inv in invoices:
        flag = "" if inv["items_total"] == inv["total"].replace(",", "") else " (mismatch)"
        lines.append(f"| {inv['path']} | {inv['number']} | {inv['vendor']} | {inv['date']} | "
                     f"{inv['po'] or 'none'} | {inv['items_total']} | {inv['total']}{flag} |")
    if contract:
        lines += ["", "## The rule they were checked against", "",
                  f"From `{contract['path']}`: approved vendors "
                  + ", ".join(contract["approved_vendors"])
                  + f"; quarter {contract['quarter_label']} "
                  f"({contract['quarter_start']} to {contract['quarter_end']}); "
                  + ("a purchase order is required on every invoice." if contract["po_required"]
                     else "no purchase order requirement found.")]
    lines += ["", "## How this was produced", "",
              f"- Brain: {summary['brain']}.",
              "- Each document read is an exchange in the evidence store, keyed by the file's sha256.",
              "- Each invoice statement is a fact bound to the exact line it was read from.",
              "- Each finding cites the fact it rests on. A finding with no fact cannot be created; "
              "the store refuses it.",
              f"- Evidence chain verified: {summary['evidence_chain'][0]}. "
              f"Audit chain verified: {summary['audit_chain'][0]}.",
              "- Nothing was sent anywhere and no network tool was loaded for this run."]
    return "\n".join(lines) + "\n"


def render_ar(summary: dict, invoices: list[dict], findings: list[dict], contract: dict | None) -> str:
    lines = ["# مراجعة فواتير الموردين للربع الرابع 2026", "",
             f"عدد المستندات المقروءة: {summary['documents_read']}. عدد الفواتير: {summary['invoices']}. "
             f"إجمالي المبالغ: {summary['invoice_total']}. عدد الملاحظات: {summary['findings']}.", "",
             "كل رقم في هذا التقرير مأخوذ من ملف محفوظ بصمته في `evidence.json`، "
             "والاستخراج تم بقاعدة ثابتة وليس بتقدير، فيمكن لأي شخص إعادة الحساب والوصول إلى النتيجة نفسها.", "",
             "## ما يحتاج انتباهاً", ""]
    severity_ar = {"high": "عالية", "medium": "متوسطة", "low": "منخفضة"}
    if findings:
        for i, f in enumerate(findings, 1):
            lines.append(f"{i}. {f['title_ar']} — درجة الأهمية: "
                         f"{severity_ar.get(f['severity'], f['severity'])}. "
                         f"النص في المستند: `{f['quote']}`")
        lines += ["", "السبب بالتفصيل:"]
        for f in findings:
            lines.append(f"- {f['reason_ar']} (البيان {f['fact_id']})")
    else:
        lines.append("لا توجد ملاحظات.")
    lines += ["", "## الفواتير", "",
              "| الملف | رقم الفاتورة | المورد | التاريخ | أمر الشراء | مجموع البنود | الإجمالي المذكور |",
              "| --- | --- | --- | --- | --- | --- | --- |"]
    for inv in invoices:
        lines.append(f"| {inv['path']} | {inv['number']} | {inv['vendor']} | {inv['date']} | "
                     f"{inv['po'] or 'لا يوجد'} | {inv['items_total']} | {inv['total']} |")
    if contract:
        lines += ["", "## القاعدة التي تمت المراجعة على أساسها", "",
                  f"من الملف `{contract['path']}`: الموردون المعتمدون "
                  + "، ".join(contract["approved_vendors"])
                  + f"؛ الربع {contract['quarter_label']} "
                  f"({contract['quarter_start']} إلى {contract['quarter_end']})؛ "
                  + ("ويجب وجود أمر شراء على كل فاتورة." if contract["po_required"] else "")]
    lines += ["", "## كيف أُنتج هذا التقرير", "",
              "- كل مستند تمت قراءته مسجّل ببصمة الملف (sha256) داخل سجل الأدلة.",
              "- كل بيان عن فاتورة مرتبط بالسطر الذي قرئ منه نصاً.",
              "- كل ملاحظة تستند إلى بيان مسجّل؛ ولا يقبل النظام ملاحظة بلا مستند.",
              f"- سلسلة الأدلة سليمة: {summary['evidence_chain'][0]}. سلسلة التدقيق سليمة: {summary['audit_chain'][0]}.",
              "- لم يُرسل أي شيء إلى أي جهة، ولم يُستخدم أي اتصال بالشبكة في هذا التشغيل."]
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    docs = Path.home() / "nawa" / "demo-docs"
    result = run_document_review(docs, Path.home() / "nawa" / "runs", "run-docs-001")
    print(json.dumps({k: v for k, v in result["summary"].items() if k != "tool_calls"}, indent=1))
    print("findings:", len(result["findings"]))
    for f in result["findings"]:
        print(" -", f["title"])
    print("out:", result["out"])
