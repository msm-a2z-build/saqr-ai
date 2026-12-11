"""Report export: the client-facing document, built from an evidence store and nothing else.

Three rules this module keeps, because a report is the artifact that leaves the building:

  * a finding appears in the findings section only when it links an exchange in the store, and it
    carries the verbatim quote that was checked when it was stored. A lead recorded without traffic
    is listed in its own section with its reason, never in the findings;
  * the coverage line says what was read and what was not. An engagement with three exchanges is not
    a clean bill of health, and the document says so in its own words;
  * the integrity block is computed at export time: the audit chain is verified and every finding's
    evidence link is resolved, so a store that has been edited after the fact cannot be exported as
    if it were intact.

Arabic is the client-facing language, so the labels and the layout flip; the values are technical and
stay left to right inside the right-to-left page.
"""
from __future__ import annotations

import hashlib
import json
import sys
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

from .errors import ReportRefused

SEVERITIES = ("critical", "high", "medium", "low", "info")

#: What a client reads instead of an internal check id, with the CWE where the mapping is known.
#: A check that is not in this map shows its id: an unknown check is not given a made-up name.
CHECK_NAMES = {
    "active-exposed-path": ("A file that should not be public is reachable", "CWE-538"),
    "web-exposed-path": ("A file that should not be public is reachable", "CWE-538"),
    "web-git-exposed": ("Source control metadata is published", "CWE-538"),
    "web-security-headers": ("A browser protection the site does not ask for", "CWE-693"),
    "web-cookie-flags": ("A cookie is set without a protection flag", "CWE-614"),
    "web-plain-http": ("The site serves its pages in clear", "CWE-319"),
    "web-directory-listing": ("A directory listing is served", "CWE-548"),
    "web-cors-wildcard": ("Cross-origin reads are allowed from any site", "CWE-942"),
    "web-crossdomain-wildcard": ("A cross-domain policy trusts every origin", "CWE-942"),
    "web-host-header-reflection": ("A supplied host header reaches the page", "CWE-20"),
    "web-open-redirect": ("A redirect sends the browser to a host the site does not own", "CWE-601"),
    "web-http-methods": ("A request method the site does not need is answered", "CWE-650"),
    "web-phpinfo-exposed": ("A configuration page is published", "CWE-538"),
    "web-server-status-exposed": ("A server status page is published", "CWE-538"),
    "web-api-spec-exposed": ("An API description is published", "CWE-538"),
    "web-access-bypass": ("A request the server should refuse is answered", "CWE-863"),
    "web-path-bypass": ("A request the server should refuse is answered", "CWE-863"),
}

LABELS = {
    "en": {
        "title": "Security report",
        "engagement": "Engagement",
        "generated": "Generated",
        "store": "Evidence store",
        "integrity": "Evidence integrity",
        "integrity_ok": "The audit chain verifies and every finding resolves to a stored exchange.",
        "integrity_bad": "This store does not verify: ",
        "summary": "Summary",
        "exchanges": "Recorded exchanges",
        "findings": "Findings with evidence",
        "unbacked": "Recorded without traffic",
        "assets": "Assets",
        "coverage": "Coverage",
        "coverage_line": ("This report covers what the store holds. It is not a statement that the "
                          "system is secure: anything not listed here was not read."),
        "none": "None recorded.",
        "meaning": "What it means",
        "repro": "How to reproduce",
        "repro_send": "Send this request exactly as it was sent:",
        "repro_proof": "The proof is the response, status",
        "repro_no_line": "(no body line was cited for this finding)",
        "repro_missing": "No stored request backs this finding, so there is no reproduction to print.",
        "repro_after": "The request was answered at",
        "action": "What to do",
        "withheld": "The value after the name is withheld: it looks like a credential.",
        "by_severity": "By severity",
        "targets": "Targets",
        "next_step": "What to do next",
        "coverage_requests": "Requests made",
        "coverage_refused": "Refused by the scope gate",
        "checks_attempted": "Checks attempted",
        "checks_ran": "Checks that ran",
        "checks_na": "Not applicable to this target",
        "checks_not_run": "Not run",
        "checks_none": "This run did not record its checks one by one; the counts above are the "
                       "requests it made.",
        "check_name": "Check",
        "weakness": "Weakness",
        "severity": "Severity",
        "proof": "Proof level",
        "impact": "Impact",
        "impact_credential_in_response": "The response carried a credential",
        "impact_content_served": "The response served content (200)",
        "impact_no_content_served": "The response refused or redirected",
        "impact_tool_record_only": "A tool record, no response cited",
        "quote": "Quote",
        "evidence": "Evidence",
        "reason": "Reason",
        "broken": "evidence missing",
        "check": "Check",
        "url": "Target",
        "backed": "Backed by",
        "exchange_word": "exchange",
    },
    "ar": {
        "title": "تقرير أمني",
        "engagement": "الارتباط",
        "generated": "تاريخ الإصدار",
        "store": "مخزن الأدلة",
        "integrity": "سلامة الأدلة",
        "integrity_ok": "سلسلة التدقيق سليمة، وكل نتيجة مرتبطة بتبادل مخزَّن.",
        "integrity_bad": "هذا المخزن لا يجتاز التحقق: ",
        "summary": "الملخص",
        "exchanges": "التبادلات المسجلة",
        "findings": "نتائج مدعومة بالأدلة",
        "unbacked": "مسجَّلة بدون حركة شبكة",
        "assets": "الأصول",
        "coverage": "التغطية",
        "coverage_line": ("هذا التقرير يغطي ما يحفظه المخزن فقط. وهو ليس إقرارًا بأن النظام آمن: "
                          "أي شيء غير مذكور هنا لم يُقرأ."),
        "none": "لا يوجد.",
        "meaning": "ما يعنيه",
        "repro": "كيف تعيد إنتاجه",
        "repro_send": "أرسل هذا الطلب كما أُرسل تماماً:",
        "repro_proof": "الدليل هو الاستجابة، بحالة",
        "repro_no_line": "(لم يُقتبس سطر من جسم الاستجابة)",
        "repro_missing": "لا يوجد طلب مخزَّن يسند هذه النتيجة، لذلك لا يوجد ما يُطبع لإعادة الإنتاج.",
        "repro_after": "أُجيب الطلب على",
        "action": "ما يجب عمله",
        "withheld": "القيمة بعد الاسم محجوبة: تبدو بيانات اعتماد.",
        "by_severity": "حسب الخطورة",
        "targets": "الأهداف",
        "next_step": "ما يجب عمله بعد ذلك",
        "coverage_requests": "الطلبات المنفَّذة",
        "coverage_refused": "ما رفضه حدّ النطاق",
        "checks_attempted": "الفحوص التي جُرِّبت",
        "checks_ran": "الفحوص التي جرت",
        "checks_na": "لا تنطبق على هذا الهدف",
        "checks_not_run": "لم تجرِ",
        "checks_none": "هذا التشغيل لم يسجّل فحوصه واحداً واحداً؛ الأرقام أعلاه هي الطلبات التي نفّذها.",
        "check_name": "الفحص",
        "weakness": "نوع الضعف",
        "severity": "الخطورة",
        "proof": "مستوى الإثبات",
        "impact": "الأثر",
        "impact_credential_in_response": "الاستجابة حملت بيان دخول",
        "impact_content_served": "الاستجابة أعادت محتوى (200)",
        "impact_no_content_served": "الاستجابة رفضت أو حوّلت",
        "impact_tool_record_only": "سجل أداة، دون استجابة مسندة",
        "quote": "الاقتباس",
        "evidence": "الدليل",
        "reason": "السبب",
        "broken": "دليل مفقود",
        "check": "الفحص",
        "url": "الهدف",
        "backed": "مدعومة بـ",
        "exchange_word": "تبادل",
    },
}


def _store(path: str):
    root = Path(__file__).resolve().parents[3] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scopeproof.evidence import Store

    return Store(path)


def _audit(path: str):
    root = Path(__file__).resolve().parents[3] / "vendor" / "scopeproof"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from scopeproof.audit import AuditLog

    return AuditLog(path)


def build(store_path: str, engagement: str | None = None, lang: str = "en") -> dict:
    """Everything the document needs, read from the store, with its integrity checked now."""
    lang = lang if lang in LABELS else "en"
    store = _store(store_path)
    engagements = sorted({row["engagement_id"] for row in
                          store._conn.execute("SELECT engagement_id FROM exchanges")} |  # noqa: SLF001
                         {row["engagement_id"] for row in
                          store._conn.execute("SELECT engagement_id FROM findings")} |  # noqa: SLF001
                         {row["engagement_id"] for row in
                          store._conn.execute("SELECT engagement_id FROM tool_runs")})  # noqa: SLF001
    if engagement:
        engagements = [item for item in engagements if item == engagement]
    findings, unbacked, assets, entries = [], [], [], []
    tool_runs = []
    exchanges_total = 0
    broken = []
    for name in engagements:
        exchanges = store.exchanges(name)
        exchanges_total += len(exchanges)
        urls = {str(row.get("url") or "") for row in exchanges}
        by_id = {int(row["id"]): row for row in exchanges}
        for row in store.findings(name):
            versions = store.finding_versions(row["id"])
            latest = versions[-1] if versions else {}
            evidence_ids = [int(item) for item in (row.get("evidence_ids") or [])]
            resolved = [item for item in evidence_ids if item in by_id]
            if len(resolved) != len(evidence_ids):
                broken.append(row["id"])
            label, cwe = CHECK_NAMES.get(str(row.get("check_id")), (None, None))
            entry = {"id": row["id"], "engagement": name, "check_id": row.get("check_id"),
                     "check_name": label, "cwe": cwe,
                     "title": row.get("title"), "severity": row.get("severity"),
                     "url": row.get("url"), "proof_level": latest.get("proof_level"),
                     "quote": latest.get("quote"), "fact": latest.get("fact"),
                     "inference": latest.get("inference"),
                     "remediation": latest.get("remediation"),
                     "evidence": [{"id": item, "url": by_id[item].get("url"),
                                   "status": by_id[item].get("status")} for item in resolved]}
            entry["reproduction"] = _reproduction(entry, by_id)
            entry["quote_text"], entry["quote_withheld"] = _safe_quote_text(entry.get("quote"))
            entry["meaning_text"] = _meaning(entry, lang)
            entry["action_text"] = _action(entry, lang)
            source = str(latest.get("source") or "")
            if resolved or source.startswith("tool_run:"):
                if not resolved:
                    entry["tool_run"] = source.split(":", 1)[1]
                findings.append(entry)
            else:
                if evidence_ids:
                    entry["reason"] = ("its recorded evidence no longer resolves in this store "
                                       "(it cited " + ", ".join(str(item) for item in evidence_ids) +
                                       ")")
                    entry["broken"] = True
                else:
                    entry["reason"] = (latest.get("no_traffic_reason") or
                                       "no evidence and no reason given")
                    entry["broken"] = False
                unbacked.append(entry)
        try:
            entries.extend(store.coverage(name))
        except Exception:  # noqa: BLE001 - a store written before coverage existed has none
            pass
        for item in _inventory(store, name):
            url = str(item.get("url") or "")
            assets.append({"url": url, "method": item.get("method"),
                           "backed": url in urls})
        tool_runs.extend(_tool_runs(store, name))
    # a reader opens a report at the top of the list: the worst finding first, then the rest
    rank = {name: index for index, name in enumerate(SEVERITIES)}
    for item in findings:
        item["impact"], item["impact_why"] = _impact(item)
    findings.sort(key=lambda item: (rank.get(str(item.get("severity")), len(SEVERITIES)),
                                    item["impact"], str(item.get("title") or "")))
    coverage = _coverage(Path(store_path).with_name("audit.jsonl"))
    audit_path = Path(store_path).with_name("audit.jsonl")
    integrity = {"chain_ok": None, "why": "no audit chain beside this store",
                 "broken_links": broken}
    if audit_path.exists():
        verdict = _audit(str(audit_path)).verify()
        integrity["chain_ok"] = bool(verdict[0])
        integrity["why"] = str(verdict[-1]) if len(verdict) > 1 else ""
    integrity["ok"] = bool(integrity["chain_ok"]) and not broken
    return {"lang": lang, "labels": LABELS[lang], "generated_at":
            datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "store": str(store_path),
            "store_sha256": _digest(store_path) or _content_digest(store),
            "store_digest_kind": "file" if _digest(store_path) else "content",
            "engagements": engagements, "exchanges": exchanges_total,
            "findings": findings, "unbacked": unbacked, "assets": assets,
            "tool_runs": tool_runs,
            "targets": sorted({_host(item.get("url")) for item in
                               sum((store.exchanges(name) for name in engagements), [])
                               if _host(item.get("url"))}),
            "coverage": coverage,
            "checks": _check_summary(entries),
            "next_step": _next_step(findings),
            "counts": {"by_severity": {name: sum(1 for item in findings
                                                 if item.get("severity") == name)
                                       for name in SEVERITIES}},
            "integrity": integrity}


def _tool_runs(store, engagement: str) -> list:
    """Each tool run with the records kept against it, so a version in the report can be checked.

    A version is only listed when a kept record carries it and the record names the run that
    produced it. The count of kept records against the run's own record count is the check a reader
    needs: a run that reported records and kept none is visible here instead of passing as evidence.
    """
    from .security import tool_records

    try:
        tool_records.ensure(store)
    except RuntimeError:
        return []
    rows = store._conn.execute(  # noqa: SLF001
        "SELECT id, tool, ok, record_count, command, reason FROM tool_runs "
        "WHERE engagement_id=? ORDER BY id", (engagement,)).fetchall()
    out = []
    for run_id, tool, ok, record_count, command, reason in rows:
        kept = tool_records.for_run(store, int(run_id))
        services = []
        for record in kept:
            data = record.get("data") or {}
            if record.get("kind") != "port" or not data.get("product"):
                continue
            services.append({"port": data.get("port"), "state": data.get("state"),
                             "product": data.get("product"),
                             "version": data.get("version")})
        out.append({"id": int(run_id), "tool": tool, "ok": bool(ok),
                    "record_count": int(record_count or 0), "kept": len(kept),
                    "command": command, "reason": reason, "services": services,
                    "backed": bool(kept) if record_count else True})
    return out


def _check_summary(entries: list) -> dict:
    """How many checks the run attempted and what happened to each, from the store."""
    if not entries:
        return {"recorded": False, "ran": 0, "not_applicable": 0, "not_run": 0, "entries": []}
    counts = {"ran": 0, "not_applicable": 0, "not_run": 0}
    for entry in entries:
        status = str(entry.get("status") or "not_run")
        counts[status] = counts.get(status, 0) + 1
    return {"recorded": True, "total": len(entries), "ran": counts.get("ran", 0),
            "not_applicable": counts.get("not_applicable", 0),
            "not_run": counts.get("not_run", 0),
            "entries": [{"check_id": entry.get("check_id"), "title": entry.get("title"),
                         "status": entry.get("status"), "reason": entry.get("reason")}
                        for entry in entries]}


def _engagement_label(report: dict) -> str:
    """What the reader sees where the engagement is named.

    A client is shown the hosts that were read. The internal id only appears when there is no
    host to name, so the row is never empty, and it is never printed beside the hosts.
    """
    hosts = ", ".join(report.get("targets") or [])
    ids = ", ".join(report.get("engagements") or [])
    return hosts or ids or "—"


PATH_MEANINGS_AR = {
    "/.env": "ملف البيئة يحمل إعدادات التطبيق الحيّة وأسراره. من يقرأه يملك كلمة مرور قاعدة "
             "البيانات والمفاتيح التي يستخدمها التطبيق.",
    "/.git/config": "تاريخ الكود منشور. فيه كود المشروع وغالباً بيانات دخول حُذفت من النسخة "
                    "الحالية.",
    "/.git/HEAD": "تاريخ الكود منشور. فيه كود المشروع وغالباً بيانات دخول حُذفت من النسخة "
                  "الحالية.",
    "/server-status": "صفحة الحالة تسرد طلبات العملاء الآخرين ومن يستخدم المضيف.",
    "/phpinfo.php": "صفحة إعدادات تطبع نسخة المفسّر وإعداداته والبيئة التي يعمل فيها، وهي خريطة "
                    "للجهاز لمن يقرأها.",
    "/swagger.json": "وصف الواجهة يرسم كل نقطة نهاية يجيبها الخدمة، فيصبح السطح كله معروفاً قبل "
                     "أي فحص.",
}

CHECK_MEANINGS_AR = {
    "web-security-headers": "الموقع لا يخبر المتصفح كيف يتعامل مع صفحاته، فيبقى المتصفح حراً في "
                            "تشغيل أو تحميل ما لم تقصده الصفحة.",
    "web-cookie-flags": "لا شيء يمنع السكربتات أو المواقع الأخرى من الوصول إلى هذا الكوكي، فصفحة "
                        "واحدة مصابة أو طلب واحد مزوَّر يحمل جلسة الزائر.",
    "web-directory-listing": "الخادم يعيد فهرس ملفات هذا المجلد، فيستطيع أي زائر قراءة ما فيه "
                             "وتنزيله.",
    "web-cors-wildcard": "أي موقع يستطيع قراءة هذه الاستجابة في متصفح الزائر، فصفحة على نطاق آخر "
                         "تسحب البيانات من هنا بهوية الزائر.",
    "web-crossdomain-wildcard": "أي أصل يستطيع تحميل محتوى من هذا المضيف في متصفح الزائر، فيعمل "
                                "موقع آخر من خلاله.",
    "web-host-header-reflection": "المضيف الذي يرسله العميل يصل إلى الصفحة، فرابط بمضيف مزوَّر يجعل "
                                  "الموقع ينتج محتوى لنطاق آخر، بما في ذلك رسائل إعادة تعيين كلمة "
                                  "المرور.",
    "web-open-redirect": "الموقع يرسل المتصفح إلى مضيف لا يملكه، فرابط يبدأ على النطاق الحقيقي "
                         "ينتهي عند غيره.",
    "web-http-methods": "طريقة طلب لا يحتاجها الموقع تُجاب، فيمكن تنفيذ طلب لم يُقصد قبوله أصلاً.",
    "web-phpinfo-exposed": "صفحة إعدادات تطبع نسخة المفسّر وإعداداته والبيئة التي يعمل فيها.",
    "web-server-status-exposed": "صفحة الحالة تسرد طلبات العملاء الآخرين ومن يستخدم المضيف.",
    "web-api-spec-exposed": "وصف الواجهة يرسم كل نقطة نهاية يجيبها الخدمة، فيصبح السطح كله معروفاً "
                            "قبل أي فحص.",
    "web-git-exposed": "تاريخ الكود منشور. فيه كود المشروع وغالباً بيانات دخول حُذفت من النسخة "
                       "الحالية.",
    "active-exposed-path": "ملف لم يقصد الموقع نشره يُقدَّم لأي من يطلب اسمه.",
    "web-exposed-path": "ملف لم يقصد الموقع نشره يُقدَّم لأي من يطلب اسمه.",
    "web-plain-http": "أي شخص على الطريق بين الزائر وهذا المضيف يستطيع قراءة الصفحة وبيانات الدخول "
                      "المكتوبة فيها، وتغيير ما يستلمه الزائر.",
}

BYPASS_MEANING_AR = ("المسار يجيب بمحتوى لطلب يرفضه الخادم لطلب عادي، فيستطيع أي شخص قراءة ما فيه "
                     "دون بيانات الدخول التي كان الرفض يطلبها.")

CHECK_ACTIONS = {
    "web-security-headers": "Add the missing header to every response for this host, then re-test "
                            "the same URL.",
    "web-cookie-flags": "Set the cookie with the flag it lacks, then re-test the response that sets "
                        "it.",
    "web-directory-listing": "Turn the directory index off for this path, or take what is in it out "
                             "of the web root.",
    "web-cors-wildcard": "Answer with the specific origins that need to read it instead of any "
                         "origin.",
    "web-crossdomain-wildcard": "Name the origins that may load this file instead of allowing all "
                                "of them.",
    "web-host-header-reflection": "Build links and redirects from a configured host name, not from "
                                  "the header the client sends.",
    "web-open-redirect": "Accept only relative paths, or check the target against a list of hosts "
                         "the site owns.",
    "web-http-methods": "Answer only the methods the route needs and refuse the rest at the server.",
    "web-phpinfo-exposed": "Remove the page from the web root; it is a diagnostic, not content.",
    "web-server-status-exposed": "Turn the status handler off, or restrict it to the local network "
                                 "with authentication.",
    "web-api-spec-exposed": "Publish the description only where authenticated clients can read it.",
    "web-git-exposed": "Remove the repository directory from the web root and block dotfiles at the "
                       "server.",
    "active-exposed-path": "Remove the path from the web root, or restrict it to the addresses that "
                           "need it.",
    "web-exposed-path": "Remove the path from the web root, or restrict it to the addresses that "
                        "need it.",
    "web-access-bypass": "Require the same check on this path for every request, and confirm the "
                         "page holds nothing that should stay behind it.",
    "web-plain-http": "serve the site over TLS only and redirect http to https with HSTS",
}

CHECK_ACTIONS_AR = {
    "web-security-headers": "أضف الترويسة الناقصة إلى كل استجابة من هذا المضيف، ثم أعد اختبار نفس "
                            "الرابط.",
    "web-cookie-flags": "اضبط الكوكي مع العلامة الناقصة، ثم أعد اختبار الاستجابة التي تضبطه.",
    "web-directory-listing": "أوقف فهرس المجلد لهذا المسار، أو أخرج ما فيه من جذر الموقع.",
    "web-cors-wildcard": "أجب بالأصول المحددة التي تحتاج القراءة، لا بأي أصل.",
    "web-crossdomain-wildcard": "اذكر الأصول التي يجوز لها تحميل هذا الملف بدل السماح للجميع.",
    "web-host-header-reflection": "ابنِ الروابط والتحويلات من اسم مضيف مضبوط في الإعداد، لا من "
                                  "الترويسة التي يرسلها العميل.",
    "web-open-redirect": "اقبل المسارات النسبية فقط، أو تحقق من الهدف مقابل قائمة مضيفات يملكها "
                         "الموقع.",
    "web-http-methods": "أجب بالطرق التي يحتاجها المسار فقط، وارفض الباقي على الخادم.",
    "web-phpinfo-exposed": "احذف الصفحة من جذر الموقع؛ هي أداة تشخيص لا محتوى.",
    "web-server-status-exposed": "أوقف معالج الحالة، أو قصره على الشبكة الداخلية مع مصادقة.",
    "web-api-spec-exposed": "انشر الوصف حيث يقرأه عملاء مصادَقون فقط.",
    "web-git-exposed": "أخرج مجلد المستودع من جذر الموقع، وامنع الملفات المخفية على الخادم.",
    "active-exposed-path": "أخرج المسار من جذر الموقع، أو قصره على العناوين التي تحتاجه.",
    "web-exposed-path": "أخرج المسار من جذر الموقع، أو قصره على العناوين التي تحتاجه.",
    "web-access-bypass": "اطلب نفس الفحص على هذا المسار لكل طلب، وتأكد أن الصفحة لا تحمل ما يجب أن "
                         "يبقى خلفها.",
    "web-plain-http": "قدّم الموقع عبر TLS فقط، وحوّل http إلى https مع HSTS.",
}

PATH_ACTIONS_AR = {
    "/.env": "أخرج /.env من جذر الموقع وامنع الملفات المخفية على الخادم. اعتبر كل قيمة فيه مكشوفة "
             "وبدّلها.",
    "/.git/config": "احذف /.git ومجلد المستودع من جذر الموقع، وامنع الملفات المخفية على الخادم. إن "
                    "حمل التاريخ بيان دخول، بدّله.",
    "/.git/HEAD": "احذف /.git ومجلد المستودع من جذر الموقع، وامنع الملفات المخفية على الخادم. إن "
                  "حمل التاريخ بيان دخول، بدّله.",
    "/server-status": "أوقف معالج الحالة على الخادم العام، أو قصره على الشبكة الداخلية مع مصادقة.",
    "/phpinfo.php": "احذف /phpinfo.php من جذر الموقع؛ هي أداة تشخيص لا محتوى.",
    "/swagger.json": "انشر وصف الواجهة حيث يقرأه عملاء مصادَقون فقط.",
}

PATH_MEANINGS = {
    "/.env": "An environment file carries the application's live settings and its secrets. "
             "Anyone who reads it has the database password and whatever keys the app uses.",
    "/.git/config": "The source history is public. It holds the project's code and often "
                    "credentials that were deleted from the current version.",
    "/.git/HEAD": "The source history is public. It holds the project's code and often "
                  "credentials that were deleted from the current version.",
    "/server-status": "The status page lists the requests other clients are making and who else "
                      "is using the host.",
    "/phpinfo.php": "A configuration page prints the interpreter, its settings and the "
                    "environment it runs in, which is a map of the machine for anyone reading it.",
    "/swagger.json": "An API description maps every endpoint the service answers, so its whole "
                     "surface is known before anyone probes it.",
}

CHECK_MEANINGS = {
    "web-security-headers": "The site never tells the browser how to treat its pages, so the "
                            "browser is free to run or load what the page did not intend.",
    "web-cookie-flags": "The browser has nothing telling it to keep this cookie away from scripts "
                        "or from other sites, so one bad page or one forged request carries the "
                        "visitor's session.",
    "web-directory-listing": "The server answers with an index of the files in that directory, so "
                             "a visitor can read and download what is in it.",
    "web-cors-wildcard": "Any site can read this response in a visitor's browser, so a page on "
                         "another domain can pull data from here as that visitor.",
    "web-crossdomain-wildcard": "Any origin may load content from this host in a visitor's browser, "
                                "which lets another site act through it.",
    "web-host-header-reflection": "The host the client sends reaches the page, so a link with a "
                                  "forged host can make the site produce content for another "
                                  "domain, including in password-reset mail.",
    "web-open-redirect": "The site sends the browser to a host it does not own, so a link that "
                         "starts on the real domain ends on someone else's.",
    "web-http-methods": "A method the site does not need is answered, so a request the site was "
                        "never meant to accept can still change or return something.",
    "web-phpinfo-exposed": "A configuration page prints the interpreter, its settings and the "
                           "environment it runs in.",
    "web-server-status-exposed": "The status page lists the requests other clients are making and "
                                 "who else is using the host.",
    "web-api-spec-exposed": "An API description maps every endpoint the service answers, so its "
                            "whole surface is known before anyone probes it.",
    "web-git-exposed": "The source history is public. It holds the project's code and often "
                       "credentials that were deleted from the current version.",
    "active-exposed-path": "A file the site never meant to publish is served to anyone who asks "
                           "for it by name.",
    "web-exposed-path": "A file the site never meant to publish is served to anyone who asks for "
                        "it by name.",
}

PATH_ACTIONS = {
    "/.env": "Remove /.env from the web root and block dotfiles at the web server. Treat every "
             "value in it as disclosed and rotate them.",
    "/.git/config": "Remove /.git and the repository directory from the web root, and block "
                    "dotfiles at the server. If the history ever held a credential, rotate it.",
    "/.git/HEAD": "Remove /.git and the repository directory from the web root, and block "
                  "dotfiles at the server. If the history ever held a credential, rotate it.",
    "/server-status": "Turn the status handler off on the public server, or restrict it to the "
                      "local network and require authentication.",
    "/phpinfo.php": "Remove /phpinfo.php from the web root; it is a diagnostic, not content.",
    "/swagger.json": "Publish the API description only where authenticated clients can read it.",
}

BYPASS_MEANING = ("The path answers with content to a request the server refuses a plain one, so "
                  "anyone can read what it holds without the credentials the refusal was there to "
                  "require.")


def _reproduction(finding: dict, by_id: dict) -> dict:
    """The request as it was actually sent, so a reader can send it again themselves.

    It is read out of the stored exchange and never rebuilt from the finding: a request assembled
    from what the finding says would be a plausible request, and a report that prints a plausible
    request instead of the real one teaches the client to trust a reproduction that may not
    reproduce anything. Where no exchange is stored, it says so.
    """
    ids = [int(item["id"]) for item in finding.get("evidence") or []]
    if not ids:
        return {"available": False, "why": "no_exchange"}
    row = by_id.get(ids[0]) or {}
    if not row:
        return {"available": False, "why": "no_exchange"}
    try:
        from scopeproof.httpclient import redact_headers
        from scopeproof.report import redact_body
    except Exception:  # noqa: BLE001 - the vendor tree is always beside us, but never assume
        redact_headers = lambda pairs: pairs  # noqa: E731
        redact_body = lambda body: body  # noqa: E731
    try:
        pairs = json.loads(row.get("req_headers") or "[]")
    except ValueError:
        pairs = []
    headers = [str(name) + ": " + str(value) for name, value in redact_headers(pairs)]
    body = redact_body(row.get("req_body") or "")
    return {"available": True, "exchange_id": ids[0], "method": row.get("method"),
            "url": row.get("url"), "request_line": str(row.get("method") or "GET") + " " +
            str(row.get("url") or "") + " HTTP/1.1",
            "headers": headers, "body": body,
            "status": row.get("status"), "ts": row.get("ts"),
            "final_url": row.get("final_url") if row.get("final_url") != row.get("url") else ""}


def _repro_markdown(finding: dict, L: dict) -> list:
    """The reproduction as copyable blocks: the request, then the line that proves the answer."""
    repro = finding.get("reproduction") or {}
    out = ["**" + L["repro"] + "**", ""]
    if not repro.get("available"):
        out.extend([L["repro_missing"], ""])
        return out
    out.extend([L["repro_send"], "", "```http", str(repro.get("request_line"))])
    out.extend(repro.get("headers") or [])
    body = str(repro.get("body") or "")
    if body:
        out.extend(["", body])
    out.extend(["```", ""])
    proof = (finding.get("quote_text") or _safe_quote_text(finding.get("quote"))[0]).strip()
    out.extend([L["repro_proof"] + " " + str(repro.get("status")) + ":", "", "```http",
                proof or L["repro_no_line"], "```"])
    if repro.get("final_url"):
        out.extend(["", L["repro_after"] + " " + str(repro["final_url"]) + "."])
    out.append("")
    return out


def _repro_html(finding: dict, L: dict) -> str:
    """The same two blocks for the page, still selectable and copyable as text."""
    repro = finding.get("reproduction") or {}
    if not repro.get("available"):
        return ("<div class='repro'><h4>" + _esc(L["repro"]) + "</h4><p>"
                + _esc(L["repro_missing"]) + "</p></div>")
    request = [str(repro.get("request_line"))] + list(repro.get("headers") or [])
    body = str(repro.get("body") or "")
    if body:
        request.extend(["", body])
    proof = ((finding.get("quote_text") or _safe_quote_text(finding.get("quote"))[0]).strip()
             or L["repro_no_line"])
    after = ("<p>" + _esc(L["repro_after"]) + " <code>" + _esc(str(repro["final_url"]))
             + "</code>.</p>" if repro.get("final_url") else "")
    return ("<div class='repro'><h4>" + _esc(L["repro"]) + "</h4><p>" + _esc(L["repro_send"])
            + "</p><pre dir='ltr'>" + _esc("\n".join(request)) + "</pre><p>"
            + _esc(L["repro_proof"]) + " <strong>" + _esc(str(repro.get("status"))) + "</strong>:"
            + "</p><pre dir='ltr'>" + _esc(proof) + "</pre>" + after + "</div>")


def _safe_quote_text(quote: str) -> tuple:
    """The quote as the report may print it, and whether anything was withheld.

    A finding's quote has to appear verbatim in the stored exchange, so the store cannot hold a
    masked version. The report can, and must: a client report is read by people who did not run
    the test, and a password printed in the PoC section leaks the thing the finding is about. The
    value keeps its length and a hash, so the client can still match it against their own secret.
    """
    text = str(quote or "")
    try:
        from scopeproof.report import redact_body
    except Exception:  # noqa: BLE001 - the vendor tree is always beside us, but never assume
        return text, text.rstrip().endswith("=")
    masked = redact_body(text)
    return masked, (masked != text) or text.rstrip().endswith("=")


def _meaning(finding: dict, lang: str = "en") -> str:
    """The consequence, in plain words, in the language the report is written in.

    Check names, paths, header names and URLs stay as they are: they are names, and translating a
    name makes it wrong. Only the sentence around them is translated.
    """
    stated = " ".join(str(finding.get("inference") or "").split())
    title = " ".join(str(finding.get("title") or "").split())
    path = urllib.parse.urlsplit(str(finding.get("url") or "")).path or ""
    check = str(finding.get("check_id") or "")
    if lang == "ar":
        if path in PATH_MEANINGS_AR:
            return PATH_MEANINGS_AR[path]
        if path.endswith((".zip", ".tar", ".gz", ".sql", ".bak")):
            return ("أرشيف أو نسخة قاعدة بيانات في جذر الموقع هو التطبيق كله أو بياناته في تنزيل "
                    "واحد.")
        if check in ("web-access-bypass", "web-path-bypass") or "where the baseline answered" in title:
            return BYPASS_MEANING_AR
        if check in CHECK_MEANINGS_AR:
            return CHECK_MEANINGS_AR[check]
    if stated and stated != title:
        return stated
    if path in PATH_MEANINGS:
        return PATH_MEANINGS[path]
    if path.endswith((".zip", ".tar", ".gz", ".sql", ".bak")):
        return ("An archive or a database dump in the web root is the whole application or its "
                "data in one download.")
    if check in ("web-access-bypass", "web-path-bypass") or "where the baseline answered" in title:
        return BYPASS_MEANING
    return CHECK_MEANINGS.get(check, "")


def _action(finding: dict, lang: str = "en") -> str:
    """What to do about it, in the report's language, with the same rule on names."""
    stated = str(finding.get("remediation") or "").strip()
    path = urllib.parse.urlsplit(str(finding.get("url") or "")).path or ""
    check = str(finding.get("check_id") or "")
    if lang == "ar":
        if path in PATH_ACTIONS_AR and (check.startswith(("web-exposed", "active-exposed"))
                                        or "where the baseline answered" in str(finding.get("title"))):
            return PATH_ACTIONS_AR[path]
        if check in CHECK_ACTIONS_AR:
            return CHECK_ACTIONS_AR[check]
    if stated:
        return stated
    if path in PATH_ACTIONS and check.startswith(("web-exposed", "active-exposed")):
        return PATH_ACTIONS[path]
    return CHECK_ACTIONS.get(check, "")


def _client_reason(row: dict) -> str:
    """One sentence a client can act on, for an entry that did not run.

    The stored reason is the engine's own account and can carry a tool's error text. A report is
    read by the client, so the reason is translated into what it means for them and the raw text
    stays in the run log where the tester reads it.
    """
    reason = " ".join(str(row.get("reason") or "").split())
    if reason.startswith("ToolFailed"):
        return ("The scanning tool did not start on the testing machine, so this entry did not "
                "run. The tool's own error is in the run log.")
    if "needs target_kind in domain" in reason:
        return "This entry only applies to a bare domain name; the target was a URL."
    if "needs records from" in reason:
        owner = reason.split("needs records from", 1)[1].split(",", 1)[0].strip()
        return "It needs the results of " + owner + ", which did not run."
    if str(row.get("status")) == "not_applicable":
        return "It does not apply to this kind of target."
    first = reason.split(". ", 1)[0].strip()
    if not first:
        return "It did not run, and no reason was recorded."
    return first if first.endswith(".") else first + "."


def _impact(finding: dict) -> tuple:
    """How much the evidence says was actually handed over, from the exchanges the finding cites.

    Severity says how bad the weakness is. Impact says what the response really contained, which is
    what a reader needs to choose between two findings of the same severity: a page that returned a
    credential outranks a page that answered 200 with nothing in it, and both outrank a finding whose
    traffic was a redirect or a refusal.
    """
    quote = str(finding.get("quote") or "")
    if "withheld" in quote or "looks like a credential" in quote:
        return 0, "credential_in_response"
    statuses = [int(item.get("status") or 0) for item in finding.get("evidence") or []]
    if any(status == 200 for status in statuses):
        return 1, "content_served"
    if statuses:
        return 2, "no_content_served"
    return 3, "tool_record_only"


def _next_step(findings: list) -> dict:
    """One line at the top: whether the reader has to act today, and on what."""
    urgent = [item for item in findings if item.get("severity") in ("critical", "high")]
    if urgent:
        names = ", ".join(str(item.get("url") or "") for item in urgent[:3])
        return {"kind": "act",
                "line": (str(len(urgent)) + " finding(s) need action now: they are reachable "
                         "without credentials (" + names + "). Fix them before the next release, "
                         "then ask for a re-test of the same paths.")}
    medium = [item for item in findings if item.get("severity") == "medium"]
    if medium:
        return {"kind": "plan",
                "line": (str(len(medium)) + " finding(s) should be scheduled in the next "
                         "maintenance window; none of them is urgent on its own. The coverage "
                         "section says what was not read.")}
    if findings:
        return {"kind": "plan", "line": ("Nothing here needs action today; the findings are low "
                                        "and listed with their evidence.")}
    return {"kind": "none",
            "line": ("Nothing was found that this run could prove. That is not a statement that "
                     "the system is secure: the coverage section says what was read and what was "
                     "not.")}


def _coverage(audit_path: Path) -> dict:
    """What the run tried, from its own audit chain: requests made, and what the gate refused.

    A check that ran and found nothing leaves only its exchange, so the count of requests is the
    honest measure of how much of the target was read. A refusal is part of the record too: it says
    what was attempted and not done.
    """
    counts = {"requests": 0, "refused": 0, "recorded": None}
    if not audit_path.is_file():
        return counts
    try:
        for line in audit_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            event = str(row.get("event") or "")
            if event == "request":
                counts["requests"] += 1
            elif event == "gate" and not (row.get("decision") or {}).get("allowed", True):
                counts["refused"] += 1
    except OSError:
        return counts
    return counts


def _host(url) -> str:
    """The host a URL names, without the scheme or path."""
    text = str(url or "")
    if "://" not in text:
        return ""
    return text.split("://", 1)[1].split("/", 1)[0]


def _digest(path: str) -> str:
    try:
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        return ""


def _content_digest(store) -> str:
    """A digest of the evidence itself, for when the evidence is rows and not a file.

    Same purpose as the file digest: the report carries a number a reader can recompute from the
    store, so a store edited after the export no longer matches the document.
    """
    digest = hashlib.sha256()
    for query in ("SELECT * FROM exchanges ORDER BY id",
                  "SELECT * FROM findings ORDER BY id",
                  "SELECT * FROM finding_versions ORDER BY finding_id, version"):
        try:
            rows = store._conn.execute(query).fetchall()  # noqa: SLF001
        except Exception:  # noqa: BLE001 - an older store may lack a table; the digest says so
            continue
        for row in rows:
            digest.update(repr(sorted(dict(row).items())).encode("utf-8", "replace"))
    return digest.hexdigest()


def _inventory(store, engagement: str) -> list:
    try:
        rows = store._conn.execute(  # noqa: SLF001
            "SELECT method, url FROM inventory WHERE engagement_id=? ORDER BY id",
            (engagement,)).fetchall()
    except Exception:
        return []
    return [dict(row) for row in rows]


def to_markdown(report: dict) -> str:
    L = report["labels"]
    lines = ["# " + L["title"], ""]
    lines.append("| " + L["engagement"] + " | " + _engagement_label(report) + " |")
    lines.append("| --- | --- |")
    lines.append("| " + L["targets"] + " | " + (", ".join(report.get("targets") or []) or "—") + " |")
    lines.append("| " + L["generated"] + " | " + report["generated_at"] + " |")
    lines.append("| " + L["store"] + " | `" + report["store"] + "` |")
    lines.append("| sha256 | `" + report["store_sha256"] + "` |")
    lines.append("")
    lines.append("**" + L["integrity"] + "**: " +
                 (L["integrity_ok"] if report["integrity"]["ok"] else
                  L["integrity_bad"] + str(report["integrity"]["why"]) +
                  (", links that do not resolve: " + ", ".join(report["integrity"]["broken_links"])
                   if report["integrity"]["broken_links"] else "")))
    lines.append("")
    step = report.get("next_step") or {}
    if step.get("line"):
        lines.append("**" + L["next_step"] + "**: " + str(step["line"]))
        lines.append("")
    lines.append("## " + L["summary"])
    lines.append("")
    lines.append("- " + L["exchanges"] + ": " + str(report["exchanges"]))
    lines.append("- " + L["findings"] + ": " + str(len(report["findings"])))
    lines.append("- " + L["unbacked"] + ": " + str(len(report["unbacked"])))
    if report["assets"]:
        lines.append("- " + L["assets"] + ": " + str(len(report["assets"])))
    by_severity = report.get("counts", {}).get("by_severity") or {}
    if by_severity:
        lines.append("- " + L["by_severity"] + ": " + ", ".join(
            name + " " + str(count) for name, count in by_severity.items() if count))
    lines.append("")
    lines.append("## " + L["findings"])
    lines.append("")
    if not report["findings"]:
        lines.append(L["none"])
    for finding in report["findings"]:
        lines.append("### " + str(finding["title"]))
        lines.append("")
        lines.append("| | |")
        lines.append("| --- | --- |")
        if finding.get("check_name"):
            lines.append("| " + L["check_name"] + " | " + str(finding["check_name"]) + " |")
            if finding.get("cwe"):
                lines.append("| " + L["weakness"] + " | " + str(finding["cwe"]) + " |")
        else:
            lines.append("| " + L["check"] + " | `" + str(finding["check_id"]) + "` |")
        lines.append("| " + L["severity"] + " | " + str(finding["severity"]) + " |")
        lines.append("| " + L["proof"] + " | " + str(finding["proof_level"]) + " |")
        if finding.get("impact_why"):
            lines.append("| " + L["impact"] + " | " +
                         str(L.get("impact_" + str(finding["impact_why"]), "")) + " |")
        lines.append("| " + L["url"] + " | `" + str(finding["url"]) + "` |")
        lines.append("| " + L["backed"] + " | " + (", ".join(
            L["exchange_word"] + " " + str(item["id"]) + " (" + str(item["status"]) + ")"
            for item in finding["evidence"]) or
            ("the " + str(finding.get("tool_run")) + " tool run in this store")) + " |")
        lines.append("")
        if finding.get("quote"):
            quote_text = finding.get("quote_text") or _safe_quote_text(finding["quote"])[0]
            for line in quote_text.splitlines():
                lines.append("> " + line)
            if finding.get("quote_withheld") or str(finding["quote"]).rstrip().endswith("="):
                lines.append(">")
                lines.append("> " + L["withheld"])
            lines.append("")
        # the meaning and the reproduction belong to every finding that has evidence, whether or
        # not the engine wrote an inference line of its own
        meaning = finding.get("meaning_text") or _meaning(finding)
        if meaning:
            lines.append("**" + L["meaning"] + "**: " + meaning)
            lines.append("")
        lines.extend(_repro_markdown(finding, L))
        action = finding.get("action_text") or _action(finding)
        if action:
            lines.append("**" + L["action"] + "**: " + action)
            lines.append("")
    lines.append("## " + L["unbacked"])
    lines.append("")
    if not report["unbacked"]:
        lines.append(L["none"])
    for entry in report["unbacked"]:
        lines.append("- **" + str(entry["title"]) + "** (`" + str(entry["check_id"]) + "`, " +
                     str(entry["severity"]) + ") — " + L["reason"] + ": " + str(entry["reason"]))
    lines.append("")
    if report["assets"]:
        lines.append("## " + L["assets"])
        lines.append("")
        for asset in report["assets"]:
            lines.append("- `" + str(asset["method"]) + " " + str(asset["url"]) + "`" +
                         ("" if asset["backed"] else " — " + L["unbacked"]))
        lines.append("")
    lines.append("## " + L["coverage"])
    lines.append("")
    coverage = report.get("coverage") or {}
    checks = report.get("checks") or {}
    if checks.get("recorded"):
        lines.append("- " + L["checks_attempted"] + ": " + str(checks.get("total", 0)))
        lines.append("- " + L["checks_ran"] + ": " + str(checks.get("ran", 0)))
        if checks.get("not_applicable"):
            lines.append("- " + L["checks_na"] + ": " + str(checks["not_applicable"]))
        if checks.get("not_run"):
            lines.append("- " + L["checks_not_run"] + ": " + str(checks["not_run"]))
    if coverage.get("requests") is not None:
        lines.append("- " + L["coverage_requests"] + ": " + str(coverage.get("requests", 0)))
        lines.append("- " + L["coverage_refused"] + ": " + str(coverage.get("refused", 0)))
        lines.append("")
    if checks.get("recorded"):
        for entry in checks.get("entries") or []:
            if str(entry.get("status")) in ("not_run", "not_applicable"):
                lines.append("- `" + str(entry.get("check_id")) + "` — " + str(entry.get("title")) +
                             ": " + _client_reason(entry))
        lines.append("")
    lines.append(L["coverage_line"])
    lines.append("")
    if report.get("tool_runs"):
        lines.append("## Tools run")
        lines.append("")
        for run in report["tool_runs"]:
            lines.append("- `" + str(run["tool"]) + "` run " + str(run["id"]) + ": " +
                         str(run["record_count"]) + " record(s), " + str(run["kept"]) +
                         " kept against the run" +
                         ("" if run["backed"] else " - the store kept none of them"))
            for service in run.get("services") or []:
                lines.append("  - port " + str(service["port"]) + " " + str(service["state"]) +
                             ": " + str(service["product"]) +
                             ((" " + str(service["version"])) if service.get("version") else
                              " (no version read)"))
        lines.append("")
    return "\n".join(lines)


def to_html(report: dict) -> str:
    """The same document as a page. Arabic flips the direction; values stay left to right."""
    direction = "rtl" if report["lang"] == "ar" else "ltr"
    L = report["labels"]
    rows = []
    for finding in report["findings"]:
        rows.append(
            "<section class='finding'><h3>" + _esc(finding["title"]) + "</h3>"
            + ("<dl><dt>" + L["check_name"] + "</dt><dd>" + _esc(str(finding["check_name"])) + "</dd>"
               + ("<dt>" + L["weakness"] + "</dt><dd>" + _esc(str(finding["cwe"])) + "</dd>"
                  if finding.get("cwe") else "")
               if finding.get("check_name") else
               "<dl><dt>" + L["check"] + "</dt><dd class='mono'>"
               + _esc(str(finding["check_id"])) + "</dd>")
            + "<dt>" + L["severity"] + "</dt><dd><span class='sev sev-" +
            _esc(str(finding["severity"])) + "'>" + _esc(str(finding["severity"])) + "</span>" +
            "</dd><dt>" + L["proof"] + "</dt><dd>" + _esc(str(finding["proof_level"])) +
            "</dd><dt>" + L["impact"] + "</dt><dd>" +
            _esc(str(L.get("impact_" + str(finding.get("impact_why")), ""))) +
            "</dd><dt>" + L["url"] + "</dt><dd class='mono'>" + _esc(str(finding["url"])) +
            "</dd><dt>" + L["backed"] + "</dt><dd>" + ", ".join(
                L["exchange_word"] + " " + str(item["id"]) for item in finding["evidence"]) +
            "</dd></dl>"
            + ("<blockquote>" + _esc(finding.get("quote_text")
                                     or _safe_quote_text(finding.get("quote"))[0])
               + ("<p class='withheld'>" + _esc(L["withheld"]) + "</p>"
                  if (finding.get("quote_withheld")
                      or str(finding["quote"]).rstrip().endswith("=")) else "")
               + "</blockquote>" if finding.get("quote") else "")
            + ("<p class='meaning'><strong>" + _esc(L["meaning"]) + "</strong>: "
               + _esc(finding.get("meaning_text") or _meaning(finding)) + "</p>"
               if (finding.get("meaning_text") or _meaning(finding)) else "")
            + ("<p class='action'><strong>" + _esc(L["action"]) + "</strong>: "
               + _esc(finding.get("action_text") or _action(finding)) + "</p>"
               if (finding.get("action_text") or _action(finding)) else "")
            + _repro_html(finding, L)
            + "</section>")
    unbacked = "".join("<li><strong>" + _esc(str(entry["title"])) + "</strong> (" +
                       _esc(str(entry["check_id"])) + ", " + _esc(str(entry["severity"])) +
                       ") — " + L["reason"] + ": " + _esc(str(entry["reason"])) + "</li>"
                       for entry in report["unbacked"])
    integrity = (L["integrity_ok"] if report["integrity"]["ok"] else
                 L["integrity_bad"] + _esc(str(report["integrity"]["why"])))
    checks = report.get("checks") or {}
    checks_list = ""
    if checks.get("recorded"):
        parts = ["<li>" + _esc(L["checks_attempted"]) + ": " + str(checks.get("total", 0)) + "</li>",
                 "<li>" + _esc(L["checks_ran"]) + ": " + str(checks.get("ran", 0)) + "</li>"]
        if checks.get("not_applicable"):
            parts.append("<li>" + _esc(L["checks_na"]) + ": " + str(checks["not_applicable"]) + "</li>")
        if checks.get("not_run"):
            parts.append("<li>" + _esc(L["checks_not_run"]) + ": " + str(checks["not_run"]) + "</li>")
        parts.append("</ul><ul>")
        for entry in checks.get("entries") or []:
            if str(entry.get("status")) in ("not_run", "not_applicable"):
                parts.append("<li><span class='mono'>" + _esc(str(entry.get("check_id"))) + "</span> — "
                             + _esc(str(entry.get("title"))) + ": "
                             + _esc(_client_reason(entry)) + "</li>")
        checks_list = "<ul>" + "".join(parts[:-1]) + parts[-1] + "</ul>"
    assets_line = ("<li>" + _esc(L["assets"]) + ": " + str(len(report["assets"])) + "</li>"
                   if report["assets"] else "")
    by_severity = report.get("counts", {}).get("by_severity") or {}
    severity_line = ("<li>" + _esc(L["by_severity"]) + ": " + _esc(", ".join(
        name + " " + str(count) for name, count in by_severity.items() if count)) + "</li>"
        if any(by_severity.values()) else "")
    return f"""<!doctype html>
<html lang="{report['lang']}" dir="{direction}">
<head><meta charset="utf-8"><title>{_esc(L['title'])}</title>
<style>
 body{{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;line-height:1.55}}
 .mono,code{{font-family:ui-monospace,monospace;font-size:.9em}}
 table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.4rem;text-align:start}}
 dl{{display:grid;grid-template-columns:auto 1fr;gap:.2rem 1rem}}
 dt{{font-weight:600}}dd{{margin:0}}
 blockquote{{border-inline-start:3px solid #999;margin:.6rem 0;padding-inline-start:.8rem;color:#333}}
 .bad{{color:#a00}} .ok{{color:#060}}
 .next{{background:#f4f7fb;border-inline-start:4px solid #2d6cdf;padding:.6rem .8rem;margin:1rem 0}}
 .sev{{display:inline-block;padding:.05rem .5rem;border-radius:1rem;font-size:.85em;
      font-weight:600;text-transform:uppercase;letter-spacing:.02em}}
 .sev-critical{{background:#7a0b0b;color:#fff}} .sev-high{{background:#c0392b;color:#fff}}
 .sev-medium{{background:#e0a800;color:#231a00}} .sev-low{{background:#dfe6e9;color:#2d3436}}
 .sev-info{{background:#eef1f2;color:#2d3436}}
 .finding{{border-top:1px solid #e4e4e4;padding-top:.6rem;margin-top:1.4rem}}
 .meaning{{margin:.6rem 0 .2rem}} .action{{margin:.2rem 0 0}}
 .repro{{margin:1rem 0 .4rem;border-left:3px solid #d9dde3;padding:.2rem 0 .2rem .9rem}}
 .repro h4{{margin:.2rem 0 .4rem;font-size:.95rem;text-transform:uppercase;letter-spacing:.04em}}
 .repro pre{{background:#f6f7f9;border:1px solid #e3e6ea;padding:.6rem .7rem;overflow-x:auto;
  white-space:pre-wrap;word-break:break-word}}
 .withheld{{font-style:italic;color:#555;margin:.2rem 0 0}}
 h1{{margin-bottom:.4rem}} h2{{margin-top:2rem;border-bottom:1px solid #eee;padding-bottom:.2rem}}
</style></head>
<body>
<h1>{_esc(L['title'])}</h1>
<p class="next"><strong>{_esc(L['next_step'])}</strong>: {_esc(str((report.get('next_step') or {}).get('line') or ''))}</p>
<p><strong>{_esc(L['engagement'])}</strong>: {_esc(_engagement_label(report))}<br>
<strong>{_esc(L['targets'])}</strong>: {_esc(', '.join(report.get('targets') or []) or '—')}<br>
<strong>{_esc(L['generated'])}</strong>: {_esc(report['generated_at'])}<br>
<strong>{_esc(L['store'])}</strong>: <span class="mono">{_esc(report['store'])}</span><br>
<strong>sha256</strong>: <span class="mono">{_esc(report['store_sha256'])}</span></p>
<p class="{'ok' if report['integrity']['ok'] else 'bad'}"><strong>{_esc(L['integrity'])}</strong>: {integrity}</p>
<h2>{_esc(L['summary'])}</h2>
<ul><li>{_esc(L['exchanges'])}: {report['exchanges']}</li>
<li>{_esc(L['findings'])}: {len(report['findings'])}</li>
<li>{_esc(L['unbacked'])}: {len(report['unbacked'])}</li>
{assets_line}{severity_line}</ul>
<h2>{_esc(L['findings'])}</h2>
{''.join(rows) or '<p>' + _esc(L['none']) + '</p>'}
<h2>{_esc(L['unbacked'])}</h2>
<ul>{unbacked or '<li>' + _esc(L['none']) + '</li>'}</ul>
<h2>{_esc(L['coverage'])}</h2>
{checks_list}
<ul><li>{_esc(L['coverage_requests'])}: {(report.get('coverage') or {}).get('requests', 0)}</li>
<li>{_esc(L['coverage_refused'])}: {(report.get('coverage') or {}).get('refused', 0)}</li></ul>
<p>{_esc(L['coverage_line'])}</p>
</body></html>
"""


def _esc(text: str) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


# ---- the engine's own store: the JSON the RunEngine flushes beside the run -----------

def _load_engine_store(store_path: str):
    """The engine's flushed evidence, restored and verified before anything is read from it.

    A tampered file is refused at the load, with the link that broke: an edited store does not
    become a report that looks intact, it becomes no report and a reason.
    """
    from .evidence.store import EvidenceStore

    source = Path(store_path)
    if not source.is_file():
        raise ReportRefused("no engine evidence file at " + str(source))
    root = source.parent
    store = EvidenceStore.restore(root, source=source)
    ok, broken_at = store.verify_chain()
    if not ok:
        raise ReportRefused("engine evidence chain broken at entry " + str(broken_at))
    content_ok, why = store.verify_content()
    if not content_ok:
        raise ReportRefused("engine evidence content mismatch: " + str(why))
    store.check_renderable()
    return store


def _engine_reproduction(exchange_row: dict) -> dict:
    """The request as the engine actually sent it, with secrets masked, or the honest no."""
    headers_in = exchange_row.get("headers") or {}
    body = ""
    body_ref = str(exchange_row.get("body_ref") or "")
    if body_ref:
        try:
            body = Path(body_ref).read_text(encoding="utf-8", errors="replace")[:4000]
        except OSError:
            body = ""
    try:
        from scopeproof.httpclient import redact_headers
        from scopeproof.report import redact_body
    except Exception:  # noqa: BLE001 - the vendor tree is always beside us, but never assume
        redact_headers = lambda pairs: pairs  # noqa: E731
        redact_body = lambda body: body  # noqa: E731
    headers = [str(name) + ": " + str(value) for name, value in
               redact_headers([(k, v) for k, v in headers_in.items()])]
    return {"available": True, "exchange_id": str(exchange_row.get("id") or ""),
            "method": exchange_row.get("method"), "url": exchange_row.get("url"),
            "request_line": str(exchange_row.get("method") or "GET") + " " +
                            str(exchange_row.get("url") or "") + " HTTP/1.1",
            "headers": headers, "body": redact_body(body),
            "status": exchange_row.get("status"), "ts": exchange_row.get("ts"),
            "final_url": ""}


def build_engine_store(store_path: str, engagement: str | None = None, lang: str = "en") -> dict:
    """A client-facing report from the engine's own evidence file.

    Same rules as `build`: a finding prints only when its facts bind stored exchanges, the chain
    is verified now, not trusted from the flush, and a finding whose evidence does not resolve
    lands in the unbacked section with its reason. The words come from the finding itself
    (reason, and the facts bound to it), because the engine store has no check ids.
    """
    from .evidence.store import ReportRefused as EngineRefused  # noqa: F401 - re-raised below

    lang = lang if lang in LABELS else "en"
    store = _load_engine_store(store_path)
    # the store holds dataclass records; the report reads dicts, and vars() gives the rows
    # the same shape a flush writes to disk
    exchange_rows = [vars(row) for row in store.exchanges.values()]
    finding_rows = [vars(row) for row in store.findings.values()]
    run_ids = sorted({row["run_id"] for row in exchange_rows} |
                     {row["run_id"] for row in finding_rows})
    if engagement:
        run_ids = [item for item in run_ids if item == engagement]
    by_id = {row["id"]: row for row in exchange_rows}
    findings, unbacked, assets = [], [], []
    exchanges_total = 0
    for name in run_ids:
        rows = [row for row in exchange_rows if row["run_id"] == name]
        exchanges_total += len(rows)
        urls = {str(row.get("url") or "") for row in rows}
        for item in rows:
            assets.append({"url": str(item.get("url") or ""), "method": item.get("method"),
                           "backed": str(item.get("url") or "") in urls})
        for finding in (row for row in finding_rows if row["run_id"] == name):
            facts = [store.facts[fact_id] for fact_id in finding["fact_ids"]
                     if fact_id in store.facts]
            bindings = [b for fact in facts for b in store.evidence_for(fact.id)]
            resolved = [b for b in bindings if b.exchange_id in by_id]
            evidence = [{"id": b.exchange_id, "url": by_id[b.exchange_id].get("url"),
                         "status": by_id[b.exchange_id].get("status")} for b in resolved]
            statement = " ".join(" ".join(str(fact.statement or "").split()) for fact in facts).strip()
            inference = next((" ".join(str(fact.statement or "").split())
                              for fact in facts if fact.kind == "inference"), "")
            quote = resolved[0].quote if resolved else ""
            if not resolved:
                entry = {"id": finding["id"], "engagement": name, "check_id": None,
                         "check_name": None, "cwe": None, "title": finding["title"],
                         "severity": finding["severity"], "url": None,
                         "proof_level": (facts[0].proof_level if facts else None),
                         "quote": quote, "fact": statement, "inference": inference,
                         "remediation": finding["reason"], "evidence": []}
                entry["reason"] = finding["reason"] or "no bound evidence recorded"
                entry["broken"] = bool(finding["fact_ids"]) and not resolved
                unbacked.append(entry)
                continue
            entry = {"id": finding["id"], "engagement": name, "check_id": None,
                     "check_name": None, "cwe": None, "title": finding["title"],
                     "severity": finding["severity"], "url": evidence[0].get("url"),
                     "proof_level": (facts[0].proof_level if facts else None),
                     "quote": quote, "fact": statement, "inference": inference,
                     "remediation": finding["reason"], "evidence": evidence}
            entry["reproduction"] = _engine_reproduction(by_id[resolved[0].exchange_id])
            entry["quote_text"], entry["quote_withheld"] = _safe_quote_text(entry.get("quote"))
            entry["meaning_text"] = _meaning(entry, lang)
            entry["action_text"] = _action(entry, lang)
            findings.append(entry)
    rank = {name: index for index, name in enumerate(SEVERITIES)}
    for item in findings:
        item["impact"], item["impact_why"] = _impact(item)
    findings.sort(key=lambda item: (rank.get(str(item.get("severity")), len(SEVERITIES)),
                                    item["impact"], str(item.get("title") or "")))
    return {"lang": lang, "labels": LABELS[lang],
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "store": str(store_path),
            "store_sha256": _digest(store_path) or _content_digest_engine(store),
            "store_digest_kind": "file" if _digest(store_path) else "content",
            "engagements": run_ids, "exchanges": exchanges_total,
            "findings": findings, "unbacked": unbacked, "assets": assets,
            "tool_runs": [],
            "targets": sorted({_host(row.get("url")) for row in exchange_rows
                               if _host(row.get("url"))}),
            "coverage": {}, "checks": {}, "next_step": _next_step(findings),
            "counts": {"by_severity": {name: sum(1 for item in findings
                                                 if item.get("severity") == name)
                                       for name in SEVERITIES}},
            "integrity": {"chain_ok": bool(store.verify_chain()[0] and store.verify_content()[0]),
                          "why": ("the engine evidence chain and its sealed content, "
                                  "recomputed at export time"),
                          "broken_links": [],
                          "ok": bool(store.verify_chain()[0] and store.verify_content()[0])}}


def _content_digest_engine(store) -> str:
    """The store's content hash when the flush was written in memory only."""
    import json as _json

    blob = _json.dumps(store.to_dict(), sort_keys=True, ensure_ascii=False, default=str)
    return "sha256:" + hashlib.sha256(blob.encode()).hexdigest()


# ---- PDF -----------------------------------------------------------------------------

class _Pdf:
    """The report as a PDF, built with reportlab, one page flow, no invented numbers."""

    def __init__(self, report: dict) -> None:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle
        from reportlab.lib.units import mm

        self.report = report
        self.L = report.get("labels") or LABELS[report.get("lang", "en")]
        self.pagesize = A4
        self.margin = 18 * mm
        self.base = ParagraphStyle("base", fontName="Helvetica", fontSize=9.5, leading=13.5)
        self.title_style = ParagraphStyle("title", parent=self.base, fontSize=17, leading=22,
                                          spaceAfter=6)
        self.h2 = ParagraphStyle("h2", parent=self.base, fontSize=13, leading=17, spaceBefore=12,
                                 spaceAfter=4)
        self.h3 = ParagraphStyle("h3", parent=self.base, fontSize=11, leading=15, spaceBefore=8,
                                 spaceAfter=3)
        self.mono = ParagraphStyle("mono", parent=self.base, fontName="Courier", fontSize=8,
                                   leading=11, backColor="#f4f4f4", borderPadding=3)
        self.small = ParagraphStyle("small", parent=self.base, fontSize=8, leading=11,
                                    textColor="#444444")

    def story(self) -> list:
        from reportlab.platypus import Paragraph, Spacer, HRFlowable

        report = self.report
        out: list = [Paragraph(_esc(_pdf_title(report)), self.title_style),
                     Paragraph(_esc(_pdf_subtitle(report)), self.small),
                     HRFlowable(width="100%", thickness=0.6, spaceAfter=8)]
        counts = report.get("counts", {}).get("by_severity") or {}
        if counts:
            line = " · ".join(name + ": " + str(count) for name, count in counts.items() if count)
            out.append(Paragraph(_esc(line), self.base))
        integrity = report.get("integrity") or {}
        if integrity:
            verdict = "ok" if integrity.get("chain_ok") else ("unknown" if
                                                             integrity.get("chain_ok") is None
                                                             else "BROKEN")
            out.append(Paragraph(_esc(self.L.get("integrity", "Integrity")) + ": " + verdict +
                                 " — " + _esc(str(integrity.get("why") or "")), self.small))
        out.append(Spacer(1, 6))
        findings = report.get("findings") or []
        if findings:
            out.append(Paragraph(_esc(self.L.get("findings_title", "Findings")), self.h2))
            for index, finding in enumerate(findings, start=1):
                out.extend(_pdf_finding(self, finding, index))
        unbacked = report.get("unbacked") or []
        if unbacked:
            out.append(Paragraph(_esc(self.L.get("unbacked_title", "Leads without traffic")),
                                 self.h2))
            for finding in unbacked:
                out.append(Paragraph(_esc(str(finding.get("title") or "")), self.h3))
                out.append(Paragraph(_esc(str(finding.get("reason") or "")), self.base))
        if not findings and not unbacked:
            out.append(Paragraph(_esc(self.L.get("no_findings", "No findings recorded.")),
                                 self.base))
        return out

    def write(self, target) -> str:
        from reportlab.platypus import SimpleDocTemplate

        doc = SimpleDocTemplate(str(target), pagesize=self.pagesize,
                                leftMargin=self.margin, rightMargin=self.margin,
                                topMargin=self.margin, bottomMargin=self.margin,
                                title=_pdf_title(self.report), author="Saqr AI")
        doc.build(self.story())
        return str(target)


def _pdf_title(report: dict) -> str:
    engagements = ", ".join(str(item) for item in report.get("engagements") or []) or "run"
    return "Saqr AI — Security Report (" + engagements + ")"


def _pdf_subtitle(report: dict) -> str:
    parts = ["generated " + str(report.get("generated_at") or ""),
             "exchanges: " + str(report.get("exchanges") or 0),
             "findings: " + str(len(report.get("findings") or [])),
             "store: " + str(report.get("store") or "")]
    return " · ".join(parts)


def _pdf_finding(pdf, finding: dict, index: int) -> list:
    from reportlab.platypus import Paragraph, Spacer

    out = [Paragraph(_esc(f"{index}. [{str(finding.get('severity') or 'info').upper()}] "
                          + str(finding.get("title") or "")), pdf.h3)]
    if finding.get("url"):
        out.append(Paragraph(_esc(str(finding["url"])), pdf.small))
    meaning = str(finding.get("meaning_text") or finding.get("inference")
                  or finding.get("fact") or "")
    if meaning:
        out.append(Paragraph(_esc(meaning), pdf.base))
    action = str(finding.get("action_text") or finding.get("remediation") or "")
    if action:
        out.append(Paragraph(_esc(pdf.L.get("action_title", "Remediation")) + ": " + action,
                             pdf.base))
    repro = finding.get("reproduction") or {}
    if repro.get("available"):
        out.append(Paragraph(_esc(pdf.L.get("repro", "Reproduction")), pdf.base))
        lines = [str(repro.get("request_line") or "")] + list(repro.get("headers") or [])
        if repro.get("body"):
            lines.extend(["", str(repro["body"])])
        out.append(Paragraph(_esc("\n".join(lines)).replace("\n", "<br/>"), pdf.mono))
    quote = str(finding.get("quote_text") or "")
    if quote:
        out.append(Paragraph(_esc(pdf.L.get("repro_proof", "Proof")) + " " +
                             _esc(str(finding.get("evidence") and
                                       finding["evidence"][0].get("status") or "")) + ":" ,
                             pdf.small))
        out.append(Paragraph(_esc(quote), pdf.mono))
    out.append(Spacer(1, 8))
    return out


def to_pdf(report: dict, target=None) -> str:
    """The document as PDF. English reports render with the built-in fonts.

    An Arabic PDF needs a shaped Arabic font, which this environment does not carry, and a
    report that prints disconnected letters is not a report: an Arabic export raises instead,
    and points at the markdown and HTML documents, which carry Arabic fully.
    """
    if report.get("lang") == "ar":
        raise ReportRefused(
            "the Arabic PDF export needs a shaped Arabic font this machine does not have; "
            "export the Arabic report as markdown or HTML, which carry Arabic fully")
    try:
        import reportlab  # noqa: F401
    except ImportError as exc:
        raise ReportRefused("the PDF export needs reportlab installed (pip install reportlab)") from exc
    target = Path(target or (Path(report.get("store") or ".") / "report.pdf"))
    target.parent.mkdir(parents=True, exist_ok=True)
    return _Pdf(report).write(target)
