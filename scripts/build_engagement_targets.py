"""Build the engagement workbook + target lists from the passive recon output.

Deliverables:
  runs/corporatetools/targets/named.txt      - the 94 hosts the policy names (authoritative)
  runs/corporatetools/targets/ephemeral.txt  - *.corporatetools.com hosts, Low cap
  runs/corporatetools/targets/wildcard.txt   - *.epik.com / *.onlineaccount.net hosts, Low cap
  runs/corporatetools/targets/refused.txt    - pattern exclusions + named-out + outside zones
  /home/z/my-project/download/SAQR_corporatetools_engagement.xlsx
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from passive_recon_corporatetools import NAMED_HOSTS, ZONES  # noqa: E402

TIERS = {
    "critical": ["2fa-enroll.corporatetools.com", "accounts.epik.com",
                 "accounts.northwestregisteredagent.com", "accounts.registeredagentsinc.com",
                 "adm.epik.com", "api.agentprocessing.com", "api-authed.epik.com",
                 "api.corporatetools.com", "api.epik.com", "comms-livechat.corporatetools.com",
                 "con-troll.epik.com", "ct-frontend.corporatetools.com",
                 "digitalwallets.corporatetools.com", "embed.securepay.onlineaccount-payments.com",
                 "esign.corporatetools.com", "iam.corporatetools.com",
                 "id.corporatetools.com", "id.epik.com", "id.northwestregisteredagent.com",
                 "id.registeredagentsinc.com", "legal-api.corporatetools.com",
                 "legal-portal.corporatetools.com", "m1.corporatetools.com",
                 "mcp.northwestregisteredagent.com", "quickpay.corporatetools.com",
                 "quickpay.northwestregisteredagent.com", "quickpay.registeredagentsinc.com",
                 "rdapd.epik.com", "securepay.onlineaccount-payments.com",
                 "stageline-api.corporatetools.com", "stageline.corporatetools.com",
                 "tokenizer.onlineaccount.net", "usersapiv2.epik.com",
                 "v2-api.corporatetools.com", "v2-chat.corporatetools.com",
                 "v2-legal.corporatetools.com", "v2-workflows-public.corporatetools.com",
                 "v2.corporatetools.com", "workflows-livechat.corporatetools.com",
                 "workflows.corporatetools.com", "www.onlineaccount.net"],
    "high": ["alpha.kc.epik.com", "alpha2.kc.epik.com", "ats.corporatetools.com",
             "beta.kc.epik.com", "builder-api.corporatetools.com",
             "builder.corporatetools.com", "cartographer.corporatetools.com",
             "chat-agent.corporatetools.com", "chat.corporatetools.com",
             "comms-email-webhooks.corporatetools.com", "ct-reports.corporatetools.com",
             "delta.kc.epik.com", "dipswitch.corporatetools.com", "epik.com",
             "epsilon.kc.epik.com", "gamma.kc.epik.com", "icarus-callbacks.corporatetools.com",
             "icarus-public.corporatetools.com", "id-1.epik.com", "id-2.epik.com",
             "mobile-messaging-api.corporatetools.com", "nameliquidate.com",
             "northwestregisteredagent.com", "notifications.corporatetools.com",
             "profiler.corporatetools.com", "rdap-whois.epik.com", "rdap.epik.com",
             "registeredagentsinc.com", "www.corporatetools.com", "www.epik.com",
             "www.northwestregisteredagent.com", "www.registeredagentsinc.com"],
    "medium": ["corp-appointment-scheduling.com", "industry-insights-api.corporatetools.com",
               "meet2.corporatetools.com", "registrar.epik.com",
               "tokenizertest.corporatetools.com", "v2-beta.corporatetools.com",
               "workflows-qa.corporatetools.com", "www.agentprocessing.com"],
    "low": ["data-map-client-docs.corporatetools.com", "docs-userapi.epik.com",
            "my.epik.com", "notifications-coverage.corporatetools.com",
            "notifications-docs.corporatetools.com", "notifications-gem.corporatetools.com",
            "scout.corporatetools.com", "static.corporatetools.com",
            "static.onlineaccount.net", "suspended.epik.com",
            "v2-api-docs.corporatetools.com"],
}
TIER_OF = {host: tier for tier, hosts in TIERS.items() for host in hosts}


def build_target_files(data: dict) -> dict:
    targets = ROOT / "runs" / "corporatetools" / "targets"
    targets.mkdir(parents=True, exist_ok=True)
    buckets = {"named": [], "ephemeral": [], "wildcard": [], "refused": []}
    for zone, row in data["zones"].items():
        classes = row["classified"]
        # the policy is the authoritative list of named assets: a host it names is
        # a target even when no certificate source ever mentioned it
        buckets["named"] += classes.get("named", []) + list(NAMED_HOSTS)
        buckets["ephemeral"] += classes.get("ephem", [])
        buckets["wildcard"] += classes.get("wild", [])
        refused = classes.get("pattern", []) + classes.get("named-out", []) \
            + classes.get("outside", [])
        buckets["refused"] += [host + "  # " + _why(host, classes) for host in refused]
    for name, hosts in buckets.items():
        (targets / (name + ".txt")).write_text(
            "\n".join(sorted(set(hosts))) + "\n", encoding="utf-8")
    return {name: len(set(hosts)) for name, hosts in buckets.items()}


def _why(host: str, classes: dict) -> str:
    if host in classes.get("pattern", []):
        return "pattern exclusion (test/staging/api-v3/at-tier)"
    if host in classes.get("named-out", []):
        return "named out of scope"
    return "outside the program's listed zones"


def build_workbook(data: dict, counts: dict, out_path: Path) -> None:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    wb.properties.creator = "Z.ai"
    head_fill = PatternFill("solid", fgColor="F2F2F2")
    bold = Font(bold=True)
    ok_green = PatternFill("solid", fgColor="E8F5E9")
    warn_red = PatternFill("solid", fgColor="FDECEA")

    def style_header(ws, ncols, row=1):
        for col in range(1, ncols + 1):
            cell = ws.cell(row=row, column=col)
            cell.font = bold
            cell.fill = head_fill
            cell.alignment = Alignment(horizontal="center", vertical="center")
        ws.freeze_panes = ws.cell(row=row + 1, column=1)

    def autosize(ws, max_width=60):
        for column_cells in ws.columns:
            length = max(len(str(cell.value or "")) for cell in column_cells)
            ws.column_dimensions[get_column_letter(column_cells[0].column)].width = \
                min(max(10, length + 2), max_width)

    # ---- sheet 1: النطاق المصرّح ------------------------------------------
    ws = wb.active
    ws.title = "النطاق المصرّح"
    ws.append(["الأصل", "سقف الخطورة", "النوع", "المصدر"])
    for host in sorted(TIER_OF):
        ws.append([host, TIER_OF[host], "web", "policy_scopes (قائمة 94 أصل)"])
    for zone in ("*.corporatetools.com", "*.epik.com", "*.onlineaccount.net"):
        ws.append([zone, "low", "wildcard", "policy_scopes"])
    style_header(ws, 4)
    autosize(ws)

    # ---- sheet 2: الاستطلاع السلبي ----------------------------------------
    ws2 = wb.create_sheet("الاستطلاع السلبي")
    ws2.append(["النطاق", "مكتشف من CT", "مسمّى بالسياسة", "عرقلي/ديف (Low)",
                "تحت wildcard (Low)", "مرفوض بنمطية", "خارج البرنامج",
                "DNS wildcard", "المصدر"])
    for zone in ZONES:
        row = data["zones"][zone]
        classes = row["classified"]
        crt = row["steps"].get("crtsh") or {}
        source = "crt.sh+certspotter" if crt.get("certspotter_fallback", {}).get("count") \
            else "crt.sh"
        if crt.get("error") and not crt.get("subdomains"):
            source = "فشل المصدر"
        ws2.append([zone, crt.get("count", 0), len(classes.get("named", [])),
                    len(classes.get("ephem", [])), len(classes.get("wild", [])),
                    len(classes.get("pattern", [])), len(classes.get("outside", [])),
                    "نعم" if row["apex_dns"].get("wildcard") else "لا", source])
    style_header(ws2, 9)
    autosize(ws2)
    chart_row = ws2.max_row + 2
    from openpyxl.chart import BarChart, Reference
    chart = BarChart()
    chart.title = "المكتشف من الشفافية مقابل التصنيف (لكل نطاق)"
    chart.y_axis.title = "عدد المستضيفين"
    chart.x_axis.title = "النطاق"
    values = Reference(ws2, min_col=2, max_col=7, min_row=1, max_row=ws2.max_row)
    cats = Reference(ws2, min_col=1, min_row=2, max_row=ws2.max_row)
    chart.add_data(values, titles_from_data=True)
    chart.set_categories(cats)
    chart.width = 24
    chart.height = 12
    ws2.add_chart(chart, "A" + str(chart_row))

    # ---- sheet 3: المستضيفون المصنفون -------------------------------------
    ws3 = wb.create_sheet("المستضيفون المصنفون")
    ws3.append(["المستضيف", "التصنيف", "النطاق", "سقف الخطورة", "IP", "القرار"])
    for zone in ZONES:
        row = data["zones"][zone]
        classes = row["classified"]
        resolved = row.get("resolved") or {}
        for hosts, label, cap, verdict in (
            (classes.get("named", []), "مسمّى", "سقف الأصل", "مستهدف"),
            (classes.get("ephem", []), "عرقلي/ديف", "low", "مستهدف بسقف Low"),
            (classes.get("wild", []), "wildcard", "low", "مستهدف بسقف Low"),
            (classes.get("pattern", []), "مرفوض بنمطية", "-", "لا يُستهدف نهائياً"),
            (classes.get("named-out", []), "مستثنى بالاسم", "-", "لا يُستهدف نهائياً"),
            (classes.get("outside", []), "خارج البرنامج", "-", "يُسقط"),
        ):
            for host in hosts:
                tier = TIER_OF.get(host, cap)
                ws3.append([host, label, zone, tier, resolved.get(host, ""),
                            verdict])
    style_header(ws3, 6)
    autosize(ws3)
    # red tint for refused rows, green for named targets
    for cells in ws3.iter_rows(min_row=2):
        verdict = str(cells[5].value or "")
        if "نهائياً" in verdict or verdict == "يُسقط":
            for cell in cells:
                cell.fill = warn_red
        elif verdict == "مستهدف":
            for cell in cells:
                cell.fill = ok_green

    # ---- sheet 4: قواعد السياسة -------------------------------------------
    ws4 = wb.create_sheet("قواعد السياسة")
    ws4.append(["القاعدة", "النص", "الأثر على التشغيل"])
    rules = [
        ("هيدر الهاندل إلزامي", "كل طلب HTTP يجب أن يحمل X-HackerOne-Handle بقيمة الهاندل "
         "الشخصي", "الأداة تربط الهاندل في scope.required_headers وتوقف التشغيل بدونه "
         "(بوابة الحساب)"),
        ("حسابات الاختبار", "حتى 3 حسابات مجانية، بالاسم الأول HackerOne والأخير هاندلك",
         "بوابة الحسابات تطلب الجلسة من المشغّل ولا تحفظها"),
        ("التوقف عند بيانات شخصية", "عند أي PI لغيرك: توقف، أدنى قدر لإثبات واحد فقط، "
         "احجب التفاصيل في التقرير", "المدقّق يوقّف أي مسار يلمس PI خارج الحد"),
        ("ممنوع الفصائل الحقيقية", "لا استكمال فصائل أو دفعات حقيقية أبداً",
         "الأنابيب تتوقف قبل خطوة الإرسال/الدفع النهائية"),
        ("لا تواصل مع الموظفين", "لا شات حي ولا نماذج تصل للموظفين ولا استشارات",
         "مستثنى من قواميس الحمولات"),
        ("لا برمجيات خبيثة", "إثبات الرفع/التنفيذ بملف أو أمر غير ضار فقط",
         "بنك الحمولات يستخدم سلاسل فريدة غير دائمة"),
        ("حزمة أدلة العرقل", "طابع زمني + الهاندل + مسار HTTP كامل + خطوات إعادة "
         "الإنتاج + لقطات، ويُقدم التقرير خلال أسبوع من الـ PoC", "قوالب التقرير الجاهزة "
         "لـ HackerOne تغطي البنود الثمانية"),
        ("الاستطلاع للعرقل", "4 فئات فقط: الاستحواذ، تسريب المعلومات، المصادقة/التخويل، "
         "RCE/الحقن", "سلسلة الـ800 مرحلة تفحص هذه الفئات أولاً على العرقل"),
        ("الفئات غير المقبولة", "25 فئة مستثنى (قائمة السياسة)", "conflicts() يرفض أي مهمة "
         "في فئة مستثنى قبل أي طلب"),
        ("المستضيفون الإداريون", "dagster/trino/jupyter/grafana/harbor/vault/admin.id/"
         "-mcp/monitoring: مصادقة وتخويل فقط", "القاعدة مفروضة في مصنّف الأهداف"),
        ("أصول AI/MCP", "اختراق بيانات عميل آخر أو تخويل = مقبول؛ jailbreak/تسريب "
         "البرومبت = مرفوض", "موجّه دماغ SAQR يستبعد فئات الـLLM غير المقبولة"),
        ("سقف epik", "الحد الأقصى للدفع على أصول epik.com هو $1,500",
         "معلومة تخطيط، لا تمنع الاختبار"),
        ("المصدر", "hackerone.com/corporatetools/policy_scopes عبر مرآة bugbounty.fyi "
         "الحرفية (11-12-2026، قُرئت 15-12-2026)", "نسخة تشغيلية في "
         "programs/corporatetools-hackerone.md مع بصمة sha256 في البروفايل"),
    ]
    for rule in rules:
        ws4.append(list(rule))
    style_header(ws4, 3)
    autosize(ws4)

    # ---- sheet 5: النتائج --------------------------------------------------
    ws5 = wb.create_sheet("النتائج")
    ws5.append(["المعرف", "المستضيف", "فئة الثغرة", "CWE", "CVSS", "الحكم",
                "الدليل", "حالة الـPoC", "حالة التقديم"])
    ws5.append(["-", "لم تُبدأ المرحلة النشطة بعد", "-", "-", "-", "-",
                "بانتظار هاندل HackerOne (مطلوب على كل طلب)", "-", "-"])
    style_header(ws5, 9)
    autosize(ws5)

    # ---- sheet 6: التغطية --------------------------------------------------
    ws6 = wb.create_sheet("التغطية")
    ws6.append(["المرحلة", "الطلبات الصادرة", "إلى أي أصل من البرنامج", "المصادر",
                "ملاحظة"])
    ws6.append(["استطلاع سلبي (crt.sh/certspotter)", "9 نطاقات × محاولات مجمّعة",
                "0", "crt.sh, api.certspotter.com", "لا يلمس سيرفرات البرنامج"])
    ws6.append(["استطلاع سلبي (DNS/RDAP/Wayback)", "9 نطاقات", "0",
                "مُحلّل النظام, rdap.org, web.archive.org", "خدمات عامة خارجية"])
    ws6.append(["مرحلة نشطة (HTTP على الأصول)", "0", "0", "-",
                "موقوفة على هاندل HackerOne إلزامياً"])
    style_header(ws6, 5)
    autosize(ws6)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(out_path)
    print("workbook: " + str(out_path))


def main() -> None:
    data = json.loads((ROOT / "runs" / "corporatetools" / "passive-recon.json")
                      .read_text(encoding="utf-8"))
    counts = build_target_files(data)
    print("target files:", counts)
    out = Path("/home/z/my-project/download/SAQR_corporatetools_engagement.xlsx")
    build_workbook(data, counts, out)
    named_file = ROOT / "runs" / "corporatetools" / "targets" / "named.txt"
    expected = sorted(set(NAMED_HOSTS))
    actual = sorted(set(named_file.read_text(encoding="utf-8").split()))
    missing = [host for host in expected if host not in actual]
    print("policy-named hosts not seen in CT sources (expected, the policy is the "
          "authoritative list):", len(missing))
    print("named targets total (union policy + CT):", len(actual))


if __name__ == "__main__":
    main()
