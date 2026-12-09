"""Turn real captured output into terminal images, and draw the design mock-ups.

Two different things live here on purpose, and they are labelled differently:
  * terminal images are the real stdout of a command run on this machine, rendered;
  * the dashboard and model pages are design mock-ups, marked as such on the image.
"""
from __future__ import annotations

import html
import re
import subprocess
import sys
from pathlib import Path

OUT = Path("/downloads")
TMP = Path("/tmp/shots")
CHROME = "google-chrome"
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

STAMP = __import__("datetime").datetime.now().astimezone().strftime("%-d %B %Y, %H:%M %Z")


def clean(raw: str) -> list[str]:
    lines = []
    for line in ANSI.sub("", raw).splitlines():
        if line.startswith("Script started on") or line.startswith("Script done on"):
            continue
        lines.append(line.rstrip())
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def terminal_html(command: str, lines: list[str], title: str, subtitle: str) -> str:
    body = "\n".join(html.escape(line) for line in lines)
    return f"""<!doctype html><html><head><meta charset="utf-8"><style>
    body {{ margin:0; background:#1b1f27; font-family:'DejaVu Sans Mono',monospace; }}
    .wrap {{ padding:34px; }}
    .cap {{ color:#c9d1d9; font-family:'DejaVu Sans',sans-serif; font-size:15px; margin:0 0 16px 2px; }}
    .cap b {{ color:#fff; }}
    .win {{ background:#0d1117; border:1px solid #30363d; border-radius:10px; overflow:hidden;
            box-shadow:0 18px 50px rgba(0,0,0,.45); }}
    .bar {{ display:flex; align-items:center; gap:8px; padding:10px 14px; background:#161b22;
            border-bottom:1px solid #30363d; }}
    .dot {{ width:11px; height:11px; border-radius:50%; }}
    .cmd {{ color:#8b949e; font-size:13px; margin-left:10px; }}
    pre {{ margin:0; padding:18px 20px; color:#d1d5db; font-size:13.5px; line-height:1.55;
           white-space:pre-wrap; }}
    .foot {{ color:#7d8590; font-family:'DejaVu Sans',sans-serif; font-size:12.5px; margin:14px 0 0 2px; }}
    </style></head><body><div class="wrap">
    <p class="cap"><b>{html.escape(title)}</b> &nbsp;·&nbsp; {html.escape(subtitle)}</p>
    <div class="win">
      <div class="bar"><span class="dot" style="background:#ff5f57"></span>
        <span class="dot" style="background:#febc2e"></span>
        <span class="dot" style="background:#28c840"></span>
        <span class="cmd">$ {html.escape(command)}</span></div>
      <pre>{body}</pre>
    </div>
    <p class="foot">Real output captured from this machine on {STAMP}. Colour codes stripped for the image;
    the text is exactly what the command printed.</p>
    </div></body></html>"""


def shot(page: Path, png: Path, size: str) -> None:
    subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
                    f"--window-size={size}", f"--screenshot={png}", page.as_uri()],
                   check=True, capture_output=True, timeout=90)
    print("wrote", png, png.stat().st_size, "bytes")


def render_terminals() -> None:
    jobs = [
        ("hunt", "python3 scripts/hunt.py --lab",
         "The hunter run: recon on a local lab server, then submission reports",
         "no network, no API key, no database", None),
        ("failover", "python3 scripts/demo_failover.py",
         "Model failover: three providers fail for real reasons, the run keeps going",
         "quota exhausted, provider down, key rejected, then the local model answers", None),
        ("docs", "python3 scripts/demo_documents.py",
         "The invoice run: seven invoices and one agreement, five findings",
         "the same engine, the same evidence chain, ordinary office work", None),
    ]
    for name, command, title, subtitle, size in jobs:
        raw = (TMP / f"{name}.raw").read_text(encoding="utf-8", errors="replace")
        page = TMP / f"term-{name}.html"
        lines = clean(raw)
        page.write_text(terminal_html(command, lines, title, subtitle), encoding="utf-8")
        height = int(196 + len(lines) * 20.6)
        shot(page, OUT / f"nawa-terminal-{name}.png", f"1500,{height}")


MOCK_LABEL = ("DESIGN MOCK-UP · not a built screen", "تصميم مقترح · ليس شاشة مبنية")

BASE_CSS = """
* { box-sizing:border-box; }
body { margin:0; font-family:'DejaVu Sans','Noto Sans',sans-serif; background:#0f1218; color:#e6edf3; }
.shell { display:flex; min-height:100%; }
.ribbon { position:fixed; top:0; left:0; right:0; height:34px; background:#f5c451; color:#1b1b1b;
          font-weight:700; font-size:13.5px; letter-spacing:.4px; display:flex; align-items:center;
          justify-content:center; z-index:50; }
.ribbon span { margin:0 10px; }
.side { width:222px; background:#0b0e14; border-right:1px solid #1e2530; padding:56px 0 20px; }
.brand { padding:0 20px 18px; font-size:17px; font-weight:700; letter-spacing:.3px; }
.brand small { display:block; color:#7d8590; font-weight:400; font-size:11.5px; margin-top:3px; }
.nav { padding:9px 20px; color:#9aa4b2; font-size:13.5px; border-left:3px solid transparent; }
.nav.on { color:#fff; border-left-color:#4493f8; background:#131926; }
.main { flex:1; padding:56px 28px 26px; }
.h { display:flex; align-items:center; gap:14px; margin-bottom:18px; }
.h h1 { font-size:19px; margin:0; font-weight:650; }
.pill { font-size:11.5px; padding:4px 10px; border-radius:99px; background:#1f6feb22; color:#79c0ff;
        border:1px solid #1f6feb55; }
.pill.warn { background:#f5c45122; color:#f5c451; border-color:#f5c45155; }
.pill.ok { background:#2ea04322; color:#3fb950; border-color:#2ea04355; }
.grid { display:grid; grid-template-columns:1.35fr 1fr; gap:16px; }
.card { background:#131926; border:1px solid #1e2530; border-radius:12px; padding:16px 18px; }
.card h2 { font-size:13px; text-transform:uppercase; letter-spacing:.7px; color:#8b949e; margin:0 0 12px; }
.step { display:flex; gap:12px; padding:9px 0; border-bottom:1px dashed #1e2530; font-size:13.5px; }
.step:last-child { border-bottom:none; }
.mark { width:20px; height:20px; border-radius:50%; flex:0 0 20px; display:flex; align-items:center;
        justify-content:center; font-size:11px; }
.done { background:#2ea04333; color:#3fb950; border:1px solid #2ea04366; }
.now { background:#f5c45133; color:#f5c451; border:1px solid #f5c45166; }
.wait { background:#30363d33; color:#8b949e; border:1px solid #30363d66; }
.step .t { color:#e6edf3; }
.step .s { color:#7d8590; font-size:12px; margin-top:2px; }
.mono { font-family:'DejaVu Sans Mono',monospace; font-size:12px; }
.quote { background:#0b0e14; border:1px solid #1e2530; border-radius:8px; padding:11px 12px;
         color:#c9d1d9; font-family:'DejaVu Sans Mono',monospace; font-size:12px; white-space:pre-wrap; }
.hash { color:#7d8590; font-size:11.5px; margin-top:8px; word-break:break-all; }
.approve { margin-top:16px; border:1px solid #f5c45166; background:#1b1a12; border-radius:12px; padding:14px 16px; }
.approve h3 { margin:0 0 6px; font-size:14px; color:#f5c451; }
.approve p { margin:0 0 12px; color:#c9d1d9; font-size:13px; line-height:1.5; }
.btn { display:inline-block; padding:8px 16px; border-radius:8px; font-size:13px; font-weight:600; }
.allow { background:#238636; color:#fff; margin-right:8px; }
.deny { background:#21262d; color:#e6edf3; border:1px solid #30363d; }
.prov { display:flex; align-items:center; justify-content:space-between; padding:12px 14px;
        border:1px solid #1e2530; border-radius:10px; margin-bottom:10px; background:#0f141d; }
.prov.sel { border-color:#4493f8; background:#101a2b; }
.prov .n { font-size:13.5px; }
.prov .d { font-size:11.5px; color:#7d8590; margin-top:2px; }
.field { margin-top:10px; }
.field label { display:block; font-size:12px; color:#8b949e; margin-bottom:6px; }
.input { border:1px solid #30363d; background:#0b0e14; border-radius:8px; padding:10px 12px;
         color:#e6edf3; font-family:'DejaVu Sans Mono',monospace; font-size:12.5px; }
.note { color:#7d8590; font-size:12px; margin-top:10px; line-height:1.5; }
[dir="rtl"] .side { border-right:none; border-left:1px solid #1e2530; }
[dir="rtl"] .nav.on { border-left:none; border-right:3px solid #4493f8; }
[dir="rtl"] .allow { margin-right:0; margin-left:8px; }
[dir="rtl"] .input, [dir="rtl"] .quote, [dir="rtl"] .hash { direction:ltr; text-align:left; }
"""


def dashboard_html(lang: str) -> str:
    ar = lang == "ar"
    t = dict(
        brand="صقر AI" if ar else "Saqr AI",
        tagline="منصة عمل مستقلة" if ar else "autonomous work platform",
        nav=["نظرة عامة" if ar else "Overview", "التشغيلات" if ar else "Runs",
             "الأدلة" if ar else "Evidence", "الموافقات" if ar else "Approvals",
             "المهارات" if ar else "Skills", "النماذج" if ar else "Models"],
        run_title=("تشغيل قيد التنفيذ: مراجعة فواتير الربع الرابع" if ar
                   else "Run in progress: Q4 vendor invoice review"),
        running="قيد التنفيذ" if ar else "running",
        steps_h=("الخطوات" if ar else "Steps"),
        steps=[("قراءة دليل المستندات" if ar else "Read the document folder",
                "٨ ملفات، كل ملف ببصمة" if ar else "8 files, each one hashed"),
               ("استخراج الحقول" if ar else "Extract the fields",
                "المورد، الرقم، التاريخ، أمر الشراء، الإجمالي" if ar
                else "vendor, number, date, PO, total"),
               ("مطابقة الاتفاقية" if ar else "Check against the agreement",
                "الموردون المعتمدون وفترة الربع" if ar
                else "approved vendors and the quarter window"),
               ("فحص الحساب" if ar else "Check the arithmetic",
                "مجموع البنود مقابل الإجمالي المذكور" if ar
                else "line items against the stated total"),
               ("إنتاج التقرير" if ar else "Produce the report",
                "عربي وإنجليزي من نفس الأدلة" if ar
                else "Arabic and English from the same evidence")],
        state_done=("تم" if ar else "done"), state_now=("الآن" if ar else "now"),
        state_wait=("بالانتظار" if ar else "waiting"),
        evidence_h=("دليل إحدى الملاحظات" if ar else "Evidence for one finding"),
        finding=("INV-2026-003: البنود لا تجمع إلى الإجمالي المذكور" if ar
                 else "INV-2026-003: line items do not sum to the stated total"),
        quote="TOTAL: 4230.00",
        impact=("مجموع البنود 4320.00 والمذكور 4230.00، فرق 90.00"
                if ar else "items sum to 4320.00, document states 4230.00, gap 90.00"),
        hash_l=("بصمة الملف" if ar else "file sha256"),
        approve_h=("موافقة مطلوبة" if ar else "Approval needed"),
        approve_p=("أمر خارج القراءة فقط: تنفيذ shell.exec. السبب: توليد ملف CSV للتسليم."
                   if ar else "Beyond read-only: shell.exec. Reason: write the CSV deliverable."),
        allow="موافقة" if ar else "Allow", deny="رفض" if ar else "Deny",
        budget=("لا سقف على عدد الخطوات. التشغيل يستمر حتى ينتهي أو يوقفه إنسان."
                if ar else "No step ceiling. The run continues until it finishes or a person stops it."),
    )
    label = MOCK_LABEL[1] if ar else MOCK_LABEL[0]
    navs = "".join(f'<div class="nav{" on" if i == 1 else ""}">{n}</div>' for i, n in enumerate(t["nav"]))
    marks = ["done", "done", "now", "wait", "wait"]
    steps = "".join(
        f'<div class="step"><div class="mark {marks[i]}">{"✓" if marks[i] == "done" else (i + 1)}</div>'
        f'<div><div class="t">{a}</div><div class="s">{b}</div></div></div>'
        for i, (a, b) in enumerate(t["steps"]))
    dir_attr = 'dir="rtl" lang="ar"' if ar else 'lang="en"'
    return f"""<!doctype html><html {dir_attr}><head><meta charset="utf-8"><style>{BASE_CSS}</style></head><body>
    <div class="ribbon"><span>{label}</span></div>
    <div class="shell">
      <div class="side"><div class="brand">{t['brand']}<small>{t['tagline']}</small></div>{navs}</div>
      <div class="main">
        <div class="h"><h1>{t['run_title']}</h1><span class="pill">{t['running']}</span></div>
        <div class="grid">
          <div class="card"><h2>{t['steps_h']}</h2>{steps}
            <div class="note">{t['budget']}</div></div>
          <div>
            <div class="card"><h2>{t['evidence_h']}</h2>
              <div style="font-size:13.5px;margin-bottom:10px">{t['finding']}</div>
              <div class="quote">{t['quote']}</div>
              <div class="note">{t['impact']}</div>
              <div class="hash">{t['hash_l']}: 9f2c41ab77e0c3d51b8a6f04e2d7c9b1a4f6e8d2c0b7a5f3e1d9c8b6a4f2e0d1</div>
            </div>
            <div class="approve"><h3>{t['approve_h']}</h3><p>{t['approve_p']}</p>
              <span class="btn allow">{t['allow']}</span><span class="btn deny">{t['deny']}</span></div>
          </div>
        </div>
      </div>
    </div></body></html>"""


def models_html(lang: str) -> str:
    ar = lang == "ar"
    t = dict(
        title=("ربط النموذج" if ar else "Model connection"),
        sub=("نموذجك، مفتاحك، أو بلا نموذج. لا نشحن مفتاحاً ولا نفرض مزوداً."
             if ar else "Your model, your key, or none. We ship no key and force no provider."),
        free_h=("الخيار المجاني: بلا مفتاح" if ar else "Free option: no key"),
        free_d=("يعمل بقواعد وحساب ثابت: الاستخراج والفحص والدرجات. لا يحتاج إنترنت."
                if ar else "Rules and arithmetic only: extraction, checks, scores. No internet needed."),
        key_h=("مزود بمفتاحك" if ar else "Provider with your key"),
        key_d=("يُحفظ المفتاح في متغير بيئة على جهازك، لا في قاعدة بيانات ولا عندنا."
               if ar else "The key stays in an environment variable on your machine, not in a database, not with us."),
        local_h=("نموذج محلي على هذا الجهاز" if ar else "Local model on this machine"),
        local_d=("ملف GGUF ومحرك llama.cpp. لا يخرج أي شيء من الجهاز."
                 if ar else "A GGUF file and llama.cpp. Nothing leaves the machine."),
        pick=("اختر" if ar else "Select"),
        chosen=("مختار" if ar else "Selected"),
        test=("اختبار الاتصال" if ar else "Test connection"),
        save=("حفظ" if ar else "Save"),
        providers=[("OpenAI", "GPT-4o, GPT-4.1", ""), ("Anthropic", "Claude Sonnet, Opus", ""),
                   ("Google Gemini", "API key, not the consumer app", ""),
                   ("OpenRouter", "any model, one key", ""),
                   ("Azure OpenAI", "your tenant, your deployment", "")],
        field_l=("المفتاح" if ar else "API key"),
        note=("قاعدة ثابتة: إن لم يوجد مفتاح ولا نموذج محلي، يعمل المنتج بقواعد وحساب ولا يتوقف."
              if ar else "Standing rule: with no key and no local model, the product still runs on rules and arithmetic."),
    )
    label = MOCK_LABEL[1] if ar else MOCK_LABEL[0]
    dir_attr = 'dir="rtl" lang="ar"' if ar else 'lang="en"'
    provs = "".join(
        f'<div class="prov"><div><div class="n">{name}</div>'
        f'<div class="d">{d}</div></div><span class="pill">{t["pick"]}</span></div>'
        for name, d, _ in t["providers"])
    return f"""<!doctype html><html {dir_attr}><head><meta charset="utf-8"><style>{BASE_CSS}</style></head><body>
    <div class="ribbon"><span>{label}</span></div>
    <div class="shell">
      <div class="side"><div class="brand">{("صقر AI" if ar else "Saqr AI")}<small>{"منصة عمل مستقلة" if ar else "autonomous work platform"}</small></div>
        <div class="nav">{"نظرة عامة" if ar else "Overview"}</div>
        <div class="nav">{"التشغيلات" if ar else "Runs"}</div>
        <div class="nav">{"الأدلة" if ar else "Evidence"}</div>
        <div class="nav">{"الموافقات" if ar else "Approvals"}</div>
        <div class="nav">{"المهارات" if ar else "Skills"}</div>
        <div class="nav on">{"النماذج" if ar else "Models"}</div></div>
      <div class="main">
        <div class="h"><h1>{t['title']}</h1><span class="note" style="margin:0">{t['sub']}</span></div>
        <div class="grid">
          <div>
            <div class="card" style="margin-bottom:14px"><h2>{t['free_h']}</h2>
              <div class="note" style="margin:0">{t['free_d']}</div></div>
            <div class="card"><h2>{t['key_h']}</h2>{provs}
              <div class="field"><label>{t['field_l']}</label>
                <div class="input">sk-••••••••••••••••••••••••••••</div></div>
              <div class="note">{t['key_d']}</div>
            </div>
          </div>
          <div>
            <div class="card" style="border-color:#4493f8"><h2 style="display:flex;justify-content:space-between">
              <span>{t['local_h']}</span><span class="pill ok">{t['chosen']}</span></h2>
              <div class="note" style="margin-top:0">{t['local_d']}</div>
              <div class="field"><label>{"المسار" if ar else "Path"}</label>
                <div class="input">~/.nawa/models/qwen2.5-0.5b-instruct-q4_k_m.gguf</div></div>
              <div class="field"><label>{"العنوان" if ar else "Endpoint"}</label>
                <div class="input">http://127.0.0.1:8099/v1</div></div>
              <div style="margin-top:14px"><span class="btn allow">{t['test']}</span>
                <span class="btn deny">{t['save']}</span></div>
            </div>
            <div class="note">{t['note']}</div>
          </div>
        </div>
      </div>
    </div></body></html>"""


def render_mockups() -> None:
    for lang in ("en", "ar"):
        dash = TMP / f"dash-{lang}.html"
        dash.write_text(dashboard_html(lang), encoding="utf-8")
        shot(dash, OUT / f"nawa-mockup-dashboard-{lang}.png", "1400,520")
        mods = TMP / f"models-{lang}.html"
        mods.write_text(models_html(lang), encoding="utf-8")
        shot(mods, OUT / f"nawa-mockup-models-{lang}.png", "1400,730")


if __name__ == "__main__":
    render_terminals()
    render_mockups()
    print("done")
