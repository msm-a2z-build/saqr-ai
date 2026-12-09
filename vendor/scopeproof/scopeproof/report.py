"""Client-ready report: one self-contained HTML file, plus the same data as JSON.

No external assets, no fonts, no scripts: the file can be emailed, printed or
filed as an exhibit. Each finding separates what was recorded from what it
means, quotes the response verbatim, names its source, skill, proof level and
evidence version, and carries the exchange behind it. The document ends with the
audit-chain digest so a reader can tell whether the evidence was edited later.

The report refuses to render if a finding has no evidence and no stated reason
for its absence, if a quote is missing, or if any evidence link no longer
resolves. English and Arabic are both first-class outputs.
"""
from __future__ import annotations

import hashlib
import re
import html
import json
from datetime import datetime, timezone

from . import i18n
from .checks import SEVERITY_ORDER

CSS = """
:root{--ink:#12161c;--muted:#5b6672;--line:#e2e6eb;--bg:#f6f7f9;--card:#fff;
--high:#b3261e;--medium:#a8620a;--low:#4a5568;--info:#3b6ea5;}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
html[dir=rtl] body{font-family:"Segoe UI","Noto Naskh Arabic",Tahoma,Arial,sans-serif}
.wrap{max-width:960px;margin:0 auto;padding:0 28px 72px}
header.cover{background:#101720;color:#fff;padding:56px 0 44px;margin-bottom:34px}
header.cover .wrap{padding-bottom:0}
.brand{font-size:13px;letter-spacing:.14em;text-transform:uppercase;color:#8fa3b8}
html[dir=rtl] .brand{letter-spacing:0}
h1{font-size:31px;line-height:1.3;margin:14px 0 6px;font-weight:650}
.sub{color:#b9c6d4;font-size:15px}
.meta{display:flex;flex-wrap:wrap;gap:26px;margin-top:28px;font-size:13px;color:#c8d4e0}
.meta b{display:block;color:#7f93a8;font-weight:600;letter-spacing:.06em;font-size:11px;
text-transform:uppercase;margin-bottom:3px}
html[dir=rtl] .meta b{letter-spacing:0}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:26px 28px;margin-bottom:22px}
h2{font-size:19px;margin:0 0 14px;font-weight:650}
h3{font-size:15px;margin:26px 0 8px}
p{margin:0 0 12px}
.lede{font-size:16px}
.cards{display:flex;gap:14px;flex-wrap:wrap;margin:6px 0 4px}
.card{border:1px solid var(--line);border-radius:8px;padding:14px 18px;min-width:104px}
.card .n{font-size:24px;font-weight:650;line-height:1.1}
.card .l{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:var(--muted)}
html[dir=rtl] .card .l{letter-spacing:0}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:650;
letter-spacing:.06em;text-transform:uppercase;color:#fff}
html[dir=rtl] .badge{letter-spacing:0}
.b-high,.b-critical{background:var(--high)}.b-medium{background:var(--medium)}
.b-low{background:var(--low)}.b-info{background:var(--info)}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:start;padding:9px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:11px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted)}
html[dir=rtl] th{letter-spacing:0}
code,.mono{font:12.5px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:#0f141b;color:#e6edf3;padding:14px 16px;border-radius:8px;overflow-x:auto;
font:12.5px/1.55 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;margin:8px 0 14px;
white-space:pre-wrap;word-break:break-word;direction:ltr;text-align:left}
html[dir=rtl] pre,html[dir=rtl] code{unicode-bidi:isolate}
.finding{border-top:1px solid var(--line);padding-top:18px;margin-top:18px}
.finding:first-of-type{border-top:0;margin-top:0;padding-top:0}
.finding h3{margin:0 0 6px;font-size:16px}
.finding .where{font-size:12.5px;color:var(--muted);margin-bottom:10px;line-height:1.9}
.tag{display:inline-block;border:1px solid var(--line);border-radius:5px;padding:0 6px;
font-size:11px;color:var(--muted);margin-inline-end:6px;background:#fafbfc}
.label{font-size:11px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted);
margin:12px 0 4px;font-weight:650}
html[dir=rtl] .label{letter-spacing:0}
.muted{color:var(--muted)}
.small{font-size:13px}
footer{color:var(--muted);font-size:12px;text-align:center;margin-top:30px}
@media print{body{background:#fff}section{border:0;padding:0 0 18px}
header.cover{background:#fff;color:#000;border-bottom:2px solid #000}
.brand,.sub,.meta{color:#333}pre{background:#f2f2f2;color:#000;border:1px solid #ddd}}
"""


class ReportRefused(Exception):
    pass


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def assert_reportable(findings, broken_links=None) -> None:
    """The gate between the store and a client's desk."""
    problems = []
    for finding in findings:
        label = f"{finding.get('check_id')} at {finding.get('url')}"
        has_evidence = bool(finding.get("evidence_ids") or finding.get("evidence"))
        if not has_evidence and not (finding.get("no_traffic_reason") or "").strip():
            problems.append(f"{label}: no evidence and no stated reason")
        if has_evidence and len(finding.get("quote") or "") < 12:
            problems.append(f"{label}: no literal quote")
        if finding.get("proof_level") not in ("recorded_activity", "operator_input", "unverified"):
            problems.append(f"{label}: proof level is missing or unknown")
    for link in broken_links or []:
        problems.append(f"{link['finding_id']}: evidence {link['evidence_id']} no longer exists")
    if problems:
        raise ReportRefused("; ".join(problems))


def _digest(engagement, findings, exchanges, audit_head, plans=None) -> str:
    payload = json.dumps(
        {
            "engagement": engagement.to_dict(),
            "findings": [
                {k: f.get(k) for k in ("id", "check_id", "severity", "title", "url",
                                       "proof_level", "version")}
                for f in sorted(findings, key=lambda x: x["id"])
            ],
            "exchanges": [
                {"id": e["id"], "url": e["url"], "sha": e["body_sha256"]}
                for e in sorted(exchanges, key=lambda x: x["id"])
            ],
            "audit_head": audit_head,
            "plans": [
                {k: p.get(k) for k in ("id", "test_id", "status", "target", "decision_ref",
                                       "decided_by")}
                for p in sorted(plans or [], key=lambda x: x["id"])
            ],
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def _bidi_segments(line: str, lang: str) -> str:
    """Deprecated: the counts lines are now one item per line, which cannot reorder."""
    return line


def _plan_result(lang: str, plan: dict, L) -> str:
    from . import active

    if plan.get("status") == "rejected":
        reason = (plan.get("decision_reason") or "").strip()
        return L("plan_declined").format(reason=reason) if reason else L("plan_declined_no_reason")
    if not plan.get("run_summary"):
        return L("plan_not_run")
    return active.summary_text(lang, plan["test_id"], plan["run_summary"])


def _headers_pre(pairs) -> str:
    lines = [f"{name}: {value}" for name, value in (pairs or [])]
    return "\n".join(lines) if lines else "(none)"


URL_CRED_RE = re.compile(r"([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@")


def redact_body(body: str) -> str:
    """A report is read by people who did not run the test: a live credential never goes in.

    The evidence still shows the file's shape and the line that proves it, and the value is
    replaced by its length and a hash, so the client can match it against their own secrets
    without the report carrying one.
    """
    from .active import SECRET_NAME_RE, SECRET_VALUE_RE, _fingerprint

    lines = []
    for line in (body or "").splitlines():
        name, sep, value = line.partition("=")
        if (sep and value.strip() and SECRET_NAME_RE.search(name)
                and not name.lstrip().startswith(("<", "#", "//"))):
            fingerprint = _fingerprint(value.strip())
            lines.append(name + "=<redacted: " + str(fingerprint["length"]) +
                         " chars, sha256 " + fingerprint["sha256_12"] + ">")
            continue
        if URL_CRED_RE.search(line):
            line = URL_CRED_RE.sub(r"\1<redacted>@", line)
        elif SECRET_VALUE_RE.search(line):
            line = SECRET_VALUE_RE.sub("<redacted>", line)
        lines.append(line)
    return "\n".join(lines)


def _evidence_block(exchange: dict, lang: str) -> str:
    body = redact_body(exchange.get("resp_body") or "")
    excerpt = body[:1200]
    if len(body) > len(excerpt):
        excerpt += f"\n... [{len(body) - len(excerpt)} more bytes; full body hash below]"
    request_line = esc(exchange.get("method")) + " " + esc(exchange.get("url")) + " HTTP/1.1"
    return (
        '<div class="label">' + i18n.label(lang, "evidence") + " #" + esc(exchange["id"])
        + " &middot; " + i18n.label(lang, "captured") + " " + esc(exchange.get("ts")) + '</div>\n<pre dir="ltr">'
        + request_line + "\n"
        + esc(_headers_pre(json.loads(exchange.get("req_headers") or "[]")))
        + "\n\n--- response ---\nHTTP " + esc(exchange.get("status")) + "\n"
        + esc(_headers_pre(json.loads(exchange.get("resp_headers") or "[]")))
        + "\n\n" + esc(excerpt) + "</pre>\n"
        + '<div class="small muted">' + i18n.label(lang, "body_hash") + " <code>"
        + esc(exchange.get("body_sha256")) + "</code> &middot; "
        + esc(exchange.get("body_bytes")) + " bytes &middot; "
        + esc(exchange.get("elapsed_ms")) + " ms</div>\n"
    )


def _action_text(step: dict) -> str:
    args = step.get("args") or {}
    if step.get("tool") == "http":
        return f"{args.get('method', 'GET')} {args.get('url', '')}"
    if step.get("tool") == "shell":
        return (args.get("command") or "")[:160]
    if step.get("tool") == "browser":
        return args.get("url", "")
    if step.get("tool") == "finding":
        return (args.get("title") or "")[:160]
    return (args.get("summary") or "")[:160]


def _step_outcome(step: dict) -> str:
    result = step.get("result") or {}
    if step.get("tool") == "http":
        if result.get("blocked"):
            return f"refused: {result.get('reason')}"
        return (f"{result.get('status')} &middot; {result.get('body_bytes')} bytes "
                f"&middot; {result.get('elapsed_ms')} ms &middot; evidence #{result.get('evidence_id')}")
    if step.get("tool") == "shell":
        out = (result.get("stdout") or "").strip().splitlines()
        return f"exit {result.get('exit_code')} &middot; " + (out[0][:120] if out else "no output")
    if step.get("tool") == "browser":
        return f"exit {result.get('exit_code')} &middot; {len(result.get('dom') or '')} chars of DOM"
    if step.get("tool") == "finding":
        return "recorded" if result.get("recorded") else f"refused: {result.get('refused')}"
    return (result.get("summary") or "")[:160]


def build(engagement, findings, exchanges, audit_rows, summary_text: str,
          model_note: str = "", lang: str = "en", broken_links=None, plans=None,
          transcript=None, catalogue_db: str = "") -> str:
    lang = lang if lang in i18n.LANGS else "en"
    assert_reportable(findings, broken_links)
    by_id = {e["id"]: e for e in exchanges}
    by_plan = {p["id"]: p for p in (plans or [])}
    findings = sorted(findings, key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["url"]))
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    blocked = [r for r in audit_rows
               if (r.get("event") in ("gate", "redirect")
                   and not (r.get("decision") or {}).get("allowed"))
               or r.get("event") == "egress_denied"]
    audit_head = audit_rows[-1]["hash"] if audit_rows else "0" * 64
    plans = plans or []
    digest = _digest(engagement, findings, exchanges, audit_head, plans)
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    L = lambda key: i18n.label(lang, key)  # noqa: E731

    scope_rows = "".join(
        "<tr><td><code>" + esc(e.host) + "</code></td><td>" + esc("/".join(e.schemes))
        + "</td><td>" + esc(", ".join(str(p) for p in e.ports)) + "</td><td><code>"
        + esc(", ".join(e.paths)) + "</code></td><td>"
        + ("yes" if e.allow_private_ip else "no") + "</td></tr>"
        for e in engagement.scope
    )

    finding_html = []
    for f in findings:
        params = f.get("params") or {}
        title = i18n.check_text(lang, f["check_id"], "title", params, f.get("title", ""))
        inference = i18n.check_text(lang, f["check_id"], "inference", params,
                                    f.get("inference") or f.get("description", ""))
        fix = i18n.check_text(lang, f["check_id"], "remediation", params, f.get("remediation", ""))
        roles = {link["id"]: link["role"] for link in (f.get("evidence") or [])}
        ev = "".join(
            _evidence_block(by_id[i], lang) for i in f.get("evidence_ids", []) if i in by_id
        )
        quote = f.get("quote") or ""
        quote_html = (f'<div class="label">{L("quote")}</div><pre dir="ltr">{esc(quote)}</pre>'
                      if quote else "")
        tag_list = [
            f'{L("proof_level")}: {i18n.proof(lang, f.get("proof_level", ""))}',
            f'{L("source")}: {f.get("source") or "-"}',
            f'{L("skill")}: {f.get("skill") or "-"}',
            f'{L("evidence_version")}: v{f.get("version") or 1}',
        ]
        weak = {}
        if catalogue_db:
            try:
                from . import catalogue
                weak = catalogue.for_finding(catalogue_db, f)
            except Exception:  # noqa: BLE001 - a missing catalogue must not stop a report
                weak = {}
        if weak:
            tag_list.append("CWE-" + str(weak["cwe"]["id"]) + " " + weak["cwe"]["name"])
            if weak["capec"]:
                tag_list.append("CAPEC " + ", ".join(str(p["id"]) for p in weak["capec"][:5]))
        plan_row = by_plan.get(f.get("plan_id") or "")
        if plan_row:
            tag_list.append(
                f'{L("plan_approved_by")}: {plan_row.get("decided_by")} '
                f'({L("plan_reference")} {plan_row.get("decision_ref")})')
        tags = "".join(f'<span class="tag">{esc(text)}</span>' for text in tag_list)
        role_tags = "".join(
            f'<span class="tag">{esc(i18n.role(lang, role))} #{esc(eid)}</span>'
            for eid, role in roles.items()
        )
        finding_html.append(
            '<div class="finding">\n  <h3><span class="badge b-' + esc(f["severity"]) + '">'
            + esc(i18n.severity(lang, f["severity"]))
            + "</span>&nbsp; " + esc(title) + "</h3>\n"
            + '  <div class="where"><code>' + esc(f["url"]) + "</code><br>" + tags + role_tags
            + "</div>\n"
            + '  <div class="label">' + L("observed") + "</div>\n  <p>"
            + esc(i18n.check_text(lang, f["check_id"], "fact", params, f.get("fact") or ""))
            + "</p>\n"
            + '  <div class="label">' + L("inference") + "</div>\n  <p>" + esc(inference)
            + "</p>\n" + quote_html
            + '  <div class="label">' + L("fix") + "</div>\n  <p>" + esc(fix) + "</p>\n"
            + ev + "</div>"
        )
    if not finding_html:
        finding_html.append('<p class="muted">' + L("no_findings") + "</p>")

    blocked_rows = "".join(
        "<tr><td><code>" + esc(r.get("url") or r.get("to")) + "</code></td><td>"
        + esc((r.get("decision") or {}).get("reason") or r.get("reason")) + "</td></tr>"
        for r in blocked
    ) or '<tr><td colspan="2" class="muted">' + L("no_blocked") + "</td></tr>"

    exchange_rows = "".join(
        "<tr><td>#" + esc(e["id"]) + "</td><td><code>" + esc(e["method"])
        + "</code></td><td><code>" + esc(e["url"]) + "</code></td><td>" + esc(e["status"])
        + "</td><td><code>" + esc((e["body_sha256"] or "")[:16]) + "&hellip;</code></td></tr>"
        for e in sorted(exchanges, key=lambda x: x["id"])
    )

    cards = "".join(
        '<div class="card"><div class="n">' + str(counts.get(sev, 0)) + '</div><div class="l">'
        + esc(i18n.severity(lang, sev)) + "</div></div>"
        for sev in ("critical", "high", "medium", "low")
    )

    plan_rows = "".join(
        "<tr><td>" + esc(i18n.test_name(lang, p["test_id"], p.get("title") or ""))
        + "<br><code>" + esc(p["test_id"]) + "</code></td><td><code>" + esc(p["target"])
        + "</code></td><td>" + esc(p["request_count"]) + "</td><td>"
        + esc(i18n.plan_status(lang, p["status"])) + "</td><td>"
        + esc(p.get("decided_by") or "-") + "</td><td>" + esc(p.get("decision_ref") or "-")
        + "</td><td>" + esc(_plan_result(lang, p, L)) + "</td></tr>"
        for p in plans
    ) or ('<tr><td colspan="7" class="muted">' + L("plan_not_run") + "</td></tr>")
    plan_counts = _bidi_segments(L("plan_counts").format(
        proposed=len(plans),
        approved=sum(1 for p in plans if p["status"] == "run"),
        pending=sum(1 for p in plans if p["status"] in ("proposed", "approved")),
        rejected=sum(1 for p in plans if p["status"] == "rejected"),
    ), lang)

    step_rows = "".join(
        "<tr><td>" + esc(step.get("step")) + "</td><td><code>" + esc(step.get("tool"))
        + "</code></td><td>" + esc(_action_text(step)) + "</td><td>" + _step_outcome(step)
        + '</td><td class="small">' + esc(step.get("thought") or "-") + "</td></tr>"
        for step in (transcript or [])
    )
    counts_line = _bidi_segments(L("counts").format(exchanges=len(exchanges), findings=len(findings),
                                     blocked=len(blocked), model=esc(model_note)), lang)

    parts = [
        '<!doctype html>\n<html lang="' + lang + '" dir="' + L("dir") + '"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        "<title>" + L("report_title") + " &middot; " + esc(engagement.client) + "</title>",
        "<style>" + CSS + "</style></head>\n<body>",
        '<header class="cover"><div class="wrap">',
        '<div class="brand">' + L("brand") + "</div>",
        "<h1>" + esc(engagement.name or L("report_title")) + "</h1>",
        '<div class="sub">' + L("prepared_for") + " " + esc(engagement.client) + "</div>",
        '<div class="meta">',
        "<div><b>" + L("engagement") + '</b><span dir="ltr">' + esc(engagement.id) + "</span></div>",
        "<div><b>" + L("authorization") + '</b><span dir="ltr">' + esc(engagement.authorization_ref) + "</span></div>",
        "<div><b>" + L("authorized_by") + '</b><span dir="ltr">' + esc(engagement.authorized_by or "-") + "</span></div>",
        "<div><b>" + L("generated") + '</b><span dir="ltr">' + esc(generated) + "</span></div>",
        "<div><b>" + L("digest") + '</b><code dir="ltr">' + esc(digest[:16]) + "&hellip;</code></div>",
        "</div></div></header>\n<div class=\"wrap\">",
        "<section><h2>" + L("executive_summary") + "</h2>",
        '<p class="lede">' + esc(summary_text) + "</p>",
        '<div class="cards">' + cards + "</div>",
        '<p class="small muted" style="margin-top:14px">' + counts_line + "</p></section>",
        "<section><h2>" + L("findings") + "</h2>" + "".join(finding_html) + "</section>",
        "<section><h2>" + L("appendix_scope") + "</h2>",
        '<p class="small">' + L("scope_intro") + "</p>",
        "<table><thead><tr><th>" + L("host") + "</th><th>" + L("schemes") + "</th><th>"
        + L("ports") + "</th><th>" + L("paths") + "</th><th>" + L("private_ip")
        + "</th></tr></thead><tbody>" + scope_rows + "</tbody></table>",
        '<p class="small muted" style="margin-top:12px">' + L("permitted_methods") + ': <span dir="ltr">'
        + esc(", ".join(engagement.allow_methods)) + "</span> &middot; " + L("budget") + ' <span dir="ltr">'
        + esc(engagement.max_requests) + "</span> &middot; " + L("pacing") + ' <span dir="ltr">'
        + esc(engagement.min_interval_ms) + " ms</span></p></section>",
        "<section><h2>" + L("appendix_blocked") + "</h2>",
        "<table><thead><tr><th>" + L("target") + "</th><th>" + L("reason")
        + "</th></tr></thead><tbody>" + blocked_rows + "</tbody></table></section>",
        "<section><h2>" + L("appendix_exchanges") + "</h2>",
        "<table><thead><tr><th>#</th><th>" + L("method") + "</th><th>" + L("url") + "</th><th>"
        + L("status") + "</th><th>" + L("body_hash") + "</th></tr></thead><tbody>"
        + exchange_rows + "</tbody></table></section>",
        "".join(("<section><h2>" + L("appendix_plan") + "</h2>",
                 '<p class="small">' + L("plan_intro") + "</p>",
                 "<table><thead><tr><th>" + L("plan_test") + "</th><th>" + L("target") + "</th><th>"
                 + L("plan_requests") + "</th><th>" + L("plan_status") + "</th><th>"
                 + L("plan_approved_by") + "</th><th>" + L("plan_reference") + "</th><th>"
                 + L("plan_result") + "</th></tr></thead><tbody>" + plan_rows + "</tbody></table>",
                 '<p class="small muted" style="margin-top:12px">' + plan_counts + "</p></section>"))
        if plans else "",
        ("<section><h2>" + L("appendix_steps") + "</h2>"
         + '<p class="small">' + L("steps_intro") + "</p>"
         + "<table><thead><tr><th>" + L("step") + "</th><th>" + L("tool") + "</th><th>"
         + L("action") + "</th><th>" + L("outcome") + "</th><th>" + L("reason")
         + "</th></tr></thead><tbody>"
         + step_rows + "</tbody></table></section>") if step_rows else "",
        "<section><h2>" + L("method_limits") + "</h2>",
        "<p>" + L("method_text_agent" if getattr(engagement, "mode", "passive") == "agent"
                  else "method_text") + "</p>",
        "<p>" + L("digest_text").format(head="<code>" + esc(audit_head) + "</code>",
                                       digest="<code>" + esc(digest) + "</code>") + "</p></section>",
        "<footer>" + L("footer") + " &middot; " + esc(generated) + "</footer>",
        "</div></body></html>",
    ]
    return "\n".join(parts)


def write(engagement, findings, exchanges, audit_rows, summary_text, out_path: str,
          model_note: str = "", lang: str = "en", broken_links=None, plans=None,
          transcript=None, catalogue_db: str = "") -> str:
    doc = build(engagement, findings, exchanges, audit_rows, summary_text, model_note,
                lang, broken_links, plans, transcript, catalogue_db)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(doc)
    return out_path


def to_json(engagement, findings, exchanges, audit_rows, summary_text: str,
            plans=None, catalogue_db: str = "") -> dict:
    head = audit_rows[-1]["hash"] if audit_rows else "0" * 64
    if catalogue_db:
        from . import catalogue
        findings = [dict(f, weakness=catalogue.for_finding(catalogue_db, f)) for f in findings]
    return {
        "engagement": engagement.to_dict(),
        "summary": summary_text,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "audit_head": head,
        "digest": _digest(engagement, findings, exchanges, head, plans),
        "findings": findings,
        "exchanges": [
            {k: e[k] for k in ("id", "ts", "method", "url", "status", "body_sha256",
                               "body_bytes", "elapsed_ms")}
            for e in exchanges
        ],
        "plans": [
            {k: p.get(k) for k in ("id", "test_id", "title", "target", "request_count",
                                   "status", "decided_by", "decision_ref", "decided_at",
                                   "run_summary", "findings_count")}
            for p in (plans or [])
        ],
    }
