"""Passive checks.

Every check reads one recorded exchange and returns findings that cite it.
Each finding separates what was recorded (fact) from what it means (inference),
carries a literal quote from the response, names its source and its proof level.
No check sends a payload, fuzzes, brute-forces or replays an attack: the product
has no active-testing mode by design.
"""
from __future__ import annotations

import re

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABEL = {
    "critical": "Critical", "high": "High", "medium": "Medium",
    "low": "Low", "info": "Info",
}

HTML_TYPES = ("text/html", "application/xhtml")
QUOTE_MIN = 12
QUOTE_CAP = 320


def header_map(pairs) -> dict:
    out = {}
    for name, value in pairs or []:
        out.setdefault(name.lower(), []).append(value)
    return out


def _one(headers: dict, name: str) -> str:
    return (headers.get(name) or [""])[0]


def header_block(exchange: dict) -> str:
    """The recorded headers as one literal block: the quote for an absence
    finding is exactly what the server sent, and what it did not."""
    lines = [f"{name}: {value}" for name, value in (exchange.get("resp_headers") or [])]
    block = "\n".join(lines) or f"HTTP {exchange.get('status')}"
    return block[:QUOTE_CAP]


def _line_quote(exchange: dict, header: str):
    for name, value in (exchange.get("resp_headers") or []):
        if name.lower() == header.lower():
            return f"{name}: {value}"[:QUOTE_CAP]
    return None


def _body_quote(exchange: dict, pattern: str):
    body = exchange.get("resp_body") or ""
    match = re.search(pattern, body, re.I)
    if not match:
        return None
    start = max(0, match.start() - 20)
    quote = body[start:match.end() + 40].strip()
    return quote[:QUOTE_CAP] if len(quote) >= QUOTE_MIN else None


HIGH_SEVERITIES = ("critical", "high")


class FindingRefused(ValueError):
    """A passive check claimed a high severity without stating an observed impact."""


def _finding(check_id, title, severity, fact, inference, remediation, quote,
             exchange, extra=None, impact=""):
    impact = (impact or "").strip()
    if severity in HIGH_SEVERITIES and not impact:
        raise FindingRefused(
            check_id + " claims severity " + str(severity) + " but states no observed impact; "
            "a check that cannot say what the exposure gave away must not claim it")
    finding = {
        "check_id": check_id,
        "title": title,
        "severity": severity,
        "fact": fact,
        "inference": inference,
        "description": inference,
        "remediation": remediation,
        "quote": quote,
        "impact": impact,
        "proof_level": "recorded_activity",
        "source": f"check:{check_id}",
        "url": exchange.get("url"),
        "evidence_ids": [exchange["evidence_id"]],
    }
    if extra:
        finding.update(extra)
    return finding


def run_checks(exchange: dict) -> list:
    if not exchange.get("status"):
        return []
    headers = header_map(exchange.get("resp_headers"))
    content_type = _one(headers, "content-type").lower()
    is_html = any(t in content_type for t in HTML_TYPES)
    is_https = exchange["url"].lower().startswith("https://")
    body = exchange.get("resp_body") or ""
    out = []
    block = header_block(exchange)

    tls = exchange.get("tls") or {}
    if is_https and tls:
        days = tls.get("days_to_expiry")
        if tls.get("self_signed"):
            out.append(_finding(
                "tls-self-signed", "TLS certificate is self-signed", "high",
                "The certificate was signed by the host itself.",
                "A client cannot tell this host from an interception proxy, so the "
                "connection carries no identity guarantee.",
                "Install a certificate from a trusted public CA and renew it automatically.",
                f"subject={tls.get('subject')} issuer={tls.get('issuer')}", exchange,
                impact=("the certificate the server presented was signed by "
                        + str(tls.get("issuer") or "the host itself") +
                        ", so nothing ties this host to a trusted authority and any "
                        "interception proxy can present the same kind of certificate")))
        if isinstance(days, int) and days < 30:
            out.append(_finding(
                "tls-expiring", f"TLS certificate expires in {days} days", "medium",
                f"The recorded certificate has {days} days left before it expires.",
                "Once it expires every visitor gets a browser warning and the site stops "
                "working until someone notices.",
                "Renew the certificate before expiry and set a reminder 30 days ahead.",
                f"not_after={tls.get('not_after')} days_to_expiry={days}", exchange,
                {"params": {"days": days}}))

    if is_https and "strict-transport-security" not in headers:
        out.append(_finding(
            "hsts-missing", "HSTS is not enabled", "medium",
            "The response carried no Strict-Transport-Security header.",
            "Without it a first request can be downgraded to plain HTTP, which exposes "
            "session cookies and credentials on hostile networks.",
            "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on all "
            "HTTPS responses.", block, exchange))
    if is_html:
        if "content-security-policy" not in headers:
            out.append(_finding(
                "csp-missing", "No Content-Security-Policy", "medium",
                "The response carried no Content-Security-Policy header.",
                "A page with no policy gives injected script full run of the origin, which "
                "is the difference between a reflected input and a working cross-site "
                "scripting attack.",
                "Start with a report-only policy, then enforce default-src 'self' and "
                "tighten script-src as the reports show what the site loads.",
                block, exchange))
        if "x-content-type-options" not in headers:
            out.append(_finding(
                "nosniff-missing", "X-Content-Type-Options is not set", "low",
                "The response carried no X-Content-Type-Options header.",
                "Browsers may sniff a response into a type other than the declared one, "
                "which turns an uploaded file into script in some configurations.",
                "Send X-Content-Type-Options: nosniff on every response.", block, exchange))
        if "x-frame-options" not in headers and "frame-ancestors" not in _one(
                headers, "content-security-policy"):
            out.append(_finding(
                "frame-options-missing", "Clickjacking protection is missing", "low",
                "The response carried neither X-Frame-Options nor a frame-ancestors directive.",
                "Another site can frame this page and trick a signed-in user into clicking.",
                "Send X-Frame-Options: DENY, or a CSP frame-ancestors 'none' directive.",
                block, exchange))
        if "referrer-policy" not in headers:
            out.append(_finding(
                "referrer-policy-missing", "No Referrer-Policy", "low",
                "The response carried no Referrer-Policy header.",
                "Full URLs leak to third parties through the Referer header, including "
                "tokens that some applications put in query strings.",
                "Send Referrer-Policy: strict-origin-when-cross-origin.", block, exchange))

    acao = _one(headers, "access-control-allow-origin")
    acac = _one(headers, "access-control-allow-credentials").lower()
    if acao == "*" and acac == "true":
        out.append(_finding(
            "cors-wildcard-credentials", "CORS allows any origin with credentials", "high",
            "The response allowed every origin and allowed credentials.",
            "Any site a signed-in user visits can read this endpoint's authenticated "
            "responses.",
            "Replace the wildcard with an explicit allowlist of origins and never reflect an "
            "arbitrary Origin header when credentials are allowed.",
            _line_quote(exchange, "access-control-allow-origin") or block, exchange,
            impact=("the response returned Access-Control-Allow-Origin: " + acao
                    + " together with Access-Control-Allow-Credentials: " + acac
                    + ", so any site a signed-in visitor opens can read this endpoint's "
                      "authenticated response")))
    elif acao == "*":
        out.append(_finding(
            "cors-wildcard", "CORS allows any origin", "medium",
            "The response allowed every origin without credentials.",
            "Any website can read this response from a visitor's browser, which is only safe "
            "for data that is genuinely public.",
            "Restrict Access-Control-Allow-Origin to the origins that need the data.",
            _line_quote(exchange, "access-control-allow-origin") or block, exchange))
    elif acao and acao != "*" and "scopeproof.invalid" in acao:
        out.append(_finding(
            "cors-reflected-origin", "CORS reflects an arbitrary Origin", "high",
            "The response echoed an origin that does not belong to it.",
            "Reflecting whatever the caller sends usually means the endpoint trusts any "
            "origin, which defeats the point of the header.",
            "Match the Origin against a fixed allowlist instead of echoing it.",
            _line_quote(exchange, "access-control-allow-origin") or block, exchange,
            impact=("the response echoed Access-Control-Allow-Origin: " + acao
                    + ", an origin that is not the site's own, so the caller's origin can read "
                      "this response from a visitor's browser")))

    for cookie in headers.get("set-cookie", []):
        name = cookie.split("=", 1)[0].strip() or "cookie"
        low = cookie.lower()
        attrs = low.split(";", 1)[-1]
        quote = f"Set-Cookie: {cookie}"[:QUOTE_CAP]
        if is_https and "secure" not in attrs:
            out.append(_finding(
                "cookie-no-secure", f"Cookie {name} is not marked Secure", "medium",
                f"The recorded cookie {name} carried no Secure attribute.",
                "The browser will also send it over plain HTTP, where it can be captured "
                "off-path.",
                f"Add the Secure attribute to {name}.", quote, exchange,
                {"params": {"name": name}}))
        if "httponly" not in attrs:
            out.append(_finding(
                "cookie-no-httponly", f"Cookie {name} is readable by JavaScript", "medium",
                f"The recorded cookie {name} carried no HttpOnly attribute.",
                "Any script on the page can read it, so one cross-site scripting bug "
                "escalates to session theft.",
                f"Add HttpOnly to {name}.", quote, exchange, {"params": {"name": name}}))
        if "samesite" not in low:
            out.append(_finding(
                "cookie-no-samesite", f"Cookie {name} has no SameSite attribute", "low",
                f"The recorded cookie {name} carried no SameSite attribute.",
                "The browser attaches it to cross-site requests, which is the raw material "
                "for cross-site request forgery.",
                f"Add SameSite=Lax (or Strict) to {name}.", quote, exchange,
                {"params": {"name": name}}))

    banner = " / ".join(
        v for v in [_one(headers, "server"), _one(headers, "x-powered-by"),
                    _one(headers, "x-aspnet-version"), _one(headers, "x-generator")] if v
    )
    if banner and re.search(r"\d", banner):
        out.append(_finding(
            "version-banner", f"Version disclosure: {banner}", "low",
            f"The response advertised its stack: {banner}.",
            "The product and version narrow the search for a known issue that fits this "
            "stack, so an attacker starts closer to a working attack.",
            "Remove or genericise Server, X-Powered-By and framework version headers.",
            (_line_quote(exchange, "server") or _line_quote(exchange, "x-powered-by") or block),
            exchange, {"params": {"banner": banner}}))
    trace = _body_quote(exchange, r"Traceback \(most recent call last\)|"
                                  r"\bat [a-z0-9_.]+\([A-Za-z]+\.java:\d+\)|"
                                  r"SQL syntax.*MySQL|Warning: mysqli?_")
    if trace:
        out.append(_finding(
            "stack-trace", "Error page discloses internals", "medium",
            "A failing request returned a stack trace or database error in the body.",
            "The text hands over file paths, the framework and the query shape behind the "
            "application.",
            "Return a generic error page and log the detail server-side.", trace, exchange))
    listing = _body_quote(exchange, r"<title>\s*Index of /")
    if is_html and listing:
        out.append(_finding(
            "directory-listing", "Directory listing is enabled", "medium",
            "The server returned a directory index page.",
            "The listing exposes files in that directory, including backups and "
            "configuration that were never meant to be public.",
            "Disable automatic directory indexes and deny dotfiles.", listing, exchange))

    if not is_https and exchange.get("status") and exchange["status"] < 400:
        out.append(_finding(
            "plain-http-served", "Content served over plain HTTP", "medium",
            "The URL answered on plain HTTP with a success status.",
            "Everything on this page can be read and modified in transit.",
            "Redirect every HTTP request to HTTPS with a 301 and enable HSTS.",
            f"{exchange.get('method')} {exchange.get('url')} HTTP {exchange.get('status')}",
            exchange))
    return out
