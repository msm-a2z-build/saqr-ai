"""Recon and surface discovery.

The hunter's first loop, as engineering: what hosts exist, what answers, what
technology is behind them, what endpoints and parameters the site offers, which
JavaScript files it loads, and whether any of those files carry a credential.

Rules that do not bend:
  * every request to the target goes through the scope gate and is recorded as
    an exchange, so each discovered asset can be traced back to the response
    that revealed it;
  * passive sources (crt.sh and the like) are only queried when the engagement
    names them in ``passive_sources``, and each query is written to the audit
    log even though it never touches the target;
  * a secret found in JavaScript is reported redacted. The point is to prove the
    leak exists, not to copy the credential into a report.
"""
from __future__ import annotations

import json
import re
import urllib.parse

from . import fingerprint as fp
from .httpclient import Blocked

HTML_TYPES = ("text/html", "application/xhtml")
JS_TYPES = ("javascript", "ecmascript")
ASSET_SKIP = (".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff",
              ".woff2", ".ttf", ".map", ".mp4", ".pdf", ".zip")

# kind, pattern, severity. Deliberately short: a noisy secret scanner trains the
# hunter to ignore it, which is worse than missing one class of key.
SECRET_PATTERNS = [
    ("aws_access_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "critical"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "high"),
    ("stripe_secret", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"), "critical"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"), "critical"),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b"), "high"),
    ("private_key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"), "critical"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "medium"),
    ("firebase_url", re.compile(r"\bhttps://[a-z0-9\-]+\.firebaseio\.com\b"), "low"),
    ("mapbox_token", re.compile(r"\bpk\.[A-Za-z0-9_\-]{60,}\b"), "low"),
]

TECH_RULES = [
    # needle, where it is looked for, label
    ("x-powered-by", "header", None),
    ("server", "header", None),
    ("x-aspnet-version", "header", "ASP.NET"),
    ("x-drupal-cache", "header", "Drupal"),
    ("x-generator", "header", None),
    ("cf-ray", "header", "Cloudflare"),
    ("x-vercel-id", "header", "Vercel"),
    ("x-amz-cf-id", "header", "CloudFront"),
    ("x-github-request-id", "header", "GitHub Pages"),
]

COOKIE_TECH = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
    "laravel_session": "Laravel",
    "csrftoken": "Django",
    "wordpress_": "WordPress",
    "wp-settings": "WordPress",
    "_shopify": "Shopify",
    "__cf_bm": "Cloudflare",
    "connect.sid": "Express",
}

META_TECH = [
    (re.compile(r'name=["\']generator["\'][^>]*content=["\']([^"\']+)', re.I), None),
    (re.compile(r'__NEXT_DATA__'), "Next.js"),
    (re.compile(r'window\.__NUXT__'), "Nuxt"),
    (re.compile(r'ng-version=["\']([0-9.]+)'), "Angular"),
    (re.compile(r'react(?:-dom)?[.\-][0-9]'), "React"),
    (re.compile(r'jquery[.\-]([0-9.]+)(?:\.min)?\.js', re.I), "jQuery"),
    (re.compile(r'wp-content/'), "WordPress"),
]


# ---------------------------------------------------------------- parsing

def links(html: str, base: str) -> list:
    """Every href/src/action on the page, made absolute, same host only."""
    found = []
    for match in re.finditer(r'(?:href|src|action)\s*=\s*["\']([^"\'#]+)', html, re.I):
        raw = match.group(1).strip()
        if raw.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
            continue
        absolute = urllib.parse.urljoin(base, raw)
        parts = urllib.parse.urlsplit(absolute)
        if parts.scheme not in ("http", "https"):
            continue
        found.append(urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path,
                                              parts.query, "")))
    seen, out = set(), []
    for url in found:
        if url not in seen:
            seen.add(url)
            out.append(url)
    return out


def forms(html: str, base: str) -> list:
    out = []
    for block in re.finditer(r"<form\b[^>]*>(.*?)</form>", html, re.I | re.S):
        head = re.search(r"<form\b[^>]*>", block.group(0), re.I).group(0)
        action = re.search(r'action\s*=\s*["\']([^"\']*)', head, re.I)
        method = re.search(r'method\s*=\s*["\']([^"\']*)', head, re.I)
        names = re.findall(r'name\s*=\s*["\']([^"\']+)', block.group(1), re.I)
        out.append({
            "action": urllib.parse.urljoin(base, action.group(1)) if action else base,
            "method": (method.group(1).upper() if method else "GET"),
            "inputs": sorted(set(names)),
        })
    return out


def params(url: str) -> list:
    query = urllib.parse.urlsplit(url).query
    if not query:
        return []
    return sorted({part.split("=")[0] for part in query.split("&") if part})


def inline_scripts(html: str) -> str:
    return "\n".join(m.group(1) for m in re.finditer(r"<script\b[^>]*>(.*?)</script>", html,
                                                     re.I | re.S))


def fingerprint(headers, html: str) -> list:
    """Technology names, from what the response says about itself."""
    lower = {}
    for name, value in headers or []:
        lower.setdefault(name.lower(), []).append(value)
    tech = []
    for needle, where, label in TECH_RULES:
        if needle in lower:
            if label:
                tech.append(label)
            else:
                tech.append(f"{needle}: {lower[needle][0][:60]}")
    for cookie in lower.get("set-cookie", []):
        name = cookie.split("=")[0].strip().lower()
        for needle, label in COOKIE_TECH.items():
            if name.startswith(needle):
                tech.append(label)
    for pattern, label in META_TECH:
        match = pattern.search(html or "")
        if match:
            tech.append(label or (match.group(1)[:40] if match.groups() else label))
    return sorted(set(t for t in tech if t))


def redact(secret: str) -> str:
    if len(secret) <= 12:
        return secret[:2] + "…" + secret[-2:]
    return secret[:4] + "…" + secret[-4:]


def secrets_in(text: str, url: str) -> list:
    found = []
    for kind, pattern, severity in SECRET_PATTERNS:
        for match in pattern.finditer(text or ""):
            value = match.group(0)
            found.append({
                "kind": kind,
                "severity": severity,
                "url": url,
                "redacted": redact(value),
                "length": len(value),
            })
            break  # one hit per kind per file is enough to prove the leak
    return found


def is_js(url: str, content_type: str) -> bool:
    if url.split("?")[0].lower().endswith(".js"):
        return True
    return any(t in (content_type or "").lower() for t in JS_TYPES)


# ---------------------------------------------------------------- passive sources

def parse_crtsh(raw: str) -> list:
    """Names out of a crt.sh json answer. Wildcards are stripped, not kept."""
    names = []
    try:
        rows = json.loads(raw)
    except ValueError:
        return []
    for row in rows if isinstance(rows, list) else []:
        for name in str(row.get("name_value") or "").split("\n"):
            name = name.strip().lower().lstrip("*.")
            if name and name not in names:
                names.append(name)
    return names


def parse_certspotter(raw: str) -> list:
    """Names out of a certspotter issuances answer."""
    names = []
    try:
        rows = json.loads(raw)
    except ValueError:
        return []
    for row in rows if isinstance(rows, list) else []:
        for name in row.get("dns_names") or []:
            name = str(name).strip().lower().lstrip("*.")
            if name and name not in names:
                names.append(name)
    return names


def parse_otx(raw: str) -> list:
    """Names out of an AlienVault OTX passive dns answer."""
    names = []
    try:
        payload = json.loads(raw)
    except ValueError:
        return []
    for row in (payload.get("passive_dns") or []) if isinstance(payload, dict) else []:
        name = str(row.get("hostname") or "").strip().lower().lstrip("*.")
        if name and name not in names:
            names.append(name)
    return names


#: source name -> (url template, parser). A source only runs when the engagement names it.
SOURCES = {
    "crt.sh": ("https://crt.sh/?q=%25.{domain}&output=json", parse_crtsh),
    "certspotter": ("https://api.certspotter.com/v1/issuances?domain={domain}"
                    "&include_subdomains=true&expand=dns_names", parse_certspotter),
    "otx": ("https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            parse_otx),
}


def _fetch(url: str, timeout: float) -> tuple:
    import ssl
    import http.client

    parts = urllib.parse.urlsplit(url)
    conn = http.client.HTTPSConnection(parts.netloc, timeout=timeout,
                                       context=ssl.create_default_context())
    try:
        path = parts.path + ("?" + parts.query if parts.query else "")
        conn.request("GET", path, headers={"User-Agent": "ScopeProof/0.1 (recon)",
                                           "Accept": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read(4_000_000).decode("utf-8", "replace")
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


def passive_subdomains(domain: str, audit, allowed: list, timeout: float = 20.0,
                       source: str = "crt.sh") -> dict:
    """Ask one passive source for names under a domain.

    Only runs when the engagement lists the source in ``passive_sources``. The query goes to
    the source, not the target, and is audited as such. A source that answers with something
    the parser cannot read is recorded as that, never as "no names exist".
    """
    allowed_lower = [s.lower() for s in allowed or []]
    if source.lower() not in allowed_lower:
        return {"source": source, "skipped": "not listed in engagement.passive_sources",
                "names": []}
    template, parser = SOURCES.get(source.lower(), ("", None))
    if not parser:
        return {"source": source, "skipped": "no such passive source here", "names": []}
    url = template.format(domain=urllib.parse.quote(domain))
    names, note, status = [], "", None
    try:
        status, raw = _fetch(url, timeout)
        if status == 200:
            names = parser(raw)
            if not names:
                note = "the answer parsed to no names"
        else:
            note = f"{source} status {status}"
    except OSError as exc:
        note = f"{source} unreachable: {type(exc).__name__}"
    audit.append({"event": "passive_source", "source": source, "query": domain,
                  "status": status, "names": len(names), "note": note})
    return {"source": source, "status": status, "names": sorted(names), "note": note}


def passive_subdomains_all(domain: str, audit, allowed: list, timeout: float = 20.0) -> dict:
    """Every source the engagement allows, with the names each one gave kept apart."""
    wanted = [name for name in SOURCES if name in [s.lower() for s in allowed or []]]
    per_source = [passive_subdomains(domain, audit, allowed, timeout=timeout, source=name)
                  for name in wanted]
    merged, seen = [], set()
    for row in per_source:
        for name in row.get("names", []):
            if name not in seen:
                seen.add(name)
                merged.append(name)
    return {"domain": domain, "sources": per_source, "names": sorted(merged),
            "counts": {row["source"]: len(row.get("names", [])) for row in per_source}}


# ---------------------------------------------------------------- external tools

#: tool -> what it is asked for, and how the arguments are built for one target
TOOL_PLAN = (
    ("subfinder", "subdomains", "domain"),
    ("amass", "subdomains", "domain"),
    ("httpx", "http probing", "url"),
    ("nmap", "ports and services", "host"),
)


def _tool_args(name: str, kind: str, value: str, ports) -> dict:
    if name in ("subfinder", "amass"):
        return {"domain": value}
    if name == "nmap":
        args = {"target": value}
        if ports:
            args["ports"] = "-p" + ",".join(str(port) for port in ports)
        return args
    return {"target": value}


def tool_pass(hosts, domain: str, runner, audit, ports=()) -> dict:
    """Run the external tools the registry says are present and permitted, one at a time.

    Every planned tool gets a line in the coverage record either way: it ran and produced N
    normalized records, or it did not run and why. A tool that is absent, denied, or has no
    permission granted leaves the same kind of line, so a report can say the test was not
    performed rather than leaving a silent gap.
    """
    coverage, records = [], []
    for name, purpose, kind in TOOL_PLAN:
        tool = runner.registry.catalog.get(name)
        if tool is None:
            continue
        probe = runner.registry.probe(name)
        if not probe.get("healthy"):
            coverage.append({"tool": name, "purpose": purpose, "status": "not run",
                             "reason": probe.get("reason") or "not present on this machine"})
            continue
        permission = runner.registry.permission(name)
        if permission != "allow":
            coverage.append({"tool": name, "purpose": purpose, "status": "not run",
                             "reason": "permission is " + permission
                                       + ", and a recon pass does not grant it"})
            continue
        targets = [domain] if kind == "domain" else list(hosts)
        if not targets:
            coverage.append({"tool": name, "purpose": purpose, "status": "not run",
                             "reason": "nothing to point it at"})
            continue
        produced = 0
        for value in targets:
            args = _tool_args(name, kind, value, ports)
            target = "" if kind == "domain" else (
                value if "://" in value else "https://" + value)
            try:
                result = runner.run(name, args, target=target)
            except Exception as exc:  # noqa: BLE001 - the reason is the point
                coverage.append({"tool": name, "purpose": purpose, "status": "not run",
                                 "target": value, "reason": str(exc)})
                continue
            produced += result.get("record_count", 0)
            records.extend(dict(record, tool=name, target=value)
                           for record in result.get("records", []))
        coverage.append({"tool": name, "purpose": purpose, "status": "ran",
                         "records": produced, "targets": len(targets)})
    if audit is not None:
        audit.append({"event": "tool_pass",
                      "ran": [row["tool"] for row in coverage if row["status"] == "ran"],
                      "not_run": [row["tool"] for row in coverage if row["status"] != "ran"]})
    return {"coverage": coverage, "records": records,
            "counts": {"ran": sum(1 for row in coverage if row["status"] == "ran"),
                       "not_run": sum(1 for row in coverage if row["status"] != "ran"),
                       "records": len(records)}}


def merge_tool_records(surface: dict, records) -> dict:
    """Fold the normalized records from external tools into the surface, keeping the source."""
    for record in records or []:
        kind = record.get("kind")
        data = record.get("data") or {}
        tool = record.get("tool", "")
        if kind == "host":
            name = data.get("host") or data.get("name") or data.get("url") or ""
            if not name:
                continue
            surface.setdefault("tool_hosts", []).append({"host": name, "tool": tool})
            if name not in [row.get("host") for row in surface.get("hosts", [])]:
                surface["hosts"].append({"host": name, "url": "", "status": None, "title": "",
                                         "tech": [], "evidence_id": None, "source": tool})
        elif kind == "port":
            surface.setdefault("tool_ports", []).append(dict(data, tool=tool))
        elif kind == "endpoint":
            surface.setdefault("tool_endpoints", []).append(dict(data, tool=tool))
        elif kind == "technology":
            surface.setdefault("tool_tech", []).append(dict(data, tool=tool))
    return surface


# ---------------------------------------------------------------- the run

def run(engagement, client, audit, seeds, max_pages: int = 25, max_js: int = 25) -> dict:
    surface = {
        "engagement": engagement.id,
        "seeds": list(seeds),
        "hosts": [],
        "endpoints": [],
        "forms": [],
        "js": [],
        "secrets": [],
        "products": [],
        "panels": [],
        "blocked": [],
        "skipped": [],
    }
    queue, seen, js_seen = [], set(), set()
    for seed in seeds:
        if seed not in seen:
            seen.add(seed)
            queue.append(seed)

    pages = 0
    while queue and pages < max_pages:
        url = queue.pop(0)
        try:
            record = client.fetch(url, "GET")
        except Blocked as exc:
            surface["blocked"].append({"url": url, "reason": str(exc)})
            continue
        pages += 1
        headers = record.get("resp_headers") or []
        ctype = ""
        for name, value in headers:
            if name.lower() == "content-type":
                ctype = value
        body = record.get("resp_body") or ""
        host = urllib.parse.urlsplit(url).hostname or url
        tech = fingerprint(headers, body)
        title = ""
        match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if match:
            title = re.sub(r"\s+", " ", match.group(1)).strip()[:120]
        surface["hosts"].append({
            "host": host,
            "url": url,
            "status": record.get("status"),
            "title": title,
            "tech": tech,
            "evidence_id": record.get("evidence_id"),
        })
        surface["endpoints"].append({
            "url": url,
            "method": "GET",
            "status": record.get("status"),
            "params": params(url),
            "evidence_id": record.get("evidence_id"),
        })
        for product in fp.products(headers, body, url):
            same = [p for p in surface["products"]
                    if p["product"].lower() == product["product"].lower()
                    and p["version"] == product["version"]]
            if same:
                for source in product["sources"]:
                    if source not in same[0]["sources"]:
                        same[0]["sources"].append(source)
            else:
                surface["products"].append(product)
        for panel in fp.panels(url, body, headers):
            if panel["url"] not in [p["url"] for p in surface["panels"]]:
                panel["evidence_id"] = record.get("evidence_id")
                surface["panels"].append(panel)
        if not any(t in (ctype or "").lower() for t in HTML_TYPES) and "<html" not in body[:400].lower():
            continue
        for form in forms(body, url):
            form["evidence_id"] = record.get("evidence_id")
            surface["forms"].append(form)
        scripts = inline_scripts(body)
        if scripts:
            surface["secrets"] += secrets_in(scripts, url)
        for link in links(body, url):
            path = link.split("?")[0].lower()
            if path.endswith(ASSET_SKIP):
                continue
            if is_js(link, ""):
                if link in js_seen or len(js_seen) >= max_js:
                    continue
                js_seen.add(link)
                surface["js"].append({"url": link})
                continue
            if link in seen:
                continue
            seen.add(link)
            queue.append(link)

    for item in surface["js"]:
        try:
            record = client.fetch(item["url"], "GET")
        except Blocked as exc:
            surface["blocked"].append({"url": item["url"], "reason": str(exc)})
            continue
        body = record.get("resp_body") or ""
        item["status"] = record.get("status")
        item["bytes"] = len(body.encode("utf-8", "replace"))
        item["evidence_id"] = record.get("evidence_id")
        surface["secrets"] += secrets_in(body, item["url"])

    surface["counts"] = {
        "pages": pages,
        "hosts": len({h["host"] for h in surface["hosts"]}),
        "endpoints": len(surface["endpoints"]),
        "forms": len(surface["forms"]),
        "parameters": len({p for e in surface["endpoints"] for p in e["params"]}),
        "js_files": len(surface["js"]),
        "products": len(surface["products"]),
        "panels": len(surface["panels"]),
        "secrets": len(surface["secrets"]),
        "blocked": len(surface["blocked"]),
    }
    return surface


def write(surface: dict, path: str) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(surface, fh, indent=2, ensure_ascii=False)
    return path
