"""The work a hunter does before testing anything: what is this asset, and what is it telling
the internet that it should not.

Three tools, all read-only, all through the egress guard so the boundary holds:
  * header_audit     the response headers that should be there and are not
  * exposure_probe   a short fixed list of paths that should never be public
  * crtsh_subdomains passive subdomain discovery from certificate transparency

Three more, on the same terms, for the surface a hunter maps before touching it:
  * js_endpoints     the endpoints a page's own JavaScript names, with the file that named each
  * tech_fingerprint the technologies a response itself declares, each with its evidence
  * surface_graph    the run's own exchanges and facts, as the nodes and edges they make
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlparse

from .base import CallContext, ToolCall, ToolResult, ToolSpec

SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
# path -> a marker that proves the file is real and not a soft 404 page
EXPOSURE_PATHS = {
    "/.git/config": "[core]",
    "/.env": "APP_KEY=",
    "/.DS_Store": "Bud1",
    "/server-status": "Apache Server Status",
    "/backup.zip": "PK\x03\x04",
    "/.svn/entries": "dir",
}
TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.IGNORECASE)
#: a path-like string inside JavaScript: quoted, starting with a slash, long enough to be a
#: route and short enough to be one. Static assets are dropped later.
JS_PATH_RE = re.compile(r"[\"'`](/[a-zA-Z0-9_][a-zA-Z0-9_\-./?&=%{}@]{1,160})[\"'`]")
ABSOLUTE_URL_RE = re.compile(r"https?://[a-zA-Z0-9_.:\-]+(?:/[a-zA-Z0-9_\-./]{0,120})?")
ASSET_SUFFIXES = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2",
                  ".ttf", ".eot", ".ico", ".map", ".mp4", ".webm", ".webp")
#: credential-shaped strings a script may carry. A signal is a thing a person looks at; the
#: tool never calls one a leaked secret, because a string that looks like a key is not proof.
SIGNALS = (
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("stripe_live_key", re.compile(r"sk_live_[0-9a-zA-Z]{10,}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z\-_]{20,}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9a-zA-Z\-]{10,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
)
TECH_MARKERS = {
    "cookie": {
        "PHPSESSID": "PHP", "JSESSIONID": "Java Servlet", "ASP.NET_SessionId": "ASP.NET",
        "csrftoken": "Django", "laravel_session": "Laravel", "connect.sid": "Express/Node",
        "csrftoken": "Django/Rails", "rack.session": "Rack/Rails", "atlassian.xsrf.token": "Atlassian",
        "wordpress_logged_in": "WordPress", "BIGipServer": "F5 BIG-IP",
    },
    "header": {
        "server": {"apache": "Apache", "nginx": "nginx", "iis": "Microsoft IIS",
                   "litespeed": "LiteSpeed", "cloudflare": "Cloudflare", "gws": "Google"},
        "x-powered-by": {"php": "PHP", "asp.net": "ASP.NET", "express": "Express/Node",
                         "next.js": "Next.js", "sails": "Sails", "jboss": "JBoss"},
    },
    "body": {
        "wp-content": "WordPress", "wp-json": "WordPress", "/sites/default/": "Drupal",
        "Drupal.settings": "Drupal", "Joomla": "Joomla", "__NEXT_DATA__": "Next.js",
        "_next/static": "Next.js", "nuxt": "Nuxt", "ng-version": "Angular",
        "react": "React", "vue": "Vue.js", "django": "Django (client hint)",
        "generato": "generator meta",
    },
}


def _fetch(ctx: CallContext, url: str) -> ToolResult:
    if ctx.egress is None:
        return ToolResult(ok=False, error="no egress guard in context")
    resp = ctx.egress.fetch("GET", url)
    exchange_id = None
    if ctx.evidence is not None:
        exchange_id = ctx.evidence.record_exchange(
            run_id=ctx.run_id, method="GET", url=url, status=resp.status if resp.ok else 0,
            headers=resp.headers, body=resp.text, refused_reason=resp.refused_reason)
    if not resp.ok:
        return ToolResult(ok=False, error=resp.refused_reason, meta={"exchange_id": exchange_id})
    return ToolResult(ok=True, meta={"exchange_id": exchange_id}, output={
        "status": resp.status, "headers": resp.headers, "body": resp.text,
        "final_url": resp.final_url, "sha256": resp.body_sha256})


class HeaderAuditTool:
    spec = ToolSpec(
        name="header_audit",
        description="Fetch a URL and report which security response headers are missing.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        result = _fetch(ctx, call.args["url"])
        if not result.ok:
            return result
        out = result.output
        lowered = {k.lower(): v for k, v in (out["headers"] or {}).items()}
        missing = [name for key, name in SECURITY_HEADERS.items() if key not in lowered]
        cookies = []
        raw_cookie = lowered.get("set-cookie", "")
        for part in raw_cookie.split(","):
            lowered_part = part.lower()
            flags = [f for f in ("secure", "httponly", "samesite") if f in lowered_part]
            if part.strip():
                cookies.append({"raw": part.strip()[:160], "flags_present": flags})
        title = TITLE_RE.search(out["body"] or "")
        return ToolResult(ok=True, meta=result.meta, output={
            "url": call.args["url"], "status": out["status"],
            "server": lowered.get("server", ""),
            "powered_by": lowered.get("x-powered-by", ""),
            "title": (title.group(1).strip()[:120] if title else ""),
            "missing_security_headers": missing,
            "present_security_headers": [n for k, n in SECURITY_HEADERS.items() if k in lowered],
            "cookies": cookies,
            "exchange_id": result.meta.get("exchange_id"),
        })


class ExposureProbeTool:
    spec = ToolSpec(
        name="exposure_probe",
        description="Check a short fixed list of paths that should never be public (git config, env, backups).",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"url": {"type": "string"}},
                    "required": ["url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        base = call.args["url"].rstrip("/")
        exposed, checked = [], []
        for path, marker in EXPOSURE_PATHS.items():
            url = base + path
            result = _fetch(ctx, url)
            checked.append(path)
            if not result.ok:
                continue
            body = result.output["body"] or ""
            if result.output["status"] == 200 and marker in body:
                exposed.append({"path": path, "status": result.output["status"],
                                "marker": marker, "exchange_id": result.meta.get("exchange_id"),
                                "preview": body[:200]})
        return ToolResult(ok=True, output={"base_url": base, "checked": checked, "exposed": exposed})


class CrtshTool:
    spec = ToolSpec(
        name="crtsh_subdomains",
        description="Passive subdomain discovery from certificate transparency (crt.sh). Needs "
                    "crt.sh itself inside the scope as a tool host.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"domain": {"type": "string"}}, "required": ["domain"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        domain = call.args["domain"].strip().lower().lstrip(".")
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        result = _fetch(ctx, url)
        if not result.ok:
            return ToolResult(ok=False, error=(
                f"{result.error}. crt.sh has to be added to the scope as a tool host for passive "
                "subdomain discovery; that is a separate authorization from the target itself."),
                meta=result.meta)
        try:
            rows = json.loads(result.output["body"])
        except Exception:
            return ToolResult(ok=False, error="crt.sh did not return JSON")
        names = set()
        for row in rows:
            for name in str(row.get("name_value", "")).split("\n"):
                name = name.strip().lower().lstrip("*.")
                if name.endswith(domain):
                    names.add(name)
        return ToolResult(ok=True, output={"domain": domain, "count": len(names),
                                           "subdomains": sorted(names),
                                           "exchange_id": result.meta.get("exchange_id")})


# ---- what the page's own JavaScript admits to -------------------------------------------

def _is_asset(path: str) -> bool:
    lowered = path.lower()
    return lowered.endswith(ASSET_SUFFIXES) or lowered.startswith(("/static/", "/assets/")) \
        and lowered.endswith((".min.js",))


class JsEndpointsTool:
    """The endpoints a page's JavaScript names, each with the file that named it.

    The tool fetches the page, follows every same-scope `<script src>`, and reads what the
    scripts themselves name: quoted path-shaped strings and same-origin URLs. Every fetched
    script is an exchange in the run's evidence, and every endpoint carries its source, so a
    reader can check the claim against the bytes it came from. A credential-shaped string is a
    signal for a person to look at — the tool never calls it a leaked secret on its own.
    """

    spec = ToolSpec(
        name="js_endpoints",
        description="Fetch a page and its same-scope scripts, then list the API endpoints the "
                    "scripts name and any credential-shaped strings they carry (signals, not "
                    "verdicts). Each endpoint names the script file and exchange it came from.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"url": {"type": "string"}},
                    "required": ["url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        page_url = str(call.args["url"])
        page = _fetch(ctx, page_url)
        if not page.ok:
            return page
        base = page.output["final_url"] or page_url
        target_host = (urlparse(base).hostname or "").lower()

        # (source_url, text, exchange_id) for the page and for every same-scope script it loads
        texts: list[tuple[str, str, str | None]] = [
            (page_url, page.output["body"] or "", page.meta.get("exchange_id"))]
        scripts: list[dict] = []
        seen: set[str] = set()
        for src in SCRIPT_SRC_RE.findall(page.output["body"] or ""):
            absolute = urljoin(base, src)
            host = (urlparse(absolute).hostname or "").lower()
            if host and host != target_host:
                continue  # a CDN script is not this origin's surface, and out of scope besides
            if absolute in seen:
                continue
            seen.add(absolute)
            fetched = _fetch(ctx, absolute)
            exchange_id = fetched.meta.get("exchange_id")
            scripts.append({"src": src, "url": absolute,
                            "status": fetched.output["status"] if fetched.ok else 0,
                            "ok": fetched.ok,
                            "bytes": len(fetched.output["body"]) if fetched.ok else 0,
                            "exchange_id": exchange_id})
            if fetched.ok:
                texts.append((absolute, fetched.output["body"] or "", exchange_id))

        endpoints: dict[str, dict] = {}
        signals: list[dict] = []
        for source_url, text, exchange_id in texts:
            if not text:
                continue
            for match in JS_PATH_RE.finditer(text):
                path = match.group(1)
                if _is_asset(path) or path in endpoints:
                    continue
                endpoints[path] = {"path": path, "source": source_url,
                                   "exchange_id": exchange_id}
            for match in ABSOLUTE_URL_RE.finditer(text):
                found = match.group(0)
                host = (urlparse(found).hostname or "").lower()
                if host != target_host or found in endpoints:
                    continue
                endpoints[found] = {"path": found, "source": source_url,
                                    "exchange_id": exchange_id}
            for kind, pattern in SIGNALS:
                for hit in pattern.finditer(text):
                    signals.append({"kind": kind, "source": source_url,
                                    "match_head": hit.group(0)[:12],
                                    "exchange_id": exchange_id,
                                    "note": "credential-shaped string; a person decides what "
                                            "it is"})

        ordered = sorted(endpoints.values(), key=lambda row: str(row["path"]))
        return ToolResult(ok=True, output={
            "url": page_url, "scripts": scripts,
            "endpoints": ordered, "signal_count": len(signals), "signals": signals[:40],
            "note": "endpoints are strings the scripts name; whether they are live is a probe "
                    "the run decides separately",
        })


class TechFingerprintTool:
    """What the response itself declares: headers, cookies and body markers, each with evidence.

    Nothing here guesses from a port or a name. A technology lands in the output only because a
    real response carried its marker, and the row says which marker and which exchange.
    """

    spec = ToolSpec(
        name="tech_fingerprint",
        description="Read one URL's response and name the technologies it declares: server and "
                    "powered-by headers, session cookie names, body markers. Every technology "
                    "names the evidence it came from.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"url": {"type": "string"}},
                    "required": ["url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        result = _fetch(ctx, call.args["url"])
        if not result.ok:
            return result
        out = result.output
        lowered = {k.lower(): str(v) for k, v in (out["headers"] or {}).items()}
        body = out["body"] or ""
        found: list[dict] = []

        for header, table in TECH_MARKERS["header"].items():
            value = lowered.get(header, "").lower()
            for needle, name in table.items():
                if needle in value:
                    found.append({"technology": name, "evidence": "header " + header,
                                  "detail": lowered.get(header, "")[:80],
                                  "exchange_id": result.meta.get("exchange_id")})
        raw_cookie = lowered.get("set-cookie", "")
        for cookie_name, name in TECH_MARKERS["cookie"].items():
            if cookie_name.lower() in raw_cookie.lower():
                found.append({"technology": name, "evidence": "cookie " + cookie_name,
                              "detail": "", "exchange_id": result.meta.get("exchange_id")})
        for marker, name in TECH_MARKERS["body"].items():
            if marker.lower() in body.lower():
                found.append({"technology": name, "evidence": "body marker " + marker,
                              "detail": "", "exchange_id": result.meta.get("exchange_id")})

        # de-duplicate on (technology, evidence) so one response is one verdict
        unique: dict[tuple, dict] = {}
        for row in found:
            unique[(row["technology"], row["evidence"])] = row
        ordered = sorted(unique.values(), key=lambda row: (row["technology"], row["evidence"]))
        return ToolResult(ok=True, output={
            "url": call.args["url"], "status": out["status"],
            "technologies": ordered,
            "exchange_id": result.meta.get("exchange_id"),
            "note": "declared by the response itself; absence here is not absence in the world",
        })


class SurfaceGraphTool:
    """The run's own record, as the graph it already is.

    Nodes are the hosts and paths the run's exchanges touched and the endpoints its tools
    named; edges are the exchanges that connect them and the facts that cite them. Nothing is
    inferred from outside the run: a node that is not in the evidence is not in the graph.
    """

    spec = ToolSpec(
        name="surface_graph",
        description="Build the attack-surface graph from this run's own evidence: hosts, paths "
                    "and endpoints as nodes, the exchanges and facts that connect them as edges. "
                    "Read-only over what this run actually recorded.",
        capabilities=frozenset({"memory.read"}),
        parameters={"type": "object", "properties": {
            "run_id": {"type": "string", "description": "defaults to this run's id"},
        }},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        if ctx.evidence is None:
            return ToolResult(ok=False, error="no evidence store in context")
        run_id = str(call.args.get("run_id") or ctx.run_id)
        graph = surface_from_store(ctx.evidence, run_id)
        return ToolResult(ok=True, output={**graph,
                          "note": "built only from what this run recorded; nothing inferred"})


def surface_from_store(evidence, run_id: str) -> dict:
    """The graph over one run's record, shared by the tool and the API route."""
    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    for exchange in evidence.exchanges.values():
        if exchange.run_id != run_id:
            continue
        parts = urlparse(exchange.url)
        host = (parts.hostname or "").lower() + (":" + str(parts.port)
                                                 if parts.port else "")
        path = parts.path or "/"
        host_id = "host:" + host
        path_id = "path:" + host + path
        nodes.setdefault(host_id, {"id": host_id, "kind": "host", "label": host})
        nodes.setdefault(path_id, {"id": path_id, "kind": "path",
                                   "label": path, "host": host})
        edges.append({"source": host_id, "target": path_id, "kind": "exchange",
                      "method": exchange.method, "status": exchange.status,
                      "url": exchange.url, "exchange_id": exchange.id,
                      "refused": exchange.refused_reason is not None})

    for fact in evidence.facts.values():
        if fact.run_id != run_id:
            continue
        fact_id = "fact:" + fact.id
        nodes.setdefault(fact_id, {"id": fact_id, "kind": "fact",
                                   "label": fact.statement[:120]})
        if fact.source_exchange_id and fact.source_exchange_id in evidence.exchanges:
            exchange = evidence.exchanges[fact.source_exchange_id]
            parts = urlparse(exchange.url)
            host = (parts.hostname or "").lower() + (":" + str(parts.port)
                                                     if parts.port else "")
            target = "path:" + host + (parts.path or "/")
            if target in nodes:
                edges.append({"source": target, "target": fact_id, "kind": "fact",
                              "statement": fact.statement[:160], "fact_id": fact.id})

    for finding in evidence.findings.values():
        if finding.run_id != run_id:
            continue
        node_id = "finding:" + finding.id
        nodes.setdefault(node_id, {"id": node_id, "kind": "finding",
                                   "label": (finding.title or finding.id)[:120],
                                   "severity": finding.severity})
        for fact_id in finding.fact_ids:
            if "fact:" + fact_id in nodes:
                edges.append({"source": "fact:" + fact_id, "target": node_id,
                              "kind": "finding", "finding_id": finding.id})

    return {"run_id": run_id,
            "node_count": len(nodes), "edge_count": len(edges),
            "nodes": list(nodes.values()), "edges": edges}
