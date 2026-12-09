"""What the site says it is running, and where its front doors are.

Two questions a hunter asks first, and both are answered from what the target already sent:

  * which products and versions are behind this page (web server, framework, CMS, CDN, API
    gateway), taken from headers, cookies and the page itself;
  * which pages look like a way in (a password field, a login or admin path, an admin title).

A product and a version is a lead, never a finding. The index can say which advisories
mention nginx; it cannot say that nginx 1.18.0 is affected by any of them, because that
depends on the affected ranges in each advisory and on what the vendor actually shipped.
So the binding here keeps the version it saw and says out loud that the version was not
checked against the ranges.
"""
from __future__ import annotations

import re
import urllib.parse

# header or cookie, then the product it means. The label is the product; the pattern pulls
# the version when the value carries one.
SERVER_PATTERNS = (
    (re.compile(r"^nginx(?:/([0-9][0-9.]*))?", re.I), "nginx"),
    (re.compile(r"^Apache(?:/([0-9][0-9.]*))?", re.I), "Apache httpd"),
    (re.compile(r"^Microsoft-IIS/([0-9.]+)", re.I), "Microsoft IIS"),
    (re.compile(r"^openresty(?:/([0-9][0-9.]*))?", re.I), "OpenResty"),
    (re.compile(r"^Caddy(?:/([0-9][0-9.]*))?", re.I), "Caddy"),
    (re.compile(r"^LiteSpeed$", re.I), "LiteSpeed"),
    (re.compile(r"^cloudflare$", re.I), "Cloudflare"),
    (re.compile(r"^AmazonS3$", re.I), "Amazon S3"),
    (re.compile(r"^gunicorn(?:/([0-9][0-9.]*))?", re.I), "Gunicorn"),
    (re.compile(r"^Jetty\(([0-9.]+)\)", re.I), "Jetty"),
    (re.compile(r"^Werkzeug/([0-9.]+)", re.I), "Werkzeug"),
    (re.compile(r"^uvicorn$", re.I), "Uvicorn"),
)

POWERED_PATTERNS = (
    (re.compile(r"^PHP/([0-9][0-9.]*)", re.I), "PHP"),
    (re.compile(r"^ASP\.NET$", re.I), "ASP.NET"),
    (re.compile(r"^Express$", re.I), "Express"),
    (re.compile(r"^Next\.js$", re.I), "Next.js"),
    (re.compile(r"^Servlet/([0-9.]+)", re.I), "Java Servlet"),
    (re.compile(r"^PleskLin$", re.I), "Plesk"),
)

# a header that only one CDN or gateway sets
EDGE_HEADERS = {
    "cf-ray": "Cloudflare",
    "x-vercel-id": "Vercel",
    "x-amz-cf-id": "CloudFront",
    "x-akamai-transformed": "Akamai",
    "x-served-by": "Fastly",
    "x-fastly-request-id": "Fastly",
    "x-azure-ref": "Azure Front Door",
    "x-amzn-requestid": "AWS API Gateway",
    "x-apigee-transaction-id": "Apigee",
    "x-kong-proxy-latency": "Kong",
    "x-cache": None,
}

COOKIE_PRODUCTS = (
    ("phpsessid", "PHP", None),
    ("jsessionid", "Java", None),
    ("asp.net_sessionid", "ASP.NET", None),
    ("laravel_session", "Laravel", None),
    ("csrftoken", "Django", None),
    ("wordpress_", "WordPress", None),
    ("wp-settings", "WordPress", None),
    ("_shopify_s", "Shopify", None),
    ("__cf_bm", "Cloudflare", None),
    ("connect.sid", "Express", None),
)

GENERATOR = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]*content=["\']([^"\']+)', re.I)
JQUERY = re.compile(r"jquery[.\-]([0-9]+\.[0-9]+\.[0-9]+)(?:\.min)?\.js", re.I)
ANGULAR = re.compile(r'ng-version=["\']([0-9.]+)')
NEXT_DATA = re.compile(r"__NEXT_DATA__")
NUXT = re.compile(r"window\.__NUXT__")
REACT = re.compile(r"react(?:-dom)?[.\-]([0-9]+\.[0-9]+\.[0-9]+)", re.I)
WP_CONTENT = re.compile(r"/wp-content/|/wp-includes/", re.I)
DRUPAL = re.compile(r'Drupal\.settings|/sites/default/files/', re.I)
JOOMLA = re.compile(r"/media/system/js/|/components/com_", re.I)
SHOPIFY = re.compile(r"cdn\.shopify\.com|Shopify\.theme", re.I)
SWAGGER = re.compile(r"swagger-ui|openapi\.json|/api-docs", re.I)

PANEL_PATHS = ("/login", "/signin", "/sign-in", "/admin", "/administrator", "/wp-admin",
               "/wp-login.php", "/user/login", "/users/sign_in", "/manage", "/console",
               "/admin/login", "/cpanel", "/phpmyadmin", "/.well-known/change-password")
PANEL_TITLES = ("login", "log in", "sign in", "admin", "dashboard", "console", "control panel",
                "phpmyadmin", "cpanel", "webmail")


def _add(out, product, version, source):
    for row in out:
        if row["product"].lower() == product.lower() and row["version"] == version:
            if source not in row["sources"]:
                row["sources"].append(source)
            return
    out.append({"product": product, "version": version or "", "sources": [source]})


def products(headers, html: str, url: str = "") -> list:
    """Every product the response names, with the version when it gives one."""
    out = []
    lower = {}
    for name, value in headers or []:
        lower.setdefault(name.lower(), []).append(value)
    for value in lower.get("server", []):
        for pattern, label in SERVER_PATTERNS:
            match = pattern.match(value.strip())
            if match:
                _add(out, label, (match.group(1) if match.groups() else ""), "server header")
                break
    for value in lower.get("x-powered-by", []):
        for pattern, label in POWERED_PATTERNS:
            match = pattern.match(value.strip())
            if match:
                _add(out, label, (match.group(1) if match.groups() else ""),
                     "x-powered-by header")
                break
    for header, label in EDGE_HEADERS.items():
        if header in lower and label:
            _add(out, label, "", header + " header")
    for cookie in lower.get("set-cookie", []):
        name = cookie.split("=")[0].strip().lower()
        for needle, label, _version in COOKIE_PRODUCTS:
            if name.startswith(needle):
                _add(out, label, "", "cookie " + name)
    body = html or ""
    for pattern, label in ((GENERATOR, None),):
        match = pattern.search(body)
        if match:
            raw = match.group(1).strip()
            product, _, version = raw.partition(" ")
            _add(out, product.strip() or raw, version.strip(), "generator meta")
    for pattern, label in ((JQUERY, "jQuery"), (ANGULAR, "Angular"), (REACT, "React")):
        match = pattern.search(body)
        if match:
            _add(out, label, match.group(1), "page source")
    if NEXT_DATA.search(body):
        _add(out, "Next.js", "", "page source")
    if NUXT.search(body):
        _add(out, "Nuxt", "", "page source")
    for pattern, label in ((WP_CONTENT, "WordPress"), (DRUPAL, "Drupal"), (JOOMLA, "Joomla"),
                           (SHOPIFY, "Shopify"), (SWAGGER, "Swagger UI")):
        if pattern.search(body):
            _add(out, label, "", "page source")
    return out


def category(product: str) -> str:
    """Which shelf a product belongs on, for the report and the inventory."""
    name = (product or "").lower()
    if name in ("cloudflare", "vercel", "cloudfront", "akamai", "fastly",
                "azure front door"):
        return "cdn"
    if name in ("aws api gateway", "apigee", "kong", "swagger ui"):
        return "api gateway"
    if name in ("wordpress", "drupal", "joomla", "shopify"):
        return "cms"
    if name in ("nginx", "apache httpd", "microsoft iis", "openresty", "caddy", "litespeed",
                "amazons3", "amazon s3", "gunicorn", "jetty", "werkzeug", "uvicorn"):
        return "web server"
    if name in ("php", "asp.net", "express", "next.js", "java servlet", "laravel", "django",
                "react", "angular", "jquery", "nuxt", "plesk"):
        return "framework"
    return "product"


def panels(url: str, html: str, headers=None) -> list:
    """Pages that look like a way in: a password field, a login path, an admin title."""
    out = []
    path = urllib.parse.urlsplit(url).path.lower()
    body = html or ""
    title = ""
    match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if match:
        title = re.sub(r"\s+", " ", match.group(1)).strip().lower()[:120]
    reasons = []
    if re.search(r'type\s*=\s*["\']password["\']', body, re.I):
        reasons.append("password field")
    if any(path.startswith(candidate) for candidate in PANEL_PATHS):
        reasons.append("login or admin path")
    if title and any(word in title for word in PANEL_TITLES):
        reasons.append("title reads '" + title + "'")
    if reasons:
        out.append({"url": url, "kind": "login" if "password field" in reasons else "admin",
                    "reasons": reasons})
    return out


def bind_versions(found, intel_db: str, limit: int = 5) -> list:
    """Attach the advisories that mention each product. The version is not checked."""
    from . import intel

    bound = []
    for row in found or []:
        leads = intel.leads(intel_db, tech=(row["product"],), limit=limit) if intel_db else []
        bound.append({
            "product": row["product"],
            "version": row.get("version", ""),
            "category": category(row["product"]),
            "sources": row.get("sources", []),
            "leads": leads,
            "version_checked": False,
            "note": ("the version is what the target said; it was not checked against the "
                     "affected ranges in these advisories, so each is a lead to confirm"),
        })
    return bound
