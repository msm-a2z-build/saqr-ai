"""Passive recon for the Corporate Tools program, before any handle exists.

Only the four sources that never touch a program server run here:
  - CrtshTool      (crt.sh, a public certificate-transparency search)
  - DnsRecordsTool (raw DNS queries to the system resolver)
  - RdapTool       (rdap.org, the registration registry)
  - WaybackUrlsTool(web.archive.org, the archive's memory)

The classification step then splits every discovered host into:
  named     - a host the program lists by name (its tier applies)
  ephem     - *.corporatetools.com subdomain not listed by name (ephemeral/dev, Low cap)
  wild      - covered only by the *.epik.com / *.onlineaccount.net wildcard (Low cap)
  pattern   - refused by a pattern exclusion (test/staging/api-v3/at-tiers) - never targeted
  named-out - named out of scope - never targeted
Anything outside the program's zones is dropped entirely.

Order matters and follows the policy: the named and pattern exclusions apply
first, then the wildcard. No HTTP request reaches any program asset here.
"""
import json
import os
import re
import socket
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

import yaml  # noqa: E402

from nawa_core.egress import EgressGuard  # noqa: E402
from nawa_core.scope import Scope, ScopeTarget  # noqa: E402
from nawa_core.tools.base import CallContext, ToolCall  # noqa: E402
from nawa_core.tools.recon_expanded import DnsRecordsTool, RdapTool, WaybackUrlsTool  # noqa: E402
from nawa_core.tools.recon_tool import CrtshTool  # noqa: E402

ZONES = ["corporatetools.com", "epik.com", "onlineaccount.net",
         "northwestregisteredagent.com", "registeredagentsinc.com",
         "agentprocessing.com", "corp-appointment-scheduling.com",
         "nameliquidate.com", "onlineaccount-payments.com"]

#: the 94 hosts the program names, exactly as the policy lists them
NAMED_HOSTS = {
    "2fa-enroll.corporatetools.com", "api.corporatetools.com", "ats.corporatetools.com",
    "builder-api.corporatetools.com", "builder.corporatetools.com",
    "cartographer.corporatetools.com", "chat-agent.corporatetools.com",
    "chat.corporatetools.com", "comms-email-webhooks.corporatetools.com",
    "comms-livechat.corporatetools.com", "ct-frontend.corporatetools.com",
    "ct-reports.corporatetools.com", "data-map-client-docs.corporatetools.com",
    "digitalwallets.corporatetools.com", "esign.corporatetools.com",
    "iam.corporatetools.com", "icarus-callbacks.corporatetools.com",
    "icarus-public.corporatetools.com", "id.corporatetools.com",
    "industry-insights-api.corporatetools.com", "legal-api.corporatetools.com",
    "legal-portal.corporatetools.com", "m1.corporatetools.com",
    "meet2.corporatetools.com", "mobile-messaging-api.corporatetools.com",
    "notifications-coverage.corporatetools.com", "notifications-docs.corporatetools.com",
    "notifications-gem.corporatetools.com", "notifications.corporatetools.com",
    "profiler.corporatetools.com", "quickpay.corporatetools.com",
    "scout.corporatetools.com", "stageline-api.corporatetools.com",
    "stageline.corporatetools.com", "static.corporatetools.com",
    "tokenizertest.corporatetools.com", "v2-api-docs.corporatetools.com",
    "v2-api.corporatetools.com", "v2-beta.corporatetools.com",
    "v2-chat.corporatetools.com", "v2-corporatetools.com".replace("v2-corporatetools.com", "v2.corporatetools.com"),
    "v2-legal.corporatetools.com", "v2-workflows-public.corporatetools.com",
    "workflows-corporatetools.com".replace("workflows-corporatetools.com", "workflows.corporatetools.com"),
    "workflows-frontend-livechat.corporatetools.com",
    "workflows-livechat.corporatetools.com", "workflows-qa.corporatetools.com",
    "www.corporatetools.com",
    "accounts.epik.com", "adm.epik.com", "alpha.kc.epik.com", "alpha2.kc.epik.com",
    "api-authed.epik.com", "api.epik.com", "beta.kc.epik.com", "con-troll.epik.com",
    "delta.kc.epik.com", "docs-userapi.epik.com", "epsilon.kc.epik.com",
    "escrow.epik.com", "epik.com", "gamma.kc.epik.com", "id-1.epik.com",
    "id-2.epik.com", "id.epik.com", "my.epik.com", "rdap-whois.epik.com",
    "rdap.epik.com", "rdapd.epik.com", "registrar.epik.com", "suspended.epik.com",
    "usersapiv2.epik.com", "www.epik.com",
    "static.onlineaccount.net", "tokenizer.onlineaccount.net", "www.onlineaccount.net",
    "accounts.northwestregisteredagent.com", "id.northwestregisteredagent.com",
    "mcp.northwestregisteredagent.com", "northwestregisteredagent.com",
    "quickpay.northwestregisteredagent.com", "www.northwestregisteredagent.com",
    "accounts.registeredagentsinc.com", "id.registeredagentsinc.com",
    "quickpay.registeredagentsinc.com", "registeredagentsinc.com",
    "www.registeredagentsinc.com",
    "api.agentprocessing.com", "www.agentprocessing.com",
    "corp-appointment-scheduling.com", "nameliquidate.com",
    "embed.securepay.onlineaccount-payments.com", "securepay.onlineaccount-payments.com",
}

#: the zones whose wildcard the policy lists (Low cap)
WILDCARD_ZONES = {"epik.com", "onlineaccount.net"}
EPHEMERAL_ZONE = "corporatetools.com"

#: names the policy puts under the administrative/auth-only rule
ADMIN_PATTERNS = re.compile(
    r"(^|\.)admin\.id\.|(^|\.)admin\.id$|(dagster|trino|jupyter|grafana|harbor|"
    r"vault|monitoring)", re.I)
MCP_PATTERN = re.compile(r"(^|\.)[a-z0-9-]+-mcp\.", re.I)


def _passive_context() -> CallContext:
    """A signed scope that names only the three public sources this phase talks to.

    No program asset is a target here: the scope is the honesty record of what
    the passive phase may touch, and EgressGuard holds every request to it."""
    scope = Scope(id="scope-passive-" + uuid.uuid4().hex[:12],
                  name="passive recon sources only (no program asset targeted)",
                  kind="recon_passive",
                  targets=[ScopeTarget(kind="host", pattern=host, ports=(443,),
                                       methods=("GET", "HEAD"))
                           for host in ("crt.sh", "web.archive.org", "rdap.org",
                                        "api.certspotter.com")])
    scope.sign(os.environ.get("USER") or "saqr",
               datetime.now(timezone.utc) + timedelta(minutes=90))
    workdir = ROOT / "runs" / "corporatetools"
    workdir.mkdir(parents=True, exist_ok=True)
    return CallContext(run_id="passive-recon-corporatetools", scope=scope,
                       workdir=workdir, approval=None, evidence=None,
                       egress=EgressGuard(scope, timeout=90.0))


CTX = _passive_context()


def classify(host: str, exclusions: dict) -> str:
    host = (host or "").lower().rstrip(".")
    zone = next((z for z in ZONES if host == z or host.endswith("." + z)), "")
    if not zone:
        return "outside"
    if host in {item.lower() for item in exclusions.get("named_out_of_scope", [])}:
        return "named-out"
    if host in [item.lower() for item in exclusions.get("pattern_exceptions", [])]:
        return "named"
    for pattern in exclusions.get("patterns", []):
        if re.search(pattern, host):
            return "pattern"
    if host in NAMED_HOSTS:
        return "named"
    if host == zone:
        return "named" if zone in NAMED_HOSTS else "outside"  # a wildcard covers subdomains, not the apex
    if zone == EPHEMERAL_ZONE:
        return "ephem"
    if zone in WILDCARD_ZONES:
        return "wild"
    return "outside"  # a zone the program lists only by its named hosts


def auth_only(host: str) -> bool:
    """Administrative and data-platform hosts: authentication and authorization findings only."""
    return bool(ADMIN_PATTERNS.search(host) or MCP_PATTERN.search(host))


def resolve(host: str) -> str:
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


def certspotter_subdomains(zone: str) -> dict:
    """The fallback certificate-transparency source, api.certspotter.com (free, no key)."""
    try:
        resp = CTX.egress.fetch(
            "GET", "https://api.certspotter.com/v1/issuances?domain=" + zone
            + "&include_subdomains=true&expand=dns_names")
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__ + ": " + str(exc)[:160]}
    if not resp.ok:
        return {"error": str(resp.refused_reason)[:160]}
    try:
        rows = json.loads(resp.text)
        names = set()
        for issuer_row in rows:
            for name in issuer_row.get("dns_names") or []:
                name = str(name).lower().lstrip("*.")
                if name == zone or name.endswith("." + zone):
                    names.add(name)
        return {"subdomains": sorted(names), "count": len(names)}
    except Exception as exc:  # noqa: BLE001
        return {"error": "certspotter did not return JSON: " + str(exc)[:120]}


def run_step(name: str, tool, args: dict, attempts: int = 3) -> dict:
    """A step that names its failure, retried because the free sources are slow."""
    last = ""
    for attempt in range(1, attempts + 1):
        try:
            result = tool.run(ToolCall(name, args), CTX)
        except Exception as exc:  # noqa: BLE001 - recorded, never fatal
            last = type(exc).__name__ + ": " + str(exc)[:200]
        else:
            if result.ok:
                return dict(result.output or {}, attempts=attempt)
            last = str(result.error)[:200]
        time.sleep(2 * attempt)
    return {"error": last, "attempts": attempts}


def main() -> None:
    fresh = "--fresh" in sys.argv
    only = []
    for arg in sys.argv:
        if arg.startswith("--zones="):
            only.extend(item.strip() for item in arg.split("=", 1)[1].split(",") if item.strip())
    zones = [z for z in (only or ZONES) if z in ZONES]
    exclusions = yaml.safe_load((ROOT / "programs" / "corporatetools-exclusions.yaml")
                                .read_text(encoding="utf-8"))
    partial_dir = ROOT / "runs" / "corporatetools" / "zones"
    partial_dir.mkdir(parents=True, exist_ok=True)
    out = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "handle_header_sent": False,
           "method": "passive only: crt.sh + DNS + RDAP + Wayback; no request reached a "
                     "program asset (X-HackerOne-Handle not needed for these sources)",
           "zones": {}}

    for zone in zones:
        cache = partial_dir / (zone + ".json")
        if cache.is_file() and not fresh:
            out["zones"][zone] = json.loads(cache.read_text(encoding="utf-8"))
            print(zone + ": cached")
            continue
        row: dict = {"zone": zone, "steps": {}}
        crtsh = run_step("crtsh_subdomains", CrtshTool(), {"domain": zone}, 3)
        # crt.sh rate-limits and truncates; certspotter is the second free CT source.
        # both are merged, because a source that answered with half the list is still
        # evidence, and the union is the honest bigger set
        fallback = certspotter_subdomains(zone)
        crtsh["certspotter_fallback"] = {"count": fallback.get("count", 0),
                                         "error": fallback.get("error", "")}
        merged = {str(item).lower().lstrip("*.")
                  for item in (crtsh.get("subdomains") or [])}
        merged.update(str(item) for item in (fallback.get("subdomains") or []))
        crtsh["subdomains"] = sorted(merged)
        crtsh["count"] = len(merged)
        row["steps"]["crtsh"] = crtsh
        row["steps"]["dns"] = run_step("dns_records", DnsRecordsTool(), {"domain": zone}, 1)
        row["steps"]["rdap"] = run_step("rdap_lookup", RdapTool(), {"domain": zone}, 1)
        row["steps"]["wayback"] = run_step("wayback_urls", WaybackUrlsTool(),
                                           {"domain": zone}, 1)

        subs = set()
        crtsh = row["steps"].get("crtsh") or {}
        for item in (crtsh.get("subdomains") or []):
            candidate = str(item).lower().lstrip("*.")
            if candidate.endswith("." + zone) or candidate == zone:
                subs.add(candidate)
        row["subdomains_from_crtsh"] = sorted(subs)

        classified: dict[str, list] = {"named": [], "wild": [], "ephem": [],
                                       "pattern": [], "named-out": [], "outside": []}
        for host in sorted(subs | {zone}):
            classified[classify(host, exclusions)].append(host)
        row["classified"] = {key: value for key, value in classified.items() if value}
        row["auth_only_hosts"] = [host for host in classified.get("named", [])
                                  if host != zone and auth_only(host)]

        dns = row["steps"].get("dns") or {}
        row["apex_dns"] = {"A": (dns.get("records") or {}).get("A") or [],
                           "MX": (dns.get("records") or {}).get("MX") or [],
                           "wildcard": bool(dns.get("wildcard"))}
        rdap = row["steps"].get("rdap") or {}
        row["rdap"] = {"registrar": rdap.get("registrar"), "expires": rdap.get("expires")}

        # resolutions while the zone is fresh: named hosts and a bounded sample (DNS only)
        resolutions = {}
        for host in row["classified"].get("named", []):
            ip = resolve(host)
            if ip:
                resolutions[host] = ip
        sample = (row["classified"].get("ephem", [])[:60]
                  + row["classified"].get("wild", [])[:30])
        for host in sample:
            ip = resolve(host)
            if ip:
                resolutions[host] = ip
        row["resolved"] = resolutions

        out["zones"][zone] = row
        cache.write_text(json.dumps(row, indent=2, ensure_ascii=False), encoding="utf-8")
        counts = {key: len(value) for key, value in row["classified"].items()}
        print(f"{zone}: crtsh={len(subs)} " +
              " ".join(f"{key}={value}" for key, value in counts.items() if value))

    path = ROOT / "runs" / "corporatetools" / "passive-recon.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print("written: " + str(path))


if __name__ == "__main__":
    main()
