#!/usr/bin/env python3
"""Corporate Tools — the DNS hour of the active engagement.

The policy requires X-HackerOne-Handle on every HTTP request, and the handle
gate stops anonymous HTTP. DNS queries are not HTTP requests: the policy's
own line covers "all HTTP requests", so liveness and dangling-DNS checking
runs now, before any web traffic, and feeds the program's first eligible
class — subdomain takeover and dangling DNS with proven exploitability.

Inputs: runs/corporatetools/targets/{named,ephemeral,wildcard}.txt (the
target builder's output) and programs/corporatetools-exclusions.yaml
(re-applied here as a second gate; a refused host never sees a query).
Output: runs/corporatetools/active-dns.json plus live.txt,
takeover_candidates.txt and dead.txt beside the other target lists.
Checkpoint: runs/corporatetools/active-dns.jsonl, one line per host, so a
rerun skips finished work.
"""

from __future__ import annotations

import json
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "packages" / "core"))

import yaml  # noqa: E402

from nawa_core.tools.recon_expanded import dns_query  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
RUN = ROOT / "runs" / "corporatetools"
TARGETS = RUN / "targets"
CHECKPOINT = RUN / "active-dns.jsonl"
OUTPUT = RUN / "active-dns.json"

RESOLVERS = ("1.1.1.1", "8.8.8.8")
WORKERS = 30
TIMEOUT = 2.5

QTYPE_A, QTYPE_NS, QTYPE_CNAME, QTYPE_AAAA = 1, 2, 5, 28

# DNS-only takeover fingerprints (the can-i-take-over-xyz knowledge, the part
# provable without HTTP): CNAME target pattern -> what it means.
FINGERPRINTS: tuple[tuple[str, str], ...] = (
    (r"\.s3[.-][a-z0-9-]+\.amazonaws\.com$", "AWS S3 bucket (verify bucket existence/claim)"),
    (r"\.s3\.amazonaws\.com$", "AWS S3 bucket"),
    (r"\.herokuapp\.com$", "Heroku app (NXDOMAIN = claimable)"),
    (r"\.github\.io$", "GitHub Pages (404 with repo name = claimable)"),
    (r"\.azurewebsites\.net$", "Azure Web App"),
    (r"\.cloudfront\.net$", "AWS CloudFront distribution"),
    (r"\.elasticbeanstalk\.com$", "AWS Elastic Beanstalk"),
    (r"\.blob\.core\.windows\.net$", "Azure Blob Storage"),
    (r"\.cloudapp\.azure\.com$", "Azure Cloud App"),
    (r"\.nginx\.azurewebsites\.net$", "Azure (nginx)"),
    (r"\.fastly\.net$", "Fastly CDN"),
    (r"\.myshopify\.com$", "Shopify (unclaimed = Not Found page)"),
    (r"\.netlify\.app$", "Netlify"),
    (r"\.vercel\.app$", "Vercel"),
    (r"\.pages\.dev$", "Cloudflare Pages"),
    (r"\.workers\.dev$", "Cloudflare Workers"),
    (r"\.zendesk\.com$", "Zendesk (help center unclaimed)"),
    (r"\.freshdesk\.com$", "Freshdesk"),
    (r"\.freshservice\.com$", "Freshservice"),
    (r"\.intercom\.io$", "Intercom custom domain"),
    (r"\.helpscoutdocs\.com$", "Help Scout Docs"),
    (r"\.unbouncepages\.com$", "Unbounce"),
    (r"\.readme\.io$", "Readme project"),
    (r"\.gitbook\.io$", "GitBook"),
    (r"\.surge\.sh$", "Surge.sh"),
    (r"\.pantheonsite\.io$", "Pantheon"),
    (r"\.wpengine\.com$", "WP Engine (install screen)"),
    (r"\.tilda\.ws$", "Tilda"),
    (r"\.myportfolio\.com$", "Adobe Portfolio"),
    (r"\.teamwork\.com$", "Teamwork"),
    (r"\.helpjuice\.com$", "HelpJuice"),
    (r"\.static\.quri\.cloud$", "Quri"),
    (r"\.usefylo\.com$", "Fylo"),
    (r"\.squarespace\.com$", "Squarespace (domain not connected)"),
    (r"\.webflow\.io$", "Webflow (staging)"),
    (r"\.ghost\.io$", "Ghost(Pro)"),
    (r"\.qmetrics\.xyz$", "QMetrics"),
    (r"\.qualtrics\.com$", "Qualtrics"),
    (r"\.proposify\.com$", "Proposify"),
    (r"\.aha\.io$", "Aha!"),
    (r"\.brightcove\.net$", "Brightcove"),
    (r"\.hubspot\.net$", "HubSpot (CMS not connected)"),
    (r"\.maillist\.managingemail\.com$", "Iterable"),
    (r"\.statuspage\.io$", "Statuspage (unclaimed status page)"),
    (r"\.mktossl\.com$", "Marketo"),
    (r"\.pn\.protected\.network$", "Silverline"),
    (r"\.forkcdn\.io$", "Forkcdn"),
    (r"\.readthedocs\.io$", "ReadTheDocs"),
    (r"\.jetbrains\.com$", "JetBrains space"),
)


def load_exclusions() -> tuple[set[str], list[re.Pattern[str]], set[str]]:
    """The named refusals, the pattern refusals, and the one pattern exception."""
    doc = yaml.safe_load((ROOT / "programs" / "corporatetools-exclusions.yaml").read_text())
    named = {h.lower().strip(".") for h in doc.get("named_out_of_scope", [])}
    patterns = [re.compile(p) for p in doc.get("patterns", [])]
    exceptions = {h.lower().strip(".") for h in doc.get("pattern_exceptions", [])}
    return named, patterns, exceptions


def load_targets() -> list[str]:
    """named + ephemeral + wildcard, deduped, sorted — the builder's output."""
    hosts: set[str] = set()
    for name in ("named.txt", "ephemeral.txt", "wildcard.txt"):
        path = TARGETS / name
        if path.exists():
            for line in path.read_text().splitlines():
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    hosts.add(line)
    return sorted(hosts)


def second_gate(hosts: list[str], named: set[str], patterns: list[re.Pattern[str]],
                exceptions: set[str]) -> tuple[list[str], list[str]]:
    """Filter the targets once more, here, immediately before any query."""
    keep, refused = [], []
    for host in hosts:
        if host in named:
            refused.append(f"{host} policy: named out of scope")
            continue
        if host in exceptions:
            keep.append(host)  # tokenizertest: in scope despite the test pattern
            continue
        if any(p.search(host) for p in patterns):
            refused.append(f"{host} policy: pattern exclusion")
            continue
        keep.append(host)
    return keep, refused


def ask(qtype: int, name: str) -> dict | None:
    """One query with resolver failover; None when every resolver fails."""
    for resolver in RESOLVERS:
        try:
            return dns_query(name, qtype, resolver, TIMEOUT)
        except (OSError, ValueError):
            continue
    return None


def answers(message: dict | None, qtype: str) -> list[str]:
    if not message:
        return []
    return [a["value"].rstrip(".").lower() for a in message.get("answers", [])
            if a.get("type") == qtype]


def takeover_signature(target: str) -> str:
    for pattern_text, meaning in FINGERPRINTS:
        if re.search(pattern_text, target):
            return meaning
    return ""


def check_host(host: str) -> dict:
    """A/AAAA/CNAME for one host, then follow the CNAME one hop."""
    row: dict = {"host": host, "at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    a_msg = ask(QTYPE_A, host)
    aaaa_msg = ask(QTYPE_AAAA, host)
    cname_msg = ask(QTYPE_CNAME, host)

    a = answers(a_msg, "A")
    aaaa = answers(aaaa_msg, "AAAA")
    cname = answers(cname_msg, "CNAME")

    if a or aaaa:
        row["state"] = "live"
        row["a"] = a
        row["aaaa"] = aaaa
    if cname:
        row["cname"] = cname
        target = cname[0]
        sig = takeover_signature(target)
        if sig:
            row["signature"] = sig
        if not a and not aaaa:
            follow = ask(QTYPE_A, target)
            follow_c = answers(follow, "A")
            if follow_c:
                row["state"] = "cname_live"
                row["cname_target_ip"] = follow_c
            else:
                follow6 = ask(QTYPE_AAAA, target)
                if answers(follow6, "AAAA"):
                    row["state"] = "cname_live"
                else:
                    row["state"] = "dangling"
                    row["detail"] = f"CNAME -> {target} resolves to nothing"
    if "state" not in row:
        rcode = (a_msg or {}).get("rcode") or (cname_msg or {}).get("rcode") or ""
        if rcode == "NXDOMAIN":
            row["state"] = "nxdomain"
        elif rcode == "NOERROR" and not a and not aaaa and not cname:
            # the name exists as a zone node but carries no address records;
            # honest label: empty NOERROR, not an error and not NXDOMAIN
            row["state"] = "noerror_empty"
        else:
            row["state"] = "error"
        row["rcode"] = rcode
    # honesty split: only a dangling record is DNS-provable; a live signature
    # match still needs the HTTP verdict (404-page fingerprint) before it can
    # be called anything, so it lands in a separate, clearly-named bucket.
    if row["state"] == "dangling":
        row["bucket"] = "dangling_dns"
    elif row.get("signature"):
        row["bucket"] = "needs_http_verification"
    return row


def main() -> int:
    named, patterns, exceptions = load_exclusions()
    hosts = load_targets()
    keep, refused = second_gate(hosts, named, patterns, exceptions)

    done: dict[str, dict] = {}
    if CHECKPOINT.exists():
        for line in CHECKPOINT.read_text().splitlines():
            try:
                row = json.loads(line)
                done[row["host"]] = row
            except (json.JSONDecodeError, KeyError):
                continue

    todo = [h for h in keep if h not in done]
    print(f"targets: {len(hosts)} loaded, {len(keep)} pass the second gate, "
          f"{len(refused)} refused, {len(done)} checkpointed, {len(todo)} to query")
    if refused:
        print(f"refused before any traffic: {len(refused)} (recorded, never queried)")

    log = CHECKPOINT.open("a")
    started = time.time()
    for i, row in enumerate(
        ThreadPoolExecutor(max_workers=WORKERS).map(check_host, todo), 1
    ):
        done[row["host"]] = row
        log.write(json.dumps(row, separators=(",", ":")) + "\n")
        log.flush()
        if row.get("bucket") == "dangling_dns":
            print(f"  [{i}/{len(todo)}] DANGLING DNS {row['host']} "
                  f"-> {row.get('cname', '?')} (CNAME resolves to nothing)")
        if i % 50 == 0:
            print(f"  [{i}/{len(todo)}] checked in {time.time() - started:.0f}s")

    live = [h for h, r in done.items() if r.get("state") in ("live", "cname_live")]
    dead = sorted(h for h, r in done.items() if r.get("state") == "nxdomain")
    errors = sorted(h for h, r in done.items() if r.get("state") == "error")
    empty = sorted(h for h, r in done.items() if r.get("state") == "noerror_empty")
    dangling = {
        h: r for h, r in done.items() if r.get("bucket") == "dangling_dns"
    }
    http_queue = {
        h: r for h, r in done.items() if r.get("bucket") == "needs_http_verification"
    }

    (TARGETS / "live.txt").write_text("\n".join(sorted(live)) + "\n")
    (TARGETS / "dangling_dns.txt").write_text(
        "\n".join(sorted(dangling)) + "\n" if dangling else "")
    (TARGETS / "http_verification_queue.txt").write_text(
        "\n".join(sorted(http_queue)) + "\n" if http_queue else "")
    (TARGETS / "dead.txt").write_text("\n".join(dead) + "\n")
    (TARGETS / "noerror_empty.txt").write_text("\n".join(empty) + "\n" if empty else "")

    OUTPUT.write_text(json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "handle_header_sent": False,
        "method": "DNS only (UDP/TCP to public resolvers); no HTTP request was sent "
                  "to any program asset, so no X-HackerOne-Handle was needed or sent",
        "counts": {
            "loaded": len(hosts), "queried": len(keep),
            "refused_before_traffic": len(refused),
            "live": len(live), "nxdomain": len(dead),
            "noerror_empty": len(empty),
            "errors": len(errors),
            "dangling_dns": len(dangling),
            "needs_http_verification": len(http_queue),
        },
        "refused": [r.split(" ")[0] for r in refused],
        "live": sorted(live),
        "dead": dead,
        "noerror_empty": empty,
        "errors": errors,
        "dangling_dns": {
            h: {k: v for k, v in r.items() if k != "at"}
            for h, r in sorted(dangling.items())
        },
        "needs_http_verification": {
            h: {k: v for k, v in r.items() if k != "at"}
            for h, r in sorted(http_queue.items())
        },
    }, indent=1) + "\n")

    print(f"DONE in {time.time() - started:.0f}s: {len(live)} live, {len(dead)} dead, "
          f"{len(empty)} noerror_empty, {len(errors)} errors, {len(dangling)} dangling DNS, "
          f"{len(http_queue)} queued for HTTP verification")
    print(f"output: {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
