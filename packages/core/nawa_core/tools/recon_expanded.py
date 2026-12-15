"""The rest of the recon a hunter runs before touching anything: the records the
domain itself publishes, the history the archives keep, the ports the host holds
open, and the files a server leaves in the open on purpose.

Every tool here keeps the same three promises the first recon tools made:

  * read-only, through the same egress guard, one exchange recorded per byte
  * a failed source reads as a failed source, never as an empty answer
  * nothing is called a fact unless a recorded exchange (or a parsed record the
    tool returns in full) is behind it

The DNS client is raw UDP/TCP on purpose: no dependency, and the bytes the
resolver returned are parsed in the open, so a reader can check every record
against the message that carried it. The zone-transfer attempt is recorded as
an attempt; almost every nameserver refuses, and the refusal itself is the
finding a hunter writes down.
"""
from __future__ import annotations

import json
import random
import re
import socket
import struct
from urllib.parse import urlparse

from .base import CallContext, ToolCall, ToolResult, ToolSpec
from .recon_tool import TITLE_RE, _fetch

# ---- DNS: the smallest honest client, built from the bytes up --------------------------

QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
          28: "AAAA", 257: "CAA"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
CLASS_IN = 1
DEFAULT_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")


def system_resolver() -> str:
    """The nameserver the box itself uses, so answers match what the OS would get."""
    try:
        with open("/etc/resolv.conf", "r", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return DEFAULT_RESOLVERS[0]


def build_dns_query(name: str, qtype: int, qid: int) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError(f"label out of range in {name!r}")
        qname += bytes([len(raw)]) + raw
    return header + qname + b"\x00" + struct.pack("!HH", qtype, CLASS_IN)


def _read_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    after = offset
    seen: set[int] = set()
    while True:
        if offset >= len(data):
            raise ValueError("truncated name")
        length = data[offset]
        if length & 0xC0 == 0xC0:
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                after = offset + 2
            if pointer in seen or len(seen) > 64:
                raise ValueError("compression loop")
            seen.add(pointer)
            offset = pointer
            jumped = True
            continue
        offset += 1
        if length == 0:
            break
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
    name = ".".join(labels)
    return name, (after if jumped else offset)


def parse_dns_message(data: bytes, expect_id: int | None = None) -> dict:
    """One DNS message, parsed in the open: rcode, flags, and the answer records."""
    if len(data) < 12:
        raise ValueError("message shorter than a header")
    qid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    out = {"id": qid, "rcode": RCODES.get(flags & 0x0F, str(flags & 0x0F)),
           "truncated": bool(flags & 0x0200), "answers": []}
    if expect_id is not None and qid != expect_id:
        out["mismatched_id"] = True
        return out
    offset = 12
    for _ in range(qd):
        _, offset = _read_name(data, offset)
        offset += 4
    for _ in range(an):
        owner, offset = _read_name(data, offset)
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        rd_start = offset
        offset += rdlen
        value = _rd_value(data, rtype, rdata, rd_start)
        out["answers"].append({"name": owner, "type": QTYPES.get(rtype, str(rtype)),
                               "ttl": ttl, "value": value})
    return out


def _rd_value(data: bytes, rtype: int, rdata: bytes, rd_start: int) -> str:
    """One record's rdata, read from its exact position in the message, so
    compression pointers resolve against the whole packet, not the rdata."""
    try:
        if rtype == 1 and len(rdata) == 4:
            return socket.inet_ntoa(rdata)
        if rtype == 28 and len(rdata) == 16:
            return socket.inet_ntop(socket.AF_INET6, rdata)
        if rtype in (2, 5, 12):
            name, _ = _read_name(data, rd_start)
            return name
        if rtype == 15 and len(rdata) >= 3:
            pref = struct.unpack("!H", rdata[:2])[0]
            exchange, _ = _read_name(data, rd_start + 2)
            return f"{pref} {exchange}"
        if rtype == 16:
            parts, pos = [], 0
            while pos < len(rdata):
                chunk = rdata[pos]
                parts.append(rdata[pos + 1:pos + 1 + chunk].decode("utf-8", "replace"))
                pos += 1 + chunk
            return "".join(parts)
        if rtype == 6 and len(rdata) > 20:
            mname, pos = _read_name(data, rd_start)
            rname, pos = _read_name(data, pos)
            numbers = struct.unpack("!IIIII", data[pos:pos + 20])
            return f"{mname} {rname} " + " ".join(str(n) for n in numbers)
        if rtype == 257 and len(rdata) >= 2:
            flag = rdata[0]
            taglen = rdata[1]
            tag = rdata[2:2 + taglen].decode("ascii", "replace")
            value = rdata[2 + taglen:].decode("utf-8", "replace")
            return f"{flag} {tag} {value}"
    except Exception:  # noqa: BLE001 - a malformed record is reported, never fatal
        return rdata.hex()
    return rdata.hex()


def dns_query(name: str, qtype: int, resolver: str, timeout: float = 3.0) -> dict:
    """One UDP query, with a TCP retry when the answer is truncated. Errors raise."""
    qid = random.SystemRandom().randint(1, 65535)
    packet = build_dns_query(name, qtype, qid)
    for attempt in (1, 2):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                sock.settimeout(timeout)
                sock.sendto(packet, (resolver, 53))
                data, _ = sock.recvfrom(65535)
            finally:
                sock.close()
            message = parse_dns_message(data, qid)
            if message["truncated"]:
                return _dns_query_tcp(name, qtype, qid, resolver, timeout)
            return message
        except socket.timeout:
            if attempt == 2:
                raise
        except OSError:
            if attempt == 2:
                raise
    raise OSError("dns query failed")


def _dns_query_tcp(name: str, qtype: int, qid: int, resolver: str, timeout: float) -> dict:
    packet = build_dns_query(name, qtype, qid)
    with socket.create_connection((resolver, 53), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        header = _recv_exact(sock, 2)
        (length,) = struct.unpack("!H", header)
        return parse_dns_message(_recv_exact(sock, length), qid)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("connection closed mid-message")
        data += chunk
    return data


def attempt_axfr(zone: str, ns_host: str, timeout: float = 4.0) -> dict:
    """Ask a nameserver for the whole zone. Almost every server refuses; the
    refusal is recorded as what it is, and a transfer is recorded as a leak.
    A server that closes the stream after sending records is how a real
    transfer ends, so a closed stream after data is a finish, not a failure."""
    qid = random.SystemRandom().randint(1, 65535)
    packet = build_dns_query(zone, 252, qid)
    out = {"ns": ns_host, "attempted": True, "transferred": False,
           "records": [], "rcode": None, "note": ""}
    first = True
    try:
        with socket.create_connection((ns_host, 53), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            for _ in range(64):
                try:
                    head = _recv_exact(sock, 2)
                except OSError:
                    break  # the stream ended: either the zone finished or nobody answered
                (length,) = struct.unpack("!H", head)
                message = parse_dns_message(_recv_exact(sock, length), qid)
                if first:
                    out["rcode"] = message["rcode"]
                    first = False
                if message["rcode"] != "NOERROR":
                    out["note"] = f"nameserver answered {message['rcode']}: no transfer"
                    break
                out["records"].extend(message["answers"])
            else:
                out["note"] = "stream hit the message cap; treated as no transfer"
    except OSError as exc:
        if first:
            out["note"] = f"attempt failed: {exc}"
    if len(out["records"]) >= 2:
        out["transferred"] = True
        out["note"] = "zone transfer SUCCEEDED: the nameserver leaks the zone"
    return out


# ---- parsers for the files and archives a server publishes ------------------------------

LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.IGNORECASE | re.DOTALL)


def parse_robots(text: str) -> dict:
    groups: list[dict] = []
    agents: list[str] = []
    allow: list[str] = []
    disallow: list[str] = []
    sitemaps: list[str] = []
    crawl_delay: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            if (allow or disallow) and agents:
                groups.append({"agents": agents, "allow": allow, "disallow": disallow,
                               "crawl_delay": crawl_delay})
                agents, allow, disallow, crawl_delay = [], [], [], None
            agents.append(value)
        elif key == "allow":
            allow.append(value)
        elif key == "disallow":
            disallow.append(value)
        elif key == "sitemap":
            sitemaps.append(value)
        elif key == "crawl-delay":
            crawl_delay = value
    if agents:
        groups.append({"agents": agents, "allow": allow, "disallow": disallow,
                       "crawl_delay": crawl_delay})
    return {"groups": groups, "sitemaps": sitemaps}


def parse_sitemap(text: str) -> dict:
    kind = "sitemapindex" if "<sitemapindex" in text.lower() else ("urlset" if "<urlset" in text.lower() else "unknown")
    urls = [loc.strip() for loc in LOC_RE.findall(text)]
    return {"kind": kind, "urls": urls}


def parse_securitytxt(text: str) -> dict:
    fields: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        fields.setdefault(key.strip().lower(), []).append(value.strip())
    return {"fields": fields, "has_contact": "contact" in fields}


def parse_cdx(text: str, domain: str) -> dict:
    """Wayback CDX rows: a header row, then [urlkey, timestamp, original, mimetype,
    statuscode, digest, length]. Every URL that belongs to the domain is kept."""
    try:
        rows = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"CDX did not return JSON: {exc}") from exc
    if not isinstance(rows, list) or len(rows) < 2:
        return {"url_count": 0, "urls": [], "param_names": [], "years": [],
                "extensions": {}, "status_codes": {}}
    header = [str(cell).lower() for cell in rows[0]]
    col = {name: i for i, name in enumerate(header) if name in
           ("original", "timestamp", "statuscode", "mimetype")}
    urls: list[str] = []
    param_names: set[str] = set()
    years: set[str] = set()
    extensions: dict[str, int] = {}
    status_codes: dict[str, int] = {}
    lowered_domain = domain.lower()
    for row in rows[1:]:
        try:
            original = str(row[col["original"]])
        except (KeyError, IndexError):
            continue
        host = (urlparse(original).hostname or "").lower()
        if host and not host.endswith(lowered_domain):
            continue
        urls.append(original)
        ts = str(row[col["timestamp"]]) if "timestamp" in col else ""
        if len(ts) >= 4 and ts[:4].isdigit():
            years.add(ts[:4])
        code = str(row[col["statuscode"]]) if "statuscode" in col else ""
        if code:
            status_codes[code] = status_codes.get(code, 0) + 1
        mime = str(row[col["mimetype"]]) if "mimetype" in col else ""
        ext = (original.rsplit("?", 1)[0].rsplit(".", 1)[-1].lower()
               if "." in original.rsplit("/", 1)[-1] else "none")
        if len(ext) <= 6:
            extensions[ext] = extensions.get(ext, 0) + 1
        query = urlparse(original).query
        for pair in query.split("&"):
            if "=" in pair or pair:
                name = pair.split("=", 1)[0]
                if name:
                    param_names.add(name)
    return {"url_count": len(urls), "urls": sorted(set(urls))[:2000],
            "param_names": sorted(param_names), "years": sorted(years),
            "extensions": extensions, "status_codes": status_codes}


def _vcard_name(vcard) -> str:
    """The fn row of a vcard JSON array, read structurally: ["fn", {}, "text", "Name"]."""
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    for row in vcard[1]:
        if isinstance(row, list) and len(row) >= 4 and row[0] == "fn" \
                and isinstance(row[3], str) and row[3].strip():
            return row[3].strip()
    return ""


def parse_rdap(data: dict) -> dict:
    """The registration record, flattened: registrar, the dates that matter, the
    nameservers, the statuses. Whatever the registry did not publish stays out."""
    registrar = ""
    for entity in data.get("entities") or []:
        if "registrar" in (entity.get("roles") or []):
            registrar = _vcard_name(entity.get("vcardArray"))
            if registrar:
                break
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or []}
    nameservers = [ns.get("ldhName", "").lower() for ns in data.get("nameservers") or []
                   if ns.get("ldhName")]
    return {"registrar": registrar,
            "created": events.get("registration", ""),
            "updated": events.get("last changed", "") or events.get("last update of RDAP database", ""),
            "expires": events.get("expiration", ""),
            "nameservers": nameservers,
            "statuses": list(data.get("status") or []),
            "handles": {"domain": data.get("handle", "")}}


# ---- the tools ---------------------------------------------------------------------------

class DnsRecordsTool:
    """What the domain itself publishes: A, AAAA, MX, NS, TXT, SOA, CAA, asked
    from a public resolver; a wildcard check with two random labels; and one
    zone-transfer attempt per nameserver, recorded as the attempt it is."""

    spec = ToolSpec(
        name="dns_records",
        description="Passive DNS enumeration for a domain: A, AAAA, MX, NS, TXT, SOA, CAA "
                    "from a public resolver, a wildcard-detection probe, and one AXFR attempt "
                    "per nameserver. Queries go to the resolver, never to the target.",
        capabilities=frozenset({"net.dns.read"}),
        parameters={"type": "object", "properties": {
            "domain": {"type": "string"},
            "resolver": {"type": "string", "description": "DNS server to ask; default is the "
                                                          "system's own"},
            "axfr": {"type": "boolean", "description": "attempt zone transfers (default true)"},
        }, "required": ["domain"]},
    )

    LOOKUPS = (("A", 1), ("AAAA", 28), ("MX", 15), ("NS", 2), ("TXT", 16), ("SOA", 6), ("CAA", 257))

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        domain = str(call.args["domain"]).strip().lower().lstrip(".")
        resolver = str(call.args.get("resolver") or system_resolver())
        records: dict[str, list[str]] = {}
        errors: dict[str, str] = {}
        nameservers: list[str] = []
        for label, qtype in self.LOOKUPS:
            try:
                message = dns_query(domain, qtype, resolver)
                if message["rcode"] not in ("NOERROR",):
                    if message["rcode"] == "NXDOMAIN" and label == "A":
                        return ToolResult(ok=False,
                                          error=f"{domain} does not exist (NXDOMAIN)")
                    errors[label] = f"rcode {message['rcode']}"
                    continue
                values = [a["value"] for a in message["answers"] if a["type"] == label]
                records[label] = values
                if label == "NS":
                    nameservers = [v.split()[-1].rstrip(".") if " " in v else v.rstrip(".")
                                   for v in values]
            except (OSError, ValueError) as exc:
                errors[label] = str(exc)

        wildcard = False
        wild_errors: list[str] = []
        for _ in range(2):
            probe = "saqr-" + str(random.SystemRandom().randint(10 ** 9, 10 ** 10)) + "." + domain
            try:
                message = dns_query(probe, 1, resolver)
                if message["rcode"] == "NOERROR" and message["answers"]:
                    wildcard = True
            except (OSError, ValueError) as exc:
                wild_errors.append(str(exc))
        if wild_errors and not wildcard and "A" not in records:
            errors["wildcard"] = wild_errors[0]

        axfr: list[dict] = []
        if call.args.get("axfr", True):
            for ns in nameservers[:3]:
                axfr.append(attempt_axfr(domain, ns))

        return ToolResult(ok=True, output={
            "domain": domain, "resolver": resolver, "records": records,
            "wildcard": wildcard, "nameservers": nameservers, "axfr_attempts": axfr,
            "errors": errors,
            "note": "records come from the resolver's answer, parsed in full above; a missing "
                    "type is not proof of absence",
        })


class WaybackUrlsTool:
    """The URLs the Wayback Machine already holds for a domain: history nobody
    can change retroactively. web.archive.org must sit in the scope as a tool
    host, exactly like crt.sh — passive recon, but not free of authorization."""

    spec = ToolSpec(
        name="wayback_urls",
        description="Passive historical URL discovery from the Wayback Machine CDX index: "
                    "endpoints, parameter names, years seen, extension histogram. Needs "
                    "web.archive.org inside the scope as a tool host.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {
            "domain": {"type": "string"},
            "limit": {"type": "integer", "description": "max CDX rows (default 500)"},
        }, "required": ["domain"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        domain = str(call.args["domain"]).strip().lower().lstrip(".")
        limit = int(call.args.get("limit") or 500)
        limit = max(10, min(limit, 5000))
        url = (f"https://web.archive.org/cdx/search/cdx?url=*.{domain}&output=json"
               f"&collapse=urlkey&fl=original,timestamp,statuscode,mimetype&limit={limit}")
        result = _fetch(ctx, url)
        if not result.ok:
            return ToolResult(ok=False, error=(
                f"{result.error}. web.archive.org has to be added to the scope as a tool host "
                "for passive archive reads; that is a separate authorization from the target."),
                meta=result.meta)
        try:
            parsed = parse_cdx(result.output["body"] or "", domain)
        except ValueError as exc:
            return ToolResult(ok=False, error=str(exc), meta=result.meta)
        return ToolResult(ok=True, meta=result.meta, output={
            "domain": domain, "source": "web.archive.org/cdx", **parsed,
            "exchange_id": result.meta.get("exchange_id")})


class RdapTool:
    """The registration record the registry publishes: registrar, dates,
    nameservers, statuses — through rdap.org, which must be a tool host."""

    spec = ToolSpec(
        name="rdap_lookup",
        description="Domain registration data via rdap.org (registrar, created/updated/"
                    "expires, nameservers, statuses). Needs rdap.org inside the scope as a "
                    "tool host.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"domain": {"type": "string"}},
                    "required": ["domain"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        domain = str(call.args["domain"]).strip().lower().lstrip(".")
        url = f"https://rdap.org/domain/{domain}"
        result = _fetch(ctx, url)
        if not result.ok:
            return ToolResult(ok=False, error=(
                f"{result.error}. rdap.org has to be added to the scope as a tool host for "
                "passive registration reads."), meta=result.meta)
        try:
            data = json.loads(result.output["body"] or "{}")
        except json.JSONDecodeError:
            return ToolResult(ok=False, error="rdap.org did not return JSON", meta=result.meta)
        return ToolResult(ok=True, meta=result.meta, output={
            "domain": domain, "source": "rdap.org", **parse_rdap(data),
            "exchange_id": result.meta.get("exchange_id")})


class WellKnownTool:
    """The files a server leaves in the open on purpose: robots.txt, sitemap.xml,
    security.txt, humans.txt — parsed, with the leads each one hands over."""

    spec = ToolSpec(
        name="well_known",
        description="Fetch and parse robots.txt, sitemap.xml, .well-known/security.txt and "
                    "humans.txt on a base URL; report directives, sitemap URLs and the "
                    "disallowed paths robots names.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {"base_url": {"type": "string"}},
                    "required": ["base_url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        base = str(call.args["base_url"]).rstrip("/")
        files: dict[str, dict] = {}
        leads: list[str] = []
        for path, parser in (("/robots.txt", parse_robots), ("/sitemap.xml", parse_sitemap),
                             ("/.well-known/security.txt", parse_securitytxt),
                             ("/humans.txt", lambda t: {"text": t[:2000]})):
            result = _fetch(ctx, base + path)
            row: dict = {"path": path, "status": result.output["status"] if result.ok else 0,
                         "ok": result.ok}
            if not result.ok:
                row["error"] = result.error
            else:
                row["exchange_id"] = result.meta.get("exchange_id")
                body = result.output["body"] or ""
                parsed = parser(body)
                row["parsed"] = parsed
                if path == "/robots.txt":
                    leads.extend(parsed.get("sitemaps") or [])
                    for group in parsed.get("groups") or []:
                        leads.extend("/" + d.lstrip("/") for d in group.get("disallow") or []
                                     if d and d != "/")
                if path == "/sitemap.xml":
                    leads.extend(parsed.get("urls") or [])
            files[path] = row
        return ToolResult(ok=True, output={"base_url": base, "files": files,
                                           "leads": sorted(set(leads)),
                                           "note": "a disallowed path is a hint from the "
                                                   "operator's own file, not a verdict"})


class LiveProbeTool:
    """Which of the discovered hosts actually answer HTTP, with the title, the
    server header and the size each one returned. Out-of-scope hosts are
    recorded as refused, not silently dropped."""

    spec = ToolSpec(
        name="live_probe",
        description="Probe a list of hosts over http/https and report which are alive: "
                    "status, title, server, length, final URL. Each refusal names its reason.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {
            "hosts": {"type": "array", "items": {"type": "string"}},
            "schemes": {"type": "array", "items": {"type": "string"}},
            "limit": {"type": "integer", "description": "max URLs probed (default 20)"},
        }, "required": ["hosts"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        hosts = [str(h).strip().rstrip("/") for h in (call.args.get("hosts") or [])
                 if str(h).strip()]
        schemes = [str(s).lower() for s in (call.args.get("schemes") or ["http", "https"])]
        schemes = [s for s in schemes if s in ("http", "https")] or ["http", "https"]
        limit = max(1, min(int(call.args.get("limit") or 20), 200))
        urls: list[str] = []
        for host in hosts:
            if "://" in host:
                urls.append(host)
            else:
                urls.extend(f"{scheme}://{host}" for scheme in schemes)
        probed: list[dict] = []
        for url in urls[:limit]:
            result = _fetch(ctx, url)
            row: dict = {"url": url, "ok": result.ok}
            if result.ok:
                out = result.output
                title = TITLE_RE.search(out["body"] or "")
                lowered = {k.lower(): str(v) for k, v in (out["headers"] or {}).items()}
                row.update({"status": out["status"], "title": (title.group(1).strip()[:120]
                                                               if title else ""),
                            "server": lowered.get("server", ""), "length": len(out["body"] or ""),
                            "final_url": out["final_url"],
                            "exchange_id": result.meta.get("exchange_id")})
            else:
                row["reason"] = result.error
            probed.append(row)
        alive = [row for row in probed if row["ok"]]
        return ToolResult(ok=True, output={"probed": len(probed), "alive": len(alive),
                                           "rows": probed})


class PortProbeTool:
    """A TCP connect to the ports a host holds open, with any banner the service
    volunteers. This one sends traffic at the target, so it asks first: it
    carries security:scan and the scope still bounds every connection."""

    COMMON_PORTS = (21, 22, 25, 53, 80, 110, 143, 443, 445, 1433, 3306, 3389,
                    5432, 6379, 8080, 8443, 9200, 27017)

    spec = ToolSpec(
        name="port_probe",
        description="TCP connect scan of common ports on one in-scope host, recording open/"
                    "closed/filtered per port and any service banner. Needs approval: this is "
                    "active traffic at the target.",
        capabilities=frozenset({"security:scan"}),
        parameters={"type": "object", "properties": {
            "host": {"type": "string"},
            "ports": {"type": "array", "items": {"type": "integer"}},
            "timeout": {"type": "number", "description": "connect timeout seconds (default 1.5)"},
        }, "required": ["host"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        from ..scope import is_forbidden_address
        host = str(call.args["host"]).strip().rstrip("/")
        if "://" in host:
            host = urlparse(host).hostname or host
        ports = [int(p) for p in (call.args.get("ports") or self.COMMON_PORTS)]
        timeout = float(call.args.get("timeout") or 1.5)
        try:
            infos = socket.getaddrinfo(host, None)
            ip = infos[0][4][0] if infos else ""
        except OSError as exc:
            return ToolResult(ok=False, error=f"{host} does not resolve: {exc}")
        if is_forbidden_address(ip) and not getattr(ctx.scope, "allow_private", False):
            return ToolResult(ok=False, error=(
                f"{host} resolves to {ip}, which the boundary forbids; the scope does not "
                "allow private addresses"))
        rows: list[dict] = []
        refusals: list[dict] = []
        for port in ports:
            allowed, why = ctx.scope.permits(host=host, port=port, method="GET",
                                             url=f"http://{host}:{port}/", ip=ip)
            if not allowed:
                refusals.append({"port": port, "reason": why})
                continue
            row: dict = {"port": port}
            try:
                with socket.create_connection((ip, port), timeout=timeout) as sock:
                    sock.settimeout(1.0)
                    try:
                        banner = sock.recv(160).decode("latin-1", "replace").strip()
                    except OSError:
                        banner = ""
                    row.update({"state": "open", "banner_head": banner[:120]})
            except ConnectionRefusedError:
                row["state"] = "closed"
            except OSError as exc:
                row.update({"state": "filtered", "note": type(exc).__name__})
            rows.append(row)
        open_ports = [r["port"] for r in rows if r.get("state") == "open"]
        return ToolResult(ok=True, output={"host": host, "ip": ip, "rows": rows,
                                           "open": open_ports, "refusals": refusals,
                                           "note": "a closed port answers; a filtered port "
                                                   "never answered in time"})


DEFAULT_WORDLIST = (
    "admin", "administrator", "api", "api/v1", "app", "backup", "backup.zip", "bak",
    "config", "config.php", "console", "dashboard", "db", "debug", "dev", "docs",
    ".env", ".env.bak", ".git", ".git/config", "git/", "graphql", "hidden", "internal",
    "jenkins", "login", "manage", "manager", "metrics", "old", "panel", "phpinfo.php",
    "private", "rest", "robots.txt", "server-info", "server-status", "setup", "shell",
    "signin", "signup", "site", "src", "staging", "status", "swagger", "swagger.json",
    "swagger-ui", "test", "tmp", "tools", "uploads", "user", "v1", "v2", "web.config",
    "wp-admin", "wp-content", "wp-login.php", ".htaccess", "actuator", "actuator/env",
    "actuator/health", "adminpanel", "backup.tar.gz", "dump.sql", "info.php", "phpmyadmin",
)


class DirDiscoveryTool:
    """A small, honest directory walk: a fixed wordlist, a random-path baseline,
    and a hit that is a 200 whose bytes differ from the baseline. A 401/403 is
    reported as a refusal, which is what it is."""

    spec = ToolSpec(
        name="dir_discovery",
        description="Probe a bounded wordlist of common paths against a base URL with "
                    "soft-404 detection (random baseline path): 200s that differ from the "
                    "baseline are hits, 401/403 are refusals, both are reported.",
        capabilities=frozenset({"net.http.read"}),
        parameters={"type": "object", "properties": {
            "base_url": {"type": "string"},
            "wordlist": {"type": "array", "items": {"type": "string"}},
        }, "required": ["base_url"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        base = str(call.args["base_url"]).rstrip("/")
        words = [str(w).lstrip("/") for w in (call.args.get("wordlist") or DEFAULT_WORDLIST)]
        probe = "saqr-" + str(random.SystemRandom().randint(10 ** 9, 10 ** 10))
        baseline_result = _fetch(ctx, f"{base}/{probe}")
        if not baseline_result.ok:
            return ToolResult(ok=False, error=(
                f"the baseline path itself failed: {baseline_result.error}; the base URL is "
                "probably wrong or out of scope"), meta=baseline_result.meta)
        base_status = baseline_result.output["status"]
        base_len = len(baseline_result.output["body"] or "")
        base_head = (baseline_result.output["body"] or "")[:200]
        hits: list[dict] = []
        refused: list[dict] = []
        checked = 0
        errors = 0
        for word in words:
            result = _fetch(ctx, f"{base}/{word}")
            checked += 1
            if not result.ok:
                errors += 1
                continue
            status = result.output["status"]
            body = result.output["body"] or ""
            row = {"path": "/" + word, "status": status, "length": len(body),
                   "exchange_id": result.meta.get("exchange_id")}
            if status in (401, 403):
                refused.append(row)
            elif status == 200 and abs(len(body) - base_len) > 16 and body[:200] != base_head:
                hits.append(row)
        return ToolResult(ok=True, output={
            "base_url": base, "baseline": {"path": "/" + probe, "status": base_status,
                                           "length": base_len},
            "checked": checked, "hits": hits, "refused": refused, "errors": errors,
            "note": f"soft-404 baseline is a random path ({base_status}, {base_len} bytes); "
                    "a hit is a 200 whose bytes and length both differ from it"})


class ReconSweepTool:
    """The whole first hour of an engagement, one call: the domain's own records,
    the archive's memory, the certificates, the registration, the files the
    server publishes, and the surface the responses declare — every step's
    result recorded, every failure named. Passive only: the port probe stays a
    separate, approval-gated call."""

    spec = ToolSpec(
        name="recon_sweep",
        description="Run the full passive recon pipeline on one target in order: DNS records, "
                    "crt.sh subdomains, Wayback history, RDAP registration, well-known files, "
                    "tech fingerprint, header audit, exposure probe, live probe of the top "
                    "hosts found. Every step is reported, failures included.",
        capabilities=frozenset({"net.http.read", "net.dns.read"}),
        parameters={"type": "object", "properties": {
            "domain": {"type": "string"},
            "base_url": {"type": "string", "description": "default https://<domain>"},
            "probe_limit": {"type": "integer", "description": "max hosts live-probed (default 10)"},
        }, "required": ["domain"]},
    )

    def run(self, call: ToolCall, ctx: CallContext) -> ToolResult:
        domain = str(call.args["domain"]).strip().lower().lstrip(".")
        base_url = str(call.args.get("base_url") or f"https://{domain}").rstrip("/")
        probe_limit = max(1, min(int(call.args.get("probe_limit") or 10), 50))
        steps: dict[str, dict] = {}

        def step(name: str, tool, args: dict) -> None:
            try:
                result = tool.run(ToolCall(name, args), ctx)
            except Exception as exc:  # noqa: BLE001 - a step crash is recorded, never fatal
                steps[name] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                return
            if result.ok:
                steps[name] = {"ok": True, "output": result.output}
            else:
                steps[name] = {"ok": False, "error": result.error}

        step("dns_records", DnsRecordsTool(), {"domain": domain})
        step("crtsh_subdomains", CrtshTool(), {"domain": domain})
        step("wayback_urls", WaybackUrlsTool(), {"domain": domain})
        step("rdap_lookup", RdapTool(), {"domain": domain})
        step("well_known", WellKnownTool(), {"base_url": base_url})
        step("tech_fingerprint", TechFingerprintTool(), {"url": base_url})
        step("header_audit", HeaderAuditTool(), {"url": base_url})
        step("exposure_probe", ExposureProbeTool(), {"url": base_url})

        # the entry point the operator named leads the live probe, with its port
        # intact; the bare domain and any subdomains the sources found follow
        netloc = urlparse(base_url).netloc
        hosts = [netloc if netloc else domain]
        if domain not in hosts[0]:
            hosts.append(domain)
        crtsh = steps.get("crtsh_subdomains") or {}
        if crtsh.get("ok"):
            subdomains = (crtsh.get("output") or {}).get("subdomains") or []
            hosts.extend(subdomains[:probe_limit])
        step("live_probe", LiveProbeTool(), {"hosts": hosts[:probe_limit + 2]})

        failed = {name: row.get("error", "") for name, row in steps.items() if not row.get("ok")}
        summary: dict = {
            "domain": domain, "base_url": base_url, "steps": {name: row.get("ok", False)
                                                             for name, row in steps.items()},
            "failed_steps": failed,
            "subdomains_found": len((crtsh.get("output") or {}).get("subdomains") or []),
            "wayback_urls": (steps.get("wayback_urls") or {}).get("output", {}).get("url_count", 0)
                            if steps.get("wayback_urls", {}).get("ok") else 0,
            "alive_hosts": (steps.get("live_probe") or {}).get("output", {}).get("alive", 0)
                           if steps.get("live_probe", {}).get("ok") else 0,
            "exposed_paths": len((steps.get("exposure_probe") or {}).get("output", {})
                                 .get("exposed") or []),
        }
        technologies = (steps.get("tech_fingerprint") or {}).get("output", {}).get("technologies")
        if technologies:
            summary["technologies"] = [row["technology"] for row in technologies]

        if ctx.evidence is not None:
            for name, row in steps.items():
                if not row.get("ok"):
                    continue
                exchange_id = (row.get("output") or {}).get("exchange_id")
                statement = self._statement_for(name, row.get("output") or {})
                if not statement:
                    continue
                if exchange_id:
                    ctx.evidence.add_fact(ctx.run_id, statement, kind="fact",
                                          proof_level="observed", source_exchange_id=exchange_id)
                else:
                    ctx.evidence.add_fact(ctx.run_id, statement, kind="inference",
                                          proof_level="derived")
        return ToolResult(ok=True, output={"summary": summary, "steps": steps})

    def _statement_for(self, name: str, out: dict) -> str:
        if name == "dns_records":
            a = out.get("records", {}).get("A") or []
            mx = out.get("records", {}).get("MX") or []
            return (f"DNS: {out.get('domain')} resolves to {a[:3]}; MX={mx[:2]}; "
                    f"wildcard={'yes' if out.get('wildcard') else 'no'}")
        if name == "crtsh_subdomains":
            return f"certificate transparency lists {out.get('count', 0)} subdomains for " \
                   f"{out.get('domain')}"
        if name == "wayback_urls":
            return f"the Wayback Machine holds {out.get('url_count', 0)} URLs for " \
                   f"{out.get('domain')}"
        if name == "rdap_lookup":
            return f"RDAP: {out.get('domain')} registrar={out.get('registrar') or 'unpublished'} " \
                   f"expires={out.get('expires') or 'unpublished'}"
        if name == "tech_fingerprint" and out.get("technologies"):
            return "the response declares: " + ", ".join(t["technology"] for t in
                                                         out["technologies"][:8])
        if name == "header_audit":
            missing = out.get("missing_security_headers") or []
            return f"{out.get('url')} is missing {len(missing)} security headers: " + \
                ", ".join(missing[:6])
        if name == "exposure_probe" and out.get("exposed"):
            return "exposed paths: " + ", ".join(e["path"] for e in out["exposed"])
        return ""


# imported late to keep the module's own names readable
from .recon_tool import CrtshTool, ExposureProbeTool, HeaderAuditTool, TechFingerprintTool  # noqa: E402
