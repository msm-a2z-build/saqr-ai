"""Payloads: the thing sent, the signal that shows it worked, and nothing outside the scope.

A payload entry is data, like a playbook entry, and it carries four things a reader can check: the
technique, the payload itself, the response that shows it worked, and the proof condition. An entry
without a signal is not a test, it is a guess that something happened, so `lint()` refuses it.

Two rules this module enforces rather than describes:

  * every request is checked against the signed scope by the gate *before* it is built into a
    request, and a refusal is written to the audit chain as its own event. The gate is asked here
    even though the client asks again, so a payload cannot be sent by a caller that forgets to hold
    the gate: the refusal happens in this function, not only in the transport.
  * an entry that marks itself destructive does not load. A payload library that can delete data is
    a liability to the person who authorized the test, and no selector makes that safe.

WAF and Cloudflare bypass are techniques here, not a list of strings: an entry says what it changes
about the request and what signal proves the change got through, because a fixed bypass list goes
stale the week it is written.
"""
from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path

ENTRY_ID = re.compile(r"^[a-z0-9]+-[a-z0-9]+-\d{3}$")
SIGNAL_KINDS = ("regex", "word", "status")
SIGNAL_PARTS = ("body", "header")


class PayloadError(Exception):
    pass


@dataclass
class PayloadEntry:
    id: str
    domain: str
    title: str
    technique: str
    payload: str
    signal: dict
    parameter: str = ""
    method: str = "GET"
    proof: dict = field(default_factory=lambda: {"kind": "signal"})
    selector: dict = field(default_factory=dict)
    destructive: bool = False
    severity: str = "info"
    notes: str = ""
    source: str = ""

    def to_dict(self) -> dict:
        return {"id": self.id, "domain": self.domain, "title": self.title,
                "technique": self.technique, "payload": self.payload, "signal": self.signal,
                "parameter": self.parameter, "method": self.method, "proof": self.proof,
                "selector": self.selector, "destructive": self.destructive,
                "severity": self.severity, "notes": self.notes, "source": self.source}


def load(path) -> list:
    import yaml

    path = Path(path)
    payload = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    raw_entries = payload.get("entries") if isinstance(payload, dict) else payload
    if not isinstance(raw_entries, list) or not raw_entries:
        raise PayloadError(str(path) + " has no entries")
    entries = []
    for raw in raw_entries:
        entries.append(PayloadEntry(
            id=str(raw.get("id") or ""), domain=str(raw.get("domain") or ""),
            title=str(raw.get("title") or ""), technique=str(raw.get("technique") or ""),
            payload=str(raw.get("payload") or ""), signal=raw.get("signal") or {},
            parameter=str(raw.get("parameter") or ""), method=str(raw.get("method") or "GET"),
            proof=raw.get("proof") or {"kind": "signal"}, selector=raw.get("selector") or {},
            destructive=bool(raw.get("destructive")),
            severity=str(raw.get("severity") or "info"), notes=str(raw.get("notes") or ""),
            source=str(raw.get("source") or "")))
    problems = lint(entries)
    if problems:
        raise PayloadError(str(path) + " has " + str(len(problems)) + " problem(s): " +
                           "; ".join(problems[:5]))
    return entries


def lint(entries) -> list:
    """Every reason an entry is not a test. An empty list means the set is usable."""
    problems, seen = [], set()
    for entry in entries:
        where = entry.id or "(entry with no id)"
        if not ENTRY_ID.match(entry.id or ""):
            problems.append(where + ": id must read domain-name-000")
        if entry.id in seen:
            problems.append(where + ": id appears twice")
        seen.add(entry.id)
        if len(entry.technique.strip()) < 20:
            problems.append(where + ": technique does not say what the payload does")
        if not entry.payload.strip():
            problems.append(where + ": there is no payload")
        kind = (entry.signal or {}).get("kind")
        if kind not in SIGNAL_KINDS:
            problems.append(where + ": signal needs a kind of " + ", ".join(SIGNAL_KINDS))
        elif not (entry.signal.get("value") or entry.signal.get("status")):
            problems.append(where + ": signal has no value, so nothing could show it worked")
        if kind == "regex":
            try:
                re.compile(str(entry.signal.get("value")))
            except re.error as exc:
                problems.append(where + ": signal regex does not compile: " + str(exc))
        if (entry.signal or {}).get("part") not in SIGNAL_PARTS:
            problems.append(where + ": signal part must be body or header")
        if entry.destructive:
            problems.append(where + ": a destructive payload is refused outright, not configured")
        if not entry.parameter:
            problems.append(where + ": no parameter to inject into")
        if (entry.proof or {}).get("kind") != "signal":
            problems.append(where + ": a payload proves itself by its signal")
    return problems


def build_url(entry, target: str) -> str:
    """The target with this entry's payload in the parameter it names."""
    parts = urllib.parse.urlsplit(target)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = [(key, value) for key, value in query if key != entry.parameter]
    query.append((entry.parameter, entry.payload))
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/",
                                    urllib.parse.urlencode(query), ""))


def signal_seen(entry, response: dict) -> tuple:
    """Whether the response carries the signal the entry named, and the evidence for it."""
    signal = entry.signal or {}
    kind, part = signal.get("kind"), signal.get("part")
    if kind == "status":
        wanted = int(signal.get("status") or 0)
        have = int(response.get("status") or 0)
        return have == wanted, "status " + str(have) + " (wanted " + str(wanted) + ")"
    if part == "header":
        haystack = "\n".join(str(pair[0]) + ": " + str(pair[1])
                             for pair in response.get("resp_headers") or [])
    else:
        haystack = str(response.get("resp_body") or "")
    if kind == "word":
        value = str(signal.get("value") or "")
        return value in haystack, ("found " + repr(value[:60]) if value in haystack
                                   else "did not find " + repr(value[:60]))
    if kind == "regex":
        match = re.search(str(signal.get("value") or ""), haystack)
        if not match:
            return False, "the pattern did not match"
        return True, "matched " + repr(match.group(0)[:60])
    return False, "the signal has no kind this runner knows"


def signal_quote(entry, response: dict) -> str:
    """The verbatim text that satisfied the signal, for a finding to quote.

    The code that saw the signal is the only place that knows the exact span, so it hands the span
    back instead of a description of it. A finding that quotes a description is refused by the
    evidence store, correctly: the record does not contain the words.
    """
    signal = entry.signal or {}
    kind, part = signal.get("kind"), signal.get("part")
    if part == "header":
        haystack = "\n".join(str(pair[0]) + ": " + str(pair[1])
                             for pair in response.get("resp_headers") or [])
    else:
        haystack = str(response.get("resp_body") or "")
    if kind == "word":
        value = str(signal.get("value") or "")
        return value if value and value in haystack else ""
    if kind == "regex":
        match = re.search(str(signal.get("value") or ""), haystack)
        return match.group(0) if match else ""
    return ""


def send(entry, target: str, gate, client, store=None, audit=None, emit=None) -> dict:
    """Send one payload inside the signed scope, or refuse it and record that it was refused."""
    if entry.destructive:
        raise PayloadError(entry.id + " is destructive and is not sent")
    url = build_url(entry, target)
    row = {"id": entry.id, "title": entry.title, "url": url, "status": "not_run", "why": "",
           "status_code": None, "signal_seen": None, "signal_why": "", "proof_met": None,
           "exchange_id": None}

    # the gate is asked here, first, so a refusal happens before any request object exists
    decision = gate.check(url, entry.method)
    if not getattr(decision, "allowed", False):
        row["status"] = "refused"
        row["why"] = str(getattr(decision, "reason", "") or "the gate refused this request")
        if audit is not None:
            audit.append({"event": "payload_refused", "payload": entry.id, "url": url,
                          "method": entry.method, "reason": row["why"],
                          "scope": str(getattr(getattr(gate, "engagement", None), "id", ""))})
        if emit:
            emit("  " + entry.id + "  refused: " + row["why"])
        return row

    from .httpclient import Blocked

    try:
        response = client.fetch(url, entry.method)
    except Blocked as exc:  # the transport asks again; a refusal here is still a refusal
        row["status"] = "refused"
        row["why"] = str(getattr(getattr(exc, "decision", None), "reason", "") or str(exc))
        if audit is not None:
            audit.append({"event": "payload_refused", "payload": entry.id, "url": url,
                          "method": entry.method, "reason": row["why"], "at": "transport"})
        if emit:
            emit("  " + entry.id + "  refused at the transport: " + row["why"])
        return row

    status_code = response.get("status")
    note = str(response.get("note") or "")
    if not status_code:
        # the exchange was attempted and nothing came back: that is not a sent payload, and a
        # transport that failed says nothing about the target, so it is recorded as its own state.
        row["status"] = "failed"
        row["why"] = note or "no response"
        row["status_code"] = status_code or None
        row["exchange_id"] = response.get("evidence_id")
        row["signal_seen"] = False
        row["signal_why"] = "the request did not reach the target, so no signal was looked for"
        row["proof_met"] = False
        if audit is not None:
            audit.append({"event": "payload_failed", "payload": entry.id, "url": url,
                          "method": entry.method, "reason": row["why"],
                          "evidence": row["exchange_id"]})
        if emit:
            emit("  " + entry.id + "  failed: " + row["why"])
        return row

    row["status"] = "sent"
    row["status_code"] = status_code
    row["exchange_id"] = response.get("evidence_id")
    seen, why = signal_seen(entry, response)
    row["signal_seen"] = seen
    row["signal_why"] = why
    row["proof_met"] = seen
    row["signal_quote"] = signal_quote(entry, response) if seen else ""
    if audit is not None:
        audit.append({"event": "payload_sent", "payload": entry.id, "url": url,
                      "status": row["status_code"], "signal_seen": seen,
                      "evidence": row["exchange_id"]})
    if emit:
        emit("  " + entry.id + "  sent, HTTP " + str(row["status_code"]) + ", signal " +
             ("seen: " if seen else "not seen: ") + why)
    return row
