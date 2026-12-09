"""One object, two accounts: does the second see what the first sees.

The engine has no cross-account proposal of its own. This is the one test that needs two sessions, so the
platform adds it: fetch the same object URL as the account that owns it and as an account that does not,
and when the second response is the first's, record a finding that cites the second account's exchange.

The finding goes into the engine's own store, so the ordinary verifier judges it, the ordinary coverage
record counts it, and nothing here decides that it is true. Two accounts that get different answers, or a
second account that is refused, produce a recorded negative, not a finding.
"""
from __future__ import annotations

from .sessions import SessionClient

#: A line shorter than this cannot be quoted: the store refuses a quote under twelve characters.
QUOTE_MIN = 12


def _verbatim_line(body: str) -> str:
    """A real line of the body, long enough to quote, with nothing that looks like a credential."""
    for line in (body or "").splitlines():
        candidate = line.strip()
        if len(candidate) < QUOTE_MIN:
            continue
        low = candidate.lower()
        if any(word in low for word in ("password", "token", "secret", "api_key", "apikey", "bearer")):
            continue
        return candidate[:200]
    stripped = (body or "").strip()
    return stripped[:200] if len(stripped) >= QUOTE_MIN else ""


def check(engagement, store, audit, gate, url: str, owner_headers: dict, other_headers: dict,
          emit=print) -> dict:
    """Fetch one object as two accounts and record a finding when the second reads the first's."""
    from scopeproof.httpclient import Blocked, GatedClient

    def client(headers):
        return SessionClient(GatedClient(engagement, gate, store, audit), headers)

    try:
        owner = client(owner_headers).fetch(url, "GET")
    except Blocked as exc:
        return {"url": url, "ran": False, "finding": "", "why": "the scope gate refused " + url +
                " for the owning account: " + str(exc)[:200]}
    try:
        other = client(other_headers).fetch(url, "GET")
    except Blocked as exc:
        return {"url": url, "ran": False, "finding": "", "why": "the scope gate refused " + url +
                " for the second account: " + str(exc)[:200]}

    status_owner = int(owner.get("status") or 0)
    status_other = int(other.get("status") or 0)
    body_owner = owner.get("resp_body") or ""
    body_other = other.get("resp_body") or ""
    if status_owner != 200:
        return {"url": url, "ran": True, "finding": "",
                "why": "the owning account got HTTP " + str(status_owner) +
                       ", so there was nothing to read across accounts"}
    if status_other != 200 or not body_other.strip():
        return {"url": url, "ran": True, "finding": "",
                "why": "the second account got HTTP " + str(status_other) +
                       ", so it was not handed the object"}
    if body_owner.strip() != body_other.strip():
        return {"url": url, "ran": True, "finding": "",
                "why": "the two accounts received different responses, so this URL did not hand one "
                       "account's object to the other"}
    quote = _verbatim_line(body_other)
    if not quote:
        return {"url": url, "ran": True, "finding": "",
                "why": "the responses matched but no line of the body is long enough to quote verbatim"}

    finding = {
        "check_id": "platform-cross-account",
        "title": "One account can read another account's object",
        "severity": "high",
        "fact": ("GET " + url + " returned HTTP 200 to a second account and the response body was "
                 "identical to the body the owning account received."),
        "inference": ("The endpoint decides that the caller is signed in but not that the caller owns "
                      "this object, so any signed-in account can read another's record by its id."),
        "description": ("The endpoint decides that the caller is signed in but not that the caller owns "
                        "this object."),
        "remediation": ("Check ownership of the object on every request, not only that the caller is "
                        "signed in, and return 404 rather than 403 when the object is not the caller's."),
        "quote": quote,
        "impact": ("the second account received the owning account's record in full: object-level "
                   "authorisation is not enforced on this URL"),
        "proof_level": "recorded_activity",
        "source": "platform:cross-account",
        "url": url,
        "evidence_ids": [int(other["evidence_id"])],
        "active": True,
    }
    finding_id = store.add_finding(engagement.id, finding)
    if audit is not None:
        audit.append({"event": "cross_account_finding", "finding": finding_id, "url": url,
                      "evidence": int(other["evidence_id"])})
    emit("  cross-account: " + url + " was read by the second account, finding " + str(finding_id))
    return {"url": url, "ran": True, "finding": finding_id,
            "why": "the second account read the first account's object"}
