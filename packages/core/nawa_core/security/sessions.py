"""A session credential for one account request, kept in the vault and dropped after use.

The rule this module exists for: a credential a run needs for a session never travels through a run
parameter typed into the console, never lands in a run item, and never reaches the evidence database. It
is written to the platform's vault file (0600, the same file provider keys live in), read only by the
runner at the moment it opens the session, and cleared when the run is done with it.

What the API may say about it is `describe`: whether it is present. Never the value, and never a prefix
long enough to be a credential.
"""
from __future__ import annotations

from ..gateway import keystore

PREFIX = "SECURITY_SESSION_"


def _name(request_id: str) -> str:
    safe = "".join(ch if ch.isalnum() else "_" for ch in str(request_id))
    if not safe.strip("_"):
        raise ValueError("an account request needs an id")
    # the vault file holds NAME=value lines with upper-case names, so the id is normalised to that shape
    return PREFIX + safe.upper()


def put(request_id: str, header: str, value: str) -> None:
    """Save one header a session needs, as `Header: value` in the vault."""
    header = (header or "").strip()
    value = (value or "").strip()
    if not header or not value:
        raise ValueError("a session needs a header name and a value")
    if any(ch in header for ch in ":\r\n") or any(ch in value for ch in "\r\n"):
        raise ValueError("a header name or value may not contain a newline or a colon in the name")
    keystore.set_key(_name(request_id), header + ": " + value)


def headers(request_id: str) -> dict:
    """The header the session needs, for the request that uses it. Empty when nothing was provided."""
    raw = keystore._read().get(_name(request_id)) or ""
    if not raw or ": " not in raw:
        return {}
    header, _, value = raw.partition(": ")
    return {header.strip(): value}


def drop(request_id: str) -> None:
    """Forget the session. Called once the run has finished with it."""
    keystore.clear_key(_name(request_id))


def describe(request_id: str) -> dict:
    """Everything the console may know: whether a session is waiting, never what it is."""
    return {"request_id": str(request_id), "provided": bool(headers(request_id))}
