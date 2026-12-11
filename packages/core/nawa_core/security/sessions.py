"""A session credential for one account request, kept in the vault and dropped after use.

The rule this module exists for: a credential a run needs for a session never travels through a run
parameter typed into the console, never lands in a run item, and never reaches the evidence database. It
is written to the platform's vault file (0600, the same file provider keys live in), read only by the
runner at the moment it opens the session, and cleared when the run is done with it.

What the API may say about it is `describe`: whether it is present. Never the value, and never a prefix
long enough to be a credential.

The header name is limited to the names the vendored module redacts before an exchange is stored, so a
session can never be the one credential that reaches the evidence database in clear because it was put in
a header nobody thought about.
"""
from __future__ import annotations

import contextlib

from ..gateway import keystore

PREFIX = "SECURITY_SESSION_"

#: The header names the module replaces with `<redacted>` before it stores a request.
REDACTED_HEADERS = {
    "authorization", "cookie", "proxy-authorization", "x-api-key", "api-key",
    "x-auth-token", "x-csrf-token", "x-xsrf-token",
}


def check_header(header: str) -> str:
    """A session header must be one the module redacts, so the value cannot land in an exchange."""
    header = (header or "").strip()
    if header.lower() not in REDACTED_HEADERS:
        raise ValueError("a session header must be one the module redacts before storing a request: " +
                         ", ".join(sorted(REDACTED_HEADERS)))
    return header


def _name(request_id: str) -> str:
    safe = "".join(ch if ch.isalnum() else "_" for ch in str(request_id))
    if not safe.strip("_"):
        raise ValueError("an account request needs an id")
    # the vault file holds NAME=value lines with upper-case names, so the id is normalised to that shape
    return PREFIX + safe.upper()


def put(request_id: str, header: str, value: str) -> None:
    """Save one header a session needs, as `Header: value` in the vault."""
    header = check_header(header)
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


@contextlib.contextmanager
def session(request_id: str):
    """Use a session and drop it on the way out, whatever the run did."""
    try:
        yield headers(request_id)
    finally:
        drop(request_id)


def ids() -> list:
    """Every session id the vault is holding, in the vault's own name for it. Never the value.

    A vault name is upper case with anything else turned into an underscore (`_name`), so an id comes back
    in that shape; `sweep` canonicalises what it is asked to keep, so the two always compare.
    """
    return sorted(name for name in keystore._read() if name.startswith(PREFIX))


def _canonical(request_id: str) -> str:
    return _name(str(request_id))


def sweep(keep=()) -> list:
    """Drop every session except `keep`, and say which ones went.

    A run that is killed outright (SIGKILL, a lost terminal, a dead container) cannot clean up after
    itself, and a live cookie left on disk outlives the run it was typed for. So every run sweeps what an
    earlier process left behind before it asks for anything of its own.
    """
    keep = {_canonical(item) for item in keep or ()}
    dropped = []
    for name in ids():
        if name in keep:
            continue
        keystore.clear_key(name)
        dropped.append(name)
    return dropped


class SessionClient:
    """A client that adds one session header to every request it sends.

    The header is held in memory for the length of the run and never written into a proposal, so an
    approval still freezes exactly the requests the person was shown.
    """

    def __init__(self, inner, headers: dict):
        self._inner = inner
        self._headers = dict(headers or {})

    def fetch(self, url: str, method: str = "GET", extra_headers=None):
        merged = dict(self._headers)
        merged.update(extra_headers or {})
        return self._inner.fetch(url, method, merged or None)
