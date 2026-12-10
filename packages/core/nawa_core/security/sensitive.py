"""Whether what a run stored is material that must not be shown on a screen.

A run against a real host can store a live credential: the exposed-path check keeps the first bytes
of whatever answered, and a `.env` answering 200 is exactly a file full of secrets. The evidence store
is meant to hold that, because it is the proof. A console page, a screenshot of it or a link to it is
not, and the difference has to be enforced where the screen is built rather than remembered.

The test for "credential-shaped" is the one the client report already uses to redact a body
(`scopeproof.report.redact_body`), so there is one definition in this product and a body the report
would redact is a body the console marks sensitive.
"""
from __future__ import annotations


def body_is_sensitive(body: str) -> bool:
    """True when the report's own redaction would change this body, i.e. it holds a secret shape."""
    if not body:
        return False
    from scopeproof.report import redact_body

    return redact_body(body) != body


def quote_looks_like_secret(text: str) -> bool:
    """Whether a short excerpt shows a secret, rather than merely looking random.

    A quote is a line or two of a body, and the broad rule above flags any long token, which would
    also flag a contract address or a hash. What makes an excerpt a secret is an assignment to a
    secret-named key, a credential in a url, or a bearer token.
    """
    if not text:
        return False
    from scopeproof.active import SECRET_NAME_RE
    from scopeproof.report import URL_CRED_RE

    for line in str(text).splitlines():
        name, sep, value = line.partition("=")
        if (sep and value.strip() and SECRET_NAME_RE.search(name)
                and not name.lstrip().startswith(("<", "#", "//"))):
            return True
        if URL_CRED_RE.search(line):
            return True
        if "bearer " in line.lower() and len(line.split()) > 1:
            return True
    return False


def scan(store, engagement_id: str, limit: int = 500) -> tuple:
    """(sensitive, why) for one engagement, counted from the bodies this run actually stored.

    The reason names how many bodies and which urls, never the value: a flag that leaks the secret it
    is protecting would be worse than no flag.
    """
    rows = store._conn.execute(  # noqa: SLF001
        "SELECT id, url, resp_body FROM exchanges WHERE engagement_id=? ORDER BY id LIMIT ?",
        (engagement_id, int(limit))).fetchall()
    hits = []
    for row in rows:
        if body_is_sensitive(row["resp_body"] or ""):
            hits.append(str(row["url"] or ""))
    if not hits:
        return False, ""
    shown = ", ".join(sorted(set(hits))[:3])
    return True, (str(len(hits)) + " stored response body(ies) carried a credential-shaped value "
                  "(" + shown + (", ..." if len(set(hits)) > 3 else "") + ")")
