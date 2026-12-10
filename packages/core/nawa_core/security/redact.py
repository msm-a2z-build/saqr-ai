"""Secret redaction for error paths and API responses.

Errors travel to places keys must not reach: a browser console, a log file, a model
that reads the error and repeats it. This module strips credential-shaped material
from any string before it is shown, stored, or logged.

The patterns are deliberately broad. A key that survives because the pattern missed
it is a leak; a log line that loses a value it did not need is nothing. The redaction
replaces the value, never the name, so the line stays readable for debugging.
"""
from __future__ import annotations

import re

#: name = value shapes: api_key=..., "authorization": "Bearer ...", token: abc, password: ...
_NAME_VALUE = re.compile(
    r"""(?ix)                                     # case-insensitive, verbose
    (?:"|')?                                      # optional quote before the name
    (api[_-]?key|apikey|access[_-]?key|secret|token|password|passwd|pwd
      |authorization|auth|credential|session|cookie|bearer)
    (?:"|')?                                      # optional quote after the name
    (\s*[:=]\s*|\s+)                              # the separator, quoted or bare
    (?:"|')?                                      # optional quote before the value
    [^\s"',;&}]{4,}                               # the value itself
    (?:"|')?                                      # optional quote after the value
    """
)

#: provider key shapes, recognised even without a name in front of them
_GOOGLE = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")
_OPENAI = re.compile(r"sk-[A-Za-z0-9_\-]{12,}")
_GITHUB = re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")
_SLACK = re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}")
_AWS = re.compile(r"AKIA[0-9A-Z]{16}")

#: a bearer header line
_BEARER = re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{8,}")

#: long undifferentiated secrets: hex or base64 runs that are too long to be a word
_LONG_RUN = re.compile(r"\b[A-Za-z0-9+/=_\-]{40,}\b")

_REPLACEMENT = "[REDACTED]"


def redact(text: str) -> str:
    """Return `text` with credential-shaped values replaced by [REDACTED].

    The names survive so a redacted line still says what was hidden and where.
    Every pattern runs, in this order, because a value that one pattern missed
    another catches.
    """
    if not text:
        return text
    out = str(text)
    out = _BEARER.sub("bearer " + _REPLACEMENT, out)
    out = _NAME_VALUE.sub(lambda m: m.group(1) + m.group(2) + _REPLACEMENT, out)
    for pattern in (_GOOGLE, _OPENAI, _GITHUB, _SLACK, _AWS):
        out = pattern.sub(_REPLACEMENT, out)
    out = _LONG_RUN.sub(_REPLACEMENT, out)
    return out
