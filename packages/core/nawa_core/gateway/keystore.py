"""Provider keys live in a file on this machine, with 0600, and nowhere else.

Not in the database, not in a log, not in an API response. The API can say whether a key is
configured and its last four characters; it can never read one back.
"""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

DEFAULT_PATH = Path(os.environ.get("NAWA_SECRETS", str(Path.home() / ".nawa" / "secrets.env")))
LINE = re.compile(r"^(?P<name>[A-Z0-9_]+)=(?P<value>.*)$")


def path() -> Path:
    return Path(os.environ.get("NAWA_SECRETS", str(DEFAULT_PATH)))


def _read() -> dict[str, str]:
    file = path()
    if not file.exists():
        return {}
    values: dict[str, str] = {}
    for line in file.read_text(encoding="utf-8").splitlines():
        match = LINE.match(line.strip())
        if match:
            values[match.group("name")] = match.group("value")
    return values


def _write(values: dict[str, str]) -> None:
    file = path()
    file.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=str(file.parent), prefix=".secrets-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            for name, value in sorted(values.items()):
                out.write(f"{name}={value}\n")
        os.chmod(temp, 0o600)
        os.replace(temp, file)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)
    os.chmod(file, 0o600)


def set_key(env_name: str, key: str) -> None:
    values = _read()
    values[env_name] = key.strip()
    _write(values)
    os.environ[env_name] = key.strip()


def clear_key(env_name: str) -> None:
    values = _read()
    values.pop(env_name, None)
    _write(values)
    os.environ.pop(env_name, None)


def load_into_env() -> int:
    """Put the saved keys into this process's environment. Returns how many were loaded."""
    values = _read()
    for name, value in values.items():
        os.environ[name] = value
    return len(values)


def describe(env_name: str | None) -> dict:
    """What the API is allowed to say about a key: whether it exists, and its last four."""
    if not env_name:
        return {"configured": True, "last4": "", "note": "this provider needs no key"}
    value = _read().get(env_name) or os.environ.get(env_name, "")
    if not value:
        return {"configured": False, "last4": ""}
    return {"configured": True, "last4": value[-4:]}


def load_one(env_name: str | None) -> str:
    """The value of one saved key, for the gateway's own outbound call.

    This never reaches an API response: an endpoint reports describe(), which carries the last four
    characters and nothing else. It exists because a refresh that sent no key asked the provider a
    question the provider answers with 403, and the screen showed that as a permission error from a
    key that was stored and working.
    """
    if not env_name:
        return ""
    return _read().get(env_name) or os.environ.get(env_name, "")


def file_mode() -> str:
    file = path()
    if not file.exists():
        return "missing"
    return oct(file.stat().st_mode & 0o777)
