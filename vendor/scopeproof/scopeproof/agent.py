"""The assistant layer: local model only, proposals only, never execution.

Two jobs:
  * turn recorded findings into a short narrative a client can read
  * propose places a human tester should look next, from what was observed
A proposal is a to-do for a person. Nothing in this module can send a request.
"""
from __future__ import annotations

import ipaddress
import json
import os
import urllib.parse
import urllib.request
import uuid

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


class ModelRefused(Exception):
    pass


class ModelClient:
    """Ollama or any OpenAI-compatible server, loopback by default.

    A remote endpoint is refused unless allow_remote is passed, because the
    product's promise is that target data stays on the machine.
    """

    def __init__(self, backend: str = "none", model: str = "", base_url: str = "",
                 api_key: str = "", timeout: float = 120.0, allow_remote: bool = False):
        self.backend = (backend or "none").lower()
        self.model = model or os.environ.get("SCOPEPROOF_MODEL", "llama3.1")
        default_base = "http://127.0.0.1:11434" if self.backend == "ollama" else "http://127.0.0.1:8080/v1"
        self.base_url = (base_url or os.environ.get("SCOPEPROOF_MODEL_URL") or default_base).rstrip("/")
        self.api_key = api_key or os.environ.get("SCOPEPROOF_MODEL_KEY", "")
        self.timeout = timeout
        self.allow_remote = allow_remote
        self._check_endpoint()

    def _check_endpoint(self) -> None:
        host = urllib.parse.urlsplit(self.base_url).hostname or ""
        if self.allow_remote:
            return
        if host in LOCAL_HOSTS:
            return
        try:
            if ipaddress.ip_address(host).is_loopback:
                return
        except ValueError:
            pass
        raise ModelRefused(
            f"model endpoint {host} is not on this machine. ScopeProof keeps target data "
            "local: pass allow_remote=True only if the client has agreed to it in writing."
        )

    # ---- transport ---------------------------------------------------
    def available(self) -> bool:
        if self.backend == "none":
            return False
        try:
            req = urllib.request.Request(self.base_url + "/api/tags" if self.backend == "ollama"
                                         else self.base_url + "/models")
            if self.api_key:
                req.add_header("Authorization", f"Bearer {self.api_key}")
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status < 500
        except Exception:  # noqa: BLE001 - absence is a normal answer
            return False

    def chat(self, system: str, user: str) -> str:
        if self.backend == "none":
            raise ModelRefused("no local model configured")
        if self.backend == "ollama":
            url = self.base_url + "/api/chat"
            payload = {
                "model": self.model,
                "stream": False,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            }
        else:
            url = self.base_url + "/chat/completions"
            payload = {
                "model": self.model,
                "temperature": 0.2,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
            }
        data = json.dumps(payload).encode()
        req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
        if self.api_key:
            req.add_header("Authorization", f"Bearer {self.api_key}")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            body = json.loads(resp.read().decode("utf-8", "replace"))
        if self.backend == "ollama":
            return (body.get("message") or {}).get("content", "").strip()
        choices = body.get("choices") or []
        if not choices:
            return ""
        return (choices[0].get("message") or {}).get("content", "").strip()


SYSTEM_PROMPT = (
    "You are a security report writer for an authorized assessment. You only summarize "
    "evidence you are given. You never propose exploitation steps, payloads or bypasses. "
    "Write plainly, for a business reader, in at most five sentences."
)


def _matches_language(text: str, lang: str) -> bool:
    """A local model sometimes answers in the wrong language; a report must not."""
    letters = [c for c in (text or "") if c.isalpha()]
    if len(letters) < 40:
        return False
    arabic = sum(1 for c in letters if "\u0600" <= c <= "\u06ff")
    ratio = arabic / len(letters)
    return ratio >= 0.3 if lang == "ar" else ratio <= 0.1


def narrative(findings: list, engagement, model: ModelClient, lang: str = "en",
              source: dict | None = None) -> str:
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    if model and model.backend != "none" and model.available():
        brief = "; ".join(
            f"{f['severity']}: {f['title']} at {f['url']}" for f in findings[:25]
        ) or "no findings"
        try:
            text = model.chat(
                SYSTEM_PROMPT,
                f"Client: {engagement.client}. Authorized passive assessment of "
                f"{len(engagement.scope)} scope entries. Findings: {brief}. "
                "Summarize what this means for the client and what to fix first."
                + (" Write the whole summary in Arabic." if lang == "ar"
                   else " Write the whole summary in English."),
            )
            if text and _matches_language(text, lang):
                if source is not None:
                    source["source"] = "model"
                return text
        except Exception:  # noqa: BLE001 - fall back to the template
            pass
    from . import i18n

    if not findings:
        return i18n.narrative_template(lang, "none")
    top = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))[0]
    params = top.get("params") or {}
    top_title = i18n.check_text(lang, top["check_id"], "title", params, top.get("title", ""))
    return i18n.narrative_template(lang, "some").format(
        pages=len({f["url"] for f in findings}),
        findings=len(findings),
        high=counts.get("high", 0),
        top=top_title,
        url=top["url"],
    )


SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def propose_tests(inventory: list, findings: list, engagement) -> list:
    """Deterministic proposals for a human tester. None of these run automatically."""
    proposals = []
    seen = set()

    def add(url, title, rationale):
        key = (url, title)
        if key in seen:
            return
        seen.add(key)
        proposals.append({
            "id": f"prop-{uuid.uuid4().hex[:10]}",
            "url": url,
            "title": title,
            "rationale": rationale,
            "status": "pending",
        })

    for item in inventory:
        url = item.get("url") or ""
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parsed.query)
        path = parsed.path.lower()
        if any(k in query for k in ("id", "user", "user_id", "account", "order", "invoice", "uid")):
            add(url, "Check object-level authorization by hand",
                "This endpoint takes an object identifier in the query string. Sign in as two "
                "different accounts and confirm the second cannot read the first's object.")
        if any(word in path for word in ("login", "signin", "auth", "session", "otp", "reset")):
            add(url, "Review login throttling and lockout",
                "Authentication endpoints need rate limiting, lockout and uniform error text. "
                "Verify with a test account the client owns, never against a real user.")
        if "upload" in path:
            add(url, "Review upload handling",
                "Confirm the server validates type by content, stores uploads outside the web "
                "root and serves them with a fixed content type.")
        if any(word in path for word in ("admin", "dashboard", "manage")):
            add(url, "Confirm admin surfaces require authorization",
                "Check that the page returns 403 for a signed-out and a low-privilege account, "
                "not just a hidden link.")

    for finding in findings:
        if finding["check_id"] == "csp-missing":
            add(finding["url"], "Manual XSS review of the inputs on this page",
                "The page has no CSP, so any reflected or stored input becomes executable. "
                "Walk the forms by hand and confirm output encoding.")

    return proposals[:40]
