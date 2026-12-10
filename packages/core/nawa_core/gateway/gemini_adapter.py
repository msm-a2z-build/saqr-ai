"""Google Gemini generateContent adapter.

The key travels in the `x-goog-api-key` header, never in the URL: a URL lands in
logs, in a provider error that echoes it back, and in any proxy between here and
Google. Errors are redacted before they leave this module, so a provider message
that quotes the request cannot quote the key either.
"""
from __future__ import annotations

import json

import httpx

from ..security.redact import redact
from .messages import Brain, Completion, Message


class GeminiBrain(Brain):
    def __init__(self, model: str, base_url: str = "https://generativelanguage.googleapis.com/v1beta",
                 api_key: str = "", price_in: float = 0.10, price_out: float = 0.40, timeout: float = 30.0) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.price_in = price_in
        self.price_out = price_out
        self.timeout = timeout
        self.provider = "gemini"
        self.name = "gemini:" + model

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        contents = []
        for m in messages:
            if m.role == "system":
                continue
            if m.role == "tool":
                contents.append({"role": "user", "parts": [{"functionResponse": {
                    "name": m.name or "tool", "response": {"result": m.content}}}]})
            elif m.role == "assistant" and m.tool_calls:
                parts = []
                if m.content:
                    parts.append({"text": m.content})
                for call in m.tool_calls:
                    parts.append({"functionCall": {"name": call.get("tool", ""), "args": call.get("args", {})}})
                contents.append({"role": "model", "parts": parts})
            else:
                contents.append({"role": "model" if m.role == "assistant" else "user",
                                 "parts": [{"text": m.content}]})
        payload: dict = {"contents": contents, "generationConfig": {"temperature": 0.2}}
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            payload["tools"] = [{"functionDeclarations": [
                {"name": t["name"], "description": t["description"],
                 "parameters": t["parameters"]} for t in tools]}]
        url = self.base_url + "/models/" + self.model + ":generateContent"
        # 30s hard ceiling: a provider that stalls must fall through to the next model, not stall a run
        try:
            with httpx.Client(timeout=self.timeout, trust_env=False) as client:
                resp = client.post(url, json=payload, headers=self._auth_headers())
        except Exception as exc:
            return Completion(model=self.model, provider=self.provider,
                              error=redact(type(exc).__name__ + ": " + str(exc)))
        if resp.status_code >= 400:
            return Completion(model=self.model, provider=self.provider,
                              error=redact("http " + str(resp.status_code) + ": " + resp.text[:300]))
        data = resp.json()
        candidate = (data.get("candidates") or [{}])[0]
        text_parts, calls = [], []
        for part in (candidate.get("content") or {}).get("parts") or []:
            if "text" in part:
                text_parts.append(part["text"])
            if "functionCall" in part:
                call = part["functionCall"]
                calls.append({"id": "gem-" + str(len(calls)), "tool": call.get("name", ""),
                              "args": call.get("args") or {}})
        usage = data.get("usageMetadata") or {}
        pt, ct = int(usage.get("promptTokenCount", 0)), int(usage.get("candidatesTokenCount", 0))
        cost = (pt / 1e6) * self.price_in + (ct / 1e6) * self.price_out
        return Completion(text="".join(text_parts), tool_calls=calls, model=self.model, provider=self.provider,
                          prompt_tokens=pt, completion_tokens=ct, cost_cents=round(cost * 100, 4))

    def stream(self, messages: list[Message], tools: list[dict], role: str = "work"):
        """Real SSE streaming: streamGenerateContent with alt=sse yields text deltas as they arrive."""
        payload = {"contents": [{"role": "user", "parts": [{"text": m.content}]}
                                for m in messages if m.role != "system"]}
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        url = (self.base_url + "/models/" + self.model + ":streamGenerateContent?alt=sse")
        with httpx.Client(timeout=self.timeout, trust_env=False) as client:
            with client.stream("POST", url, json=payload, headers=self._auth_headers()) as response:
                if response.status_code >= 400:
                    body = response.read().decode("utf-8", "replace")[:300]
                    raise RuntimeError(redact("http " + str(response.status_code) + ": " + body))
                for line in response.iter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    chunk = line[5:].strip()
                    if not chunk or chunk == "[DONE]":
                        continue
                    try:
                        event = json.loads(chunk)
                    except json.JSONDecodeError:
                        continue
                    for candidate in event.get("candidates") or []:
                        for part in (candidate.get("content") or {}).get("parts") or []:
                            if part.get("text"):
                                yield part["text"]

    def _auth_headers(self) -> dict[str, str]:
        """The key as a header. It never appears in the URL or in an error message."""
        return {"x-goog-api-key": self.api_key}
