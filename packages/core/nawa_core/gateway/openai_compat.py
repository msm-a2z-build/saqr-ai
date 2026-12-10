"""OpenAI-compatible chat completions adapter (hosted providers and local models).

Untested against a live provider: there is no API key on this machine. The code
path is exercised by the gateway unit tests, and since 10 Dec 2026 also against a real
HTTP server on the loopback that speaks this protocol, so the request, the status codes
and the SSE parsing are real HTTP rather than a stubbed transport. A hosted provider's
own answer has still not been spent on.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass

import httpx

from .messages import Brain, Completion, Message


@dataclass
class Price:
    """US dollars per million tokens."""
    input_per_mtok: float
    output_per_mtok: float


class OpenAICompatBrain(Brain):
    def __init__(self, model: str, base_url: str = "https://api.openai.com/v1", api_key: str | None = None,
                 price: Price | None = None, timeout: float = 90.0, provider: str = "openai") -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.price = price or Price(0.15, 0.60)
        self.timeout = timeout
        self.provider = provider
        self.name = provider + ":" + model
        self.last_raw: dict | None = None

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        payload = {
            "model": self.model,
            "messages": [m.to_dict() for m in messages],
            "temperature": 0.2,
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                  "parameters": t["parameters"]}}
                for t in tools
            ]
        try:
            with httpx.Client(timeout=self.timeout, trust_env=False) as client:
                resp = client.post(
                    self.base_url + "/chat/completions",
                    headers={"authorization": "Bearer " + self.api_key, "content-type": "application/json"},
                    json=payload,
                )
        except Exception as exc:
            return Completion(model=self.model, provider=self.provider, error=type(exc).__name__ + ": " + str(exc))
        if resp.status_code >= 400:
            return Completion(model=self.model, provider=self.provider,
                              error="http " + str(resp.status_code) + ": " + resp.text[:300],
                              status=resp.status_code)
        data = resp.json()
        self.last_raw = data
        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        calls = []
        for raw in msg.get("tool_calls") or []:
            fn = raw.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {"__invalid_json__": fn.get("arguments")}
            calls.append({"id": raw.get("id", ""), "tool": fn.get("name", ""), "args": args})
        usage = data.get("usage") or {}
        pt = int(usage.get("prompt_tokens", 0))
        ct = int(usage.get("completion_tokens", 0))
        cost = (pt / 1_000_000) * self.price.input_per_mtok + (ct / 1_000_000) * self.price.output_per_mtok
        return Completion(text=msg.get("content") or "", tool_calls=calls, model=self.model,
                          provider=self.provider, prompt_tokens=pt, completion_tokens=ct,
                          cost_cents=round(cost * 100, 4))

    # ---- streaming ----------------------------------------------------
    def stream(self, messages: list[Message], tools: list[dict], role: str = "work"):
        """Real SSE streaming from an OpenAI-compatible endpoint: yields text deltas."""
        payload = {
            "model": self.model,
            "messages": [m.to_dict() for m in messages],
            "temperature": 0.2,
            "stream": True,
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                  "parameters": t["parameters"]}}
                for t in tools
            ]
        with httpx.Client(timeout=self.timeout, trust_env=False) as client:
            with client.stream("POST", self.base_url + "/chat/completions",
                               headers={"authorization": "Bearer " + self.api_key,
                                        "content-type": "application/json"},
                               json=payload) as response:
                if response.status_code >= 400:
                    body = response.read().decode("utf-8", "replace")[:300]
                    raise RuntimeError("http " + str(response.status_code) + ": " + body)
                for line in response.iter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    chunk = line[5:].strip()
                    if chunk == "[DONE]":
                        break
                    try:
                        data = json.loads(chunk)
                    except json.JSONDecodeError:
                        continue
                    delta = ((data.get("choices") or [{}])[0].get("delta") or {}).get("content")
                    if delta:
                        yield delta
