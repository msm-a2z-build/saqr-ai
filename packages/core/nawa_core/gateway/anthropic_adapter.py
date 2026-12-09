"""Anthropic Messages API adapter. Untested without a key; covered by a stubbed transport test."""
from __future__ import annotations

import json

import httpx

from .messages import Brain, Completion, Message


class AnthropicBrain(Brain):
    def __init__(self, model: str, base_url: str = "https://api.anthropic.com", api_key: str = "",
                 price_in: float = 3.0, price_out: float = 15.0, timeout: float = 90.0,
                 version: str = "2023-06-01") -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.price_in = price_in
        self.price_out = price_out
        self.timeout = timeout
        self.version = version
        self.provider = "anthropic"
        self.name = "anthropic:" + model

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        system = "\n\n".join(m.content for m in messages if m.role == "system")
        turns = []
        for m in messages:
            if m.role == "system":
                continue
            if m.role == "tool":
                turns.append({"role": "user", "content": [{"type": "tool_result",
                                                           "tool_use_id": m.tool_call_id or "",
                                                           "content": m.content}]})
            elif m.role == "assistant" and m.tool_calls:
                blocks = []
                if m.content:
                    blocks.append({"type": "text", "text": m.content})
                for call in m.tool_calls:
                    blocks.append({"type": "tool_use", "id": call.get("id", ""), "name": call.get("tool", ""),
                                   "input": call.get("args", {})})
                turns.append({"role": "assistant", "content": blocks})
            else:
                turns.append({"role": m.role if m.role in ("user", "assistant") else "user",
                              "content": [{"type": "text", "text": m.content}]})
        payload = {"model": self.model, "max_tokens": 2048, "messages": turns}
        if system:
            payload["system"] = system
        if tools:
            payload["tools"] = [{"name": t["name"], "description": t["description"],
                                 "input_schema": t["parameters"]} for t in tools]
        try:
            with httpx.Client(timeout=self.timeout, trust_env=False) as client:
                resp = client.post(self.base_url + "/v1/messages", json=payload,
                                   headers={"x-api-key": self.api_key, "anthropic-version": self.version,
                                            "content-type": "application/json"})
        except Exception as exc:
            return Completion(model=self.model, provider=self.provider, error=type(exc).__name__ + ": " + str(exc))
        if resp.status_code >= 400:
            return Completion(model=self.model, provider=self.provider,
                              error="http " + str(resp.status_code) + ": " + resp.text[:300])
        data = resp.json()
        text_parts, calls = [], []
        for block in data.get("content") or []:
            if block.get("type") == "text":
                text_parts.append(block.get("text", ""))
            elif block.get("type") == "tool_use":
                calls.append({"id": block.get("id", ""), "tool": block.get("name", ""),
                              "args": block.get("input") or {}})
        usage = data.get("usage") or {}
        pt, ct = int(usage.get("input_tokens", 0)), int(usage.get("output_tokens", 0))
        cost = (pt / 1e6) * self.price_in + (ct / 1e6) * self.price_out
        return Completion(text="".join(text_parts), tool_calls=calls, model=self.model, provider=self.provider,
                          prompt_tokens=pt, completion_tokens=ct, cost_cents=round(cost * 100, 4))
