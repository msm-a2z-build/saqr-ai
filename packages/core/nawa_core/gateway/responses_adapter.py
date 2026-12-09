"""The OpenAI Responses API adapter, for relays that refuse /chat/completions.

XingChi's relay (the first user of this adapter) answers `/v1/models` normally, returns
`400 chat_completions_disabled` on `/v1/chat/completions`, and works on `/v1/responses` with server-sent
events. Non-streaming there timed out twice in the relay operator's own testing, so this adapter always
streams, and `complete()` is implemented by collecting the stream rather than by a second request path.

Relay-specific details, kept as configuration rather than scattered through the code: the
`x-openai-actor-authorization` header the panel sets, a coding-client User-Agent (the relay rejects
other agents with `403 client_not_allowed`), and a short read timeout so a relay that stalls falls
through to the next model instead of hanging the run.
"""
from __future__ import annotations

import json
import os

import httpx

from .messages import Brain, Completion, Message

DEFAULT_ACTOR = "local-image-extension"
DEFAULT_AGENT = "opencode/1.0"


class ResponsesBrain(Brain):
    """A brain for an endpoint that speaks the Responses API and streams events."""

    def __init__(self, model: str, base_url: str, api_key: str | None = None, provider: str = "responses",
                 timeout: float = 60.0, actor: str = DEFAULT_ACTOR, agent: str = DEFAULT_AGENT,
                 price_in: float = 0.0, price_out: float = 0.0) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("XINGCHI_API_KEY", "")
        self.provider = provider
        self.timeout = timeout
        self.actor = actor
        self.agent = agent
        self.price_in = price_in
        self.price_out = price_out
        self.name = provider + ":" + model

    # ---- plumbing -------------------------------------------------------
    def _headers(self) -> dict[str, str]:
        return {
            "authorization": "Bearer " + self.api_key,
            "content-type": "application/json",
            "accept": "text/event-stream",
            "user-agent": self.agent,
            "x-openai-actor-authorization": self.actor,
        }

    def _payload(self, messages: list[Message], tools: list[dict]) -> dict:
        payload: dict = {
            "model": self.model,
            "input": [m.to_dict() for m in messages],
            "stream": True,
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "name": t["name"], "description": t["description"],
                 "parameters": t["parameters"]}
                for t in tools
            ]
        return payload

    @staticmethod
    def _delta(event: dict) -> str:
        """One SSE event from the Responses API, as text. Anything unknown is ignored."""
        kind = event.get("type") or ""
        if kind.endswith("output_text.delta"):
            return str(event.get("delta") or "")
        if kind.endswith("text.delta"):
            return str(event.get("delta") or "")
        if kind in ("response.output_text.done", "response.completed"):
            return ""          # the text already arrived as deltas
        return ""

    # ---- the Brain interface --------------------------------------------
    def stream(self, messages: list[Message], tools: list[dict], role: str = "work"):
        with httpx.Client(timeout=self.timeout, trust_env=False) as client:
            with client.stream("POST", self.base_url + "/responses", headers=self._headers(),
                               json=self._payload(messages, tools)) as response:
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
                        event = json.loads(chunk)
                    except json.JSONDecodeError:
                        continue
                    text = self._delta(event)
                    if text:
                        yield text

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        """Collected from the stream: the relay does not answer a non-streaming request in time."""
        text = "".join(self.stream(messages, tools, role))
        return Completion(text=text, model=self.model, provider=self.provider,
                          cost_cents=0.0)
