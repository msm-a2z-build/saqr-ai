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

    def _input_items(self, messages: list[Message]) -> list[dict]:
        """Our messages as Responses API input items.

        The Responses API is not the chat API: a tool call is its own item
        (`function_call`), and the tool's result is another (`function_call_output`), not a message
        with a `tool_calls` list. Sending chat-shaped messages here gets a 400, so the shape is
        translated in one place, here.
        """
        items: list[dict] = []
        for message in messages:
            if message.role == "assistant" and message.tool_calls:
                if message.content:
                    items.append({"role": "assistant", "content": message.content})
                for call in message.tool_calls:
                    items.append({
                        "type": "function_call",
                        "call_id": call.get("id") or call.get("tool", ""),
                        "name": call.get("tool", ""),
                        "arguments": json.dumps(call.get("args") or {}, ensure_ascii=False),
                    })
            elif message.role == "tool":
                items.append({"type": "function_call_output",
                              "call_id": message.tool_call_id or "",
                              "output": message.content})
            else:
                items.append({"role": message.role, "content": message.content})
        return items

    def _payload(self, messages: list[Message], tools: list[dict]) -> dict:
        payload: dict = {
            "model": self.model,
            "input": self._input_items(messages),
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

    def _collect(self, events) -> tuple[str, list[dict]]:
        """Text and tool calls out of the stream's events.

        A tool call arrives as `response.output_item.added` (type `function_call`, which names the
        tool) followed by `response.function_call_arguments.delta` chunks and a `.done` event with
        the whole argument string. The earlier version of this adapter read only the text deltas,
        so a model that asked for a tool was recorded as a model that said it would use one, and
        no tool ever ran.
        """
        text: list[str] = []
        calls: dict[str, dict] = {}
        for event in events:
            kind = str(event.get("type") or "")
            if kind == "response.output_item.added":
                item = event.get("item") or {}
                if item.get("type") == "function_call":
                    key = str(item.get("id") or item.get("call_id") or len(calls))
                    calls[key] = {"id": item.get("call_id") or item.get("id") or key,
                                  "tool": str(item.get("name") or ""),
                                  "raw": str(item.get("arguments") or "")}
                continue
            if kind.endswith("function_call_arguments.delta"):
                entry = calls.get(str(event.get("item_id") or ""))
                if entry is not None:
                    entry["raw"] += str(event.get("delta") or "")
                continue
            if kind.endswith("function_call_arguments.done"):
                entry = calls.get(str(event.get("item_id") or ""))
                if entry is not None and event.get("arguments") is not None:
                    entry["raw"] = str(event.get("arguments"))
                continue
            piece = self._delta(event)
            if piece:
                text.append(piece)
        parsed: list[dict] = []
        for entry in calls.values():
            try:
                args = json.loads(entry["raw"] or "{}")
            except json.JSONDecodeError:
                args = {"_unparsed": entry["raw"][:500]}
            if not isinstance(args, dict):
                args = {"value": args}
            parsed.append({"id": entry["id"], "tool": entry["tool"], "args": args})
        return "".join(text), parsed

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        """Collected from the stream: the relay does not answer a non-streaming request in time."""
        events: list[dict] = []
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
                        events.append(json.loads(chunk))
                    except json.JSONDecodeError:
                        continue
        text, calls = self._collect(events)
        return Completion(text=text, tool_calls=calls, model=self.model, provider=self.provider,
                          cost_cents=0.0)
