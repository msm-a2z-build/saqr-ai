"""Gateway types. One shape in front of every provider."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Message:
    role: str                      # system | user | assistant | tool
    content: str = ""
    tool_calls: list[dict] = field(default_factory=list)
    name: str | None = None
    tool_call_id: str | None = None

    def to_dict(self) -> dict:
        out = {"role": self.role, "content": self.content}
        if self.tool_calls:
            out["tool_calls"] = self.tool_calls
        if self.name:
            out["name"] = self.name
        if self.tool_call_id:
            out["tool_call_id"] = self.tool_call_id
        return out


@dataclass
class Completion:
    text: str = ""
    tool_calls: list[dict] = field(default_factory=list)   # [{"id","tool","args"}]
    model: str = ""
    provider: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_cents: float = 0.0
    error: str | None = None
    status: int | None = None      # HTTP status when the provider gave one; drives failover
    attempts: list[dict] = field(default_factory=list)   # every model tried before this answer

    @property
    def is_tool_call(self) -> bool:
        return bool(self.tool_calls)


class Brain:
    """Anything that can turn messages into a next step."""

    name = "brain"

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        raise NotImplementedError

    def stream(self, messages: list[Message], tools: list[dict], role: str = "work"):
        """Yield text as it arrives. The default does not pretend: it yields the whole answer.

        A provider that can stream overrides this. A brain that cannot still works, and the
        caller can tell the difference because the first chunk is the whole answer.
        """
        completion = self.complete(messages, tools, role=role)
        if completion.error:
            raise RuntimeError(completion.error)
        if completion.text:
            yield completion.text
