"""Provider catalog.

Adding a provider is configuration, not code: any endpoint that speaks the
OpenAI chat-completions shape is described by one entry here (or in
config/models.json) and is usable immediately. The two native shapes that are
not OpenAI-compatible, Anthropic and Gemini, have their own adapters, and their
OpenAI-compatible endpoints work through the generic one as well.
"""
from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

Kind = str  # "openai_compat" | "anthropic" | "gemini"


@dataclass
class ProviderSpec:
    name: str
    kind: Kind
    base_url: str
    default_model: str
    api_key_env: str | None = None
    price_in_per_mtok: float = 0.0
    price_out_per_mtok: float = 0.0
    free: bool = False
    notes: str = ""
    extra: dict = field(default_factory=dict)

    def key(self) -> str:
        return os.environ.get(self.api_key_env or "", "")

    @property
    def is_local(self) -> bool:
        host = (urlsplit(self.base_url).hostname or "")
        return host in ("127.0.0.1", "localhost", "::1")

    def reachable(self, timeout: float = 0.25) -> bool:
        parts = urlsplit(self.base_url)
        try:
            with socket.create_connection((parts.hostname or "", parts.port or 80), timeout=timeout):
                return True
        except OSError:
            return False

    def usable(self) -> bool:
        # a local endpoint needs no key, but it does need to be listening
        if self.is_local:
            return self.reachable()
        return bool(self.key()) if self.api_key_env else True


# List prices in US dollars per million tokens as published on 9 Dec 2026 for
# the named default model. They are defaults for cost accounting, not quotes:
# re-check before trusting a bill, and override in config/models.json.
BUILTIN: dict[str, ProviderSpec] = {
    "openai": ProviderSpec("openai", "openai_compat", "https://api.openai.com/v1", "gpt-4.1-mini",
                           "OPENAI_API_KEY", 0.40, 1.60),
    "anthropic": ProviderSpec("anthropic", "anthropic", "https://api.anthropic.com", "claude-sonnet-4-5",
                              "ANTHROPIC_API_KEY", 3.00, 15.00),
    # gemini-2.0-flash is retired for new keys (404 "no longer available"); the alias below was
    # verified live on 2026-12-09 against a free-tier key
    "gemini": ProviderSpec("gemini", "gemini", "https://generativelanguage.googleapis.com/v1beta",
                           "gemini-3.5-flash-lite", "GEMINI_API_KEY", 0.10, 0.40),
    "deepseek": ProviderSpec("deepseek", "openai_compat", "https://api.deepseek.com/v1", "deepseek-chat",
                             "DEEPSEEK_API_KEY", 0.27, 1.10),
    "openrouter": ProviderSpec("openrouter", "openai_compat", "https://openrouter.ai/api/v1",
                               "deepseek/deepseek-chat-v3-0324:free", "OPENROUTER_API_KEY", 0.0, 0.0, free=True,
                               notes="free tier models end in :free and need only a free OpenRouter key"),
    "ollama": ProviderSpec("ollama", "openai_compat", "http://127.0.0.1:11434/v1", "qwen2.5:0.5b-instruct",
                           None, 0.0, 0.0, free=True, notes="local, no key, no data leaves the box"),
    "llamacpp": ProviderSpec("llamacpp", "openai_compat", "http://127.0.0.1:8080/v1", "local-model",
                             None, 0.0, 0.0, free=True, notes="llama.cpp server, OpenAI-compatible"),
    "groq": ProviderSpec("groq", "openai_compat", "https://api.groq.com/openai/v1", "llama-3.3-70b-versatile",
                         "GROQ_API_KEY", 0.59, 0.79),
    # a third-party relay: prompts leave through someone else's service, so the console labels it as
    # such. It speaks the Responses API and rejects /chat/completions, hence the "responses" kind.
    "xingchi": ProviderSpec("xingchi", "responses", "https://api.xingchiapi.com/v1", "gpt-6.1-sol",
                            "XINGCHI_API_KEY", 0.0, 0.0, free=False,
                            notes="third-party relay: prompts leave through api.xingchiapi.com"),
}


def load_config(path: str | Path | None = None) -> dict[str, ProviderSpec]:
    """Builtins, overlaid with a JSON file: {"providers": {...}, "roles": {...}}."""
    specs = dict(BUILTIN)
    if path and Path(path).exists():
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for name, raw in (data.get("providers") or {}).items():
            if name in specs:
                base = specs[name]
            else:
                if "base_url" not in raw or "default_model" not in raw:
                    raise ValueError("new provider " + name + " needs base_url and default_model")
                base = ProviderSpec(name=name, kind=raw.get("kind", "openai_compat"),
                                    base_url=raw["base_url"], default_model=raw["default_model"])
            for key, value in raw.items():
                if hasattr(base, key):
                    setattr(base, key, value)
            specs[name] = base
    return specs


def usable_providers(specs: dict[str, ProviderSpec]) -> list[str]:
    return sorted(name for name, spec in specs.items() if spec.usable())


def resolve_chain(specs: dict[str, ProviderSpec], preferred: str | None = None) -> list[str]:
    """Order providers for a run: the preferred one first, then free ones, then the rest.

    A user with no paid key gets a free hosted model or a local one, in that order,
    instead of a hard failure.
    """
    usable = usable_providers(specs)
    if not usable:
        return []
    chain: list[str] = []
    if preferred and preferred in usable:
        chain.append(preferred)
    hosted_free = [n for n in usable if specs[n].free and not specs[n].is_local and n not in chain]
    paid = [n for n in usable if not specs[n].free and n not in chain]
    local = [n for n in usable if specs[n].is_local and n not in chain]
    # a hosted free model first (a user with no paid key still gets a real model),
    # then paid ones, then local endpoints that answered a connection test
    chain.extend(hosted_free)
    chain.extend(paid)
    chain.extend(local)
    return chain
