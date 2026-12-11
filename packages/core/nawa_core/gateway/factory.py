"""Build a router from configuration.

The rule: no provider is hardcoded into the engine. The engine asks for a role
("plan", "work", "verify") and the router picks a provider from the configured
chain, preferring the role's provider, then free providers, then paid ones.
"""
from __future__ import annotations

from .anthropic_adapter import AnthropicBrain
from .gemini_adapter import GeminiBrain
from .messages import Brain, Completion, Message
from .openai_compat import OpenAICompatBrain, Price
from .providers import ProviderSpec, load_config, resolve_chain, usable_providers
from .failover import FailoverRouter, NoModelBrain, chains_from_config
from .router import ModelRouter


class NoProviderBrain(Brain):
    """Fails honestly when nothing is configured, instead of pretending to think."""

    name = "none"
    provider = "none"

    def complete(self, messages: list[Message], tools: list[dict], role: str = "work") -> Completion:
        return Completion(model="none", provider="none",
                          error="no model provider configured: set one API key or run a local endpoint")


def build_brain(spec: ProviderSpec, model: str | None = None) -> Brain:
    model = model or spec.default_model
    if spec.kind == "anthropic":
        return AnthropicBrain(model, base_url=spec.base_url, api_key=spec.key(),
                              price_in=spec.price_in_per_mtok, price_out=spec.price_out_per_mtok)
    if spec.kind == "responses":
        from .responses_adapter import ResponsesBrain

        return ResponsesBrain(model, base_url=spec.base_url, api_key=spec.key(), provider=spec.name)
    if spec.kind == "gemini":
        return GeminiBrain(model, base_url=spec.base_url, api_key=spec.key(),
                           price_in=spec.price_in_per_mtok, price_out=spec.price_out_per_mtok)
    return OpenAICompatBrain(model, base_url=spec.base_url, api_key=spec.key() or "local",
                             price=Price(spec.price_in_per_mtok, spec.price_out_per_mtok),
                             provider=spec.name)


def build_router(config_path: str | None = None, roles: dict[str, str] | None = None,
                 budget_cents: float = 100.0, model_overrides: dict[str, str] | None = None,
                 prefer: str | None = None) -> ModelRouter:
    specs = load_config(config_path)
    model_overrides = model_overrides or {}
    chain = resolve_chain(specs, prefer)
    if not chain:
        return ModelRouter({"default": NoProviderBrain()}, budget_cents=budget_cents)

    brains: dict[str, Brain] = {}
    for name in chain:
        brains["alt:" + name] = build_brain(specs[name], model_overrides.get(name))

    brains["default"] = brains["alt:" + chain[0]]
    fallbacks: dict[str, list[str]] = {}
    for role, provider in (roles or {}).items():
        if provider in chain:
            brains[role] = brains["alt:" + provider]
            fallbacks[role] = ["alt:" + n for n in chain if n != provider]
        else:
            fallbacks[role] = ["alt:" + n for n in chain]
    fallbacks.setdefault("default", ["alt:" + n for n in chain[1:]])
    return ModelRouter(brains, fallbacks=fallbacks, budget_cents=budget_cents)


def build_failover_router(config_path: str | None = None, budget_cents: float = 100.0,
                          model_overrides: dict[str, str] | None = None,
                          on_move=None) -> FailoverRouter:
    """The router the product uses: an ordered chain per role, and a rules entry at the end.

    Every provider that is configured and usable gets a brain. 'rules' is always appended, so a
    run with no key and no local model still finishes instead of failing, and the move to it is
    recorded like any other.
    """
    import json
    from pathlib import Path

    # a key saved through the console lives in the keystore file; ProviderSpec.key() reads the
    # environment, so the saved keys have to be loaded before any provider is judged usable
    from .keystore import load_into_env

    load_into_env()
    specs = load_config(config_path)
    model_overrides = model_overrides or {}
    brains: dict[str, Brain] = {}
    for name, spec in specs.items():
        if not spec.usable():
            continue
        brains[name] = build_brain(spec, model_overrides.get(name))
    brains["rules"] = NoModelBrain()

    raw: dict = {}
    # the shipped config/models.json is the default; without this the role chains were empty and
    # every run fell through to "rules" even with a working key
    from .catalog import chain_path

    shipped = Path(__file__).resolve().parents[4] / "config" / "models.json"
    saved = chain_path()
    source = Path(config_path) if config_path else (saved if saved.exists() else shipped)
    if source.exists():
        raw = json.loads(source.read_text(encoding="utf-8"))
    # a chain entry may name a model, not just a provider: "gemini:gemini-2.5-flash" is a second
    # entry of the same provider, so two models of one provider fail over to each other the same way
    # two providers do. Without this, "the next model" could only ever mean "the next provider".
    for names in (raw.get("chains") or {}).values():
        for name in names or []:
            if not isinstance(name, str) or ":" not in name or name in brains:
                continue
            provider, _, model = name.partition(":")
            spec = specs.get(provider)
            if spec is not None and model and spec.usable():
                brains[name] = build_brain(spec, model)

    chains = chains_from_config(raw, brains)
    if not chains:
        chains = {"default": [("rules", brains["rules"])]}
    for role, entries in chains.items():
        if entries[-1][0] != "rules":
            chains[role] = entries + [("rules", brains["rules"])]
    return FailoverRouter(chains, budget_cents=budget_cents, on_move=on_move)


def describe(config_path: str | None = None) -> dict:
    specs = load_config(config_path)
    return {
        "usable": usable_providers(specs),
        "order": resolve_chain(specs),
        "providers": {
            name: {"kind": s.kind, "base_url": s.base_url, "default_model": s.default_model,
                   "free": s.free, "usable": s.usable(), "notes": s.notes}
            for name, s in specs.items()
        },
    }
