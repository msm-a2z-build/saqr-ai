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
                         "GROQ_API_KEY", 0.59, 0.79, free=True,
                         notes="Groq: a free tier exists with rate limits; the prices here are "
                               "the paid tier's, for accounting only"),
    # a third-party relay: prompts leave through someone else's service, so the console labels it as
    # such. It speaks the Responses API and rejects /chat/completions, hence the "responses" kind.
    "xingchi": ProviderSpec("xingchi", "responses", "https://api.xingchiapi.com/v1", "gpt-6.1-sol",
                            "XINGCHI_API_KEY", 0.0, 0.0, free=False,
                            notes="third-party relay: prompts leave through api.xingchiapi.com"),
    # ---- the rest of the hosted market: every major endpoint that speaks a shape this gateway
    # already talks. Prices are defaults for cost accounting only; re-check before trusting a bill.
    "mistral": ProviderSpec("mistral", "openai_compat", "https://api.mistral.ai/v1",
                            "mistral-small-latest", "MISTRAL_API_KEY", 0.10, 0.30,
                            notes="self-updating aliases; re-check prices before trusting a bill"),
    "xai": ProviderSpec("xai", "openai_compat", "https://api.x.ai/v1", "grok-3-mini",
                        "XAI_API_KEY", 0.60, 4.00),
    "together": ProviderSpec("together", "openai_compat", "https://api.together.xyz/v1",
                             "meta-llama/Llama-3.3-70B-Instruct-Turbo", "TOGETHER_API_KEY",
                             0.88, 0.88),
    "fireworks": ProviderSpec("fireworks", "openai_compat", "https://api.fireworks.ai/inference/v1",
                              "accounts/fireworks/models/llama-v3p3-70b-instruct",
                              "FIREWORKS_API_KEY", 0.90, 0.90),
    "cerebras": ProviderSpec("cerebras", "openai_compat", "https://api.cerebras.ai/v1",
                             "llama-3.3-70b", "CEREBRAS_API_KEY", 0.85, 1.19),
    "perplexity": ProviderSpec("perplexity", "openai_compat", "https://api.perplexity.ai", "sonar",
                               "PERPLEXITY_API_KEY", 1.00, 1.00,
                               notes="sonar models search the web; the run records that prompts "
                                     "reach a search index"),
    "cohere": ProviderSpec("cohere", "openai_compat", "https://api.cohere.ai/compatibility/v1",
                           "command-r-plus", "COHERE_API_KEY", 2.50, 10.00,
                           notes="the OpenAI-compatible endpoint, not the cohere v1 shape"),
    "huggingface": ProviderSpec("huggingface", "openai_compat", "https://router.huggingface.co/v1",
                                "meta-llama/Llama-3.3-70B-Instruct", "HF_TOKEN", 0.0, 0.0,
                                free=True, notes="inference router: free tier limits apply"),
    "github_models": ProviderSpec("github_models", "openai_compat",
                                  "https://models.inference.ai.azure.com", "gpt-4o-mini",
                                  "GITHUB_TOKEN", 0.0, 0.0, free=True,
                                  notes="GitHub Models: a PAT is the key, rate limits apply"),
    "glm": ProviderSpec("glm", "openai_compat", "https://open.bigmodel.cn/api/paas/v4",
                        "glm-4-flash", "GLM_API_KEY", 0.0, 0.0, free=True,
                        notes="Zhipu GLM; glm-4-flash is the free tier"),
    "qwen_dashscope": ProviderSpec("qwen_dashscope", "openai_compat",
                                   "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
                                   "qwen-plus", "DASHSCOPE_API_KEY", 0.40, 1.20,
                                   notes="Alibaba DashScope international endpoint"),
    "moonshot": ProviderSpec("moonshot", "openai_compat", "https://api.moonshot.ai/v1",
                             "moonshot-v1-8k", "MOONSHOT_API_KEY", 0.35, 1.10,
                             notes="Kimi; the OpenAI-compatible endpoint"),
    "minimax": ProviderSpec("minimax", "openai_compat", "https://api.minimax.chat/v1",
                            "abab6.5s-chat", "MINIMAX_API_KEY", 0.0, 0.0,
                            notes="re-check prices in the provider console before trusting a bill"),
    # Azure needs the deployment host in the base_url, so the default is an edit-me placeholder:
    # an unusable default that says so, rather than a fabricated one that looks real.
    "azure_openai": ProviderSpec("azure_openai", "openai_compat",
                                 "https://YOUR-RESOURCE.openai.azure.com/openai/v1", "gpt-4o-mini",
                                 "AZURE_OPENAI_API_KEY", 0.0, 0.0, free=False,
                                 notes="edit base_url to your deployment endpoint in "
                                       "config/models.json before use"),
    # ---- the rest of the local market: any self-hosted OpenAI-compatible server, no key, no egress
    "lmstudio": ProviderSpec("lmstudio", "openai_compat", "http://127.0.0.1:1234/v1", "local-model",
                             None, 0.0, 0.0, free=True,
                             notes="local, no key, no data leaves the box"),
    "vllm": ProviderSpec("vllm", "openai_compat", "http://127.0.0.1:8001/v1", "local-model",
                         None, 0.0, 0.0, free=True,
                         notes="local, no key, no data leaves the box"),
    "jan": ProviderSpec("jan", "openai_compat", "http://127.0.0.1:1337/v1", "local-model",
                        None, 0.0, 0.0, free=True,
                        notes="local, no key, no data leaves the box"),
    # ---- more of the free market: hosted endpoints a person can use with a free key.
    # Prices stay for the paid tier's accounting; the free flag is what orders the chain.
    "sambanova": ProviderSpec("sambanova", "openai_compat", "https://api.sambanova.ai/v1",
                              "Meta-Llama-3.3-70B-Instruct", "SAMBANOVA_API_KEY", 0.60, 1.20,
                              free=True,
                              notes="SambaNova Cloud: a free tier exists with rate limits"),
    "nvidia": ProviderSpec("nvidia", "openai_compat", "https://integrate.api.nvidia.com/v1",
                           "meta/llama-3.3-70b-instruct", "NVIDIA_API_KEY", 0.0, 0.0, free=True,
                           notes="NVIDIA NIM: free credits on build.nvidia.com keys"),
    "cloudflare_ai": ProviderSpec("cloudflare_ai", "openai_compat",
                                  "https://api.cloudflare.com/client/v4/accounts/YOUR-ACCOUNT/ai/v1",
                                  "@cf/meta/llama-3.1-8b-instruct", "CLOUDFLARE_API_TOKEN",
                                  0.0, 0.0, free=True,
                                  notes="Workers AI: edit YOUR-ACCOUNT into the base_url in "
                                        "config/models.json; a free daily allocation applies"),
    # the sandbox's own brain, behind a loopback proxy that speaks the OpenAI shape.
    # Start it with `node scripts/zai_proxy.mjs`; until it listens, this provider
    # reports unusable instead of pretending to be there.
    "zai": ProviderSpec("zai", "openai_compat", "http://127.0.0.1:8355/v1", "z-ai",
                        None, 0.0, 0.0, free=True,
                        notes="local proxy around the z-ai model (scripts/zai_proxy.mjs); "
                              "loopback only, no key, nothing leaves the box"),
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


def config_path() -> Path:
    """Where provider overrides and custom providers persist.

    The environment names it when a deployment moved it; otherwise it is the shipped
    config/models.json next to the repo, which is the file the console documents.
    """
    env = os.environ.get("NAWA_MODELS_CONFIG")
    if env:
        return Path(env)
    return Path(__file__).resolve().parents[3] / "config" / "models.json"


KINDS = ("openai_compat", "anthropic", "gemini", "responses")


def save_provider(name: str, spec: dict, path: str | Path | None = None) -> dict:
    """Persist a provider into the config overlay, so it survives a restart.

    This is the third way a provider is added: builtins cover the known market, config
    hand-edits cover a considered setup, and this covers "I have an endpoint, connect it now"
    without a hand edit. It refuses a name that is not a name, a URL that is not http(s), a kind
    this gateway does not speak, and a spec with no default model — because a provider saved
    without those four facts is one the factory will refuse anyway, and a saved-but-unusable
    provider would sit in the console looking configured.
    """
    name = str(name or "").strip()
    if not name or len(name) > 40 or not all(c.isalnum() or c in "_-" for c in name):
        raise ValueError("provider name must be a short name of letters, digits, dashes")
    spec = dict(spec or {})
    kind = str(spec.get("kind") or "openai_compat")
    if kind not in KINDS:
        raise ValueError("kind " + repr(kind) + " is not one this gateway speaks (" +
                         ", ".join(KINDS) + ")")
    base_url = str(spec.get("base_url") or "").strip()
    parts = urlsplit(base_url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("base_url must be an http(s) URL with a host")
    if not str(spec.get("default_model") or "").strip():
        raise ValueError("default_model is required: the chain needs a model to name")
    clean = {"kind": kind, "base_url": base_url,
             "default_model": str(spec["default_model"]).strip()}
    if spec.get("api_key_env"):
        env_name = str(spec["api_key_env"]).strip()
        if not all(c.isalnum() or c == "_" for c in env_name):
            raise ValueError("api_key_env must look like an environment variable name")
        clean["api_key_env"] = env_name
    if spec.get("free") is not None:
        clean["free"] = bool(spec.get("free"))
    if spec.get("notes"):
        clean["notes"] = str(spec["notes"])[:300]
    if spec.get("price_in_per_mtok") is not None:
        clean["price_in_per_mtok"] = float(spec["price_in_per_mtok"])
    if spec.get("price_out_per_mtok") is not None:
        clean["price_out_per_mtok"] = float(spec["price_out_per_mtok"])

    file = Path(path) if path else config_path()
    data = {}
    if file.exists():
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            raise ValueError("the config file " + str(file) + " is not valid JSON; fix it by hand "
                             "rather than let this call rewrite it")
    providers_section = dict(data.get("providers") or {})
    existed = name in providers_section
    providers_section[name] = clean
    data["providers"] = providers_section
    file.parent.mkdir(parents=True, exist_ok=True)
    tmp = file.with_suffix(file.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")
    tmp.replace(file)
    return {"name": name, "saved_to": str(file), "replaced": existed, "spec": clean}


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
