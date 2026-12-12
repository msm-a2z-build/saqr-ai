"""Which models exist, asked of the provider rather than written down here.

The bundled catalog is a starting point: it knows where each provider keeps its model list and
what a reasonable default is. The list that matters is the one the provider returns for the key
that was added, so `list_models` asks, caches the answer with a timestamp, and falls back to the
bundled list only when the provider has no listing endpoint or no key yet.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx



def cache_path() -> Path:
    """Resolved per call so a changed environment (tests, containers) takes effect."""
    return Path(os.environ.get("NAWA_MODELS_CACHE", str(Path.home() / ".nawa" / "models_cache.json")))

TTL_SECONDS = 6 * 3600

# kind: how to talk to it. list: how to list models ("openai", "anthropic", "gemini", "none").
BUNDLED: dict[str, dict] = {
    "openai": {"kind": "openai_compat", "base_url": "https://api.openai.com/v1",
               "key_env": "OPENAI_API_KEY", "list": "openai", "free": False,
               "models": ["gpt-4o", "gpt-4o-mini", "gpt-4.1", "o3", "o4-mini"]},
    "anthropic": {"kind": "anthropic", "base_url": "https://api.anthropic.com/v1",
                  "key_env": "ANTHROPIC_API_KEY", "list": "anthropic", "free": False,
                  "models": ["claude-sonnet-4-5", "claude-opus-4-1", "claude-haiku-4-5"]},
    "gemini": {"kind": "gemini", "base_url": "https://generativelanguage.googleapis.com/v1beta",
               "key_env": "GEMINI_API_KEY", "list": "gemini", "free": True,
               # verified live against a real free-tier key on 2026-12-09: gemini-2.5-flash is
               # listed for the key but answers 404 for new users, so the alias and the current
               # flash-lite model are the safe defaults.
               "models": ["gemini-flash-latest", "gemini-3.5-flash-lite", "gemini-2.5-pro",
                          "gemini-2.5-flash-lite", "gemini-pro-latest"]},
    "openrouter": {"kind": "openai_compat", "base_url": "https://openrouter.ai/api/v1",
                   "key_env": "OPENROUTER_API_KEY", "list": "openai", "free": True,
                   "models": ["deepseek/deepseek-chat-v3-0324:free"]},
    "deepseek": {"kind": "openai_compat", "base_url": "https://api.deepseek.com/v1",
                 "key_env": "DEEPSEEK_API_KEY", "list": "openai", "free": False,
                 "models": ["deepseek-chat", "deepseek-reasoner"]},
    "groq": {"kind": "openai_compat", "base_url": "https://api.groq.com/openai/v1",
             "key_env": "GROQ_API_KEY", "list": "openai", "free": True,
             "models": ["llama-3.3-70b-versatile", "qwen-2.5-32b"]},
    "mistral": {"kind": "openai_compat", "base_url": "https://api.mistral.ai/v1",
                "key_env": "MISTRAL_API_KEY", "list": "openai", "free": False,
                "models": ["mistral-large-latest", "mistral-small-latest"]},
    "xai": {"kind": "openai_compat", "base_url": "https://api.x.ai/v1",
            "key_env": "XAI_API_KEY", "list": "openai", "free": False,
            "models": ["grok-4", "grok-3-mini"]},
    "together": {"kind": "openai_compat", "base_url": "https://api.together.xyz/v1",
                 "key_env": "TOGETHER_API_KEY", "list": "openai", "free": False,
                 "models": ["meta-llama/Llama-3.3-70B-Instruct-Turbo"]},
    "fireworks": {"kind": "openai_compat", "base_url": "https://api.fireworks.ai/inference/v1",
                  "key_env": "FIREWORKS_API_KEY", "list": "openai", "free": False,
                  "models": ["accounts/fireworks/models/llama-v3p3-70b-instruct"]},
    "cerebras": {"kind": "openai_compat", "base_url": "https://api.cerebras.ai/v1",
                 "key_env": "CEREBRAS_API_KEY", "list": "openai", "free": False,
                 "models": ["llama-3.3-70b"]},
    "huggingface": {"kind": "openai_compat", "base_url": "https://router.huggingface.co/v1",
                    "key_env": "HF_TOKEN", "list": "openai", "free": True,
                    "models": ["meta-llama/Llama-3.3-70B-Instruct"]},
    "github_models": {"kind": "openai_compat", "base_url": "https://models.inference.ai.azure.com",
                       "key_env": "GITHUB_TOKEN", "list": "openai", "free": True,
                       "models": ["gpt-4o-mini", "gpt-4o"],
                       "notes": "GitHub Models: a PAT is the key, rate limits apply"},
    "glm": {"kind": "openai_compat", "base_url": "https://open.bigmodel.cn/api/paas/v4",
            "key_env": "GLM_API_KEY", "list": "openai", "free": True,
            "models": ["glm-4-flash", "glm-4-plus"],
            "notes": "Zhipu GLM; glm-4-flash is the free tier"},
    "qwen_dashscope": {"kind": "openai_compat",
                       "base_url": "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
                       "key_env": "DASHSCOPE_API_KEY", "list": "openai", "free": False,
                       "models": ["qwen-plus", "qwen-max"],
                       "notes": "Alibaba DashScope international endpoint"},
    "moonshot": {"kind": "openai_compat", "base_url": "https://api.moonshot.ai/v1",
                 "key_env": "MOONSHOT_API_KEY", "list": "openai", "free": False,
                 "models": ["moonshot-v1-8k", "moonshot-v1-32k"],
                 "notes": "Kimi; the OpenAI-compatible endpoint"},
    "minimax": {"kind": "openai_compat", "base_url": "https://api.minimax.chat/v1",
                "key_env": "MINIMAX_API_KEY", "list": "openai", "free": False,
                "models": ["abab6.5s-chat"]},
    "perplexity": {"kind": "openai_compat", "base_url": "https://api.perplexity.ai",
                   "key_env": "PERPLEXITY_API_KEY", "list": "openai", "free": False,
                   "models": ["sonar-pro", "sonar"]},
    "cohere": {"kind": "openai_compat", "base_url": "https://api.cohere.ai/compatibility/v1",
               "key_env": "COHERE_API_KEY", "list": "openai", "free": True,
               "models": ["command-r-plus", "command-r"]},
    "azure_openai": {"kind": "openai_compat",
                     "base_url": "https://YOUR-RESOURCE.openai.azure.com/openai/v1",
                     "key_env": "AZURE_OPENAI_API_KEY", "list": "openai", "free": False,
                     "models": [],
                     "notes": "edit base_url to your deployment endpoint in config/models.json"},
    "ollama": {"kind": "openai_compat", "base_url": "http://127.0.0.1:11434/v1",
               "key_env": None, "list": "openai", "free": True, "models": ["qwen2.5:0.5b-instruct"]},
    "lmstudio": {"kind": "openai_compat", "base_url": "http://127.0.0.1:1234/v1",
                 "key_env": None, "list": "openai", "free": True, "models": []},
    "vllm": {"kind": "openai_compat", "base_url": "http://127.0.0.1:8001/v1",
             "key_env": None, "list": "openai", "free": True, "models": []},
    "jan": {"kind": "openai_compat", "base_url": "http://127.0.0.1:1337/v1",
            "key_env": None, "list": "openai", "free": True, "models": []},
    # ---- more of the free market: a free key is the only thing these need
    "sambanova": {"kind": "openai_compat", "base_url": "https://api.sambanova.ai/v1",
                  "key_env": "SAMBANOVA_API_KEY", "list": "openai", "free": True,
                  "models": ["Meta-Llama-3.3-70B-Instruct"],
                  "notes": "SambaNova Cloud: a free tier exists with rate limits"},
    "nvidia": {"kind": "openai_compat", "base_url": "https://integrate.api.nvidia.com/v1",
               "key_env": "NVIDIA_API_KEY", "list": "openai", "free": True,
               "models": ["meta/llama-3.3-70b-instruct"],
               "notes": "NVIDIA NIM: free credits on build.nvidia.com keys"},
    "cloudflare_ai": {"kind": "openai_compat",
                      "base_url": "https://api.cloudflare.com/client/v4/accounts/YOUR-ACCOUNT/ai/v1",
                      "key_env": "CLOUDFLARE_API_TOKEN", "list": "openai", "free": True,
                      "models": ["@cf/meta/llama-3.1-8b-instruct"],
                      "notes": "Workers AI: edit YOUR-ACCOUNT into the base_url in "
                               "config/models.json; a free daily allocation applies"},
    "llamacpp": {"kind": "openai_compat", "base_url": "http://127.0.0.1:8099/v1",
                 "key_env": None, "list": "openai", "free": True, "models": []},
    "rules": {"kind": "rules", "base_url": "", "key_env": None, "list": "none", "free": True,
              "models": ["rules-only"], "notes": "no model at all: the engine's own checks"},
}


def _cache_read() -> dict:
    cache = cache_path()
    if cache.exists():
        try:
            return json.loads(cache.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {}
    return {}


def _cache_write(data: dict) -> None:
    cache = cache_path()
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")


def _live_list(provider: str, spec: dict, key: str | None, timeout: float = 20.0) -> list[str]:
    how = spec.get("list", "none")
    base = (spec.get("base_url") or "").rstrip("/")
    if how == "none" or not base:
        return []
    if not key and spec.get("key_env"):
        # a refresh arrives with no key of its own: the key is the one already stored on this
        # machine. Without this the request went out with an empty key, and Google answers that
        # with 403 PERMISSION_DENIED, which reads as a key that is not allowed instead of a key
        # that was never sent.
        from . import keystore

        key = keystore.load_one(spec.get("key_env"))
    headers = {"content-type": "application/json"}
    url = base + "/models"
    params = {}
    if how == "anthropic":
        headers["x-api-key"] = key or ""
        headers["anthropic-version"] = "2023-06-01"
    elif how == "gemini":
        params["key"] = key or ""
    else:
        if key:
            headers["authorization"] = "Bearer " + key
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        response = client.get(url, headers=headers, params=params)
    if response.status_code >= 400:
        raise RuntimeError("http " + str(response.status_code) + ": " + response.text[:200])
    data = response.json()
    names: list[str] = []
    if how == "anthropic":
        for item in data.get("data") or []:
            names.append(item.get("id", ""))
    elif how == "gemini":
        for item in data.get("models") or []:
            name = str(item.get("name", "")).replace("models/", "")
            if name:
                names.append(name)
    else:
        for item in data.get("data") or []:
            names.append(str(item.get("id", "")))
    return sorted({n for n in names if n})


def providers() -> dict[str, dict]:
    """Bundled catalog plus whatever config/models.json overrides."""
    from .providers import load_config, config_path

    specs = dict(BUNDLED)
    try:
        path = os.environ.get("NAWA_MODELS_CONFIG") or config_path()
        for name, spec in load_config(path).items():
            if name in specs:
                specs[name] = {**specs[name], "base_url": spec.base_url or specs[name]["base_url"],
                               "key_env": spec.api_key_env if spec.api_key_env is not None
                               else specs[name]["key_env"],
                               "kind": spec.kind, "models": specs[name]["models"]}
            else:
                specs[name] = {"kind": spec.kind, "base_url": spec.base_url,
                               "key_env": spec.api_key_env, "list": "openai", "free": spec.free,
                               "models": [spec.default_model] if spec.default_model else []}
    except Exception:
        pass
    return specs


def config_file() -> Path:
    """Where a custom provider persists, resolved per call like the cache path."""
    from .providers import config_path

    return config_path()


def list_models(provider: str, key: str | None = None, refresh: bool = False) -> dict:
    specs = providers()
    if provider not in specs:
        raise KeyError("unknown provider: " + provider)
    spec = specs[provider]
    cache = _cache_read()
    entry = cache.get(provider)
    fresh = entry and (time.time() - entry.get("fetched_at", 0)) < TTL_SECONDS
    if entry and fresh and not refresh:
        return {**entry, "source": "cache", "provider": provider}

    bundled = list(spec.get("models") or [])
    try:
        live = _live_list(provider, spec, key)
    except Exception as exc:  # noqa: BLE001
        return {"provider": provider, "models": bundled, "source": "bundled",
                "error": str(exc)[:200], "fetched_at": None,
                "note": "the provider did not return a list, so the bundled starting list is shown"}
    if not live:
        return {"provider": provider, "models": bundled, "source": "bundled",
                "error": None, "fetched_at": None,
                "note": "this provider has no listing endpoint; the bundled list is the starting point"}
    entry = {"provider": provider, "models": live, "fetched_at": time.time(),
             "fetched_at_human": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    cache[provider] = entry
    _cache_write(cache)
    return {**entry, "source": "live"}


def chain_path() -> Path:
    return Path(os.environ.get("NAWA_CHAINS", str(Path.home() / ".nawa" / "chains.json")))


def load_chains() -> dict[str, list[str]]:
    file = chain_path()
    if file.exists():
        try:
            return json.loads(file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass
    return {"work": ["anthropic", "openai", "gemini", "openrouter", "local", "rules"],
            "plan": ["openai", "anthropic", "openrouter", "local", "rules"],
            "verify": ["gemini", "openai", "local", "rules"]}


def save_chains(chains: dict[str, list[str]]) -> dict[str, list[str]]:
    specs = providers()
    cleaned: dict[str, list[str]] = {}
    for role, names in chains.items():
        if role.startswith("_"):
            continue
        # "provider:model" is a model-level entry: kept when the provider is known, because
        # dropping it here would quietly shorten the user's chain to what the screen understands
        kept = [n for n in names
                if n in specs or (isinstance(n, str) and n.partition(":")[0] in specs
                                  and n.partition(":")[2])]
        if kept:
            cleaned[role] = kept
    file = chain_path()
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(cleaned, indent=1), encoding="utf-8")
    return cleaned
