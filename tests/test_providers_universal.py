"""Every major model market is a builtin, and any other endpoint connects at run time.

These tests hold two promises:

  * the builtin catalog names the providers a person is likely to have a key for, so nobody has
    to edit JSON to use a mainstream model;
  * `save_provider` persists an arbitrary OpenAI-compatible endpoint into the config overlay, and
    refuses a spec the factory would refuse anyway, because a saved-but-unusable provider would
    sit in the console looking configured.
"""
import json

import pytest

from nawa_core.gateway.catalog import BUNDLED
from nawa_core.gateway.providers import (BUILTIN, KINDS, config_path, load_config,
                                         save_provider)

REQUIRED = (
    # the hosted market
    "openai", "anthropic", "gemini", "deepseek", "openrouter", "groq", "mistral", "xai",
    "together", "fireworks", "cerebras", "perplexity", "cohere", "huggingface", "github_models",
    "glm", "qwen_dashscope", "moonshot", "minimax",
    # the local market, no keys, no egress
    "ollama", "llamacpp", "lmstudio", "vllm", "jan",
)


def test_every_major_provider_is_a_builtin():
    for name in REQUIRED:
        assert name in BUILTIN, name + " is not a builtin"
        spec = BUILTIN[name]
        assert spec.base_url and spec.default_model, name + " has no endpoint or default model"
        assert spec.kind in KINDS, name + " speaks a kind this gateway does not"


def test_the_console_catalog_and_the_gateway_agree():
    """The models screen and the runner must not disagree about who exists."""
    for name in REQUIRED:
        assert name in BUNDLED, name + " is in the gateway but missing from the console"


def test_the_two_catalogs_speak_the_same_kinds():
    for name, spec in BUNDLED.items():
        if name == "rules":
            continue
        assert spec["kind"] in KINDS, name + ": console kind " + repr(spec["kind"])


def test_save_provider_persists_and_reload(tmp_path):
    path = tmp_path / "models.json"
    result = save_provider("my-relay",
                           {"kind": "openai_compat", "base_url": "https://relay.example.test/v1",
                            "default_model": "house-model", "api_key_env": "RELAY_KEY",
                            "free": False, "notes": "our own relay"},
                           path=path)
    assert result["saved_to"] == str(path) and result["replaced"] is False
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["providers"]["my-relay"]["default_model"] == "house-model"
    specs = load_config(path)
    assert "my-relay" in specs and specs["my-relay"].default_model == "house-model"


def test_save_provider_replaces_only_its_own(tmp_path):
    path = tmp_path / "models.json"
    spec = {"kind": "openai_compat", "base_url": "https://relay.example.test/v1",
            "default_model": "house-model"}
    save_provider("my-relay", spec, path=path)
    again = save_provider("my-relay", {**spec, "default_model": "house-model-2"}, path=path)
    assert again["replaced"] is True
    specs = load_config(path)
    assert specs["my-relay"].default_model == "house-model-2"


def test_save_provider_refuses_a_spec_the_factory_would_refuse(tmp_path):
    bad = [
        ("no base_url", {"default_model": "m"}),
        ("bad url", {"base_url": "not a url", "default_model": "m"}),
        ("ftp url", {"base_url": "ftp://host/x", "default_model": "m"}),
        ("no model", {"base_url": "https://x.example.test/v1"}),
        ("bad kind", {"base_url": "https://x.example.test/v1", "default_model": "m",
                      "kind": "carrier-pigeon"}),
        ("bad key env", {"base_url": "https://x.example.test/v1", "default_model": "m",
                         "api_key_env": "has spaces"}),
    ]
    for why, spec in bad:
        try:
            save_provider("broken", spec, path=tmp_path / "x.json")
        except ValueError:
            continue
        raise AssertionError("saved a provider " + why)
    for name in ("", "a" * 41, "has space", "with/slash"):
        try:
            save_provider(name, {"base_url": "https://x.example.test/v1", "default_model": "m"},
                          path=tmp_path / "x.json")
        except ValueError:
            continue
        raise AssertionError("saved a provider named " + repr(name))


def test_save_provider_never_rewrites_a_broken_config(tmp_path):
    path = tmp_path / "models.json"
    path.write_text("{ not json", encoding="utf-8")
    try:
        save_provider("x", {"base_url": "https://x.example.test/v1", "default_model": "m"},
                      path=path)
    except ValueError as exc:
        assert "not valid JSON" in str(exc)
    else:
        raise AssertionError("rewrote a config it could not read")
    assert path.read_text(encoding="utf-8") == "{ not json", "the broken file was overwritten"


def test_config_path_resolves_to_the_shipped_file_by_default():
    assert config_path().name == "models.json"
    assert "config" in str(config_path())


# ---- the free market: the product works on a free key, or on nothing but local models ------

FREE_REQUIRED = (
    # hosted free tiers: a free key is the only thing they ask for
    "openrouter", "groq", "huggingface", "github_models", "glm", "sambanova", "nvidia",
    "cloudflare_ai",
    # the local market: no key at all, nothing leaves the box
    "ollama", "llamacpp", "lmstudio", "vllm", "jan",
)


def test_the_free_market_is_a_builtin():
    for name in FREE_REQUIRED:
        assert name in BUILTIN, name + " is not a builtin"
        assert BUILTIN[name].free, name + " is not marked free"
        assert name in BUNDLED and BUNDLED[name].get("free"), (
            name + " is free in the gateway but not on the console")


def test_groq_is_marked_free_on_both_sides():
    """Groq has a real free tier; the paid prices stay for accounting only."""
    assert BUILTIN["groq"].free is True
    assert BUNDLED["groq"]["free"] is True


def test_a_chain_with_no_paid_key_still_names_a_model():
    """The order a person with zero keys experiences: hosted free first, local last."""
    from nawa_core.gateway.providers import ProviderSpec, resolve_chain

    specs = {
        "paid": ProviderSpec("paid", "openai_compat", "https://paid.example/v1", "m", None,
                             1.0, 2.0, free=False),
        "free": ProviderSpec("free", "openai_compat", "https://free.example/v1", "m", None,
                             0.0, 0.0, free=True),
    }
    chain = resolve_chain(specs, preferred=None)
    assert chain and chain[0] == "free"


def test_discovery_asks_the_provider_and_reads_its_models(tmp_path, monkeypatch):
    """A free key plugged in a minute ago: its models come from its own /models endpoint."""
    import http.server
    import threading

    from nawa_core.gateway import catalog

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = json.dumps({"data": [{"id": "free-model-1"}, {"id": "free-model-2"}]}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):  # noqa: ARG002
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("HOME", str(tmp_path))     # the discovery cache lands in the temp home
    try:
        save_provider("my-free-relay",
                      {"kind": "openai_compat",
                       "base_url": "http://127.0.0.1:" + str(server.server_address[1]) + "/v1",
                       "default_model": "free-model-1", "free": True,
                       "notes": "a free relay the operator just connected"},
                      path=tmp_path / "models.json")
        monkeypatch.setenv("NAWA_MODELS_CONFIG", str(tmp_path / "models.json"))
        result = catalog.list_models("my-free-relay", key="a-free-key", refresh=True)
        assert result["source"] == "live"
        assert result["models"] == ["free-model-1", "free-model-2"]
    finally:
        server.shutdown()


def test_discovery_of_an_unknown_provider_is_a_named_404(tmp_path, monkeypatch):
    from nawa_core.gateway import catalog

    monkeypatch.setenv("HOME", str(tmp_path))
    with pytest.raises(KeyError):
        catalog.list_models("no-such-provider")
