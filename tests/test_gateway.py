import json
import os

from nawa_core.gateway.factory import NoProviderBrain, build_router, describe
from nawa_core.gateway.providers import BUILTIN, load_config, resolve_chain


def write_config(tmp_path, data):
    path = tmp_path / "models.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def test_no_provider_configured_fails_honestly(tmp_path):
    config = write_config(tmp_path, {"providers": {"dead": {
        "kind": "openai_compat", "base_url": "http://127.0.0.1:9/v1", "default_model": "x", "api_key_env": None}}})
    router = build_router(config)
    completion = router.complete("work", [], [])
    assert completion.error is not None


def test_a_new_provider_is_configuration_not_code(tmp_path):
    config = write_config(tmp_path, {"providers": {"myhost": {
        "kind": "openai_compat", "base_url": "https://models.example.test/v1",
        "default_model": "house-model", "api_key_env": "MYHOST_KEY", "price_in_per_mtok": 1.0,
        "price_out_per_mtok": 2.0}}})
    specs = load_config(config)
    assert "myhost" in specs and specs["myhost"].default_model == "house-model"
    os.environ["MYHOST_KEY"] = "test"
    try:
        assert "myhost" in describe(config)["usable"]
    finally:
        del os.environ["MYHOST_KEY"]


def test_free_provider_comes_before_paid(tmp_path):
    config = write_config(tmp_path, {"providers": {
        "paidhost": {"kind": "openai_compat", "base_url": "https://paid.example.test/v1",
                     "default_model": "p", "api_key_env": "PAID_KEY"},
        "freehost": {"kind": "openai_compat", "base_url": "https://free.example.test/v1",
                     "default_model": "f", "api_key_env": "FREE_KEY", "free": True}}})
    os.environ["PAID_KEY"] = "x"
    os.environ["FREE_KEY"] = "y"
    try:
        chain = resolve_chain(load_config(config))
        assert chain.index("freehost") < chain.index("paidhost")
    finally:
        del os.environ["PAID_KEY"]
        del os.environ["FREE_KEY"]


def test_builtin_catalog_covers_the_required_providers():
    for name in ("openai", "anthropic", "gemini", "deepseek", "openrouter", "ollama", "llamacpp"):
        assert name in BUILTIN
    assert BUILTIN["openrouter"].free and BUILTIN["gemini"].price_in_per_mtok >= 0


def test_role_mapping_prefers_the_configured_provider(tmp_path):
    config = write_config(tmp_path, {"roles": {"work": "freehost"}, "providers": {
        "freehost": {"kind": "openai_compat", "base_url": "https://free.example.test/v1",
                     "default_model": "f", "api_key_env": "FREE_KEY", "free": True}}})
    os.environ["FREE_KEY"] = "y"
    try:
        router = build_router(config, roles={"work": "freehost"})
        assert "work" in router.brains
    finally:
        del os.environ["FREE_KEY"]
