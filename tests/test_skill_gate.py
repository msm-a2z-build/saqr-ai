import pytest

from nawa_core.policy import Policy
from nawa_core.skills.gate import build_manifest, can_run, digest

RECORD = {"name": "recon-passive", "repo": "https://github.com/example/skills",
          "path": "skills/recon-passive/SKILL.md", "licence": "MIT",
          "attribution": "MIT. Reuse with copyright notice and licence text.",
          "sha256": "ab" * 32, "description": "passive recon"}
TOOLS = {"http_get", "fs_read"}


def test_imported_record_without_tools_is_refused_a_manifest():
    with pytest.raises(ValueError):
        build_manifest(RECORD, ["net.http.read"], [])


def test_declared_but_unevaluated_skill_does_not_run():
    m = build_manifest(RECORD, ["net.http.read"], ["http_get"])
    verdict = can_run(m, Policy(), TOOLS, None)
    assert verdict.runnable is False and "no passing eval" in verdict.missing


def test_unsigned_skill_does_not_run_even_with_a_passing_eval():
    m = build_manifest(RECORD, ["net.http.read"], ["http_get"])
    verdict = can_run(m, Policy(), TOOLS, {"passed": True, "manifest_sha256": digest(m)})
    assert verdict.runnable is False and verdict.reason == "unsigned"


def test_eval_from_a_different_manifest_does_not_count():
    m = build_manifest(RECORD, ["net.http.read"], ["http_get"])
    m.signature = "sig"
    verdict = can_run(m, Policy(), TOOLS, {"passed": True, "manifest_sha256": "sha256:other"})
    assert verdict.runnable is False and "different manifest" in verdict.reason


def test_tool_missing_from_the_registry_blocks_the_skill():
    m = build_manifest(RECORD, ["net.http.read"], ["http_get", "nmap_scan"])
    m.signature = "sig"
    verdict = can_run(m, Policy(), TOOLS, {"passed": True, "manifest_sha256": digest(m)})
    assert verdict.runnable is False and "nmap_scan" in verdict.reason


def test_a_skill_that_does_everything_right_runs():
    m = build_manifest(RECORD, ["net.http.read"], ["http_get"])
    m.signature = "sig"
    verdict = can_run(m, Policy(), TOOLS, {"passed": True, "manifest_sha256": digest(m)})
    assert verdict.runnable is True and verdict.missing == []


# --- licence policy: present but off, unless the owner turns it on -----------------

from nawa_core.skills.gate import licence_verdict, load_licence_policy  # noqa: E402

AGPL = {"name": "artex-thing", "enabled": False, "licence": "AGPL-3.0",
        "disabled_reason": "AGPL-3.0: network use of a modified copy would force source disclosure"}
PERMISSIVE_RECORD = {"name": "recon-passive", "enabled": True, "licence": "MIT"}


def test_a_restrictive_skill_cannot_be_enabled_by_default():
    allowed, why = licence_verdict(AGPL, load_licence_policy("/nonexistent/policy.json"))
    assert allowed is False and "AGPL" in why


def test_the_owner_setting_allows_it_and_says_so():
    allowed, why = licence_verdict(AGPL, {"allow_restrictive_licences": True})
    assert allowed is True and "owner setting" in why


def test_the_licence_refusal_reaches_the_gate_even_when_everything_else_passes():
    m = build_manifest(RECORD, ["net.http.read"], ["http_get"])
    m.signature = "sig"
    verdict = can_run(m, Policy(), TOOLS, {"passed": True, "manifest_sha256": digest(m)},
                      licence=licence_verdict(AGPL, {"allow_restrictive_licences": False}))
    assert verdict.runnable is False and "disabled licence" in verdict.reason


def test_a_permissive_skill_is_unaffected_by_the_switch():
    assert licence_verdict(PERMISSIVE_RECORD, {"allow_restrictive_licences": False})[0] is True
