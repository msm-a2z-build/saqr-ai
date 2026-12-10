"""The mobile domain: a real package, read out of its own bytes.

The fixture is a package built by a real toolchain and taken from F-Droid (see the fixtures
README). The tests here check the decode against what the package says about itself, and check
the checks: that a component protected by a permission is not reported, that a launcher entry is
not reported, and that a network config or a backup rule that narrows the manifest changes the
answer rather than being ignored.
"""
import json
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from scopeproof import mobile  # noqa: E402

APK = Path(__file__).resolve().parent / "fixtures" / "mobile" / "adbkeyboard.apk"


@pytest.fixture(scope="module")
def report():
    return mobile.audit(str(APK))


def test_the_manifest_of_a_real_package_decodes_to_the_facts_it_states(report):
    facts = report["facts"]
    assert facts["package"] == "com.android.adbkeyboard"
    assert facts["min_sdk"] == 15 and facts["target_sdk"] == 22
    assert facts["version_name"] == "1.0" and facts["version_code"] == 1
    application = facts["application"]
    assert application["allow_backup"] is True and application["allow_backup_explicit"] is True
    assert application["debuggable"] is False
    assert len(facts["components"]) == 1
    component = facts["components"][0]
    assert component["kind"] == "service"
    assert component["name"] == "com.android.adbkeyboard.AdbIME"
    assert component["exported"] is True
    assert component["permission"] == "android.permission.BIND_INPUT_METHOD"
    assert "android.view.InputMethod" in component["actions"]


def test_the_package_inventory_is_read_from_the_archive(report):
    inventory = report["inventory"]
    assert inventory["dex"] == ["classes.dex"]
    assert inventory["native_libraries"] == []
    assert inventory["unsigned"] is False
    assert inventory["signature_files"], "a signed package names its signature files"


def test_an_exported_component_that_requires_a_permission_is_not_a_finding(report):
    ids = [finding["check_id"] for finding in report["findings"]]
    assert "android-exported-service" not in ids, (
        "the IME service is exported but requires BIND_INPUT_METHOD, which only the system holds")


def test_the_findings_this_package_really_has(report):
    by_id = {finding["check_id"]: finding for finding in report["findings"]}
    assert "android-allow-backup" in by_id
    assert "android-cleartext-traffic" in by_id, "targetSdk 22 is below 28"
    assert "android-min-sdk-unsupported" in by_id, "minSdk 15 is below 24"
    assert by_id["android-cleartext-traffic"]["fact"].startswith("targetSdkVersion is 22")
    for finding in report["findings"]:
        assert finding["quote"] and finding["impact"] and finding["remediation"]
        assert finding["severity"] in ("low", "medium", "high", "critical")


def test_a_file_that_is_not_a_package_is_refused_rather_than_read_as_empty(tmp_path):
    not_an_apk = tmp_path / "notes.apk"
    with zipfile.ZipFile(not_an_apk, "w") as archive:
        archive.writestr("readme.txt", "hello")
    with pytest.raises(mobile.ManifestError):
        mobile.audit(str(not_an_apk))


def test_a_credential_shaped_string_is_found_and_masked():
    leads = mobile.secret_leads(["prefix AKIAIOSFODNN7EXAMPLE suffix",
                                 "nothing here",
                                 "postgres://app:hunter2@db.internal/app"])
    kinds = {lead["kind"] for lead in leads}
    assert "aws_access_key" in kinds and "basic_auth_url" in kinds
    for lead in leads:
        assert "IOSFODNN7EXAMPLE" not in lead["masked"]
        assert "*" in lead["masked"]


def _facts(**application):
    return {"package": "x.y", "version_name": "1", "version_code": 1, "min_sdk": 24,
            "target_sdk": 33, "permissions": [], "components": [],
            "application": {"debuggable": False, "allow_backup": False,
                            "allow_backup_explicit": True, "uses_cleartext": False,
                            "cleartext_explicit": False, "network_security_config": ""}
            | application}


def test_an_exported_provider_without_a_permission_is_high_and_a_launcher_entry_is_ignored():
    facts = _facts()
    facts["components"] = [
        {"kind": "provider", "name": "p", "exported": True, "exported_basis": "declared",
         "permission": "", "authorities": "a", "intent_filters": 0, "actions": [],
         "categories": []},
        {"kind": "activity", "name": "main", "exported": True, "exported_basis": "declared",
         "permission": "", "authorities": "", "intent_filters": 1,
         "actions": ["android.intent.action.MAIN"], "categories": []},
    ]
    findings = mobile.check(facts, {"unsigned": False}, [], {})
    assert [(f["check_id"], f["severity"]) for f in findings] == [("android-exported-provider",
                                                                  "high")]


def test_a_network_config_that_denies_cleartext_answers_the_cleartext_check():
    facts = _facts(uses_cleartext=True, cleartext_explicit=True)
    configs = {"network": {"present": True, "base_cleartext": False, "domain_configs": []},
               "backup_rule": {}}
    ids = [f["check_id"] for f in mobile.check(facts, {"unsigned": False}, [], configs)]
    assert "android-cleartext-traffic" not in ids


def test_a_backup_rule_that_covers_the_sensitive_domains_answers_the_backup_check():
    facts = _facts(allow_backup=True)
    covering = {"network": {}, "backup_rule": {
        "present": True, "kind": "full-backup-content",
        "includes": [],
        "excludes": [{"tag": "exclude", "domain": "sharedpref", "path": "."},
                     {"tag": "exclude", "domain": "database", "path": "."},
                     {"tag": "exclude", "domain": "file", "path": "."}]}}
    ids = [f["check_id"] for f in mobile.check(facts, {"unsigned": False}, [], covering)]
    assert "android-allow-backup" not in ids

    partial = {"network": {}, "backup_rule": {
        "present": True, "kind": "data-extraction-rules", "includes": [],
        "excludes": [{"tag": "exclude", "domain": "file", "path": "."}]}}
    findings = mobile.check(facts, {"unsigned": False}, [], partial)
    backup = [f for f in findings if f["check_id"] == "android-allow-backup"]
    assert backup and "excludes only: file" in backup[0]["fact"]


def test_the_app_command_reads_a_package_stores_its_findings_and_reports_them(tmp_path):
    out = tmp_path / "app-run"
    done = subprocess.run([sys.executable, str(ROOT / "bin" / "saqr"), "app", str(APK), "--yes",
                           "--data-dir", str(out)],
                          capture_output=True, text=True, timeout=180)
    assert done.returncode == 0, done.stderr[-2000:]
    assert "package com.android.adbkeyboard" in done.stdout
    assert "minSdk 15  targetSdk 22" in done.stdout
    assert "android-allow-backup" in done.stdout
    stored = [line for line in done.stdout.splitlines() if line.strip().startswith("fnd-")]
    assert stored, "each finding is stored and its id printed"
    # the evidence is where the run put it: a file when the store is a file, rows when it is a
    # configured database. Asking the layer covers both; asking the filesystem covers one.
    from nawa_core.security.bridge import evidence_present

    assert evidence_present(str(out / "evidence.db"))

    from scopeproof.evidence import Store

    sha = [line.split()[1] for line in done.stdout.splitlines() if line.startswith("sha256 ")][0]
    store = Store(str(out / "evidence.db"))
    rows = store.findings("app-" + sha[:12])
    assert len(rows) == len(stored)
    assert all(row["source"] == "platform:mobile" for row in rows)
