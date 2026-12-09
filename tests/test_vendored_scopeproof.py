"""The vendored security module's own tests, run as part of this repository's suite.

ScopeProof was a separate repository. It is now `vendor/scopeproof`, and its 82 tests run here so a
change in the platform that breaks the security module fails the platform build instead of rotting
quietly in a repository nobody runs.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor" / "scopeproof"


def test_the_vendored_security_module_tests_pass():
    assert (VENDOR / "scopeproof" / "__init__.py").is_file(), "vendor/scopeproof is missing"
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "-p", "no:cacheprovider"],
        cwd=str(VENDOR), capture_output=True, text=True, timeout=180,
    )
    output = completed.stdout + completed.stderr
    assert completed.returncode == 0, output[-3000:]
    assert " passed" in output


def test_the_vendored_copy_records_where_it_came_from():
    record = (VENDOR / "VENDORED.md").read_text()
    assert "msm-a2z-build/scopeproof" in record
    assert "580b88719ae5fc2162c748cf8683686a6cd48625" in record
