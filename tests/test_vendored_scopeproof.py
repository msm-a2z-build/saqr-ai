"""The vendored security module's own tests, run as part of this repository's suite.

ScopeProof was a separate repository. It is now `vendor/scopeproof`, and its tests run here, with the
command its own notes give (`python3 -m unittest discover -s tests`), so a change in the platform that
breaks the security module fails the platform build instead of rotting quietly.
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor" / "scopeproof"


def test_the_vendored_security_module_tests_pass():
    assert (VENDOR / "scopeproof" / "__init__.py").is_file(), "vendor/scopeproof is missing"
    completed = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests"],
        cwd=str(VENDOR), capture_output=True, text=True, timeout=300,
    )
    output = completed.stdout + completed.stderr
    assert completed.returncode == 0, output[-4000:]
    assert "Ran " in output and "OK" in output
    count = int(output.split("Ran ", 1)[1].split(" ", 1)[0])
    assert count >= 228, output[-2000:]


def test_the_vendored_copy_records_where_it_came_from():
    record = (VENDOR / "VENDORED.md").read_text()
    assert "msm-a2z-build/scopeproof" in record
    assert "b8a6756" in record
    assert (VENDOR / "PUSH_NOTES.md").is_file()
