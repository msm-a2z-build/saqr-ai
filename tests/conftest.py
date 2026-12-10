import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.scope import Scope, ScopeTarget  # noqa: E402
from nawa_core.tools.base import CallContext     # noqa: E402


@pytest.fixture(autouse=True)
def _process_environment_is_a_test_fixture():
    """A test may change PATH for the process, and the product does too when it runs a command.

    `installer.ensure_path` puts the operator's tool directories on PATH so the module can run what
    the probe found. That is right for a command and wrong to leak into the next test: a test that
    asserts a machine has no nmap would otherwise be answered by this machine's nmap.
    """
    before = dict(os.environ)
    yield
    os.environ.clear()
    os.environ.update(before)


def make_scope(pattern="example.com", status="signed", hours=2, port=443):
    scope = Scope(id="s1", name="test", kind="security_engagement",
                  targets=[ScopeTarget(kind="host", pattern=pattern, ports=(port,), methods=("GET",))])
    if status == "signed":
        scope.sign("tester", datetime.now(timezone.utc) + timedelta(hours=abs(hours) or 1))
        if hours < 0:
            scope.expires_at = datetime.now(timezone.utc) - timedelta(hours=1)
    return scope


@pytest.fixture
def scope():
    return make_scope()


@pytest.fixture
def ctx(scope, tmp_path):
    return CallContext(run_id="r1", scope=scope, workdir=tmp_path)
