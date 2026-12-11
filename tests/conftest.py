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


# ---- the engine guard ---------------------------------------------------------------------
# The connection layer between SQLite and PostgreSQL is a translation, and a translation breaks
# quietly. So the suite runs a second time with SAQR_DB_URL set, on a real server: a call site that
# only ever runs on SQLite is where the next silent break lives. scripts/test_both_engines.sh runs
# both passes in one command.
#
# Each test gets a database of its own, the way each test gets a tmp_path of its own. Sharing one
# database made every "the registry has one row" assertion read the previous test's rows, which is
# a property of the harness, not of the store.
GUARD_URL = os.environ.get("SAQR_DB_URL", "").strip()
_GUARD = {"dsn": ""}


def _database_url(base: str, name: str) -> str:
    """The same server and credentials, a different database."""
    from urllib.parse import urlsplit, urlunsplit

    parts = urlsplit(base.replace("postgresql+psycopg2://", "postgresql://", 1))
    return urlunsplit((parts.scheme, parts.netloc, "/" + name, parts.query, parts.fragment))


def _admin(base: str):
    import psycopg2

    connection = psycopg2.connect(base)
    connection.autocommit = True
    return connection


@pytest.fixture(scope="session", autouse=True)
def _engine_guard():
    """Install the configured engine for the whole run, once."""
    if not GUARD_URL:
        yield {"engine": "sqlite"}
        return
    from nawa_core.db import wiring

    _GUARD["base"] = GUARD_URL.replace("postgresql+psycopg2://", "postgresql://", 1)
    _GUARD["dsn"] = _GUARD["base"]
    described = wiring.apply()
    yield described


@pytest.fixture(autouse=True)
def _fresh_database_per_test(_process_environment_is_a_test_fixture, _engine_guard):
    """On the Postgres pass, every test starts on an empty database."""
    if not GUARD_URL:
        yield
        return
    import uuid

    name = "saqr_t_" + uuid.uuid4().hex[:12]
    admin = _admin(_GUARD["base"])
    admin.cursor().execute("CREATE DATABASE " + name)
    admin.close()
    _GUARD["dsn"] = _database_url(_GUARD["base"], name)
    os.environ["SAQR_DB_URL"] = _GUARD["dsn"]
    os.environ["SAQR_RUNS_DB"] = _GUARD["dsn"]

    from nawa_core import runs as run_registry

    original_connect = run_registry._connect
    # A test that hands the registry a tmp path means "a registry of my own"; on this pass that
    # registry is this test's database, because the point of the pass is the engine.
    def guard_connect(path=None):
        """Every tmp path means this test's database; a Postgres URL the test names is honoured."""
        from nawa_core import settings

        if path is not None and settings.is_postgres(str(path)):
            return original_connect(str(path))
        chosen = os.environ.get("SAQR_RUNS_DB", "")
        if settings.is_postgres(chosen):
            return original_connect(chosen)
        return original_connect(_GUARD["dsn"])

    run_registry._connect = guard_connect
    try:
        yield
    finally:
        run_registry._connect = original_connect
        admin = _admin(_GUARD["base"])
        admin.cursor().execute('DROP DATABASE IF EXISTS "' + name + '" WITH (FORCE)')
        admin.close()
        _GUARD["dsn"] = _GUARD["base"]
