"""Point every store at the engine the settings surface chose.

Nothing else in the platform reads the setting: this module is the one place that turns
`SAQR_DB_URL` into connections, so a store either runs on the configured database or says why it
did not. Called by the entry points that open stores (console, security tool, runner, report
export) and by the test suite when it runs the whole thing against PostgreSQL.
"""
from __future__ import annotations

from nawa_core import settings


def apply() -> dict:
    """Install the configured engine, and report which one is in force."""
    url = settings.database_url()
    if not url:
        return settings.describe()

    import sys
    from pathlib import Path

    import psycopg2

    from .postgres import _Connection

    # the vendored module lives beside the packages; a command that has not put it on the path yet
    # would otherwise fail here rather than in the store it was about to open
    vendor = Path(__file__).resolve().parents[4] / "vendor" / "scopeproof"
    if vendor.is_dir() and str(vendor) not in sys.path:
        sys.path.insert(0, str(vendor))

    from scopeproof import evidence

    def factory(path: str):
        """One connection per store, on the configured database. `path` names the store, not a file."""
        return _Connection(psycopg2.connect(settings.database_url() or url))

    evidence.CONNECTION_FACTORY = factory

    # the reference indexes (weakness catalogue, CVE index) move with the stores: a run whose
    # evidence is in a database should not be reading its index off a file on one machine
    from scopeproof import catalogue, intel

    catalogue.CONNECT = factory
    intel.CONNECT = factory

    described = settings.describe()
    described["store"] = "evidence store opens on " + url.split("@")[-1]
    return described
