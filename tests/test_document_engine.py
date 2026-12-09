"""The document read phase runs on the same engine loop as everything else."""
import importlib.util
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.engine.document import run_reading  # noqa: E402
from nawa_core.scope import Scope, ScopeTarget    # noqa: E402


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def reading(tmp_path_factory):
    pytest.importorskip("reportlab")
    pytest.importorskip("pypdf")
    tmp = tmp_path_factory.mktemp("engine-docs")
    docs = tmp / "docs"
    load("make_docs", "scripts/make_docs.py").build(docs)
    scope = Scope(id="doc", name="invoice review", kind="document_review",
                  targets=[ScopeTarget(kind="path", pattern=str(docs))])
    scope.sign("operator", datetime.now(timezone.utc) + timedelta(hours=2))
    result, brain = run_reading("run-engine-docs", docs, tmp / "runs", scope)
    return result, brain


def test_the_engine_loop_read_every_document(reading):
    result, brain = reading
    assert result.status == "done"
    assert result.tasks[0].steps == 10         # one list, eight documents, one final answer
    assert len(brain.read) == 8


def test_each_read_became_an_exchange_with_a_file_hash(reading):
    result, brain = reading
    exchanges = result.evidence.exchanges
    assert len(exchanges) == 8
    for exchange in exchanges.values():
        assert exchange.method == "READ" and exchange.body_sha256.startswith("sha256:")
    assert result.evidence.verify_chain()[0] is True
    assert result.audit.verify()[0] is True


def test_the_run_stops_by_itself_with_no_step_ceiling(reading):
    result, _ = reading
    assert result.tasks[0].status == "passed"
    assert result.tasks[0].refusal_count == 0
