"""The submission pack: the run's confirmations become the submittable stack.

The contract: every confirmed finding renders three ways with its PoC inside;
a confirmation with no finding lands in the skipped list with its reason and
nowhere else; and nothing in any render came from anywhere but the attempt
that actually landed.
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.exploit import Candidate, ExploitConfirmer  # noqa: E402
from nawa_core.evidence.store import EvidenceStore  # noqa: E402
from nawa_core.report.pack import build_pack  # noqa: E402

from tests.test_exploit_confirmer import lab, guard, store  # noqa: E402, F401


def _confirm_sqlite(lab, guard, store):
    c = Candidate(title="search q", family="sqli", cwe_id="CWE-89",
                  place="query", param="q")
    return ExploitConfirmer(guard, store, "run-pack", time_threshold=6.0).confirm(
        c, base_url=lab + "/search", backend="mysql")


def _confirm_blocked(lab, guard):
    """A candidate the lab cannot confirm: no route answers it."""
    c = Candidate(title="no route", family="sqli", cwe_id="CWE-89",
                  place="query", param="q")
    return ExploitConfirmer(guard, None, "run-pack", max_attempts=6).confirm(
        c, base_url=lab + "/no-such-route", backend="mysql")


def test_pack_renders_every_platform_with_poc(lab, guard, store):
    conf = _confirm_sqlite(lab, guard, store)
    assert conf.verdict == "Confirmed"
    blocked = _confirm_blocked(lab, guard)
    assert blocked.finding_id == ""

    pack = build_pack(store, [conf, blocked], run_id="run-pack")
    assert len(pack.items) == 1
    assert len(pack.skipped) == 1
    assert "no finding" in pack.summary() or "1 submittable" in pack.summary()

    item = pack.items[0]
    assert item.submittable and item.verdict == "Confirmed"
    assert item.priority == "P1"
    assert "CWE-89" in item.category
    assert item.poc["curl"].startswith("curl")
    # the three renders each carry the PoC steps and the marker
    for text in (item.bugcrowd, item.hackerone, item.platform):
        assert "curl" in text
        assert conf.winning.quote[:30] in text
    assert "**VRT category**" in item.bugcrowd
    assert "**Weakness**" in item.hackerone


def test_pack_skips_without_inventing(lab, guard, store):
    blocked = _confirm_blocked(lab, guard)
    pack = build_pack(store, [blocked], run_id="run-pack")
    assert pack.items == []
    assert len(pack.skipped) == 1
    assert pack.skipped[0]["reason"]
    # the skipped row carries no fabricated report text
    assert not pack.skipped[0].get("bugcrowd")
    d = pack.to_dict()
    assert d["items"] == [] and d["skipped"]


def test_pack_orders_items_as_confirmed(lab, guard, store):
    """Two confirmations: the pack keeps run order and answers for both."""
    c1 = Candidate(title="search q", family="sqli", cwe_id="CWE-89",
                   place="query", param="q")
    conf1 = ExploitConfirmer(guard, store, "run-pack2", time_threshold=6.0).confirm(
        c1, base_url=lab + "/search", backend="mysql")
    c2 = Candidate(title="echo c", family="xss", cwe_id="CWE-79",
                   place="query", param="c")
    conf2 = ExploitConfirmer(guard, store, "run-pack2").confirm(
        c2, base_url=lab + "/echo")
    assert conf1.verdict == "Confirmed" and conf2.verdict == "Confirmed"

    pack = build_pack(store, [conf1, conf2], run_id="run-pack2")
    assert len(pack.items) == 2
    assert pack.items[0].finding_id == conf1.finding_id
    assert pack.items[1].finding_id == conf2.finding_id
    assert "2 submittable" in pack.summary()
