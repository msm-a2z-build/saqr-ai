"""A submission is only worth pasting if a platform accepts it and the numbers check out."""
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))

from nawa_core.errors import ReportRefused                      # noqa: E402
from nawa_core.evidence.store import EvidenceStore               # noqa: E402
from nawa_core.report.severity import score                      # noqa: E402
from nawa_core.report.submission import from_finding, render_all  # noqa: E402


def load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("vector,expected,rating", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8, "low"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"),
])
def test_cvss_matches_the_published_scores(vector, expected, rating):
    result = score(vector)
    assert (result.score, result.rating) == (expected, rating)


def test_a_vector_that_is_missing_a_component_is_refused():
    with pytest.raises(Exception):
        score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")


def _store_with_one_finding(tmp_path: Path) -> tuple[EvidenceStore, str]:
    store = EvidenceStore(tmp_path / "evidence")
    exchange = store.record_exchange("r1", "GET", "https://example.test/.git/config", 200,
                                     {"content-type": "text/plain"},
                                     "[core]\n\trepositoryformatversion = 0\n")
    fact = store.add_fact("r1", "/.git/config is readable", kind="fact",
                          source_exchange_id=exchange, proof_level="observed")
    store.bind_evidence(fact, exchange, "support", "[core]\n\trepositoryformatversion = 0")
    finding = store.add_finding("r1", "/.git/config is publicly readable", "high",
                                "returned 200 and the body contains [core]", [fact])
    return store, finding


def test_a_finding_with_no_evidence_cannot_become_a_submission(tmp_path):
    store = EvidenceStore(tmp_path / "ev")
    exchange = store.record_exchange("r1", "GET", "https://example.test/", 200, {}, "ok page")
    fact = store.add_fact("r1", "page loaded", kind="fact", source_exchange_id=exchange)
    finding = store.add_finding("r1", "something", "low", "reason", [fact])
    with pytest.raises(ReportRefused):
        from_finding(store, finding, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")


def test_every_platform_format_carries_the_fields_a_triage_team_needs(tmp_path):
    store, finding = _store_with_one_finding(tmp_path)
    submission = from_finding(store, finding, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                              asset="https://example.test",
                              impact="source code and remote credentials are readable",
                              remediation="remove .git from the web root")
    rendered = render_all(submission)
    assert set(rendered) == {"platform", "hackerone", "bugcrowd"}
    for name, text in rendered.items():
        for needed in (submission.title, "https://example.test", "CVSS:3.1/", "eproduc", "Impact",
                       "GET https://example.test/.git/config"):
            assert needed in text, (name, needed)
    assert "Reproduction steps" in rendered["bugcrowd"]
    assert "Steps to reproduce" in rendered["hackerone"]
    assert submission.severity.score == 7.5
    assert submission.priority == "P2"


def test_the_hunt_lab_run_produces_three_formats_for_each_finding(tmp_path):
    pytest.importorskip("httpx")
    hunt = load("hunt", "scripts/hunt.py")
    import threading
    from http.server import HTTPServer

    server = HTTPServer(("127.0.0.1", 0), hunt.LabHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    target = f"http://127.0.0.1:{server.server_address[1]}/"
    try:
        summary = hunt.run_hunt(target, tmp_path / "runs", "lab test", True,
                                port=server.server_address[1])
    finally:
        server.shutdown()
    assert summary["status"] == "done"
    assert summary["evidence_chain"] is True and summary["audit_chain"] is True
    titles = " ".join(item["title"] for item in summary["submissions"])
    assert ".git/config" in titles and ".env" in titles
    for item in summary["submissions"]:
        folder = Path(item["dir"])
        for name in ("platform", "hackerone", "bugcrowd"):
            assert (folder / (name + ".md")).exists()


def test_two_assets_in_one_run_each_get_their_own_submissions(tmp_path):
    pytest.importorskip("httpx")
    hunt = load("hunt", "scripts/hunt.py")
    import threading
    from http.server import HTTPServer

    servers = [HTTPServer(("127.0.0.1", 0), hunt.LabHandler) for _ in range(2)]
    for server in servers:
        threading.Thread(target=server.serve_forever, daemon=True).start()
    first = f"http://127.0.0.1:{servers[0].server_address[1]}/"
    second = f"http://127.0.0.1:{servers[1].server_address[1]}/"
    try:
        summary = hunt.run_hunt(first, tmp_path / "runs", "lab test", True,
                                port=servers[0].server_address[1],
                                assets=[first, second])
    finally:
        for server in servers:
            server.shutdown()
    assets = {item["dir"].rsplit("/", 1)[0] for item in summary["submissions"]}
    assert summary["status"] == "done"
    assert len(summary["submissions"]) >= 6            # headers plus the two exposed files, per asset
    texts = [(Path(item["dir"]) / "platform.md").read_text() for item in summary["submissions"]]
    joined = " ".join(texts)
    assert str(servers[0].server_address[1]) in joined and str(servers[1].server_address[1]) in joined
