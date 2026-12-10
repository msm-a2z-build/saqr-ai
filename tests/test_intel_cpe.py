"""A service's product and version to the CVEs that name it, looked up and not guessed.

The fixtures under fixtures/intel are NVD's own JSON for three real Apache http_server CVEs,
fetched on 10 December 2026 and stored unmodified. The index is built from them with the production
parser, so what is tested is the path a run takes: NVD page, CPE rows, product and version lookup.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from scopeproof import intel  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "intel"


@pytest.fixture()
def index_path(tmp_path):
    # one index per test: on a configured database each test has a database of its own, and an
    # index built in an earlier test's database is not there to read
    path = tmp_path / "nvd.db"
    index = intel.Index(str(path))
    rows = []
    for fixture in sorted(FIXTURES.glob("CVE-*.json")):
        rows.extend(intel.parse_nvd(json.loads(fixture.read_text(encoding="utf-8"))))
    index.upsert(rows)
    return str(path)


def test_a_cpe_string_is_read_into_vendor_product_and_version():
    assert intel.cpe_parts("cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*") == (
        "apache", "http_server", "2.4.49")
    assert intel.cpe_parts("cpe:2.3:o:google:android:13.0:*:*:*:*:*:*:*") == (
        "google", "android", "13.0")
    assert intel.cpe_parts("not a cpe") == ("", "", "")


def test_the_parser_keeps_the_configurations_the_lookup_needs():
    payload = json.loads((FIXTURES / "CVE-2021-41773.json").read_text(encoding="utf-8"))
    rows = intel.parse_nvd(payload)
    assert len(rows) == 1
    row = rows[0]
    assert row["adv_id"] == "CVE-2021-41773"
    assert row["cpes"], "the CPE rows are what a product and version are matched against"
    assert any(cpe["criteria"].startswith("cpe:2.3:a:apache:http_server:2.4.49")
               for cpe in row["cpes"])


def test_the_index_stores_the_cpes_and_finds_the_cves_for_a_version(index_path):
    leads = intel.cpe_leads(index_path, "Apache httpd", "2.4.49")
    assert leads["matched"] is True
    assert leads["cpe_product"] == "http_server" and leads["vendor"] == "apache"
    ids = {row["adv_id"] for row in leads["rows"]}
    assert "CVE-2021-41773" in ids and "CVE-2021-42013" in ids
    for row in leads["rows"]:
        assert row["matched_by"].startswith(("exact", "start", "end"))
        assert row["url"].startswith("https://nvd.nist.gov/vuln/detail/CVE-")


def test_a_version_outside_the_range_is_not_matched(index_path):
    leads = intel.cpe_leads(index_path, "Apache httpd", "2.4.60")
    assert leads["matched"] is False
    assert "none covers version 2.4.60" in leads["why"]
    assert leads["checked"] >= 1, "the product was found in the index, its versions were not"


def test_a_product_with_no_cpe_mapping_is_reported_as_unmapped_and_not_guessed(index_path):
    leads = intel.cpe_leads(index_path, "Some Scanner Product", "1.0")
    assert leads["matched"] is False
    assert "no CPE mapping" in leads["why"]
    assert leads["rows"] == []


def test_a_range_from_nvd_is_evaluated_rather_than_ignored(index_path):
    # CVE-2021-44790 names 2.4.52 as the fixed version, so 2.4.51 is inside the range
    inside = intel.cpe_leads(index_path, "Apache httpd", "2.4.51")
    ids = {row["adv_id"] for row in inside["rows"]}
    assert "CVE-2021-44790" in ids
    for row in inside["rows"]:
        if row["adv_id"] == "CVE-2021-44790":
            assert "end<" in row["matched_by"]


def test_an_unreadable_or_missing_index_says_so(tmp_path):
    leads = intel.cpe_leads(str(tmp_path / "nothing.db"), "Apache httpd", "2.4.49")
    assert leads["matched"] is False
    assert "no local CVE index" in leads["why"]
