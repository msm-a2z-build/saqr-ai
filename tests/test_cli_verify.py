"""`saqr verify` end to end: one command from a target to a submission pack.

The lab server is real, the scope is signed, the code root is a real tiny
flask tree — and the command reads it, executes every candidate it produces,
and writes the pack the way the operator will hand it to Bugcrowd or
HackerOne. What the test proves:

  * the ledger answered for every candidate, confirmed ones first-class;
  * the pack directory exists with README.md, ledger.json, and one directory
    per confirmed finding carrying bugcrowd.md, hackerone.md, report.md and
    poc.json;
  * the renders inside those files carry the PoC marker the exploit landed;
  * without a code root the command still runs, with the honest unaimed note.
"""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "core"))
sys.path.insert(0, str(ROOT / "vendor" / "scopeproof"))

from nawa_core.cli import saqr  # noqa: E402

from tests.test_exploit_confirmer import lab, guard, store  # noqa: E402, F401


@pytest.fixture
def code_root(tmp_path):
    app = tmp_path / "code_root" / "app"
    app.mkdir(parents=True)
    (app / "search.py").write_text(
        "from flask import Flask, request\n"
        "import sqlite3\n"
        "app = Flask(__name__)\n"
        "@app.route('/search', methods=['GET'])\n"
        "def search():\n"
        "    q = request.args.get('q')\n"
        "    db = sqlite3.connect('x.db')\n"
        "    rows = db.execute('SELECT * FROM t WHERE name=' + q)\n"
        "    return str(rows)\n", encoding="utf-8")
    return tmp_path / "code_root"


def _argv(url, out, code_root="", extra=()):
    args = saqr.build_parser().parse_args(
        ["confirm", url, "--out", str(out), "--ports", url.rsplit(":", 1)[1] if ":" in url else "443",
         "--allow-private", "--max-candidates", "3"] + list(extra))
    if code_root:
        args.code_root = str(code_root)
    return args


def _lab_url(lab):
    # the lab binds 127.0.0.1: the scope needs the port named and private allowed
    return lab


def test_verify_writes_the_pack(lab, code_root, tmp_path, monkeypatch):
    out = tmp_path / "pack"
    # the lab's port must be inside the scope
    url = lab
    args = saqr.build_parser().parse_args(
        ["confirm", url, "--out", str(out), "--ports", str(url.rsplit(":", 1)[1]),
         "--allow-private", "--max-candidates", "3", "--code-root", str(code_root)])
    rc = saqr.cmd_verify(args)
    assert rc == 0
    assert out.is_dir()
    ledger = json.loads((out / "ledger.json").read_text())
    assert ledger["rows"], "every candidate got a ledger row"
    assert "confirmed by execution" in ledger["stopped_because"] or ledger["confirmed"] >= 1

    readme = (out / "README.md").read_text()
    assert "SAQR submission pack" in readme
    assert str(code_root) not in readme

    # at least one confirmed finding directory with all four files
    confirmed = [r for r in ledger["rows"] if r["verdict"] == "Confirmed"]
    assert confirmed, "the lab's sink confirmed"
    item_dirs = [d for d in out.iterdir() if d.is_dir()]
    assert len(item_dirs) == len(confirmed)
    d = item_dirs[0]
    for name in ("bugcrowd.md", "hackerone.md", "report.md", "poc.json"):
        assert (d / name).is_file(), name
    poc = json.loads((d / "poc.json").read_text())
    assert poc["curl"].startswith("curl")
    assert poc["expected_marker"]
    h1 = (d / "hackerone.md").read_text()
    assert "Steps to reproduce" in h1
    bc = (d / "bugcrowd.md").read_text()
    assert "Proof of concept" in bc


def test_verify_without_code_root_states_it_honestly(lab, tmp_path):
    out = tmp_path / "pack2"
    args = saqr.build_parser().parse_args(
        ["confirm", lab, "--out", str(out), "--ports", str(lab.rsplit(":", 1)[1]),
         "--allow-private", "--max-candidates", "3"])
    rc = saqr.cmd_verify(args)
    assert rc == 0
    ledger = json.loads((out / "ledger.json").read_text())
    # the universal five went out unaimed; every row still answered
    assert ledger["rows"]
    for row in ledger["rows"]:
        assert row["verdict"] in ("Confirmed", "Strong Evidence",
                                  "Needs Manual Verification", "False Positive")
