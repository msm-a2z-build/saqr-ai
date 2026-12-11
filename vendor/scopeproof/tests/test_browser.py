"""The two-session check, proven against a real browser and a real HTTP server.

The fixture app has one endpoint with broken object level authorization
(/account/<id>) and one that checks ownership (/account/<id>/safe). The check has
to flag the first and stay quiet about the second, or it is just noise.
"""
import os
import tempfile
import unittest

from scopeproof import browser as browser_mod
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import Store

try:
    import playwright  # noqa: F401
    HAVE_PLAYWRIGHT = True
except ImportError:  # pragma: no cover
    HAVE_PLAYWRIGHT = False

from tests import fixture_app


def _engagement(port: int) -> Engagement:
    return Engagement(
        id="eng-test-2sess",
        client="fixture",
        name="two session fixture",
        authorized_by="test",
        authorization_ref="local fixture, test only",
        scope=[ScopeEntry(host="127.0.0.1", schemes=["http"], ports=[port], paths=["/"],
                          allow_private_ip=True, note="local fixture")],
        allow_methods=["GET", "HEAD", "OPTIONS", "POST"],
        mode="agent",
        max_requests=200,
        min_interval_ms=0,
        max_body_bytes=200_000,
    )


class AuditStub:
    def __init__(self):
        self.rows = []

    def append(self, row):
        self.rows.append(row)


@unittest.skipUnless(HAVE_PLAYWRIGHT and os.path.exists(browser_mod.DEFAULT_CHROME),
                     "playwright and a chrome binary are needed")
class TwoSessionTest(unittest.TestCase):
    def setUp(self):
        self.server, self.port = fixture_app.serve()
        self.dir = tempfile.mkdtemp()
        self.engagement = _engagement(self.port)
        self.store = Store(os.path.join(self.dir, "evidence.db"))
        self.audit = AuditStub()
        from scopeproof.scope import ScopeGate

        self.gate = ScopeGate(self.engagement)
        self.loop = browser_mod.BrowserLoop(self.engagement, self.gate, self.store,
                                            self.audit, headless=True).start()

    def tearDown(self):
        self.loop.stop()
        self.server.shutdown()
        self.server.server_close()

    def _login(self, label, user, password):
        session = self.loop.new_session(label)
        result = session.login("http://127.0.0.1:%d/" % self.port, user, password)
        self.assertTrue(result["logged_in"], label + " did not get a session")
        return session

    def test_replay_finds_bola_and_leaves_the_safe_route_alone(self):
        a = self._login("A", "alice", "alice-pw")
        b = self._login("B", "bob", "bob-pw")
        anon = self.loop.new_session("anon")
        a.visit("http://127.0.0.1:%d/" % self.port)
        a.visit("http://127.0.0.1:%d/account/1" % self.port)
        a.visit("http://127.0.0.1:%d/account/1/safe" % self.port)
        result = browser_mod.cross_session(self.loop, a, b, marker="alice@example.test",
                                           baseline=anon)
        flagged = [f["url"] for f in result["findings"]]
        self.assertTrue(any(u.endswith("/account/1") for u in flagged),
                        "the vulnerable route was not flagged: " + repr(result["summary"]))
        self.assertFalse(any(u.endswith("/account/1/safe") for u in flagged),
                         "the safe route was flagged as well")
        self.assertGreater(result["summary"]["checked"], 0)
        # the public login page answers an anonymous caller the same way, so it is not a finding
        self.assertGreaterEqual(result["summary"]["public"], 1)
        self.assertFalse(any(u.endswith("/") for u in flagged), "a public page was flagged")
        # both the original read and the replay are in the evidence store
        ids = [f["evidence_id"] for f in result["findings"]]
        self.assertTrue(all(self.store.exchange(i) for i in ids))

    def test_requests_outside_the_scope_are_refused_before_they_leave(self):
        session = self.loop.new_session("A")
        with self.assertRaises(Exception):
            session.visit("https://example.org/")
        self.assertGreaterEqual(self.loop.blocked, 1)


if __name__ == "__main__":
    unittest.main()
