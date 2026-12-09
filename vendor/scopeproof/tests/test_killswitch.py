"""The stop switch outranks everything: no request leaves while it is engaged."""
import os
import tempfile
import unittest

from scopeproof import killswitch
from scopeproof.config import Engagement, ScopeEntry
from scopeproof.evidence import Store
from scopeproof.httpclient import Blocked, GatedClient
from scopeproof.scope import ScopeGate


class AuditStub:
    def __init__(self):
        self.rows = []

    def append(self, row):
        self.rows.append(row)


def _engagement(port=9):
    return Engagement(
        id="eng-kill", client="test", name="kill switch", authorized_by="test",
        authorization_ref="test only",
        scope=[ScopeEntry(host="127.0.0.1", schemes=["http"], ports=[port], paths=["/"],
                          allow_private_ip=True)],
        allow_methods=["GET", "HEAD", "OPTIONS"], mode="passive", min_interval_ms=0)


class KillSwitchTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.engagement = _engagement()
        self.store = Store(os.path.join(self.dir, "evidence.db"))
        self.audit = AuditStub()
        self.client = GatedClient(self.engagement, ScopeGate(self.engagement), self.store,
                                  self.audit)

    def test_engaged_switch_refuses_and_records_no_traffic(self):
        killswitch.engage(self.dir, "operator said stop")
        with self.assertRaises(Blocked) as caught:
            self.client.fetch("http://127.0.0.1:9/")
        self.assertIn("kill switch", str(caught.exception))
        self.assertEqual(self.store.exchanges(self.engagement.id), [])
        self.assertEqual(self.audit.rows[-1]["event"], "kill_switch")
        self.assertIn("operator said stop", killswitch.reason(self.dir))

    def test_released_switch_lets_the_gate_decide_again(self):
        killswitch.engage(self.dir, "temporary")
        self.assertTrue(killswitch.release(self.dir))
        self.assertFalse(killswitch.engaged(self.dir))
        record = self.client.fetch("http://127.0.0.1:9/")
        self.assertIn("status", record)  # a transport failure is still an attempt, recorded
        self.assertEqual(len(self.store.exchanges(self.engagement.id)), 1)


if __name__ == "__main__":
    unittest.main()
