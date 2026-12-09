import unittest

from scopeproof.config import Engagement, ScopeEntry
from scopeproof.scope import ScopeGate


def public(host, port=None):
    return [(2, 1, 6, "", ("93.184.216.34", 0))]


def private(host, port=None):
    return [(2, 1, 6, "", ("127.0.0.1", 0))]


def engagement(**kwargs):
    entry = ScopeEntry(host="example.com", schemes=["https"], ports=[443], paths=["/app"])
    return Engagement.new("Client", "Engagement", "Owner", "AUTH-1", [entry], **kwargs)


class ScopeGateTests(unittest.TestCase):
    def test_allows_exact_host_under_prefix(self):
        gate = ScopeGate(engagement(), resolver=public)
        decision = gate.check("https://example.com/app/orders")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.ip, "93.184.216.34")

    def test_denies_host_outside_scope(self):
        gate = ScopeGate(engagement(), resolver=public)
        decision = gate.check("https://other.example.net/")
        self.assertFalse(decision.allowed)
        self.assertIn("not in the authorized scope", decision.reason)

    def test_denies_scheme_not_listed(self):
        gate = ScopeGate(engagement(), resolver=public)
        self.assertFalse(gate.check("http://example.com/app/").allowed)

    def test_denies_port_not_listed(self):
        gate = ScopeGate(engagement(), resolver=public)
        self.assertFalse(gate.check("https://example.com:8443/app/").allowed)

    def test_denies_path_outside_prefix(self):
        gate = ScopeGate(engagement(), resolver=public)
        self.assertFalse(gate.check("https://example.com/admin").allowed)
        self.assertFalse(gate.check("https://example.com/application").allowed)

    def test_denies_traversal(self):
        gate = ScopeGate(engagement(), resolver=public)
        for url in ("https://example.com/app/../../etc/passwd",
                    "https://example.com/app/%2e%2e/%2e%2e/etc/passwd"):
            self.assertFalse(gate.check(url).allowed, url)

    def test_denies_embedded_credentials(self):
        gate = ScopeGate(engagement(), resolver=public)
        self.assertFalse(gate.check("https://user:pw@example.com/app/").allowed)

    def test_denies_active_methods(self):
        gate = ScopeGate(engagement(), resolver=public)
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            self.assertFalse(gate.check("https://example.com/app/", method).allowed, method)
        self.assertTrue(gate.check("https://example.com/app/", "HEAD").allowed)

    def test_denies_private_address_without_flag(self):
        gate = ScopeGate(engagement(), resolver=private)
        decision = gate.check("https://example.com/app/")
        self.assertFalse(decision.allowed)
        self.assertIn("non-public address", decision.reason)

    def test_private_flag_only_applies_to_its_entry(self):
        entry = ScopeEntry(host="internal.example", schemes=["https"], ports=[443],
                           paths=["/"], allow_private_ip=True)
        gate = ScopeGate(Engagement.new("C", "N", "O", "AUTH-1", [entry]), resolver=private)
        self.assertTrue(gate.check("https://internal.example/").allowed)
        self.assertFalse(gate.check("https://example.com/").allowed)

    def test_wildcard_matches_subdomain_only(self):
        entry = ScopeEntry(host="*.example.com", schemes=["https"], ports=[443], paths=["/"])
        gate = ScopeGate(Engagement.new("C", "N", "O", "AUTH-1", [entry]), resolver=public)
        self.assertTrue(gate.check("https://api.example.com/").allowed)
        self.assertTrue(gate.check("https://a.b.example.com/").allowed)
        self.assertFalse(gate.check("https://example.com/").allowed)
        self.assertFalse(gate.check("https://evilexample.com/").allowed)

    def test_engagement_requires_authorization_reference(self):
        entry = ScopeEntry(host="example.com")
        eng = Engagement.new("Client", "N", "Owner", "   ", [entry])
        self.assertTrue(any("authorization_ref" in p for p in eng.validate()))

    def test_engagement_refuses_active_methods(self):
        entry = ScopeEntry(host="example.com")
        eng = Engagement.new("C", "N", "O", "AUTH-1", [entry])
        eng.allow_methods = ["GET", "POST"]
        self.assertTrue(any("POST" in p for p in eng.validate()))


if __name__ == "__main__":
    unittest.main()
