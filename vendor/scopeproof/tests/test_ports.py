"""Port scanning: only the ports the engagement named, only within its attempt budget."""
import socket
import threading
import unittest

from scopeproof import ports
from scopeproof.config import parse_ports


class Gate:
    def __init__(self, allow=True, reason="outside the scope"):
        self.allow = allow
        self.reason = reason
        self.checked = []

    def check(self, url, method="GET"):
        self.checked.append(url)
        return type("Verdict", (), {"allowed": self.allow, "reason": self.reason})()


class Listener:
    """A real socket on 127.0.0.1 that says a banner and then closes."""

    def __init__(self, banner=b"SSH-2.0-OpenSSH_9.6\r\n"):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self.stop = False
        self.connections = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            try:
                conn.sendall(self.banner)
            except OSError:
                pass
            finally:
                conn.close()

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass


class ScanTests(unittest.TestCase):
    def test_an_engagement_that_names_no_ports_gets_no_scan(self):
        result = ports.scan(["127.0.0.1"], [], budget=100)
        self.assertEqual(result["counts"]["attempted"], 0)
        self.assertIn("named no ports", result["refused_reason"])

    def test_an_engagement_with_no_attempt_budget_gets_no_scan(self):
        result = ports.scan(["127.0.0.1"], [80], budget=0)
        self.assertEqual(result["counts"]["attempted"], 0)
        self.assertIn("no attempt budget", result["refused_reason"])
        self.assertEqual(result["skipped"][0]["reason"], "not scanned, budget spent")

    def test_a_port_that_answers_is_open_and_its_banner_is_recorded(self):
        listener = Listener()
        try:
            row = ports.probe("127.0.0.1", listener.port, timeout=2.0)
        finally:
            listener.close()
        self.assertEqual(row["state"], "open")
        self.assertIn("SSH-2.0", row["banner"])
        self.assertEqual(row["service"], "ssh")

    def test_a_closed_port_is_reported_closed_not_filtered(self):
        # take a port the kernel just handed out, then give it straight back: nothing listens
        probe_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_socket.bind(("127.0.0.1", 0))
        port = probe_socket.getsockname()[1]
        probe_socket.close()
        row = ports.probe("127.0.0.1", port, timeout=0.5)
        self.assertEqual(row["state"], "closed")

    def test_the_budget_stops_the_run_and_says_so_in_the_record(self):
        audit = []
        result = ports.scan(["127.0.0.1"], [1, 2, 3], budget=2, timeout=0.2, audit=audit)
        self.assertEqual(result["counts"]["attempted"], 2)
        self.assertEqual(result["counts"]["skipped"], 1)
        self.assertEqual(result["skipped"][0]["reason"], "not scanned, budget spent")
        self.assertIn("port_scan_skipped", [row["event"] for row in audit])

    def test_a_port_outside_the_scope_is_refused_and_never_connected(self):
        listener = Listener()
        gate = Gate(allow=False)
        audit = []
        try:
            result = ports.scan(["127.0.0.1"], [listener.port], gate=gate, budget=10,
                                audit=audit)
        finally:
            listener.close()
        self.assertEqual(result["counts"]["attempted"], 0)
        self.assertEqual(result["counts"]["refused"], 1)
        self.assertIn("port_scan_refused", [row["event"] for row in audit])
        self.assertTrue(gate.checked and gate.checked[0].startswith("https://127.0.0.1:"))

    def test_every_attempt_is_its_own_audit_event(self):
        audit = []
        ports.scan(["127.0.0.1"], [1, 2], budget=10, timeout=0.2, audit=audit)
        scanned = [row for row in audit if row["event"] == "port_scan"]
        self.assertEqual(len(scanned), 2)
        self.assertEqual({row["port"] for row in scanned}, {1, 2})


class ServiceTests(unittest.TestCase):
    def test_a_service_is_named_only_from_what_it_sent(self):
        self.assertEqual(ports.service_from_banner("SSH-2.0-OpenSSH_9.6"), "ssh")
        self.assertEqual(ports.service_from_banner("+OK POP3 ready"), "")
        self.assertEqual(ports.service_from_banner(""), "")

    def test_nothing_is_named_from_the_port_number_alone(self):
        row = ports.probe("127.0.0.1", 22, timeout=0.2)
        if row["state"] != "open":
            self.assertEqual(row["service"], "")


class ParseTests(unittest.TestCase):
    def test_ports_come_from_the_engagement_field_in_order_without_duplicates(self):
        self.assertEqual(parse_ports([443, "80", "8000-8002", 443, "nonsense"]),
                         [443, 80, 8000, 8001, 8002])

    def test_a_range_is_capped_to_real_ports(self):
        self.assertEqual(parse_ports(["0-2"]), [1, 2])


class ScopeCrossCheckTests(unittest.TestCase):
    """The tighter of the two port lists wins, never the union."""

    def test_the_scope_entry_and_scan_ports_agreeing_allows_the_port(self):
        allowed, refused = ports.allowed_ports([80, 443], [80, 443])
        self.assertEqual(allowed, [80, 443])
        self.assertEqual(refused, [])

    def test_a_scan_port_the_scope_does_not_name_is_refused_with_its_reason(self):
        allowed, refused = ports.allowed_ports([80], [80, 8080])
        self.assertEqual(allowed, [80])
        self.assertEqual(refused[0]["port"], 8080)
        self.assertIn("does not authorize", refused[0]["reason"])

    def test_a_scope_entry_with_ports_and_no_scan_ports_scans_nothing(self):
        allowed, refused = ports.allowed_ports([80, 443], [])
        self.assertEqual(allowed, [])
        self.assertEqual(refused, [])

    def test_a_scope_entry_that_names_no_ports_refuses_rather_than_reads_silence(self):
        allowed, refused = ports.allowed_ports([], [80, 443])
        self.assertEqual(allowed, [])
        self.assertEqual([row["port"] for row in refused], [80, 443])
        self.assertIn("names no ports", refused[0]["reason"])

    def test_a_port_the_scope_does_not_name_never_opens_a_socket(self):
        listener = Listener()
        gate = Gate(allow=True)
        audit = []
        try:
            allowed, refused = ports.allowed_ports([listener.port + 1], [listener.port])
            self.assertEqual(allowed, [])
            self.assertEqual(refused[0]["port"], listener.port)
            result = ports.scan(["127.0.0.1"], allowed, gate=gate, budget=10, audit=audit)
        finally:
            listener.close()
        self.assertEqual(result["counts"]["attempted"], 0)
        self.assertEqual(gate.checked, [])
        self.assertEqual(listener.connections, 0)


if __name__ == "__main__":
    unittest.main()
