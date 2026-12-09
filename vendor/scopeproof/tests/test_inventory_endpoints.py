"""The endpoint inventory, canonical dedupe, exchange-time provenance, stored history.

Four things are checked here, each one a limitation the SPEC_STATUS rows used to carry:
an endpoint is identified by method, host and path so `/a` and `/a?x=1` are one row that
carries both parameter names; a form's inputs are parameters of the endpoint it posts to;
the seen time is the time of the recorded response when the evidence store knows it, not the
time the inventory ran; and an inventory can be kept in the database so a re-scan has a
previous one to compare against without an operator keeping files by hand.
"""
import os
import tempfile
import unittest

from scopeproof import inventory
from scopeproof.evidence import Store


def surface_with(endpoints=(), forms=(), tool_endpoints=()):
    return {
        "engagement": "eng-test",
        "seeds": ["https://shop.example/"],
        "hosts": [{"host": "shop.example", "evidence_id": 1}],
        "endpoints": list(endpoints),
        "forms": list(forms),
        "js": [],
        "secrets": [],
        "products": [],
        "panels": [],
        "tool_endpoints": list(tool_endpoints),
    }


class CanonicalEndpointTest(unittest.TestCase):
    def test_a_path_with_and_without_a_query_is_one_row(self):
        built = inventory.build(surface_with(endpoints=[
            {"url": "https://shop.example/item", "method": "GET", "evidence_id": 2},
            {"url": "https://shop.example/item?id=7", "method": "GET", "evidence_id": 3},
            {"url": "https://shop.example/item?lang=en", "method": "GET", "evidence_id": 4},
        ]))
        rows = [row for row in built["assets"] if row["kind"] == "endpoint"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["value"], "GET https://shop.example/item")
        self.assertEqual(rows[0]["parameters"], ["id", "lang"])
        self.assertEqual(len(rows[0]["variants"]), 3)
        self.assertEqual(len(rows[0]["sources"]), 3)

    def test_trailing_slash_and_default_port_do_not_make_a_second_row(self):
        built = inventory.build(surface_with(endpoints=[
            {"url": "https://shop.example/account/", "method": "GET", "evidence_id": 2},
            {"url": "https://shop.example:443/account", "method": "GET", "evidence_id": 3},
        ]))
        rows = [row for row in built["assets"] if row["kind"] == "endpoint"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["value"], "GET https://shop.example/account")

    def test_a_different_method_is_a_different_endpoint(self):
        built = inventory.build(surface_with(endpoints=[
            {"url": "https://shop.example/item", "method": "GET", "evidence_id": 2},
            {"url": "https://shop.example/item", "method": "POST", "evidence_id": 3},
        ]))
        rows = [row for row in built["assets"] if row["kind"] == "endpoint"]
        self.assertEqual(len(rows), 2)

    def test_a_form_puts_its_inputs_on_the_endpoint_it_posts_to(self):
        built = inventory.build(surface_with(
            endpoints=[{"url": "https://shop.example/login", "method": "POST",
                        "evidence_id": 5}],
            forms=[{"action": "https://shop.example/login", "method": "POST",
                    "inputs": ["user", "password"], "evidence_id": 6}],
        ))
        rows = [row for row in built["assets"] if row["kind"] == "endpoint"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["parameters"], ["password", "user"])
        self.assertIn("form", {src["source"] for src in rows[0]["sources"]})

    def test_a_tool_endpoint_lands_with_the_tool_as_its_source(self):
        built = inventory.build(surface_with(tool_endpoints=[
            {"url": "https://shop.example/api/v1/orders", "tool": "httpx"},
        ]))
        rows = [row for row in built["assets"] if row["kind"] == "endpoint"]
        self.assertEqual(len(rows), 1)
        self.assertIn("httpx", {src["source"] for src in rows[0]["sources"]})


class ProvenanceTest(unittest.TestCase):
    def test_the_seen_time_is_the_exchange_time_when_the_store_knows_it(self):
        built = inventory.build(
            surface_with(endpoints=[{"url": "https://shop.example/a", "method": "GET",
                                     "evidence_id": 12}]),
            now="2026-12-10T00:00:00+00:00",
            exchange_times={12: "2026-12-09T21:15:00+00:00"},
        )
        row = [a for a in built["assets"] if a["kind"] == "endpoint"][0]
        self.assertEqual(row["first_seen"], "2026-12-09T21:15:00+00:00")
        self.assertEqual(row["seen_source"], "exchange")
        self.assertEqual(row["sources"][0]["seen"], "2026-12-09T21:15:00+00:00")

    def test_without_an_exchange_time_it_says_the_time_is_the_run(self):
        built = inventory.build(
            surface_with(endpoints=[{"url": "https://shop.example/a", "method": "GET",
                                     "evidence_id": 12}]),
            now="2026-12-10T00:00:00+00:00",
            exchange_times={},
        )
        row = [a for a in built["assets"] if a["kind"] == "endpoint"][0]
        self.assertEqual(row["first_seen"], "2026-12-10T00:00:00+00:00")
        self.assertEqual(row["seen_source"], "run")

    def test_the_endpoint_inventory_lists_method_path_parameters_and_evidence(self):
        built = inventory.build(
            surface_with(endpoints=[
                {"url": "https://shop.example/item?id=7&lang=en", "method": "GET",
                 "evidence_id": 3},
            ]),
            exchange_times={3: "2026-12-09T21:15:00+00:00"},
        )
        summary = inventory.endpoints(built)
        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["with_parameters"], 1)
        self.assertEqual(summary["parameters"], ["id", "lang"])
        row = summary["endpoints"][0]
        self.assertEqual(row["method"], "GET")
        self.assertEqual(row["path"], "/item")
        self.assertEqual(row["evidence_ids"], [3])
        self.assertEqual(row["seen_source"], "exchange")


class StoredHistoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "evidence.db"))

    def test_two_runs_are_stored_and_the_newest_is_the_previous_one(self):
        first = inventory.build(surface_with(endpoints=[
            {"url": "https://shop.example/a", "method": "GET", "evidence_id": 1}]))
        self.store.add_inventory_snapshot("eng-test", first)
        second = inventory.build(surface_with(endpoints=[
            {"url": "https://shop.example/a", "method": "GET", "evidence_id": 1},
            {"url": "https://shop.example/b", "method": "GET", "evidence_id": 2}]))

        # the CLI asks for the newest stored inventory before it stores this run
        previous = self.store.inventory_snapshot("eng-test")
        self.assertEqual(previous["total"], first["total"])
        diff = inventory.compare(previous, second)
        self.assertEqual([row["value"] for row in diff["added"]],
                         ["GET https://shop.example/b"])
        self.assertEqual(diff["removed"], [])

        self.store.add_inventory_snapshot("eng-test", second)
        history = self.store.inventory_snapshots("eng-test")
        self.assertEqual([row["id"] for row in history], [1, 2])
        self.assertEqual(self.store.inventory_snapshot("eng-test")["total"], second["total"])

    def test_an_engagement_with_nothing_stored_returns_none(self):
        self.assertIsNone(self.store.inventory_snapshot("eng-other"))
        self.assertEqual(self.store.inventory_snapshots("eng-other"), [])


if __name__ == "__main__":
    unittest.main()
