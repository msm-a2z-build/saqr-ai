"""Research planning: coverage gaps, paths from discovered functions, priority and the plan.

The inventory here is written for the tests in the shape `scopeproof assets` produces, so the
planner is exercised on the same fields it will read in a real run. The rule these tests exist
to protect is that a plan never suggests a host the program does not cover, and never claims
coverage it cannot point at.
"""
import unittest

from scopeproof import program, research

POLICY = """# Acme Program

## In Scope

- `acme.example` and every subdomain
- `*.api.acme.example`
- https://shop.acme.example/checkout

### Out of Scope

- `admin.acme.example`

## Program Rules

- 30 requests per minute

Automated tools and high-volume traffic are prohibited.

## Scope exclusions

Self-XSS without demonstrable impact will not be rewarded.

## Rewards

| Asset | Low | High |
| --- | --- | --- |
| acme.example | $100 | $2,000 |
| *.api.acme.example | $200 | $5,000 |
"""


def inventory_with(rows):
    return {"generated_at": "2026-12-10T00:00:00+00:00", "assets": rows}


def asset(kind, value, host, parameters=None, sources=None):
    row = {"id": value[:8], "kind": kind, "value": value, "host": host,
           "sources": sources or [{"source": "crawl", "evidence_id": 1,
                                   "seen": "2026-12-10T00:00:00+00:00"}],
           "first_seen": "2026-12-10T00:00:00+00:00",
           "last_seen": "2026-12-10T00:00:00+00:00"}
    if parameters:
        row["parameters"] = parameters
    return row


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.profile = program.parse_policy(POLICY, handle="acme")

    def test_an_in_scope_asset_with_nothing_recorded_is_a_gap(self):
        report = research.coverage(self.profile, inventory_with([]))
        self.assertEqual(report["counts"]["gaps"], report["counts"]["in_scope"])
        self.assertTrue(all(not row["covered"] for row in report["gaps"]))

    def test_an_inventory_row_on_the_host_counts_as_touched(self):
        report = research.coverage(self.profile, inventory_with([
            asset("endpoint", "GET https://app.acme.example/login", "app.acme.example")]))
        covered = {row["host"]: row for row in report["assets"]}
        self.assertTrue(covered["acme.example"]["covered"])
        self.assertIn("inventory", covered["acme.example"]["touched_by"])

    def test_a_finding_on_a_subdomain_covers_the_parent_entry(self):
        report = research.coverage(self.profile, inventory_with([]),
                                   findings=[{"target": "https://app.acme.example/x"}])
        covered = {row["host"]: row for row in report["assets"]}
        self.assertTrue(covered["acme.example"]["covered"])
        self.assertIn("finding", covered["acme.example"]["touched_by"])

    def test_coverage_is_counted_per_asset_type(self):
        report = research.coverage(self.profile, inventory_with([]))
        # "acme.example and every subdomain" is a wildcard, and so is *.api.acme.example
        self.assertEqual(report["by_type"]["wildcard"]["total"], 2)
        self.assertEqual(report["by_type"]["url"]["total"], 1)
        self.assertEqual(report["by_type"]["wildcard"]["covered"], 0)


class PathTest(unittest.TestCase):
    def setUp(self):
        self.profile = program.parse_policy(POLICY, handle="acme")

    def test_a_login_endpoint_opens_the_session_path(self):
        rows = research.paths(inventory_with([
            asset("endpoint", "GET https://app.acme.example/login", "app.acme.example")]),
            self.profile)
        self.assertIn("session and account flows", {row["path"] for row in rows})

    def test_an_api_endpoint_opens_object_authorisation(self):
        rows = research.paths(inventory_with([
            asset("endpoint", "GET https://v1.api.acme.example/v1/orders",
                  "v1.api.acme.example")]), self.profile)
        self.assertIn("object authorisation", {row["path"] for row in rows})

    def test_a_parameterised_endpoint_keeps_its_parameters(self):
        rows = research.paths(inventory_with([
            asset("endpoint", "GET https://shop.acme.example/checkout", "shop.acme.example",
                  parameters=["price", "qty"])]), self.profile)
        row = [item for item in rows if item["path"] == "business logic"][0]
        self.assertEqual(row["parameters"], ["price", "qty"])

    def test_a_host_outside_the_program_is_never_suggested(self):
        rows = research.paths(inventory_with([
            asset("endpoint", "GET https://elsewhere.example/login", "elsewhere.example"),
            asset("endpoint", "GET https://admin.acme.example/login", "admin.acme.example")]),
            self.profile)
        self.assertEqual(rows, [])

    def test_what_was_left_out_is_reported(self):
        left = research.outside_scope(inventory_with([
            asset("endpoint", "GET https://elsewhere.example/login", "elsewhere.example")]),
            self.profile)
        self.assertEqual([row["host"] for row in left], ["elsewhere.example"])


class PriorityTest(unittest.TestCase):
    def setUp(self):
        self.profile = program.parse_policy(POLICY, handle="acme")

    def test_a_paying_host_with_parameters_outranks_a_bare_one(self):
        ranked = research.priority(self.profile, inventory_with([
            asset("endpoint", "GET https://shop.acme.example/checkout", "shop.acme.example",
                  parameters=["price"]),
            asset("endpoint", "GET https://static.acme.example/img", "static.acme.example"),
        ]))
        rows = {row["path"]: row for row in ranked["rows"]}
        self.assertGreater(rows["business logic"]["score"], 0)
        reasons = " ".join(rows["business logic"]["reasons"])
        self.assertIn("parameters", reasons)

    def test_the_reward_from_the_policy_is_a_reason(self):
        ranked = research.priority(self.profile, inventory_with([
            asset("endpoint", "GET https://v1.api.acme.example/v1/orders",
                  "v1.api.acme.example")]))
        row = [item for item in ranked["rows"] if item["path"] == "object authorisation"][0]
        self.assertTrue(any("$5000" in reason for reason in row["reasons"]))


class PlanTest(unittest.TestCase):
    def setUp(self):
        self.profile = program.parse_policy(POLICY, handle="acme")

    def test_the_plan_orders_tasks_and_carries_the_policy_constraints(self):
        built = research.plan(self.profile, inventory_with([
            asset("endpoint", "GET https://shop.acme.example/checkout", "shop.acme.example",
                  parameters=["price", "qty"]),
            asset("endpoint", "GET https://app.acme.example/login", "app.acme.example"),
        ]))
        self.assertGreater(built["counts"]["tasks"], 0)
        self.assertEqual([task["order"] for task in built["tasks"]],
                         list(range(1, built["counts"]["tasks"] + 1)))
        joined = " ".join(built["constraints"])
        self.assertIn("manual testing only", joined)
        self.assertIn("30 requests per minute", joined)
        for task in built["tasks"]:
            self.assertTrue(task["assets"])
            self.assertTrue(task["why"])

    def test_a_plan_with_nothing_in_scope_says_so_instead_of_suggesting_something(self):
        built = research.plan(self.profile, inventory_with([
            asset("endpoint", "GET https://elsewhere.example/login", "elsewhere.example")]))
        self.assertEqual(built["counts"]["tasks"], 0)
        self.assertEqual(built["counts"]["outside_scope"], 1)
        self.assertEqual(built["counts"]["uncovered_assets"], 3)

    def test_excluded_classes_are_carried_as_warnings(self):
        built = research.plan(self.profile, inventory_with([
            asset("endpoint", "GET https://app.acme.example/login", "app.acme.example")]))
        self.assertTrue(built["tasks"])
        warnings = " ".join(built["tasks"][0]["watch_out_for"])
        self.assertIn("Self-XSS", warnings)


if __name__ == "__main__":
    unittest.main()
