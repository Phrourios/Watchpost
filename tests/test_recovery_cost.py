"""Offline tests for the optional recovery cost model and feeds/costs.csv."""

from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from decimal import Decimal
from pathlib import Path

from tools import demo_data
from watchpost.aggregate import build, parse_now
from watchpost.inventory import Asset, Dependency, Inventory, load_inventory
from watchpost.recovery import (
    ASSUMPTIONS,
    COST_ASSUMPTIONS,
    COSTS_HEADER,
    CREW_ASSUMPTIONS,
    CREW_PLAN_ASSUMPTIONS,
    CostRate,
    RecoveryError,
    RestoreTime,
    load_costs,
    load_recovery,
    parse_costs_csv,
    recovery_plan,
)
from watchpost.whatif import load_scenarios, parse_scenario

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"


def make_inventory(assets, edges=()):
    asset_map = {}
    for spec in assets:
        if isinstance(spec, Asset):
            asset_map[spec.id] = spec
        else:
            ident, criticality = spec
            asset_map[ident] = Asset(ident, ident.upper(), "server", criticality)
    dependencies = []
    for edge in edges:
        if isinstance(edge, Dependency):
            dependencies.append(edge)
        else:
            dependencies.append(Dependency(*edge))
    return Inventory(asset_map, tuple(dependencies))


def recovery_times(**minutes):
    return {
        asset_id: RestoreTime(asset_id, value)
        for asset_id, value in minutes.items()
    }


def costs_map(**rates):
    result = {}
    for asset_id, spec in rates.items():
        if isinstance(spec, CostRate):
            result[asset_id] = spec
        else:
            cost, currency = spec
            result[asset_id] = CostRate(
                asset_id, Decimal(str(cost)), currency
            )
    return result


def make_scenario(
    inventory,
    failures,
    interventions=(),
    duration_min=None,
    scenario_id="cost-test",
    crews=None,
):
    data = {
        "id": scenario_id,
        "name": "Cost test",
        "failures": list(failures),
        "interventions": list(interventions),
    }
    if duration_min is not None:
        data["duration_min"] = duration_min
    if crews is not None:
        data["crews"] = crews
    return parse_scenario(data, inventory)


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


class ParseCostsCsvTests(unittest.TestCase):
    def test_valid_parse_defaults_comments_order_and_frozen(self):
        text = (
            "\ufeff# cost file\n\n"
            "asset_id,cost_per_hour,currency,source\n"
            "# another comment\n"
            "b,0,USD, \n"
            "a,125.50,USD,ops\n"
            "c,1000000.00,EUR,finance\n"
        )
        parsed = parse_costs_csv(text, "custom.csv")
        self.assertEqual(list(parsed), ["a", "b", "c"])
        self.assertIsInstance(parsed["a"], CostRate)
        self.assertEqual(
            parsed["a"],
            CostRate("a", Decimal("125.50"), "USD", "ops"),
        )
        self.assertEqual(parsed["b"], CostRate("b", Decimal("0"), "USD", "manual"))
        self.assertEqual(parsed["c"].currency, "EUR")
        self.assertIsInstance(parsed["a"].cost_per_hour, Decimal)
        with self.assertRaises(FrozenInstanceError):
            parsed["a"].cost_per_hour = Decimal("10")

    def test_empty_and_header_only(self):
        self.assertEqual(parse_costs_csv(""), {})
        self.assertEqual(parse_costs_csv("# comment\n\n"), {})
        self.assertEqual(
            parse_costs_csv("asset_id,cost_per_hour,currency,source\n"), {}
        )

    def test_header_and_row_errors_include_file_and_line(self):
        header = "asset_id,cost_per_hour,currency,source\n"
        cases = [
            ("bad header", "id,cost_per_hour,currency,source\n", 1),
            ("wrong order", "asset_id,currency,cost_per_hour,source\n", 1),
            ("too few columns", header + "a,15.00,USD\n", 2),
            ("too many columns", header + "a,15.00,USD,manual,extra\n", 2),
            (
                "duplicate",
                header + "a,15.00,USD,x\na,20.00,USD,x\n",
                3,
            ),
            ("invalid id", header + "Bad,15.00,USD,x\n", 2),
            ("empty id", header + ",15.00,USD,x\n", 2),
            ("cost empty", header + "a,,USD,x\n", 2),
            ("cost negative", header + "a,-5,USD,x\n", 2),
            ("cost text", header + "a,abc,USD,x\n", 2),
            ("cost decimal 3 places", header + "a,15.123,USD,x\n", 2),
            ("cost exponent", header + "a,1e3,USD,x\n", 2),
            ("cost high", header + "a,1000000.01,USD,x\n", 2),
            ("cost huge digits", header + "a,99999999,USD,x\n", 2),
            ("currency lower", header + "a,15.00,usd,x\n", 2),
            ("currency short", header + "a,15.00,US,x\n", 2),
            ("currency digits", header + "a,15.00,U1D,x\n", 2),
            ("currency long", header + "a,15.00,USDX,x\n", 2),
            ("long source", header + "a,15.00,USD," + "y" * 65 + "\n", 2),
            (
                "malformed quote",
                header + 'a,15.00,USD,"unclosed\n',
                2,
            ),
        ]
        for label, text, line in cases:
            with self.subTest(label=label):
                with self.assertRaises(RecoveryError) as ctx:
                    parse_costs_csv(text, "costs.csv")
                message = str(ctx.exception)
                self.assertIn(f"costs.csv:{line}:", message)

    def test_parse_rejects_non_string(self):
        for value in (None, b"bytes", 5):
            with self.subTest(value=value):
                with self.assertRaises(RecoveryError) as ctx:
                    parse_costs_csv(value, "costs.csv")
                self.assertIn("costs.csv", str(ctx.exception))

    def test_load_missing_invalid_utf8_unknown_and_read_error(self):
        inv = make_inventory([("a", 4)])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(load_costs(root), {})
            self.assertEqual(load_costs(root, inv), {})

            feeds = root / "feeds"
            feeds.mkdir()
            path = feeds / "costs.csv"
            path.write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(RecoveryError) as ctx:
                load_costs(root, inv)
            message = str(ctx.exception)
            self.assertIn("feeds/costs.csv", message)
            self.assertIn("UTF-8", message)

            path.write_text(
                "asset_id,cost_per_hour,currency,source\na,15.00,USD,manual\n",
                encoding="utf-8",
            )
            self.assertEqual(load_costs(root)["a"].cost_per_hour, Decimal("15.00"))
            self.assertEqual(load_costs(root, inv)["a"].currency, "USD")

            path.write_text(
                "asset_id,cost_per_hour,currency,source\nghost,15.00,USD,manual\n",
                encoding="utf-8",
            )
            with self.assertRaises(RecoveryError) as ctx:
                load_costs(root, inv)
            message = str(ctx.exception)
            self.assertIn("feeds/costs.csv:2:", message)
            self.assertIn("ghost", message)

            path.unlink()
            path.mkdir()
            with self.assertRaises(RecoveryError) as ctx:
                load_costs(root, inv)
            self.assertIn("cannot read file", str(ctx.exception))

    def test_seed_costs_file_matches_inventory_and_demo_seed(self):
        inventory = load_inventory(REPO)
        costs = load_costs(REPO, inventory)
        self.assertEqual(len(costs), 12)
        self.assertEqual(set(costs), set(inventory.assets))
        self.assertEqual(list(costs), sorted(costs))
        self.assertEqual(costs["office-fiber"].cost_per_hour, Decimal("2000.00"))
        self.assertEqual(costs["vpn-hub"].cost_per_hour, Decimal("600.00"))
        for asset_id, entry in costs.items():
            with self.subTest(asset_id=asset_id):
                self.assertEqual(entry.asset_id, asset_id)
                self.assertEqual(entry.currency, "USD")
                self.assertEqual(entry.source, "seed")
                self.assertIsInstance(entry.cost_per_hour, Decimal)
                self.assertTrue(
                    Decimal("0") <= entry.cost_per_hour <= Decimal("1000000")
                )
        seed_text = (REPO / "feeds" / "costs.csv").read_text(encoding="utf-8")
        self.assertEqual(seed_text, demo_data.SEED_COSTS)


class RecoveryPlanCostTests(unittest.TestCase):
    def assert_cost_shape(self, cost):
        self.assertEqual(
            set(cost),
            {
                "classification",
                "label",
                "affected_count",
                "currencies",
                "by_currency",
                "mixed_currencies",
                "unknown_assets",
                "unknown_critical_assets",
                "assumptions",
            },
        )
        self.assertEqual(cost["classification"], "SIMULATED")
        self.assertEqual(
            cost["label"], "SIMULATED model arithmetic, not probability."
        )
        self.assertEqual(cost["assumptions"], list(COST_ASSUMPTIONS))
        self.assertEqual(cost["currencies"], sorted(cost["currencies"]))
        for currency in cost["currencies"]:
            bucket = cost["by_currency"][currency]
            self.assertEqual(
                set(bucket),
                {
                    "downtime_cost",
                    "critical_downtime_cost",
                    "asset_hours",
                    "critical_asset_hours",
                    "downtime_minutes",
                    "critical_downtime_minutes",
                    "known_assets",
                },
            )
            self.assertEqual(bucket["known_assets"], sorted(bucket["known_assets"]))

    def test_plain_variant_cost_and_intervention_reduction(self):
        inv = make_inventory(
            [("f", 5), ("a", 4), ("n", 2), ("iso", 1)],
            [("a", "f"), ("n", "f")],
        )
        scenario = make_scenario(
            inv,
            ["f"],
            [
                {
                    "id": "protect-a",
                    "name": "Protect A",
                    "type": "protect",
                    "assets": ["a"],
                },
                {
                    "id": "prevent-f",
                    "name": "Prevent F",
                    "type": "prevent",
                    "assets": ["f"],
                },
            ],
            duration_min=600,
        )
        costs = costs_map(f=(60, "USD"), a=(120, "USD"), n=(30, "USD"))
        plan = recovery_plan(
            inv, scenario, recovery_times(f=120), costs=costs
        )
        self.assertEqual(plan["assumptions"][-len(COST_ASSUMPTIONS):],
                         list(COST_ASSUMPTIONS))
        baseline = plan["baseline"]
        self.assert_cost_shape(baseline["cost"])
        # 120 minutes down for f, a and n: 2h each.
        self.assertEqual(baseline["downtime_minutes"], 360)
        self.assertEqual(baseline["cost"]["affected_count"], 3)
        self.assertEqual(baseline["cost"]["currencies"], ["USD"])
        self.assertFalse(baseline["cost"]["mixed_currencies"])
        self.assertEqual(baseline["cost"]["unknown_assets"], [])
        bucket = baseline["cost"]["by_currency"]["USD"]
        self.assertEqual(bucket["downtime_cost"], 420.0)
        self.assertEqual(bucket["critical_downtime_cost"], 360.0)
        self.assertEqual(bucket["downtime_minutes"], 360)
        self.assertEqual(bucket["critical_downtime_minutes"], 240)
        self.assertEqual(bucket["asset_hours"], 6.0)
        self.assertEqual(bucket["critical_asset_hours"], 4.0)
        self.assertEqual(bucket["known_assets"], ["a", "f", "n"])

        rows = {row["id"]: row for row in plan["interventions"]}
        protect = rows["protect-a"]["result"]["cost"]
        # f and n stay down 120m: 2h * (60 + 30) = 180 USD.
        self.assertEqual(protect["by_currency"]["USD"]["downtime_cost"], 180.0)
        self.assertEqual(protect["by_currency"]["USD"]["critical_downtime_cost"], 120.0)
        self.assertEqual(protect["by_currency"]["USD"]["known_assets"], ["f", "n"])
        prevent = rows["prevent-f"]["result"]["cost"]
        self.assert_cost_shape(prevent)
        self.assertEqual(prevent["affected_count"], 0)
        self.assertEqual(prevent["currencies"], [])
        self.assertEqual(prevent["by_currency"], {})
        self.assertEqual(prevent["unknown_assets"], [])

    def test_mixed_currencies_are_reported_separately_without_conversion(self):
        inv = make_inventory([("f", 5), ("a", 4)], [("a", "f")])
        scenario = make_scenario(inv, ["f"], duration_min=120)
        costs = costs_map(f=(60, "USD"), a=(120, "EUR"))
        plan = recovery_plan(
            inv, scenario, recovery_times(f=60), costs=costs
        )
        cost = plan["baseline"]["cost"]
        self.assert_cost_shape(cost)
        self.assertTrue(cost["mixed_currencies"])
        self.assertEqual(cost["currencies"], ["EUR", "USD"])
        self.assertEqual(list(cost["by_currency"]), ["EUR", "USD"])
        self.assertEqual(cost["by_currency"]["USD"]["downtime_cost"], 60.0)
        self.assertEqual(cost["by_currency"]["USD"]["known_assets"], ["f"])
        self.assertEqual(cost["by_currency"]["EUR"]["downtime_cost"], 120.0)
        self.assertEqual(cost["by_currency"]["EUR"]["critical_downtime_cost"], 120.0)
        self.assertEqual(cost["by_currency"]["EUR"]["known_assets"], ["a"])
        self.assertNotIn("total", cost)
        for bucket in cost["by_currency"].values():
            self.assertNotIn("total", bucket)

    def test_missing_cost_rows_stay_unknown_and_zero_is_known(self):
        inv = make_inventory(
            [("f", 5), ("a", 4), ("n", 2)], [("a", "f"), ("n", "f")]
        )
        scenario = make_scenario(inv, ["f"], duration_min=120)
        costs = costs_map(f=(0, "USD"))
        plan = recovery_plan(
            inv, scenario, recovery_times(f=60), costs=costs
        )
        cost = plan["baseline"]["cost"]
        self.assert_cost_shape(cost)
        self.assertEqual(cost["affected_count"], 3)
        self.assertEqual(cost["unknown_assets"], ["a", "n"])
        self.assertEqual(cost["unknown_critical_assets"], ["a"])
        self.assertEqual(cost["by_currency"]["USD"]["known_assets"], ["f"])
        self.assertEqual(cost["by_currency"]["USD"]["downtime_cost"], 0.0)
        self.assertEqual(cost["by_currency"]["USD"]["downtime_minutes"], 60)
        self.assertEqual(cost["by_currency"]["USD"]["critical_downtime_minutes"], 60)

        all_unknown = recovery_plan(inv, scenario, recovery_times(f=60), costs={})
        unknown_cost = all_unknown["baseline"]["cost"]
        self.assert_cost_shape(unknown_cost)
        self.assertEqual(unknown_cost["currencies"], [])
        self.assertEqual(unknown_cost["by_currency"], {})
        self.assertEqual(unknown_cost["unknown_assets"], ["a", "f", "n"])
        self.assertEqual(unknown_cost["unknown_critical_assets"], ["a", "f"])
        self.assertIn("Downtime cost is SIMULATED model arithmetic, not probability.",
                      all_unknown["assumptions"])

    def test_rounding_half_up_to_two_decimals(self):
        inv = make_inventory([("f", 5)], [])
        scenario = make_scenario(inv, ["f"], duration_min=120)
        costs = costs_map(f=(0.30, "USD"))
        plan = recovery_plan(
            inv, scenario, recovery_times(f=1), costs=costs
        )
        # 1 minute * 0.30 / 60 = 0.005 exactly, rounds half up to 0.01.
        bucket = plan["baseline"]["cost"]["by_currency"]["USD"]
        self.assertEqual(bucket["downtime_cost"], 0.01)
        self.assertEqual(bucket["critical_downtime_cost"], 0.01)

    def test_cost_fields_absent_without_costs_argument(self):
        inv = make_inventory([("f", 5)], [])
        scenario = make_scenario(inv, ["f"], duration_min=120)
        plain = recovery_plan(inv, scenario, recovery_times(f=60))
        self.assertNotIn("cost", plain["baseline"])
        self.assertEqual(plain["assumptions"], list(ASSUMPTIONS))

    def test_crew_scheduled_variant_cost_uses_scheduled_downtime(self):
        inv = make_inventory(
            [("f1", 5), ("f2", 4), ("f3", 2), ("a", 4), ("iso", 1)],
            [("a", "f1"), ("a", "f2")],
        )
        scenario = make_scenario(
            inv,
            ["f1", "f2", "f3"],
            [
                {
                    "id": "protect-a",
                    "name": "Protect A",
                    "type": "protect",
                    "assets": ["a"],
                }
            ],
            duration_min=600,
        )
        costs = costs_map(
            f1=(60, "USD"), f2=(120, "USD"), f3=(30, "USD"), a=(300, "USD")
        )
        times = recovery_times(f1=30, f2=60, f3=20)
        plan = recovery_plan(inv, scenario, times, crews=1, costs=costs)
        self.assertEqual(
            plan["assumptions"][-len(COST_ASSUMPTIONS):],
            list(COST_ASSUMPTIONS),
        )
        plain_cost = plan["baseline"]["cost"]["by_currency"]["USD"]["downtime_cost"]
        self.assertEqual(plain_cost, 460.0)
        sched = plan["crew_schedule"]["baseline"]
        self.assert_cost_shape(sched["cost"])
        # Crew 1: f1 0-30, f2 30-90, f3 90-110; a recovers with f2 at 90.
        self.assertEqual(sched["cost"]["by_currency"]["USD"]["downtime_cost"], 715.0)
        self.assertEqual(
            sched["cost"]["by_currency"]["USD"]["critical_downtime_cost"], 660.0
        )
        self.assertEqual(sched["cost"]["by_currency"]["USD"]["downtime_minutes"], 320)
        self.assertNotEqual(sched["cost"], plan["baseline"]["cost"])
        crew_iv = plan["crew_schedule"]["interventions"][0]["result"]
        self.assert_cost_shape(crew_iv["cost"])
        self.assertEqual(
            crew_iv["cost"]["by_currency"]["USD"]["downtime_cost"], 265.0
        )
        self.assertEqual(
            plan["interventions"][0]["result"]["cost"]["by_currency"]["USD"][
                "downtime_cost"
            ],
            160.0,
        )

    def test_plan_validation_errors_and_determinism(self):
        inv = make_inventory([("f", 5)], [])
        scenario = make_scenario(inv, ["f"], duration_min=120)
        times = recovery_times(f=60)
        costs = costs_map(f=(60, "USD"))
        for bad in ([], "USD", 5):
            with self.subTest(costs=bad):
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, scenario, times, costs=bad)
                self.assertIn("costs", str(ctx.exception))
        for bad in ({"f": 5}, {"f": "60"}, {"f": None}):
            with self.subTest(entry=bad):
                with self.assertRaises(RecoveryError):
                    recovery_plan(inv, scenario, times, costs=bad)
        bad_entries = [
            CostRate("f", Decimal("-1"), "USD"),
            CostRate("f", Decimal("1000000.01"), "USD"),
            CostRate("f", Decimal("1.234"), "USD"),
            CostRate("f", Decimal("10"), "usd"),
            CostRate("f", Decimal("10"), "US"),
            CostRate("f", Decimal("10"), "USD", "x" * 65),
            CostRate("f", True, "USD"),
        ]
        for entry in bad_entries:
            with self.subTest(entry=entry):
                with self.assertRaises(RecoveryError):
                    recovery_plan(inv, scenario, times, costs={"f": entry})
        with self.assertRaises(RecoveryError) as ctx:
            recovery_plan(
                inv, scenario, times, costs={"f": CostRate("a", Decimal("1"), "USD")}
            )
        self.assertIn("mismatch", str(ctx.exception))
        with self.assertRaises(RecoveryError) as ctx:
            recovery_plan(
                inv,
                scenario,
                times,
                costs={"ghost": CostRate("ghost", Decimal("1"), "USD")},
            )
        self.assertIn("unknown asset id", str(ctx.exception))

        scenario_before = copy.deepcopy(scenario)
        costs_before = copy.deepcopy(costs)
        first = recovery_plan(inv, scenario, times, costs=costs)
        second = recovery_plan(
            inv, scenario, times, costs={key: costs[key] for key in reversed(list(costs))}
        )
        self.assertEqual(first, second)
        self.assertEqual(scenario, scenario_before)
        self.assertEqual(costs, costs_before)
        self.assertEqual(json.loads(json.dumps(first)), first)


class SeedCostPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = load_inventory(REPO)
        cls.recovery = load_recovery(REPO, cls.inventory)
        cls.costs = load_costs(REPO, cls.inventory)
        cls.scenarios = {
            scenario["id"]: scenario
            for scenario in load_scenarios(REPO, cls.inventory)
        }

    def test_vpn_exploit_seed_cost(self):
        plan = recovery_plan(
            self.inventory,
            self.scenarios["vpn-exploit"],
            self.recovery,
            costs=self.costs,
        )
        baseline = plan["baseline"]["cost"]
        self.assertEqual(baseline["classification"], "SIMULATED")
        self.assertEqual(baseline["label"], "SIMULATED model arithmetic, not probability.")
        self.assertEqual(baseline["currencies"], ["USD"])
        self.assertFalse(baseline["mixed_currencies"])
        self.assertEqual(baseline["unknown_assets"], [])
        self.assertEqual(baseline["unknown_critical_assets"], [])
        bucket = baseline["by_currency"]["USD"]
        self.assertEqual(bucket["downtime_cost"], 1800.0)
        self.assertEqual(bucket["critical_downtime_cost"], 1800.0)
        self.assertEqual(bucket["downtime_minutes"], 240)
        self.assertEqual(bucket["known_assets"], ["forgejo", "vpn-hub"])

        rows = {row["id"]: row for row in plan["interventions"]}
        patch = rows["patch-vpn"]["result"]["cost"]
        self.assertEqual(patch["affected_count"], 0)
        self.assertEqual(patch["by_currency"], {})
        self.assertEqual(patch["unknown_assets"], [])
        cut = rows["cut-path"]["result"]["cost"]
        self.assertEqual(cut["by_currency"]["USD"]["downtime_cost"], 1200.0)
        self.assertEqual(cut["by_currency"]["USD"]["critical_downtime_cost"], 1200.0)
        self.assertEqual(cut["by_currency"]["USD"]["known_assets"], ["vpn-hub"])

    def test_fiber_cut_seed_cost_and_crew_schedule(self):
        plan = recovery_plan(
            self.inventory,
            self.scenarios["fiber-cut"],
            self.recovery,
            crews=1,
            costs=self.costs,
        )
        baseline = plan["baseline"]["cost"]["by_currency"]["USD"]
        self.assertEqual(baseline["downtime_cost"], 64440.0)
        self.assertEqual(baseline["critical_downtime_cost"], 60600.0)
        self.assertEqual(baseline["downtime_minutes"], 5760)
        self.assertEqual(baseline["critical_downtime_minutes"], 4320)
        self.assertEqual(len(baseline["known_assets"]), 8)

        rows = {row["id"]: row for row in plan["interventions"]}
        expected = {
            "backup-link": (47640.0, 43800.0),
            "critical-services": (44640.0, 40800.0),
            "priority-path": (27840.0, 24000.0),
        }
        for intervention_id, (total, critical) in expected.items():
            with self.subTest(intervention=intervention_id):
                bucket = rows[intervention_id]["result"]["cost"]["by_currency"]["USD"]
                self.assertEqual(bucket["downtime_cost"], total)
                self.assertEqual(bucket["critical_downtime_cost"], critical)

        crew_base = plan["crew_schedule"]["baseline"]["cost"]["by_currency"]["USD"]
        self.assertEqual(crew_base["downtime_cost"], 64440.0)
        self.assertEqual(crew_base["critical_downtime_cost"], 60600.0)
        crew_rows = {
            row["id"]: row for row in plan["crew_schedule"]["interventions"]
        }
        self.assertEqual(
            crew_rows["priority-path"]["result"]["cost"]["by_currency"]["USD"][
                "downtime_cost"
            ],
            27840.0,
        )


class CostBoardCliWallTests(unittest.TestCase):
    def make_root(self, tmp):
        root = Path(tmp)
        copy_web(root)
        demo_data.generate(root, parse_now(NOW), seed=1)
        return root

    def run_cmd(self, script, *args, timeout=60):
        return subprocess.run(
            [sys.executable, str(REPO / script), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=timeout,
        )

    def test_demo_seeds_costs_and_board_wall_stays_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp)
            self.assertTrue((root / "feeds" / "costs.csv").is_file())
            self.assertEqual(
                (root / "feeds" / "costs.csv").read_text(encoding="utf-8"),
                demo_data.SEED_COSTS,
            )
            build(root, now=NOW)
            board = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            wall_html = (root / "web" / "wall.html").read_text(encoding="utf-8")
            wall = json.loads(wall_text)
            self.assertEqual(
                set(wall),
                {
                    "schema",
                    "wall",
                    "generated_at",
                    "node",
                    "build",
                    "items",
                    "feeds",
                    "service_summary",
                    "hist",
                },
            )
            scenarios = {row["id"]: row for row in board["scenarios"]}
            vpn = scenarios["vpn-exploit"]["recovery"]
            self.assertEqual(
                vpn["baseline"]["cost"]["by_currency"]["USD"]["downtime_cost"],
                1800.0,
            )
            vpn_rows = {row["id"]: row for row in vpn["interventions"]}
            self.assertEqual(
                vpn_rows["cut-path"]["result"]["cost"]["by_currency"]["USD"][
                    "downtime_cost"
                ],
                1200.0,
            )
            self.assertEqual(
                vpn["crew_schedule"]["baseline"]["cost"]["by_currency"]["USD"][
                    "downtime_cost"
                ],
                1800.0,
            )
            fiber = scenarios["fiber-cut"]["recovery"]
            self.assertEqual(
                fiber["baseline"]["cost"]["by_currency"]["USD"]["downtime_cost"],
                64440.0,
            )
            self.assertEqual(
                fiber["baseline"]["cost"]["by_currency"]["USD"][
                    "critical_downtime_cost"
                ],
                60600.0,
            )

            for text in (wall_text, wall_html):
                for token in (
                    '"cost"',
                    '"costs"',
                    '"cost_per_hour"',
                    '"currency"',
                    '"currencies"',
                    '"by_currency"',
                    '"downtime_cost"',
                    '"critical_downtime_cost"',
                    '"mixed_currencies"',
                    '"unknown_assets"',
                    '"unknown_critical_assets"',
                    '"known_assets"',
                    '"USD"',
                    "64440",
                    "1800.0",
                ):
                    self.assertNotIn(token, text, token)
                for asset in board["assets"]:
                    self.assertNotIn(asset["id"], text)
            self.assertNotIn("feeds/costs.csv", wall_text)

    def test_build_lists_unknown_assets_for_partial_cost_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp)
            costs_path = root / "feeds" / "costs.csv"
            costs_path.write_text(
                "asset_id,cost_per_hour,currency,source\n"
                "vpn-hub,600.00,USD,seed\n",
                encoding="utf-8",
            )
            build(root, now=NOW)
            board = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            scenarios = {row["id"]: row for row in board["scenarios"]}
            cost = scenarios["vpn-exploit"]["recovery"]["baseline"]["cost"]
            self.assertEqual(cost["unknown_assets"], ["forgejo"])
            self.assertEqual(cost["unknown_critical_assets"], ["forgejo"])
            self.assertEqual(cost["by_currency"]["USD"]["downtime_cost"], 1200.0)
            self.assertEqual(cost["by_currency"]["USD"]["known_assets"], ["vpn-hub"])
            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            self.assertNotIn("forgejo", wall_text)
            self.assertNotIn('"cost"', wall_text)

    def test_cli_json_text_and_errors_for_costs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp)
            path = root / "feeds" / "scenarios" / "vpn-exploit.json"
            res_json = self.run_cmd(
                "tools/recovery.py",
                "--root",
                str(root),
                "--scenario",
                str(path),
                "--crews",
                "2",
                "--json",
            )
            self.assertEqual(res_json.returncode, 0, res_json.stderr)
            payload = json.loads(res_json.stdout)
            self.assertEqual(
                payload["baseline"]["cost"]["by_currency"]["USD"]["downtime_cost"],
                1800.0,
            )
            self.assertEqual(
                payload["crew_schedule"]["baseline"]["cost"]["by_currency"]["USD"][
                    "downtime_cost"
                ],
                1800.0,
            )
            res_text = self.run_cmd(
                "tools/recovery.py",
                "--root",
                str(root),
                "--scenario",
                str(path),
            )
            self.assertEqual(res_text.returncode, 0, res_text.stderr)
            self.assertIn("cost=USD 1800.00", res_text.stdout)
            self.assertIn("patch-vpn (prevent):", res_text.stdout)
            self.assertIn("cost=0.00", res_text.stdout)

            costs_path = root / "feeds" / "costs.csv"
            costs_path.write_text(
                "asset_id,cost_per_hour,currency,source\nghost,10.00,USD,seed\n",
                encoding="utf-8",
            )
            bad = self.run_cmd(
                "tools/recovery.py",
                "--root",
                str(root),
                "--scenario",
                str(path),
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("recovery: error:", bad.stderr)
            self.assertIn("feeds/costs.csv:2:", bad.stderr)
            self.assertNotIn("Traceback", bad.stderr)
            bad_board = self.run_cmd("board.py", "--root", str(root), "--now", NOW)
            self.assertEqual(bad_board.returncode, 1)
            self.assertIn("board: error:", bad_board.stderr)
            self.assertIn("feeds/costs.csv:2:", bad_board.stderr)
            self.assertNotIn("Traceback", bad_board.stderr)

    def test_docs_schema_and_example_match_seeded_run(self):
        docs = (REPO / "docs" / "RECOVERY.md").read_text(encoding="utf-8")
        header = ",".join(COSTS_HEADER)
        self.assertIn(header, docs)
        blocks = re.findall(r"```(?:[a-z]+)?\n(.*?)```", docs, re.S)
        self.assertIn(header + "\n", blocks)
        for token in (
            "asset_id",
            "cost_per_hour",
            "currency",
            "source",
            "1000000",
            "2 decimal places",
            "no sign",
            "3 uppercase ASCII letters",
            "default `manual`",
            "feeds/costs.csv",
            "RecoveryError",
            "unknown_assets",
            "unknown_critical_assets",
            "mixed_currencies",
            "by_currency",
            "downtime_cost",
            "critical_downtime_cost",
            "known_assets",
            "ROUND_HALF_UP",
            "No currency conversion",
            "SIMULATED model arithmetic, not probability.",
            "64440.00",
            "60600.00",
            "47640.00",
            "43800.00",
            "44640.00",
            "40800.00",
            "27840.00",
            "24000.00",
            "1800.00",
            "1200.00",
        ):
            self.assertIn(token, docs, token)
        json_blocks = [json.loads(block) for block in blocks if block.lstrip().startswith("{")]
        inventory = load_inventory(REPO)
        plan = recovery_plan(
            inventory,
            {s["id"]: s for s in load_scenarios(REPO, inventory)}["vpn-exploit"],
            load_recovery(REPO, inventory),
            costs=load_costs(REPO, inventory),
        )
        self.assertIn(plan["baseline"]["cost"], json_blocks)
        # Documented cost assumptions match the code constants.
        self.assertIn(list(COST_ASSUMPTIONS), [block.get("assumptions") for block in json_blocks])

    def test_static_ui_cost_block_and_wall_boundary(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in (
            "function normCostBucket(",
            "function normVariantCost(",
            "function fmtMoney(",
            "function fmtCostBrief(",
            "function costBlock(",
            "cost: normVariantCost(v.cost)",
            "costBlock(b ? b.cost : null, \"DOWNTIME COST\")",
            "DOWNTIME COST",
            "SIMULATED model arithmetic, not probability.",
            "NO CURRENCY CONVERSION",
            "feeds/costs.csv",
            "UNKNOWN COST ASSETS",
            "MIXED CURRENCIES",
            "assumptionBlock(cost.assumptions, true)",
            "SCHEDULED COST ",
            "COST ",
            "COST",
        ):
            self.assertIn(token, js, token)
        for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                      "eval(", "new Function"):
            self.assertNotIn(token, js, token)
        for token in (
            ".cost-block",
            ".cost-head",
            ".cost-note",
            ".cost-currencies",
            ".cost-cur",
            ".cost-cur-code",
            ".cost-mixed",
            ".cost-unknown",
        ):
            self.assertIn(token, css, token)
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1
        )[0]
        for token in (
            "costBlock",
            "normVariantCost",
            "normCostBucket",
            "by_currency",
            "downtime_cost",
            "cost_per_hour",
            "currencies",
            "unknown_assets",
            "mixed_currencies",
            "feeds/costs.csv",
        ):
            self.assertNotIn(token, wall_block, token)


if __name__ == "__main__":
    unittest.main()
