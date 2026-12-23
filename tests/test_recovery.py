"""Offline tests for time-dependent recovery planning and recovery CSV."""

from __future__ import annotations

import copy
import json
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from watchpost.inventory import Asset, Dependency, Inventory, load_inventory
from watchpost.recovery import (
    ASSUMPTIONS,
    DEFAULT_HORIZON_MIN,
    RecoveryError,
    RestoreTime,
    load_recovery,
    parse_recovery_csv,
    recovery_plan,
)
from watchpost.whatif import load_scenarios, parse_scenario

REPO = Path(__file__).resolve().parent.parent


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


def make_scenario(
    inventory,
    failures,
    interventions=(),
    duration_min=None,
    scenario_id="recovery-test",
):
    data = {
        "id": scenario_id,
        "name": "Recovery test",
        "failures": list(failures),
        "interventions": list(interventions),
    }
    if duration_min is not None:
        data["duration_min"] = duration_min
    return parse_scenario(data, inventory)


def base_inventory():
    return make_inventory(
        [("f", 5), ("a", 4), ("b", 4), ("c", 2), ("iso", 1)],
        [("a", "f"), ("b", "f"), ("c", "a")],
    )


class ParseRecoveryCsvTests(unittest.TestCase):
    def test_valid_parse_defaults_comments_and_order(self):
        text = (
            "\ufeff# estimate file\n\n"
            "asset_id,restore_min,reason,source\n"
            "# another comment\n"
            "b,30,, \n"
            "a,15,\"restore, verify\",ops\n"
        )
        parsed = parse_recovery_csv(text, "custom.csv")
        self.assertEqual(list(parsed), ["a", "b"])
        self.assertIsInstance(parsed["a"], RestoreTime)
        self.assertEqual(
            parsed["a"],
            RestoreTime("a", 15, "restore, verify", "ops"),
        )
        self.assertEqual(parsed["b"], RestoreTime("b", 30, "", "manual"))
        with self.assertRaises(FrozenInstanceError):
            parsed["a"].restore_min = 20

    def test_empty_and_header_only(self):
        self.assertEqual(parse_recovery_csv(""), {})
        self.assertEqual(parse_recovery_csv("# comment\n\n"), {})
        self.assertEqual(
            parse_recovery_csv("asset_id,restore_min,reason,source\n"), {}
        )

    def test_header_and_row_errors(self):
        cases = [
            ("bad header", "id,restore_min,reason,source\n"),
            ("wrong order", "asset_id,reason,restore_min,source\n"),
            ("too few columns", "asset_id,restore_min,reason,source\na,15,why\n"),
            (
                "too many columns",
                "asset_id,restore_min,reason,source\na,15,why,manual,extra\n",
            ),
            (
                "duplicate",
                "asset_id,restore_min,reason,source\na,15,,x\na,20,,x\n",
            ),
            ("invalid id", "asset_id,restore_min,reason,source\nBad,15,,x\n"),
            ("empty id", "asset_id,restore_min,reason,source\n,15,,x\n"),
            ("restore empty", "asset_id,restore_min,reason,source\na,,,x\n"),
            ("restore zero", "asset_id,restore_min,reason,source\na,0,,x\n"),
            ("restore high", "asset_id,restore_min,reason,source\na,43201,,x\n"),
            ("restore text", "asset_id,restore_min,reason,source\na,abc,,x\n"),
            ("restore decimal", "asset_id,restore_min,reason,source\na,15.0,,x\n"),
            ("restore negative", "asset_id,restore_min,reason,source\na,-5,,x\n"),
            (
                "long reason",
                "asset_id,restore_min,reason,source\na,15,"
                + "x" * 201
                + ",x\n",
            ),
            (
                "long source",
                "asset_id,restore_min,reason,source\na,15,,"
                + "y" * 65
                + "\n",
            ),
            (
                "malformed quote",
                'asset_id,restore_min,reason,source\na,15,"unclosed,x\n',
            ),
        ]
        for label, text in cases:
            with self.subTest(label=label):
                with self.assertRaises(RecoveryError) as ctx:
                    parse_recovery_csv(text, "s.csv")
                message = str(ctx.exception)
                self.assertIn("s.csv", message)

    def test_parse_rejects_non_string(self):
        for value in (None, b"bytes", 5):
            with self.subTest(value=value):
                with self.assertRaises(RecoveryError) as ctx:
                    parse_recovery_csv(value, "s.csv")
                self.assertIn("s.csv", str(ctx.exception))

    def test_boundary_restore_minutes_accepted(self):
        text = (
            "asset_id,restore_min,reason,source\n"
            "a,1,,manual\n"
            "b,43200,,manual\n"
        )
        parsed = parse_recovery_csv(text)
        self.assertEqual(parsed["a"].restore_min, 1)
        self.assertEqual(parsed["b"].restore_min, 43200)

    def test_load_missing_invalid_utf8_unknown_and_read_error(self):
        inv = base_inventory()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(load_recovery(root), {})
            self.assertEqual(load_recovery(root, inv), {})

            feeds = root / "feeds"
            feeds.mkdir()
            bad_utf8 = feeds / "recovery.csv"
            bad_utf8.write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(RecoveryError) as ctx:
                load_recovery(root, inv)
            message = str(ctx.exception)
            self.assertIn("feeds/recovery.csv", message)
            self.assertIn("UTF-8", message)

            bad_utf8.write_text(
                "asset_id,restore_min,reason,source\na,15,,manual\n",
                encoding="utf-8",
            )
            parsed = load_recovery(root)
            self.assertEqual(parsed["a"].restore_min, 15)
            known = load_recovery(root, inv)
            self.assertEqual(known["a"].restore_min, 15)

            bad_utf8.write_text(
                "asset_id,restore_min,reason,source\nghost,15,,manual\n",
                encoding="utf-8",
            )
            with self.assertRaises(RecoveryError) as ctx:
                load_recovery(root, inv)
            message = str(ctx.exception)
            self.assertIn("ghost", message)

            bad_utf8.unlink()
            bad_utf8.mkdir()
            with self.assertRaises(RecoveryError) as ctx:
                load_recovery(root, inv)
            self.assertIn("cannot read file", str(ctx.exception))

    def test_seed_recovery_file(self):
        inventory = load_inventory(REPO)
        recovery = load_recovery(REPO, inventory)
        self.assertEqual(len(recovery), 12)
        self.assertEqual(set(recovery), set(inventory.assets))
        self.assertEqual(list(recovery), sorted(recovery))
        self.assertEqual(recovery["office-fiber"].restore_min, 720)
        self.assertEqual(recovery["vpn-hub"].restore_min, 120)
        for asset_id, entry in recovery.items():
            with self.subTest(asset_id=asset_id):
                self.assertEqual(entry.asset_id, asset_id)
                self.assertIsInstance(entry.restore_min, int)
                self.assertTrue(1 <= entry.restore_min <= 43200)
                self.assertEqual(entry.source, "seed")
                self.assertTrue(entry.reason)
                self.assertLessEqual(len(entry.reason), 200)


class RecoveryPlanTests(unittest.TestCase):
    def assert_variant_shape(self, variant):
        self.assertEqual(
            set(variant),
            {
                "affected",
                "failed",
                "assets",
                "timeline",
                "downtime_minutes",
                "critical_downtime_minutes",
                "asset_hours",
                "critical_asset_hours",
                "first_recovery_min",
                "full_recovery_min",
                "unrecovered",
                "unknown_recovery",
                "classification",
            },
        )
        self.assertEqual(variant["classification"], "SIMULATED")
        self.assertEqual(variant["affected"], sorted(variant["affected"]))
        self.assertEqual(variant["failed"], sorted(variant["failed"]))
        for row in variant["assets"]:
            self.assertEqual(
                set(row),
                {
                    "asset_id",
                    "direct_failed",
                    "criticality",
                    "recovered_at_min",
                    "status",
                    "downtime_min",
                    "critical",
                },
            )
        self.assertEqual(
            [row["asset_id"] for row in variant["assets"]],
            sorted(row["asset_id"] for row in variant["assets"]),
        )
        for point in variant["timeline"]:
            self.assertEqual(
                set(point),
                {
                    "minute",
                    "down",
                    "down_count",
                    "critical_down",
                    "critical_count",
                },
            )
        self.assertEqual(
            [point["minute"] for point in variant["timeline"]],
            sorted({point["minute"] for point in variant["timeline"]}),
        )

    def test_basic_plan_shape_and_math(self):
        inv = base_inventory()
        times = recovery_times(f=180, a=999, b=500, c=100)
        scenario = make_scenario(
            inv,
            ["f"],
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
        result = recovery_plan(inv, scenario, times)
        self.assertEqual(
            set(result),
            {
                "scenario_id",
                "horizon_min",
                "baseline",
                "interventions",
                "best_downtime_intervention",
                "classification",
                "assumptions",
            },
        )
        self.assertEqual(result["scenario_id"], "recovery-test")
        self.assertEqual(result["horizon_min"], 600)
        self.assertEqual(result["classification"], "SIMULATED")
        self.assertEqual(result["assumptions"], list(ASSUMPTIONS))
        baseline = result["baseline"]
        self.assert_variant_shape(baseline)
        self.assertEqual(baseline["affected"], ["a", "b", "c", "f"])
        self.assertEqual(baseline["failed"], ["f"])
        self.assertEqual(
            baseline["assets"],
            [
                {
                    "asset_id": "a",
                    "direct_failed": False,
                    "criticality": 4,
                    "recovered_at_min": 180,
                    "status": "recovered",
                    "downtime_min": 180,
                    "critical": True,
                },
                {
                    "asset_id": "b",
                    "direct_failed": False,
                    "criticality": 4,
                    "recovered_at_min": 180,
                    "status": "recovered",
                    "downtime_min": 180,
                    "critical": True,
                },
                {
                    "asset_id": "c",
                    "direct_failed": False,
                    "criticality": 2,
                    "recovered_at_min": 180,
                    "status": "recovered",
                    "downtime_min": 180,
                    "critical": False,
                },
                {
                    "asset_id": "f",
                    "direct_failed": True,
                    "criticality": 5,
                    "recovered_at_min": 180,
                    "status": "recovered",
                    "downtime_min": 180,
                    "critical": True,
                },
            ],
        )
        self.assertEqual(
            baseline["timeline"],
            [
                {
                    "minute": 0,
                    "down": ["a", "b", "c", "f"],
                    "down_count": 4,
                    "critical_down": ["a", "b", "f"],
                    "critical_count": 3,
                },
                {
                    "minute": 180,
                    "down": [],
                    "down_count": 0,
                    "critical_down": [],
                    "critical_count": 0,
                },
                {
                    "minute": 600,
                    "down": [],
                    "down_count": 0,
                    "critical_down": [],
                    "critical_count": 0,
                },
            ],
        )
        self.assertEqual(baseline["downtime_minutes"], 720)
        self.assertEqual(baseline["critical_downtime_minutes"], 540)
        self.assertEqual(baseline["asset_hours"], 12.0)
        self.assertEqual(baseline["critical_asset_hours"], 9.0)
        self.assertEqual(baseline["first_recovery_min"], 180)
        self.assertEqual(baseline["full_recovery_min"], 180)
        self.assertEqual(baseline["unrecovered"], [])
        self.assertEqual(baseline["unknown_recovery"], [])

        self.assertEqual(len(result["interventions"]), 1)
        row = result["interventions"][0]
        self.assertEqual(
            set(row),
            {
                "id",
                "name",
                "type",
                "result",
                "downtime_reduction_minutes",
                "critical_downtime_reduction_minutes",
            },
        )
        self.assertEqual(row["id"], "protect-a")
        self.assertEqual(row["name"], "Protect A")
        self.assertEqual(row["type"], "protect")
        self.assertEqual(row["result"]["affected"], ["b", "f"])
        self.assertEqual(row["result"]["downtime_minutes"], 360)
        self.assertEqual(row["result"]["critical_downtime_minutes"], 360)
        self.assertEqual(row["downtime_reduction_minutes"], 360)
        self.assertEqual(row["critical_downtime_reduction_minutes"], 180)
        self.assertEqual(result["best_downtime_intervention"], "protect-a")
        self.assert_variant_shape(row["result"])

    def test_horizon_default_override_and_validation(self):
        inv = base_inventory()
        times = recovery_times(f=30)
        default_scenario = make_scenario(inv, ["f"])
        self.assertEqual(DEFAULT_HORIZON_MIN, 720)
        default_result = recovery_plan(inv, default_scenario, times)
        self.assertEqual(default_result["horizon_min"], 720)

        override = recovery_plan(inv, default_scenario, times, horizon_min=100)
        self.assertEqual(override["horizon_min"], 100)

        timed = make_scenario(inv, ["f"], duration_min=240)
        self.assertEqual(recovery_plan(inv, timed, times)["horizon_min"], 240)
        self.assertEqual(
            recovery_plan(inv, timed, times, horizon_min=60)["horizon_min"], 60
        )

        for value in (15, 43200):
            with self.subTest(boundary=value):
                result = recovery_plan(inv, default_scenario, times, horizon_min=value)
                self.assertEqual(result["horizon_min"], value)

        for value in (True, False, 14, 43201, 0, -5, 12.5, "60", [60]):
            with self.subTest(value=value):
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, default_scenario, times, horizon_min=value)
                message = str(ctx.exception)
                self.assertIn("horizon_min", message)
                self.assertIn("15..43200", message)

        for value in (True, 10, 43201, "60", 12.5):
            with self.subTest(scenario_duration=value):
                raw = {
                    "id": "bad-horizon",
                    "failures": ["f"],
                    "interventions": [],
                    "duration_min": value,
                }
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, raw, times)
                message = str(ctx.exception)
                self.assertIn("duration_min", message)
                self.assertIn("15..43200", message)

    def test_statuses_after_horizon_unknown_and_exact_horizon(self):
        inv = make_inventory([("f", 5), ("a", 4)], [("a", "f")])
        scenario = make_scenario(inv, ["f"], duration_min=720)

        after = recovery_plan(inv, scenario, recovery_times(f=1000))
        baseline = after["baseline"]
        self.assert_variant_shape(baseline)
        self.assertEqual(baseline["affected"], ["a", "f"])
        rows = {row["asset_id"]: row for row in baseline["assets"]}
        self.assertEqual(rows["f"]["status"], "after_horizon")
        self.assertEqual(rows["f"]["recovered_at_min"], 1000)
        self.assertEqual(rows["f"]["downtime_min"], 720)
        self.assertEqual(rows["a"]["status"], "after_horizon")
        self.assertEqual(rows["a"]["recovered_at_min"], 1000)
        self.assertEqual(rows["a"]["downtime_min"], 720)
        self.assertEqual(baseline["first_recovery_min"], None)
        self.assertEqual(baseline["full_recovery_min"], None)
        self.assertEqual(baseline["unrecovered"], ["a", "f"])
        self.assertEqual(baseline["unknown_recovery"], [])
        self.assertEqual(
            [point["minute"] for point in baseline["timeline"]], [0, 720]
        )
        self.assertEqual(baseline["timeline"][0]["down_count"], 2)
        self.assertEqual(baseline["timeline"][1]["down_count"], 2)
        self.assertEqual(baseline["downtime_minutes"], 1440)
        self.assertEqual(baseline["critical_downtime_minutes"], 1440)

        unknown = recovery_plan(inv, scenario, {}).get("baseline")
        self.assertEqual(unknown["unrecovered"], ["a", "f"])
        self.assertEqual(unknown["unknown_recovery"], ["a", "f"])
        for row in unknown["assets"]:
            self.assertEqual(row["status"], "unknown")
            self.assertIsNone(row["recovered_at_min"])
            self.assertEqual(row["downtime_min"], 720)
        self.assertIsNone(unknown["first_recovery_min"])
        self.assertIsNone(unknown["full_recovery_min"])
        self.assertEqual(
            [point["minute"] for point in unknown["timeline"]], [0, 720]
        )
        self.assertEqual(unknown["timeline"][0]["down_count"], 2)
        self.assertEqual(unknown["timeline"][1]["down_count"], 2)

        exact = recovery_plan(inv, scenario, recovery_times(f=720))["baseline"]
        self.assert_variant_shape(exact)
        rows = {row["asset_id"]: row for row in exact["assets"]}
        self.assertEqual(rows["f"]["status"], "recovered")
        self.assertEqual(rows["a"]["status"], "recovered")
        self.assertEqual(rows["f"]["recovered_at_min"], 720)
        self.assertEqual(rows["a"]["recovered_at_min"], 720)
        self.assertEqual(exact["first_recovery_min"], 720)
        self.assertEqual(exact["full_recovery_min"], 720)
        self.assertEqual(exact["unrecovered"], [])
        self.assertEqual(
            [point["minute"] for point in exact["timeline"]], [0, 720]
        )
        self.assertEqual(exact["timeline"][0]["down_count"], 2)
        self.assertEqual(exact["timeline"][1]["down_count"], 0)
        self.assertEqual(exact["downtime_minutes"], 1440)

    def test_impact_recovery_takes_max_of_down_dependencies(self):
        inv = make_inventory(
            [("f1", 5), ("f2", 3), ("a", 4), ("c", 2)],
            [("a", "f1"), ("a", "f2"), ("c", "a")],
        )
        scenario = make_scenario(inv, ["f1", "f2"], duration_min=600)
        result = recovery_plan(
            inv, scenario, recovery_times(f1=60, f2=180)
        )["baseline"]
        self.assert_variant_shape(result)
        self.assertEqual(result["affected"], ["a", "c", "f1", "f2"])
        rows = {row["asset_id"]: row for row in result["assets"]}
        self.assertEqual(rows["f1"]["recovered_at_min"], 60)
        self.assertEqual(rows["f2"]["recovered_at_min"], 180)
        self.assertEqual(rows["a"]["recovered_at_min"], 180)
        self.assertEqual(rows["c"]["recovered_at_min"], 180)
        self.assertFalse(rows["a"]["direct_failed"])
        self.assertTrue(rows["f1"]["direct_failed"])
        self.assertEqual(result["first_recovery_min"], 60)
        self.assertEqual(result["full_recovery_min"], 180)
        self.assertEqual(
            [point["minute"] for point in result["timeline"]], [0, 60, 180, 600]
        )
        self.assertEqual(result["timeline"][1]["down"], ["a", "c", "f2"])
        self.assertEqual(result["timeline"][2]["down"], [])
        self.assertEqual(result["downtime_minutes"], 600)

        mixed = recovery_plan(
            inv, scenario, recovery_times(f1=60)
        )["baseline"]
        rows = {row["asset_id"]: row for row in mixed["assets"]}
        self.assertEqual(rows["f1"]["status"], "recovered")
        self.assertEqual(rows["f2"]["status"], "unknown")
        self.assertEqual(rows["a"]["status"], "unknown")
        self.assertIsNone(rows["a"]["recovered_at_min"])
        self.assertEqual(rows["c"]["status"], "unknown")
        self.assertEqual(mixed["unknown_recovery"], ["a", "c", "f2"])
        self.assertEqual(mixed["unrecovered"], ["a", "c", "f2"])

    def test_cycles_are_safe(self):
        inv = make_inventory(
            [("f", 5), ("a", 3), ("b", 4)],
            [("a", "f"), ("a", "b"), ("b", "a")],
        )
        scenario = make_scenario(inv, ["f"], duration_min=600)
        known = recovery_plan(inv, scenario, recovery_times(f=100))["baseline"]
        self.assert_variant_shape(known)
        rows = {row["asset_id"]: row for row in known["assets"]}
        self.assertEqual(known["affected"], ["a", "b", "f"])
        self.assertEqual(rows["a"]["recovered_at_min"], 100)
        self.assertEqual(rows["b"]["recovered_at_min"], 100)
        self.assertEqual(known["full_recovery_min"], 100)

        unknown = recovery_plan(inv, scenario, {})["baseline"]
        rows = {row["asset_id"]: row for row in unknown["assets"]}
        self.assertEqual(rows["a"]["status"], "unknown")
        self.assertEqual(rows["b"]["status"], "unknown")
        self.assertEqual(unknown["unknown_recovery"], ["a", "b", "f"])

    def test_protect_and_prevent_interventions(self):
        inv = base_inventory()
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
                {
                    "id": "protect-iso",
                    "name": "Protect isolated asset",
                    "type": "protect",
                    "assets": ["iso"],
                },
            ],
            duration_min=600,
        )
        result = recovery_plan(inv, scenario, recovery_times(f=300))
        self.assertEqual(result["baseline"]["affected"], ["a", "b", "c", "f"])
        self.assertEqual(result["baseline"]["downtime_minutes"], 1200)
        self.assertEqual(result["baseline"]["critical_downtime_minutes"], 900)
        rows = {row["id"]: row for row in result["interventions"]}

        protect = rows["protect-a"]
        self.assertEqual(protect["result"]["affected"], ["b", "f"])
        self.assertEqual(protect["result"]["failed"], ["f"])
        self.assertEqual(protect["result"]["downtime_minutes"], 600)
        self.assertEqual(protect["result"]["critical_downtime_minutes"], 600)
        self.assertEqual(protect["downtime_reduction_minutes"], 600)
        self.assertEqual(protect["critical_downtime_reduction_minutes"], 300)

        prevent = rows["prevent-f"]
        self.assertEqual(prevent["result"]["affected"], [])
        self.assertEqual(prevent["result"]["failed"], [])
        self.assertEqual(prevent["result"]["assets"], [])
        self.assertEqual(prevent["result"]["downtime_minutes"], 0)
        self.assertEqual(prevent["result"]["critical_downtime_minutes"], 0)
        self.assertEqual(prevent["result"]["asset_hours"], 0.0)
        self.assertEqual(prevent["result"]["critical_asset_hours"], 0.0)
        self.assertIsNone(prevent["result"]["first_recovery_min"])
        self.assertIsNone(prevent["result"]["full_recovery_min"])
        self.assertEqual(prevent["result"]["unrecovered"], [])
        self.assertEqual(prevent["result"]["unknown_recovery"], [])
        self.assertEqual(
            [point["minute"] for point in prevent["result"]["timeline"]],
            [0, 600],
        )
        self.assertEqual(prevent["result"]["timeline"][0]["down_count"], 0)
        self.assertEqual(prevent["downtime_reduction_minutes"], 1200)
        self.assertEqual(prevent["critical_downtime_reduction_minutes"], 900)

        noop = rows["protect-iso"]
        self.assertEqual(noop["downtime_reduction_minutes"], 0)
        self.assertEqual(noop["critical_downtime_reduction_minutes"], 0)
        self.assertEqual(result["best_downtime_intervention"], "prevent-f")

    def test_best_selection_uses_critical_then_downtime(self):
        inv = make_inventory([("f1", 5), ("f2", 1)], [])
        scenario = make_scenario(
            inv,
            ["f1", "f2"],
            [
                {
                    "id": "cut-low",
                    "name": "Prevent low criticality failure",
                    "type": "prevent",
                    "assets": ["f2"],
                },
                {
                    "id": "cut-high",
                    "name": "Prevent high criticality failure",
                    "type": "prevent",
                    "assets": ["f1"],
                },
            ],
            duration_min=600,
        )
        result = recovery_plan(
            inv, scenario, recovery_times(f1=60, f2=300)
        )
        rows = {row["id"]: row for row in result["interventions"]}
        self.assertEqual(rows["cut-low"]["downtime_reduction_minutes"], 300)
        self.assertEqual(rows["cut-low"]["critical_downtime_reduction_minutes"], 0)
        self.assertEqual(rows["cut-high"]["downtime_reduction_minutes"], 60)
        self.assertEqual(rows["cut-high"]["critical_downtime_reduction_minutes"], 60)
        self.assertEqual(result["best_downtime_intervention"], "cut-high")

    def test_best_selection_ties_and_null(self):
        inv = make_inventory([("f", 5), ("a", 4), ("iso", 1)], [("a", "f")])
        interventions = [
            {
                "id": "first",
                "name": "First protect",
                "type": "protect",
                "assets": ["a"],
            },
            {
                "id": "second",
                "name": "Second protect",
                "type": "protect",
                "assets": ["a"],
            },
            {
                "id": "noop",
                "name": "Protect isolated asset",
                "type": "protect",
                "assets": ["iso"],
            },
        ]
        scenario = make_scenario(
            inv, ["f"], interventions, duration_min=300
        )
        result = recovery_plan(inv, scenario, recovery_times(f=100))
        rows = {row["id"]: row for row in result["interventions"]}
        self.assertEqual(
            rows["first"]["downtime_reduction_minutes"],
            rows["second"]["downtime_reduction_minutes"],
        )
        self.assertEqual(
            rows["first"]["critical_downtime_reduction_minutes"],
            rows["second"]["critical_downtime_reduction_minutes"],
        )
        self.assertEqual(result["best_downtime_intervention"], "first")

        only_noop = make_scenario(
            inv,
            ["f"],
            [interventions[2]],
            duration_min=300,
        )
        noop_result = recovery_plan(inv, only_noop, recovery_times(f=100))
        self.assertEqual(
            noop_result["interventions"][0]["downtime_reduction_minutes"], 0
        )
        self.assertEqual(
            noop_result["interventions"][0]["critical_downtime_reduction_minutes"],
            0,
        )
        self.assertIsNone(noop_result["best_downtime_intervention"])

        empty = make_scenario(inv, ["f"], [], duration_min=300)
        empty_result = recovery_plan(inv, empty, recovery_times(f=100))
        self.assertEqual(empty_result["interventions"], [])
        self.assertIsNone(empty_result["best_downtime_intervention"])

    def test_plan_validation_errors(self):
        inv = base_inventory()
        scenario = make_scenario(inv, ["f"])
        times = recovery_times(f=100)
        bad_scenarios = [
            ("not object", []),
            ("missing id", {"failures": ["f"], "interventions": []}),
            ("id type", {"id": 5, "failures": ["f"], "interventions": []}),
            ("failures type", {"id": "x", "failures": "f", "interventions": []}),
            (
                "interventions type",
                {"id": "x", "failures": ["f"], "interventions": "no"},
            ),
            (
                "intervention type",
                {
                    "id": "x",
                    "failures": ["f"],
                    "interventions": [
                        {
                            "id": "p",
                            "name": "Bad",
                            "type": "ignore",
                            "assets": ["a"],
                        }
                    ],
                },
            ),
            (
                "intervention assets type",
                {
                    "id": "x",
                    "failures": ["f"],
                    "interventions": [
                        {
                            "id": "p",
                            "name": "Bad",
                            "type": "protect",
                            "assets": "a",
                        }
                    ],
                },
            ),
        ]
        for label, data in bad_scenarios:
            with self.subTest(label=label):
                with self.assertRaises(RecoveryError):
                    recovery_plan(inv, data, times)

        with self.assertRaises(RecoveryError) as ctx:
            recovery_plan(inv, scenario, [])
        self.assertIn("recovery_times", str(ctx.exception))

        with self.assertRaises(RecoveryError) as ctx:
            recovery_plan(inv, scenario, {"f": 100})
        self.assertIn("recovery_times[f]", str(ctx.exception))

        for bad in (RestoreTime("f", 0), RestoreTime("f", 43201), RestoreTime("f", True)):
            with self.subTest(bad=bad):
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, scenario, {"f": bad})
                self.assertIn("recovery_times[f]", str(ctx.exception))

    def test_determinism_and_no_input_mutation(self):
        inv = base_inventory()
        scenario = make_scenario(
            inv,
            ["f"],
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
        times = recovery_times(f=180, a=99)
        scenario_before = copy.deepcopy(scenario)
        times_before = copy.deepcopy(times)
        first = recovery_plan(inv, scenario, times)
        second = recovery_plan(inv, scenario, times)
        self.assertEqual(first, second)
        self.assertEqual(scenario, scenario_before)
        self.assertEqual(times, times_before)
        self.assertEqual(json.loads(json.dumps(first)), first)

        reordered_times = {
            "a": times["a"],
            "f": times["f"],
        }
        self.assertEqual(recovery_plan(inv, scenario, reordered_times), first)


class SeedRecoveryPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = load_inventory(REPO)
        cls.recovery = load_recovery(REPO, cls.inventory)
        cls.scenarios = {
            scenario["id"]: scenario
            for scenario in load_scenarios(REPO, cls.inventory)
        }

    def test_fiber_cut_recovery_plan(self):
        scenario = self.scenarios["fiber-cut"]
        result = recovery_plan(self.inventory, scenario, self.recovery)
        self.assertEqual(result["scenario_id"], "fiber-cut")
        self.assertEqual(result["horizon_min"], 720)
        self.assertEqual(result["classification"], "SIMULATED")
        self.assertEqual(result["assumptions"], list(ASSUMPTIONS))
        baseline = result["baseline"]
        self.assertEqual(
            baseline["affected"],
            [
                "cloud-backup",
                "edge-gw-01",
                "forgejo",
                "internal-app",
                "internal-db",
                "mail-relay",
                "office-fiber",
                "vpn-hub",
            ],
        )
        self.assertEqual(baseline["failed"], ["office-fiber"])
        self.assertEqual(baseline["downtime_minutes"], 5760)
        self.assertEqual(baseline["critical_downtime_minutes"], 4320)
        self.assertEqual(baseline["asset_hours"], 96.0)
        self.assertEqual(baseline["critical_asset_hours"], 72.0)
        self.assertEqual(baseline["first_recovery_min"], 720)
        self.assertEqual(baseline["full_recovery_min"], 720)
        self.assertEqual(baseline["unrecovered"], [])
        self.assertEqual(baseline["unknown_recovery"], [])
        self.assertEqual(
            [point["minute"] for point in baseline["timeline"]], [0, 720]
        )
        self.assertEqual(baseline["timeline"][0]["down_count"], 8)
        self.assertEqual(baseline["timeline"][0]["critical_count"], 6)
        self.assertEqual(baseline["timeline"][1]["down_count"], 0)
        rows = {row["asset_id"]: row for row in baseline["assets"]}
        for row in baseline["assets"]:
            self.assertEqual(row["status"], "recovered")
            self.assertEqual(row["recovered_at_min"], 720)
            self.assertEqual(row["downtime_min"], 720)
        self.assertTrue(rows["office-fiber"]["direct_failed"])
        self.assertFalse(rows["vpn-hub"]["direct_failed"])
        critical_ids = {
            asset_id for asset_id, row in rows.items() if row["critical"]
        }
        self.assertEqual(
            critical_ids,
            {
                "edge-gw-01",
                "forgejo",
                "internal-app",
                "internal-db",
                "office-fiber",
                "vpn-hub",
            },
        )

        interventions = {row["id"]: row for row in result["interventions"]}
        self.assertEqual(
            [row["id"] for row in result["interventions"]],
            ["backup-link", "critical-services", "priority-path"],
        )
        self.assertEqual(
            interventions["backup-link"]["downtime_reduction_minutes"], 1440
        )
        self.assertEqual(
            interventions["backup-link"]["critical_downtime_reduction_minutes"],
            1440,
        )
        self.assertEqual(
            len(interventions["backup-link"]["result"]["affected"]), 6
        )
        self.assertEqual(
            interventions["critical-services"]["downtime_reduction_minutes"], 2160
        )
        self.assertEqual(
            interventions["critical-services"][
                "critical_downtime_reduction_minutes"
            ],
            2160,
        )
        self.assertEqual(
            interventions["priority-path"]["downtime_reduction_minutes"], 3600
        )
        self.assertEqual(
            interventions["priority-path"]["critical_downtime_reduction_minutes"],
            3600,
        )
        self.assertEqual(
            interventions["priority-path"]["result"]["affected"],
            ["cloud-backup", "mail-relay", "office-fiber"],
        )
        self.assertEqual(
            interventions["priority-path"]["result"]["downtime_minutes"], 2160
        )
        self.assertEqual(
            interventions["priority-path"]["result"]["critical_downtime_minutes"],
            720,
        )
        self.assertEqual(result["best_downtime_intervention"], "priority-path")

    def test_vpn_exploit_recovery_plan(self):
        scenario = self.scenarios["vpn-exploit"]
        result = recovery_plan(self.inventory, scenario, self.recovery)
        self.assertEqual(result["scenario_id"], "vpn-exploit")
        self.assertEqual(result["horizon_min"], 240)
        baseline = result["baseline"]
        self.assertEqual(baseline["affected"], ["forgejo", "vpn-hub"])
        self.assertEqual(baseline["failed"], ["vpn-hub"])
        self.assertEqual(baseline["downtime_minutes"], 240)
        self.assertEqual(baseline["critical_downtime_minutes"], 240)
        self.assertEqual(baseline["asset_hours"], 4.0)
        self.assertEqual(baseline["critical_asset_hours"], 4.0)
        self.assertEqual(baseline["first_recovery_min"], 120)
        self.assertEqual(baseline["full_recovery_min"], 120)
        self.assertEqual(baseline["unrecovered"], [])
        self.assertEqual(baseline["unknown_recovery"], [])
        rows = {row["asset_id"]: row for row in baseline["assets"]}
        self.assertEqual(rows["vpn-hub"]["recovered_at_min"], 120)
        self.assertEqual(rows["forgejo"]["recovered_at_min"], 120)
        self.assertTrue(rows["vpn-hub"]["direct_failed"])
        self.assertFalse(rows["forgejo"]["direct_failed"])
        self.assertEqual(
            baseline["timeline"],
            [
                {
                    "minute": 0,
                    "down": ["forgejo", "vpn-hub"],
                    "down_count": 2,
                    "critical_down": ["forgejo", "vpn-hub"],
                    "critical_count": 2,
                },
                {
                    "minute": 120,
                    "down": [],
                    "down_count": 0,
                    "critical_down": [],
                    "critical_count": 0,
                },
                {
                    "minute": 240,
                    "down": [],
                    "down_count": 0,
                    "critical_down": [],
                    "critical_count": 0,
                },
            ],
        )
        interventions = {row["id"]: row for row in result["interventions"]}
        self.assertEqual(
            [row["id"] for row in result["interventions"]],
            ["patch-vpn", "cut-path"],
        )
        patch = interventions["patch-vpn"]
        self.assertEqual(patch["type"], "prevent")
        self.assertEqual(patch["result"]["affected"], [])
        self.assertEqual(patch["result"]["downtime_minutes"], 0)
        self.assertEqual(patch["result"]["critical_downtime_minutes"], 0)
        self.assertIsNone(patch["result"]["first_recovery_min"])
        self.assertIsNone(patch["result"]["full_recovery_min"])
        self.assertEqual(patch["downtime_reduction_minutes"], 240)
        self.assertEqual(patch["critical_downtime_reduction_minutes"], 240)

        cut = interventions["cut-path"]
        self.assertEqual(cut["type"], "protect")
        self.assertEqual(cut["result"]["affected"], ["vpn-hub"])
        self.assertEqual(cut["result"]["downtime_minutes"], 120)
        self.assertEqual(cut["result"]["critical_downtime_minutes"], 120)
        self.assertEqual(cut["downtime_reduction_minutes"], 120)
        self.assertEqual(cut["critical_downtime_reduction_minutes"], 120)
        self.assertEqual(result["best_downtime_intervention"], "patch-vpn")


if __name__ == "__main__":
    unittest.main()
