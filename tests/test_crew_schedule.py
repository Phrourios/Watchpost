"""Offline tests for deterministic repair-crew scheduling in recovery planning."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import demo_data
from watchpost.aggregate import build, parse_now
from watchpost.inventory import Asset, Dependency, Inventory
from watchpost.recovery import (
    ASSUMPTIONS,
    CREW_ASSUMPTIONS,
    CREW_PRIORITY_RULE,
    RecoveryError,
    RestoreTime,
    recovery_plan,
)
from watchpost.whatif import ScenarioError, parse_scenario

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"

PLAIN_PLAN_KEYS = {
    "scenario_id",
    "horizon_min",
    "baseline",
    "interventions",
    "best_downtime_intervention",
    "classification",
    "assumptions",
}
PLAIN_VARIANT_KEYS = {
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
}
CREW_VARIANT_KEYS = PLAIN_VARIANT_KEYS | {
    "crews",
    "priority",
    "priority_rule",
    "makespan_min",
    "downtime_delta_minutes",
    "critical_downtime_delta_minutes",
    "asset_hours_delta",
    "critical_asset_hours_delta",
}
CREW_ASSET_KEYS = {
    "asset_id",
    "direct_failed",
    "criticality",
    "crew",
    "start_min",
    "end_min",
    "restore_min",
    "recovered_at_min",
    "status",
    "downtime_min",
    "critical",
}
CREW_BLOCK_KEYS = {
    "crews",
    "priority_rule",
    "baseline",
    "interventions",
    "classification",
    "assumptions",
}
CREW_INTERVENTION_KEYS = {"id", "name", "type", "result"}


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
    scenario_id="crew-test",
    crews=None,
):
    data = {
        "id": scenario_id,
        "name": "Crew test",
        "failures": list(failures),
        "interventions": list(interventions),
    }
    if duration_min is not None:
        data["duration_min"] = duration_min
    if crews is not None:
        data["crews"] = crews
    return parse_scenario(data, inventory)


def schedule_inventory():
    return make_inventory(
        [("f1", 5), ("f2", 4), ("f3", 2), ("a", 4), ("iso", 1)],
        [("a", "f1"), ("a", "f2")],
    )


def schedule_times():
    return recovery_times(f1=30, f2=60, f3=20)


class CrewScheduleMathTests(unittest.TestCase):
    def assert_crew_variant_shape(self, variant, plain):
        self.assertEqual(set(variant), CREW_VARIANT_KEYS)
        self.assertEqual(variant["classification"], "SIMULATED")
        self.assertIsInstance(variant["crews"], int)
        self.assertTrue(1 <= variant["crews"] <= 16)
        self.assertEqual(variant["priority_rule"], CREW_PRIORITY_RULE)
        for row in variant["assets"]:
            self.assertEqual(set(row), CREW_ASSET_KEYS)
        self.assertEqual(
            [row["asset_id"] for row in variant["assets"]],
            sorted(row["asset_id"] for row in variant["assets"]),
        )
        self.assertEqual(
            variant["downtime_delta_minutes"],
            variant["downtime_minutes"] - plain["downtime_minutes"],
        )
        self.assertEqual(
            variant["critical_downtime_delta_minutes"],
            variant["critical_downtime_minutes"]
            - plain["critical_downtime_minutes"],
        )
        self.assertEqual(
            variant["asset_hours_delta"],
            round(variant["asset_hours"] - plain["asset_hours"], 2),
        )
        self.assertEqual(
            variant["critical_asset_hours_delta"],
            round(
                variant["critical_asset_hours"] - plain["critical_asset_hours"], 2
            ),
        )
        self.assertGreaterEqual(variant["downtime_delta_minutes"], 0)
        self.assertGreaterEqual(variant["critical_downtime_delta_minutes"], 0)

    def test_small_hand_computed_schedule_one_crew(self):
        inv = schedule_inventory()
        scenario = make_scenario(inv, ["f1", "f2", "f3"], duration_min=600)
        plain = recovery_plan(inv, scenario, schedule_times())["baseline"]
        self.assertEqual(plain["downtime_minutes"], 170)
        self.assertEqual(plain["critical_downtime_minutes"], 150)
        self.assertEqual(plain["asset_hours"], 2.83)
        self.assertEqual(plain["critical_asset_hours"], 2.5)

        plan = recovery_plan(
            inv, scenario, schedule_times(), crews=1
        )
        block = plan["crew_schedule"]
        self.assertEqual(set(block), CREW_BLOCK_KEYS)
        self.assertEqual(block["crews"], 1)
        self.assertEqual(block["classification"], "SIMULATED")
        self.assertEqual(block["assumptions"], list(CREW_ASSUMPTIONS))
        sched = block["baseline"]
        self.assert_crew_variant_shape(sched, plain)
        self.assertEqual(sched["crews"], 1)
        self.assertEqual(sched["priority"], ["f1", "f2", "f3"])
        self.assertEqual(sched["makespan_min"], 110)
        rows = {row["asset_id"]: row for row in sched["assets"]}
        self.assertEqual(
            (rows["f1"]["crew"], rows["f1"]["start_min"], rows["f1"]["end_min"]),
            (1, 0, 30),
        )
        self.assertEqual(
            (rows["f2"]["crew"], rows["f2"]["start_min"], rows["f2"]["end_min"]),
            (1, 30, 90),
        )
        self.assertEqual(
            (rows["f3"]["crew"], rows["f3"]["start_min"], rows["f3"]["end_min"]),
            (1, 90, 110),
        )
        self.assertEqual(rows["f1"]["restore_min"], 30)
        self.assertEqual(rows["a"]["recovered_at_min"], 90)
        self.assertEqual(rows["a"]["crew"], None)
        self.assertEqual(rows["a"]["start_min"], None)
        self.assertEqual(rows["a"]["end_min"], None)
        self.assertEqual(rows["a"]["restore_min"], None)
        self.assertEqual(sched["downtime_minutes"], 320)
        self.assertEqual(sched["critical_downtime_minutes"], 210)
        self.assertEqual(sched["asset_hours"], 5.33)
        self.assertEqual(sched["critical_asset_hours"], 3.5)
        self.assertEqual(sched["downtime_delta_minutes"], 150)
        self.assertEqual(sched["critical_downtime_delta_minutes"], 60)
        self.assertEqual(sched["asset_hours_delta"], 2.5)
        self.assertEqual(sched["critical_asset_hours_delta"], 1.0)

    def test_two_crews_hand_computed_schedule(self):
        inv = schedule_inventory()
        scenario = make_scenario(inv, ["f1", "f2", "f3"], duration_min=600)
        plan = recovery_plan(inv, scenario, schedule_times(), crews=2)
        sched = plan["crew_schedule"]["baseline"]
        rows = {row["asset_id"]: row for row in sched["assets"]}
        self.assertEqual(
            (rows["f1"]["crew"], rows["f1"]["start_min"], rows["f1"]["end_min"]),
            (1, 0, 30),
        )
        self.assertEqual(
            (rows["f2"]["crew"], rows["f2"]["start_min"], rows["f2"]["end_min"]),
            (2, 0, 60),
        )
        self.assertEqual(
            (rows["f3"]["crew"], rows["f3"]["start_min"], rows["f3"]["end_min"]),
            (1, 30, 50),
        )
        self.assertEqual(sched["makespan_min"], 60)
        self.assertEqual(rows["a"]["recovered_at_min"], 60)
        self.assertEqual(sched["downtime_minutes"], 200)
        self.assertEqual(sched["critical_downtime_minutes"], 150)
        self.assertEqual(sched["downtime_delta_minutes"], 30)
        self.assertEqual(sched["critical_downtime_delta_minutes"], 0)

    def test_enough_crews_equals_unlimited_recovery(self):
        inv = schedule_inventory()
        scenario = make_scenario(inv, ["f1", "f2", "f3"], duration_min=600)
        for crews in (3, 16):
            with self.subTest(crews=crews):
                plan = recovery_plan(inv, scenario, schedule_times(), crews=crews)
                plain = plan["baseline"]
                sched = plan["crew_schedule"]["baseline"]
                for key in (
                    "affected",
                    "failed",
                    "timeline",
                    "downtime_minutes",
                    "critical_downtime_minutes",
                    "asset_hours",
                    "critical_asset_hours",
                    "first_recovery_min",
                    "full_recovery_min",
                    "unrecovered",
                    "unknown_recovery",
                ):
                    self.assertEqual(sched[key], plain[key], key)
                plain_rows = {r["asset_id"]: r for r in plain["assets"]}
                for row in sched["assets"]:
                    self.assertEqual(
                        row["recovered_at_min"],
                        plain_rows[row["asset_id"]]["recovered_at_min"],
                    )
                    self.assertEqual(
                        row["downtime_min"], plain_rows[row["asset_id"]]["downtime_min"]
                    )
                    if row["direct_failed"]:
                        self.assertEqual(row["start_min"], 0)
                        self.assertEqual(
                            row["end_min"], row["restore_min"]
                        )
                self.assertEqual(sched["makespan_min"], 60)
                self.assertEqual(sched["downtime_delta_minutes"], 0)
                self.assertEqual(sched["critical_downtime_delta_minutes"], 0)
                self.assertEqual(sched["asset_hours_delta"], 0)
                self.assertEqual(sched["critical_asset_hours_delta"], 0)

    def test_serially_increasing_crews_is_never_worse(self):
        inv = schedule_inventory()
        scenario = make_scenario(inv, ["f1", "f2", "f3"], duration_min=600)
        previous = None
        for crews in range(1, 5):
            sched = recovery_plan(
                inv, scenario, schedule_times(), crews=crews
            )["crew_schedule"]["baseline"]
            if previous is not None:
                self.assertLessEqual(
                    sched["downtime_minutes"], previous["downtime_minutes"]
                )
                self.assertLessEqual(
                    sched["critical_downtime_minutes"],
                    previous["critical_downtime_minutes"],
                )
            previous = sched

    def test_impacted_recovers_after_scheduled_dependency(self):
        inv = schedule_inventory()
        scenario = make_scenario(inv, ["f1", "f2", "f3"], duration_min=600)
        sched = recovery_plan(
            inv, scenario, schedule_times(), crews=1
        )["crew_schedule"]["baseline"]
        rows = {row["asset_id"]: row for row in sched["assets"]}
        self.assertEqual(rows["f2"]["end_min"], 90)
        self.assertEqual(rows["a"]["recovered_at_min"], 90)
        self.assertGreaterEqual(rows["a"]["recovered_at_min"], rows["f2"]["end_min"])
        self.assertFalse(rows["a"]["direct_failed"])
        self.assertIsNone(rows["a"]["crew"])
        self.assertEqual(
            [point["minute"] for point in sched["timeline"]],
            [0, 30, 90, 110, 600],
        )
        at_30 = sched["timeline"][1]
        self.assertEqual(at_30["down"], ["a", "f2", "f3"])
        at_90 = sched["timeline"][2]
        self.assertEqual(at_90["down"], ["f3"])

    def test_unknown_restore_stays_unknown_and_down(self):
        inv = make_inventory(
            [("f1", 5), ("f2", 4), ("a", 4)],
            [("a", "f1"), ("a", "f2")],
        )
        scenario = make_scenario(inv, ["f1", "f2"], duration_min=600)
        plan = recovery_plan(
            inv, scenario, recovery_times(f1=30), crews=2
        )
        sched = plan["crew_schedule"]["baseline"]
        rows = {row["asset_id"]: row for row in sched["assets"]}
        self.assertEqual(
            (rows["f1"]["crew"], rows["f1"]["start_min"], rows["f1"]["end_min"]),
            (1, 0, 30),
        )
        self.assertEqual(rows["f1"]["status"], "recovered")
        for asset_id in ("f2", "a"):
            with self.subTest(asset_id=asset_id):
                self.assertEqual(rows[asset_id]["status"], "unknown")
                self.assertIsNone(rows[asset_id]["recovered_at_min"])
                self.assertIsNone(rows[asset_id]["crew"])
                self.assertIsNone(rows[asset_id]["start_min"])
                self.assertIsNone(rows[asset_id]["end_min"])
                self.assertEqual(rows[asset_id]["downtime_min"], 600)
        self.assertIsNone(rows["f2"]["restore_min"])
        self.assertIsNone(sched["makespan_min"])
        self.assertEqual(sched["unknown_recovery"], ["a", "f2"])
        self.assertEqual(sched["unrecovered"], ["a", "f2"])
        self.assertEqual(sched["priority"], ["f1", "f2"])
        self.assertEqual(sched["downtime_minutes"], 1230)
        self.assertEqual(sched["critical_downtime_minutes"], 1230)
        self.assertEqual(
            [point["minute"] for point in sched["timeline"]], [0, 30, 600]
        )
        self.assertEqual(sched["timeline"][-1]["down"], ["a", "f2"])

    def test_priority_criticality_then_asset_id(self):
        inv = make_inventory(
            [("b-low", 1), ("a-low", 1), ("z-high", 5), ("m-high", 5)],
            [],
        )
        scenario = make_scenario(
            inv, ["b-low", "a-low", "z-high", "m-high"], duration_min=600
        )
        times = recovery_times(**{
            "b-low": 10, "a-low": 10, "z-high": 10, "m-high": 10,
        })
        sched = recovery_plan(inv, scenario, times, crews=1)["crew_schedule"]["baseline"]
        self.assertEqual(sched["priority"], ["m-high", "z-high", "a-low", "b-low"])
        rows = {row["asset_id"]: row for row in sched["assets"]}
        self.assertEqual(rows["m-high"]["start_min"], 0)
        self.assertEqual(rows["z-high"]["start_min"], 10)
        self.assertEqual(rows["a-low"]["start_min"], 20)
        self.assertEqual(rows["b-low"]["start_min"], 30)


class CrewPlanContractTests(unittest.TestCase):
    def test_plain_plan_is_unchanged_without_crews(self):
        inv = schedule_inventory()
        scenario = make_scenario(inv, ["f1", "f2", "f3"], duration_min=600)
        plan = recovery_plan(inv, scenario, schedule_times())
        self.assertEqual(set(plan), PLAIN_PLAN_KEYS)
        self.assertNotIn("crew_schedule", plan)
        self.assertEqual(set(plan["baseline"]), PLAIN_VARIANT_KEYS)
        self.assertEqual(plan["assumptions"], list(ASSUMPTIONS))
        self.assertIn("No repair sequencing or probability is modeled.", plan["assumptions"])

    def test_scenario_crews_builds_crew_block_and_interventions(self):
        inv = schedule_inventory()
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
            crews=1,
        )
        self.assertEqual(scenario["crews"], 1)
        plan = recovery_plan(inv, scenario, schedule_times())
        self.assertEqual(set(plan), PLAIN_PLAN_KEYS | {"crew_schedule"})
        self.assertEqual(plan["classification"], "SIMULATED")
        self.assertNotIn(
            "No repair sequencing or probability is modeled.", plan["assumptions"]
        )
        for assumption in CREW_ASSUMPTIONS:
            self.assertIn(assumption, plan["assumptions"])
        self.assertTrue(
            any("do not travel" in item for item in plan["assumptions"])
        )
        self.assertTrue(
            any("no skills" in item for item in plan["assumptions"])
        )
        self.assertTrue(
            any("probability" in item for item in plan["assumptions"])
        )
        block = plan["crew_schedule"]
        self.assertEqual(set(block), CREW_BLOCK_KEYS)
        self.assertEqual(block["crews"], 1)
        self.assertEqual(block["priority_rule"], CREW_PRIORITY_RULE)
        self.assertEqual(block["classification"], "SIMULATED")
        self.assertEqual(block["assumptions"], list(CREW_ASSUMPTIONS))
        self.assertEqual(block["baseline"]["crews"], 1)
        self.assertEqual(len(block["interventions"]), 1)
        row = block["interventions"][0]
        self.assertEqual(set(row), CREW_INTERVENTION_KEYS)
        self.assertEqual(row["id"], "protect-a")
        self.assertEqual(row["name"], "Protect A")
        self.assertEqual(row["type"], "protect")
        self.assertEqual(row["result"]["affected"], ["f1", "f2", "f3"])
        self.assertEqual(row["result"]["downtime_minutes"], 230)
        self.assertEqual(row["result"]["critical_downtime_minutes"], 120)
        self.assertEqual(row["result"]["downtime_delta_minutes"], 120)
        self.assertEqual(row["result"]["critical_downtime_delta_minutes"], 30)
        self.assertEqual(row["result"]["makespan_min"], 110)
        # The plain variant result stays unlimited and unchanged.
        plain_iv = plan["interventions"][0]
        self.assertEqual(plain_iv["result"]["downtime_minutes"], 110)
        self.assertEqual(plain_iv["result"]["critical_downtime_minutes"], 90)

    def test_crews_argument_overrides_and_validates(self):
        inv = schedule_inventory()
        scenario = make_scenario(inv, ["f1", "f2", "f3"], duration_min=600)
        plan = recovery_plan(inv, scenario, schedule_times(), crews=2)
        self.assertEqual(plan["crew_schedule"]["crews"], 2)
        self.assertEqual(plan["crew_schedule"]["baseline"]["makespan_min"], 60)
        self.assertNotIn("crews", scenario)

        with_crews = make_scenario(
            inv, ["f1", "f2", "f3"], duration_min=600, crews=1
        )
        override = recovery_plan(inv, with_crews, schedule_times(), crews=2)
        self.assertEqual(override["crew_schedule"]["crews"], 2)
        self.assertEqual(
            recovery_plan(
                inv, with_crews, schedule_times()
            )["crew_schedule"]["crews"],
            1,
        )

        for bad in (True, False, 0, 17, -1, 2.5, "2", None):
            if bad is None:
                continue
            with self.subTest(crews=bad):
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, scenario, schedule_times(), crews=bad)
                self.assertIn("crews", str(ctx.exception))
                self.assertIn("1..16", str(ctx.exception))
        for bad in (True, 0, 17, 2.5, "2"):
            with self.subTest(scenario_crews=bad):
                raw = {
                    "id": "bad-crews",
                    "failures": ["f1"],
                    "interventions": [],
                    "crews": bad,
                }
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, raw, schedule_times())
                self.assertIn("crews", str(ctx.exception))

    def test_deterministic_bytes_and_no_mutation(self):
        inv = schedule_inventory()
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
            crews=2,
        )
        times = schedule_times()
        scenario_before = copy.deepcopy(scenario)
        times_before = copy.deepcopy(times)
        first = recovery_plan(inv, scenario, times)
        second = recovery_plan(inv, scenario, times)
        reordered = recovery_plan(
            inv, scenario, {key: times[key] for key in reversed(list(times))}
        )
        dump = lambda obj: json.dumps(
            obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        self.assertEqual(dump(first), dump(second))
        self.assertEqual(dump(first), dump(reordered))
        self.assertEqual(json.loads(dump(first)), first)
        self.assertEqual(scenario, scenario_before)
        self.assertEqual(times, times_before)
        self.assertEqual(first["crew_schedule"]["crews"], 2)

    def test_unknown_direct_with_no_failed_assets_makespan_zero(self):
        inv = schedule_inventory()
        scenario = make_scenario(
            inv,
            ["f1"],
            [
                {
                    "id": "prevent-f1",
                    "name": "Prevent F1",
                    "type": "prevent",
                    "assets": ["f1"],
                }
            ],
            duration_min=600,
            crews=2,
        )
        plan = recovery_plan(inv, scenario, schedule_times())
        sched = plan["crew_schedule"]["baseline"]
        self.assertEqual(sched["failed"], ["f1"])
        prevented = plan["crew_schedule"]["interventions"][0]["result"]
        self.assertEqual(prevented["failed"], [])
        self.assertEqual(prevented["makespan_min"], 0)
        self.assertEqual(prevented["downtime_minutes"], 0)
        self.assertEqual(prevented["priority"], [])
        self.assertEqual(prevented["assets"], [])


class CrewScenarioSchemaTests(unittest.TestCase):
    def scenario_data(self, **overrides):
        data = {
            "id": "crew-schema",
            "name": "Crew schema",
            "description": "Crew schema test.",
            "failures": ["f"],
            "interventions": [],
        }
        data.update(overrides)
        return data

    def test_optional_crews_is_canonical_when_present(self):
        inv = make_inventory([("f", 5)], [])
        without = parse_scenario(self.scenario_data(), inv, "s.json")
        self.assertNotIn("crews", without)
        with_crews = parse_scenario(self.scenario_data(crews=4), inv, "s.json")
        self.assertEqual(with_crews["crews"], 4)
        self.assertEqual(parse_scenario(self.scenario_data(crews=1), inv)["crews"], 1)
        self.assertEqual(parse_scenario(self.scenario_data(crews=16), inv)["crews"], 16)

    def test_invalid_crews_and_unknown_keys_rejected(self):
        inv = make_inventory([("f", 5)], [])
        for bad in (True, False, 0, 17, -1, 2.5, "2", None):
            with self.subTest(crews=bad):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(
                        self.scenario_data(crews=bad), inv, "custom.json"
                    )
                message = str(ctx.exception)
                self.assertIn("custom.json", message)
                self.assertIn("crews", message)
                self.assertIn("1..16", message)
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(self.scenario_data(crew=2), inv, "custom.json")
        self.assertIn("unknown field", str(ctx.exception))
        self.assertIn("crew", str(ctx.exception))


class CrewCliTests(unittest.TestCase):
    def make_root(self, tmp, scenario=None):
        root = Path(tmp)
        feeds = root / "feeds"
        (feeds / "scenarios").mkdir(parents=True)
        for name in ("assets.csv", "dependencies.csv", "recovery.csv"):
            shutil.copyfile(REPO / "feeds" / name, feeds / name)
        if scenario is not None:
            path = feeds / "scenarios" / "multi.json"
            path.write_text(json.dumps(scenario), encoding="utf-8")
        return root

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / "recovery.py"), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=30,
        )

    def scenario(self):
        return {
            "id": "multi",
            "name": "Multiple failures",
            "duration_min": 1200,
            "failures": ["vpn-hub", "office-fiber", "edge-gw-01"],
            "interventions": [],
        }

    def test_cli_crews_option_json_and_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp, self.scenario())
            path = root / "feeds" / "scenarios" / "multi.json"
            res1 = self.run_cli(
                "--root", str(root), "--scenario", str(path), "--json"
            )
            self.assertEqual(res1.returncode, 0, res1.stderr)
            payload1 = json.loads(res1.stdout)
            self.assertEqual(payload1["scenario_id"], "multi")
            self.assertEqual(payload1["crew_schedule"]["crews"], 1)
            self.assertEqual(
                payload1["crew_schedule"]["baseline"]["makespan_min"], 1020
            )
            res2 = self.run_cli(
                "--root",
                str(root),
                "--scenario",
                str(path),
                "--crews",
                "2",
                "--json",
            )
            self.assertEqual(res2.returncode, 0, res2.stderr)
            payload2 = json.loads(res2.stdout)
            self.assertEqual(payload2["crew_schedule"]["crews"], 2)
            self.assertEqual(
                payload2["crew_schedule"]["baseline"]["makespan_min"], 720
            )
            self.assertNotIn("scenarios", payload2)
            text = self.run_cli(
                "--root", str(root), "--scenario", str(path), "--crews", "2"
            )
            self.assertEqual(text.returncode, 0, text.stderr)
            self.assertIn("multi:", text.stdout)
            self.assertIn("crews=2", text.stdout)
            self.assertIn("makespan=720m", text.stdout)
            self.assertNotIn("Traceback", text.stderr)

    def test_cli_all_scenarios_and_clean_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp, self.scenario())
            res_all = self.run_cli("--root", str(root), "--json")
            self.assertEqual(res_all.returncode, 0, res_all.stderr)
            payload = json.loads(res_all.stdout)
            self.assertEqual(list(payload), ["scenarios"])
            self.assertEqual([row["scenario_id"] for row in payload["scenarios"]], ["multi"])
            self.assertEqual(
                payload["scenarios"][0]["crew_schedule"]["crews"], 1
            )

            bad_range = self.run_cli(
                "--root", str(root), "--scenario",
                str(root / "feeds" / "scenarios" / "multi.json"),
                "--crews", "17",
            )
            self.assertEqual(bad_range.returncode, 1)
            self.assertIn("recovery: error:", bad_range.stderr)
            self.assertIn("crews", bad_range.stderr)
            self.assertNotIn("Traceback", bad_range.stderr)

            missing = self.run_cli(
                "--root", str(root), "--scenario",
                str(root / "feeds" / "scenarios" / "missing.json"),
            )
            self.assertEqual(missing.returncode, 1)
            self.assertIn("recovery: error:", missing.stderr)
            self.assertNotIn("Traceback", missing.stderr)

            empty_root = self.make_root(Path(tmp) / "empty")
            empty = self.run_cli("--root", str(empty_root), "--json")
            self.assertEqual(empty.returncode, 0, empty.stderr)
            self.assertEqual(json.loads(empty.stdout), {"scenarios": []})

    def test_board_cli_crews_option(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            web = root / "web"
            web.mkdir()
            for name in ("shell.html", "app.css", "app.js"):
                shutil.copyfile(REPO / "web" / name, web / name)
            demo_data.generate(root, parse_now(NOW), seed=1)
            res = subprocess.run(
                [
                    sys.executable,
                    str(REPO / "board.py"),
                    "--root",
                    str(root),
                    "--now",
                    NOW,
                    "--crews",
                    "3",
                ],
                capture_output=True,
                text=True,
                cwd=str(REPO),
                timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            board = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            for scenario in board["scenarios"]:
                self.assertEqual(
                    scenario["recovery"]["crew_schedule"]["crews"], 3
                )


class CrewBoardUiTests(unittest.TestCase):
    def make_demo_root(self, tmp):
        root = Path(tmp)
        web = root / "web"
        web.mkdir(parents=True)
        for name in ("shell.html", "app.css", "app.js"):
            shutil.copyfile(REPO / "web" / name, web / name)
        demo_data.generate(root, parse_now(NOW), seed=1)
        return root

    def test_board_contract_and_wall_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_demo_root(tmp)
            build(root, now=NOW)
            board = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            wall_html = (root / "web" / "wall.html").read_text(encoding="utf-8")
            wall = json.loads(wall_text)
            self.assertTrue(board["scenarios"])
            for scenario in board["scenarios"]:
                self.assertEqual(
                    set(scenario),
                    {
                        "id",
                        "name",
                        "description",
                        "duration_min",
                        "failures",
                        "classification",
                        "baseline",
                        "interventions",
                        "best_intervention",
                        "assumptions",
                        "recovery",
                        "ranked",
                    },
                )
                recovery = scenario["recovery"]
                self.assertEqual(
                    set(recovery), PLAIN_PLAN_KEYS | {"crew_schedule"}
                )
                block = recovery["crew_schedule"]
                self.assertEqual(set(block), CREW_BLOCK_KEYS)
                self.assertEqual(block["crews"], 1)
                self.assertEqual(block["classification"], "SIMULATED")
                self.assertEqual(block["assumptions"], list(CREW_ASSUMPTIONS))
                self.assertEqual(block["priority_rule"], CREW_PRIORITY_RULE)
                for variant, plain in [
                    (block["baseline"], recovery["baseline"]),
                    *[
                        (row["result"], plain_row["result"])
                        for row, plain_row in zip(
                            block["interventions"], recovery["interventions"]
                        )
                    ],
                ]:
                    self.assertEqual(set(variant), CREW_VARIANT_KEYS | {"cost"})
                    self.assertEqual(variant["cost"]["classification"], "SIMULATED")
                    for row in variant["assets"]:
                        self.assertEqual(set(row), CREW_ASSET_KEYS)
                    self.assertEqual(
                        variant["downtime_delta_minutes"],
                        variant["downtime_minutes"]
                        - plain["downtime_minutes"],
                    )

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
            for text in (wall_text, wall_html):
                for key in (
                    "crew_schedule",
                    "crews",
                    "priority_rule",
                    "makespan_min",
                    "start_min",
                    "end_min",
                    "downtime_delta_minutes",
                    "critical_downtime_delta_minutes",
                    "asset_hours_delta",
                    "critical_asset_hours_delta",
                    "recovery",
                ):
                    self.assertNotIn(f'"{key}"', text, key)
                for asset in board["assets"]:
                    self.assertNotIn(asset["id"], text)

            build(root, now=NOW, crews=2)
            board2 = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            for scenario in board2["scenarios"]:
                self.assertEqual(
                    scenario["recovery"]["crew_schedule"]["crews"], 2
                )

    def test_static_ui_crew_schedule_block(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in (
            "function normCrewAsset(",
            "function normCrewVariant(",
            "function normCrewSchedule(",
            "function crewScheduleBlock(",
            "crew_schedule: normCrewSchedule(r.crew_schedule)",
            "crewScheduleBlock(sc.recovery)",
            "CREW SCHEDULE",
            "MAKESPAN ",
            "SCHEDULED CRITICAL DOWNTIME ",
            "CRITICAL ASSET-HOURS ",
            "DELAY VS UNLIMITED ",
            "CREWS DO NOT TRAVEL",
            "NO SKILLS OR PROBABILITY",
            "ONE ASSET = ONE CREW FOR restore_min",
            "assumptionBlock(cs.assumptions, true)",
            "NO CREW SCHEDULE",
        ):
            self.assertIn(token, js, token)
        for token in (
            ".crew-block",
            ".crew-head",
            ".crew-note",
            ".crew-rule",
            ".crew-wrap",
            ".crew-table",
            ".crew-task-row",
            ".crew-iv",
        ):
            self.assertIn(token, css, token)
        for token in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "fetch(",
        ):
            self.assertNotIn(token, js, token)
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1
        )[0]
        for token in (
            "crewScheduleBlock",
            "crew_schedule",
            "normCrewSchedule",
            "normCrewAsset",
            "CREW SCHEDULE",
            "MAKESPAN",
            "crews",
            "makespan",
        ):
            self.assertNotIn(token, wall_block, token)


if __name__ == "__main__":
    unittest.main()
