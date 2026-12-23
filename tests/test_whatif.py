"""Offline tests for the What-If Laboratory engine, scenarios and CLI."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.inventory import Asset, Dependency, Inventory, load_inventory
from watchpost.whatif import (
    ASSUMPTIONS,
    ScenarioError,
    evaluate_scenario,
    load_scenario_file,
    load_scenarios,
    parse_scenario,
    simulate,
)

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


def base_inventory():
    return make_inventory(
        [("f", 5), ("a", 4), ("b", 4), ("c", 2), ("iso", 1)],
        [("a", "f"), ("b", "f"), ("c", "a")],
    )


def scenario_data(**overrides):
    data = {
        "id": "fiber-cut",
        "name": "Fiber cut",
        "description": "Primary circuit fails.",
        "failures": ["f"],
        "interventions": [
            {
                "id": "protect-a",
                "name": "Protect A",
                "type": "protect",
                "assets": ["a"],
                "assumption": "A stays up.",
            }
        ],
    }
    data.update(overrides)
    return data


class ParseScenarioTests(unittest.TestCase):
    def test_valid_scenario_is_canonical(self):
        inv = base_inventory()
        data = scenario_data(
            failures=["f", "a"],
            interventions=[
                {
                    "id": "p",
                    "name": "Patch both",
                    "type": "prevent",
                    "assets": ["f"],
                }
            ],
        )
        original = copy.deepcopy(data)
        parsed = parse_scenario(data, inv, "test.json")
        self.assertEqual(data, original)
        self.assertEqual(
            parsed,
            {
                "id": "fiber-cut",
                "name": "Fiber cut",
                "description": "Primary circuit fails.",
                "duration_min": 720,
                "failures": ["a", "f"],
                "interventions": [
                    {
                        "id": "p",
                        "name": "Patch both",
                        "type": "prevent",
                        "assets": ["f"],
                        "assumption": "",
                    }
                ],
            },
        )

    def test_description_is_optional(self):
        data = scenario_data()
        del data["description"]
        parsed = parse_scenario(data, base_inventory())
        self.assertEqual(parsed["description"], "")
        self.assertEqual(parsed["duration_min"], 720)

    def test_duration_min_default_and_valid_values(self):
        inv = base_inventory()
        self.assertEqual(parse_scenario(scenario_data(), inv)["duration_min"], 720)
        for value in (15, 240, 720, 43200):
            with self.subTest(value=value):
                parsed = parse_scenario(
                    scenario_data(duration_min=value), inv, "test.json"
                )
                self.assertEqual(parsed["duration_min"], value)

    def test_duration_min_invalid_values(self):
        inv = base_inventory()
        for value in (True, False, 14, 43201, 0, -5, 720.0, "720", None):
            with self.subTest(value=value):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(
                        scenario_data(duration_min=value), inv, "custom.json"
                    )
                message = str(ctx.exception)
                self.assertIn("custom.json", message)
                self.assertIn("duration_min", message)

    def test_slug_and_text_field_errors(self):
        inv = base_inventory()
        long_name = "n" * 121
        cases = [
            (scenario_data(id="Bad"), "id"),
            (scenario_data(id="-bad"), "id"),
            (scenario_data(id=""), "id"),
            (scenario_data(id="a" * 49), "id"),
            (scenario_data(id=5), "id"),
            (scenario_data(name=""), "name"),
            (scenario_data(name="   "), "name"),
            (scenario_data(name=long_name), "name"),
            (scenario_data(name=3), "name"),
            (scenario_data(description="d" * 501), "description"),
            (scenario_data(description=5), "description"),
        ]
        for data, field in cases:
            with self.subTest(field=field, value=data.get(field)):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(data, inv, "custom.json")
                message = str(ctx.exception)
                self.assertIn("custom.json", message)
                self.assertIn(field, message)

    def test_missing_required_fields_name_filename_and_field(self):
        inv = base_inventory()
        for field in ("id", "name", "failures", "interventions"):
            data = scenario_data()
            del data[field]
            with self.subTest(field=field):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(data, inv, "missing.json")
                message = str(ctx.exception)
                self.assertIn("missing.json", message)
                self.assertIn(field, message)
                self.assertIn("missing required", message)

    def test_failure_list_errors(self):
        inv = base_inventory()
        cases = [
            ("bad type", "f"),
            ("empty", []),
            ("too many", ["f"] * 21),
            ("unknown asset", ["ghost"]),
            ("duplicate", ["f", "f"]),
            ("item type", ["f", 3]),
        ]
        for label, failures in cases:
            with self.subTest(label=label):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(scenario_data(failures=failures), inv, "s.json")
                message = str(ctx.exception)
                self.assertIn("s.json", message)
                self.assertIn("failures", message)

    def test_intervention_schema_errors(self):
        inv = base_inventory()
        good = scenario_data()["interventions"][0]
        cases = [
            ("not a list", {"id": "x"}),
            ("too many", [dict(good, id=f"i{n}") for n in range(13)]),
            ("not an object", ["nope"]),
            ("duplicate id", [dict(good), dict(good)]),
            ("unknown type", [dict(good, type="ignore")]),
            ("type not string", [dict(good, type=2)]),
            ("unknown asset", [dict(good, assets=["ghost"])]),
            ("empty assets", [dict(good, assets=[])]),
            ("duplicate assets", [dict(good, assets=["a", "a"])]),
            ("too many assets", [dict(good, assets=["a"] * 51)]),
            (
                "prevent outside failures",
                [dict(good, type="prevent", assets=["a"])],
            ),
            (
                "protect in failures",
                [dict(good, type="protect", assets=["f"])],
            ),
            ("empty intervention id", [dict(good, id="")]),
            ("empty intervention name", [dict(good, name="")]),
            ("long assumption", [dict(good, assumption="x" * 301)]),
            ("assumption type", [dict(good, assumption=4)]),
            ("unknown intervention field", [dict(good, extra="x")]),
        ]
        for label, interventions in cases:
            with self.subTest(label=label):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(
                        scenario_data(interventions=interventions), inv, "s.json"
                    )
                message = str(ctx.exception)
                self.assertIn("s.json", message)
                self.assertIn("interventions", message)

    def test_missing_intervention_fields_name_filename_and_field(self):
        inv = base_inventory()
        for field in ("id", "name", "type", "assets"):
            item = scenario_data()["interventions"][0]
            del item[field]
            with self.subTest(field=field):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(
                        scenario_data(interventions=[item]), inv, "s.json"
                    )
                message = str(ctx.exception)
                self.assertIn("s.json", message)
                self.assertIn("interventions[0]", message)
                self.assertIn(field, message)

    def test_unknown_top_level_fields_and_non_object_rejected(self):
        inv = base_inventory()
        with self.assertRaises(ScenarioError) as ctx:
            parse_scenario(scenario_data(extra=1), inv, "s.json")
        self.assertIn("s.json", str(ctx.exception))
        self.assertIn("extra", str(ctx.exception))
        for data in ([], "x", None):
            with self.subTest(data=data):
                with self.assertRaises(ScenarioError) as ctx:
                    parse_scenario(data, inv, "s.json")
                self.assertIn("s.json", str(ctx.exception))


class SimulateTests(unittest.TestCase):
    def test_basic_propagation_rows_and_counts(self):
        inv = base_inventory()
        result = simulate(inv, ["f"])
        self.assertEqual(result["classification"], "SIMULATED")
        self.assertEqual(result["failed"], ["f"])
        self.assertEqual(result["prevented"], [])
        self.assertEqual(result["protected"], [])
        self.assertEqual(
            result["impacted"],
            [
                {
                    "asset_id": "a",
                    "depth": 1,
                    "path": ["f", "a"],
                    "criticality": 4,
                    "via": ["f"],
                },
                {
                    "asset_id": "b",
                    "depth": 1,
                    "path": ["f", "b"],
                    "criticality": 4,
                    "via": ["f"],
                },
                {
                    "asset_id": "c",
                    "depth": 2,
                    "path": ["f", "a", "c"],
                    "criticality": 2,
                    "via": ["f"],
                },
            ],
        )
        self.assertEqual(result["affected"], ["a", "b", "c", "f"])
        self.assertEqual(result["affected_count"], 4)
        self.assertEqual(result["impacted_count"], 3)
        self.assertEqual(result["critical_affected"], 3)
        self.assertEqual(result["max_depth"], 2)
        self.assertEqual(result["spofs"], ["f"])
        self.assertEqual(
            set(result),
            {
                "failed",
                "prevented",
                "protected",
                "impacted",
                "affected",
                "affected_count",
                "impacted_count",
                "critical_affected",
                "max_depth",
                "spofs",
                "classification",
            },
        )

    def test_protect_skips_and_does_not_propagate(self):
        inv = base_inventory()
        result = simulate(inv, ["f"], protect=["a"])
        self.assertEqual(result["failed"], ["f"])
        self.assertEqual(result["protected"], ["a"])
        self.assertEqual(
            [row["asset_id"] for row in result["impacted"]], ["b"]
        )
        self.assertEqual(result["affected"], ["b", "f"])
        self.assertEqual(result["affected_count"], 2)
        self.assertEqual(result["critical_affected"], 2)
        self.assertEqual(result["max_depth"], 1)

    def test_prevent_removes_active_failures_and_protected_ignores_failures(self):
        inv = base_inventory()
        result = simulate(inv, ["f"], prevent=["f"], protect=["f"])
        self.assertEqual(result["failed"], [])
        self.assertEqual(result["prevented"], ["f"])
        self.assertEqual(result["protected"], [])
        self.assertEqual(result["impacted"], [])
        self.assertEqual(result["affected"], [])
        self.assertEqual(result["affected_count"], 0)
        self.assertEqual(result["critical_affected"], 0)
        self.assertEqual(result["max_depth"], 0)

        still_active = simulate(inv, ["f"], protect=["f"])
        self.assertEqual(still_active["protected"], [])
        self.assertEqual(still_active["failed"], ["f"])
        self.assertEqual(still_active["affected_count"], 4)

    def test_multiple_sources_merge_via_and_pick_lexicographic_shortest_path(self):
        inv = make_inventory(
            [("s1", 1), ("s2", 1), ("a", 2), ("b", 2), ("c", 5), ("x", 3)],
            [
                ("a", "s1"),
                ("b", "s1"),
                ("c", "a"),
                ("c", "b"),
                ("x", "s1"),
                ("x", "s2"),
            ],
        )
        result = simulate(inv, ["s2", "s1"])
        self.assertEqual(result["failed"], ["s1", "s2"])
        rows = {row["asset_id"]: row for row in result["impacted"]}
        self.assertEqual(rows["x"]["path"], ["s1", "x"])
        self.assertEqual(rows["x"]["depth"], 1)
        self.assertEqual(rows["x"]["via"], ["s1", "s2"])
        self.assertEqual(rows["c"]["path"], ["s1", "a", "c"])
        self.assertEqual(rows["c"]["depth"], 2)
        self.assertEqual(rows["c"]["via"], ["s1"])
        self.assertEqual(
            [row["asset_id"] for row in result["impacted"]],
            ["x", "a", "b", "c"],
        )
        self.assertEqual(result["affected_count"], 6)
        self.assertEqual(result["critical_affected"], 1)

    def test_shortest_path_prefers_depth_then_path(self):
        inv = make_inventory(
            [("s1", 1), ("s2", 1), ("a", 2), ("c", 2)],
            [("a", "s1"), ("c", "a"), ("c", "s2")],
        )
        result = simulate(inv, ["s1", "s2"])
        row = next(row for row in result["impacted"] if row["asset_id"] == "c")
        self.assertEqual(row["depth"], 1)
        self.assertEqual(row["path"], ["s2", "c"])
        self.assertEqual(row["via"], ["s1", "s2"])

    def test_unknown_ids_are_ignored(self):
        inv = base_inventory()
        result = simulate(inv, ["f", "ghost"], protect=["ghost"], prevent=["ghost"])
        self.assertEqual(result["failed"], ["f"])
        self.assertEqual(result["prevented"], [])
        self.assertEqual(result["protected"], [])
        self.assertEqual(result["affected_count"], 4)
        empty = simulate(inv, ["ghost"])
        self.assertEqual(empty["affected"], [])
        self.assertEqual(empty["affected_count"], 0)
        self.assertEqual(empty["impacted"], [])

    def test_cycles_are_safe_and_active_failures_can_reach_through_each_other(self):
        inv = make_inventory(
            [("a", 3), ("b", 3), ("c", 4)],
            [("a", "b"), ("b", "a"), ("c", "b")],
        )
        single = simulate(inv, ["a"])
        self.assertEqual(
            [(row["asset_id"], row["depth"]) for row in single["impacted"]],
            [("b", 1), ("c", 2)],
        )
        both = simulate(inv, ["a", "b"])
        rows = {row["asset_id"]: row for row in both["impacted"]}
        self.assertEqual(rows["c"]["depth"], 1)
        self.assertEqual(rows["c"]["path"], ["b", "c"])
        self.assertEqual(rows["c"]["via"], ["a", "b"])
        self.assertEqual(both["affected"], ["a", "b", "c"])

    def test_criticality_and_spof_account_for_failed_assets(self):
        inv = base_inventory()
        result = simulate(inv, ["iso"])
        self.assertEqual(result["affected"], ["iso"])
        self.assertEqual(result["critical_affected"], 0)
        self.assertEqual(result["spofs"], [])


class EvaluateScenarioTests(unittest.TestCase):
    def test_reductions_best_selection_and_shape(self):
        inv = base_inventory()
        scenario = parse_scenario(
            scenario_data(
                interventions=[
                    {
                        "id": "protect-a",
                        "name": "Protect A",
                        "type": "protect",
                        "assets": ["a"],
                        "assumption": "A stays up.",
                    },
                    {
                        "id": "prevent-f",
                        "name": "Prevent F",
                        "type": "prevent",
                        "assets": ["f"],
                    },
                ]
            ),
            inv,
        )
        result = evaluate_scenario(inv, scenario)
        self.assertEqual(result["id"], "fiber-cut")
        self.assertEqual(result["duration_min"], 720)
        self.assertEqual(result["classification"], "SIMULATED")
        self.assertEqual(result["failures"], ["f"])
        self.assertEqual(result["assumptions"], list(ASSUMPTIONS))
        self.assertEqual(result["baseline"]["affected_count"], 4)
        self.assertEqual(result["baseline"]["critical_affected"], 3)
        rows = result["interventions"]
        self.assertEqual(rows[0]["reduction"], {"affected": 2, "critical": 1})
        self.assertEqual(rows[0]["assets"], ["a"])
        self.assertEqual(rows[0]["assumption"], "A stays up.")
        self.assertFalse(rows[0]["best"])
        self.assertTrue(rows[0]["result"]["protected"] == ["a"])
        self.assertEqual(rows[1]["reduction"], {"affected": 4, "critical": 3})
        self.assertEqual(rows[1]["assumption"], "")
        self.assertEqual(rows[1]["result"]["prevented"], ["f"])
        self.assertTrue(rows[1]["best"])
        self.assertEqual(result["best_intervention"], "prevent-f")

    def test_tie_keeps_earliest_input_order(self):
        inv = base_inventory()
        scenario = parse_scenario(
            scenario_data(
                interventions=[
                    {
                        "id": "first",
                        "name": "First",
                        "type": "prevent",
                        "assets": ["f"],
                    },
                    {
                        "id": "second",
                        "name": "Second",
                        "type": "prevent",
                        "assets": ["f"],
                    },
                ]
            ),
            inv,
        )
        result = evaluate_scenario(inv, scenario)
        self.assertEqual(result["best_intervention"], "first")
        self.assertTrue(result["interventions"][0]["best"])
        self.assertFalse(result["interventions"][1]["best"])

    def test_evaluate_includes_scenario_duration_min(self):
        inv = base_inventory()
        scenario = parse_scenario(scenario_data(duration_min=240), inv)
        result = evaluate_scenario(inv, scenario)
        self.assertEqual(result["duration_min"], 240)

    def test_no_positive_reduction_has_no_best(self):
        inv = base_inventory()
        scenario = parse_scenario(
            scenario_data(
                interventions=[
                    {
                        "id": "protect-iso",
                        "name": "Protect isolated asset",
                        "type": "protect",
                        "assets": ["iso"],
                    }
                ]
            ),
            inv,
        )
        result = evaluate_scenario(inv, scenario)
        self.assertEqual(
            result["interventions"][0]["reduction"], {"affected": 0, "critical": 0}
        )
        self.assertFalse(result["interventions"][0]["best"])
        self.assertIsNone(result["best_intervention"])

        empty = parse_scenario(scenario_data(interventions=[]), inv)
        empty_result = evaluate_scenario(inv, empty)
        self.assertEqual(empty_result["interventions"], [])
        self.assertIsNone(empty_result["best_intervention"])

    def test_model_output_has_no_internal_asset_fields(self):
        inv = base_inventory()
        scenario = parse_scenario(scenario_data(), inv)
        result = evaluate_scenario(inv, scenario)
        forbidden = {
            "owner",
            "location",
            "software",
            "indicators",
            "tags",
            "cves",
            "source",
        }
        seen: set[str] = set()

        def walk(value):
            if isinstance(value, dict):
                seen.update(value)
                for item in value.values():
                    walk(item)
            elif isinstance(value, list):
                for item in value:
                    walk(item)

        walk(result)
        self.assertFalse(seen & forbidden)


class LoadScenarioTests(unittest.TestCase):
    def test_load_scenario_file_and_errors(self):
        inv = base_inventory()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = root / "good.json"
            good.write_text(json.dumps(scenario_data()), encoding="utf-8")
            parsed = load_scenario_file(good, inv)
            self.assertEqual(parsed["id"], "fiber-cut")

            with self.assertRaises(ScenarioError) as ctx:
                load_scenario_file(root / "missing.json", inv)
            self.assertIn("missing.json", str(ctx.exception))

            bad_json = root / "bad.json"
            bad_json.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ScenarioError) as ctx:
                load_scenario_file(bad_json, inv)
            message = str(ctx.exception)
            self.assertIn("bad.json", message)
            self.assertIn("invalid JSON", message)

            bad_schema = root / "schema.json"
            bad_schema.write_text(
                json.dumps(scenario_data(failures=["ghost"])), encoding="utf-8"
            )
            with self.assertRaises(ScenarioError) as ctx:
                load_scenario_file(bad_schema, inv)
            message = str(ctx.exception)
            self.assertIn("schema.json", message)
            self.assertIn("ghost", message)

            bad_utf8 = root / "utf8.json"
            bad_utf8.write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(ScenarioError) as ctx:
                load_scenario_file(bad_utf8, inv)
            self.assertIn("utf8.json", str(ctx.exception))

    def test_load_scenarios_missing_dir_empty_and_sorted(self):
        inv = base_inventory()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(load_scenarios(root, inv), [])

            directory = root / "feeds" / "scenarios"
            directory.mkdir(parents=True)
            (directory / "b.json").write_text(
                json.dumps(scenario_data(id="second")), encoding="utf-8"
            )
            (directory / "a.json").write_text(
                json.dumps(scenario_data(id="first")), encoding="utf-8"
            )
            (directory / "notes.txt").write_text("ignore", encoding="utf-8")
            loaded = load_scenarios(root, inv)
            self.assertEqual([item["id"] for item in loaded], ["first", "second"])

            (directory / "c.json").write_text("{bad", encoding="utf-8")
            with self.assertRaises(ScenarioError) as ctx:
                load_scenarios(root, inv)
            self.assertIn("c.json", str(ctx.exception))


class SeedScenarioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inventory = load_inventory(REPO)
        cls.scenarios = load_scenarios(REPO, cls.inventory)
        cls.by_id = {scenario["id"]: scenario for scenario in cls.scenarios}

    def test_seed_scenarios_load_in_order(self):
        self.assertEqual(
            [scenario["id"] for scenario in self.scenarios],
            ["fiber-cut", "vpn-exploit"],
        )

    def test_fiber_cut_scenario(self):
        scenario = self.by_id["fiber-cut"]
        self.assertEqual(scenario["duration_min"], 720)
        self.assertEqual(scenario["failures"], ["office-fiber"])
        self.assertGreaterEqual(len(scenario["interventions"]), 2)
        self.assertLessEqual(len(scenario["interventions"]), 3)
        result = evaluate_scenario(self.inventory, scenario)
        baseline = result["baseline"]
        self.assertEqual(baseline["affected_count"], 8)
        self.assertEqual(baseline["critical_affected"], 6)
        self.assertEqual(baseline["impacted_count"], 7)
        self.assertEqual(baseline["max_depth"], 2)
        self.assertEqual(
            baseline["spofs"], ["internal-db", "office-fiber", "vpn-hub"]
        )
        impacted_ids = {row["asset_id"] for row in baseline["impacted"]}
        for row in result["interventions"]:
            self.assertEqual(row["type"], "protect")
            self.assertTrue(set(row["assets"]) <= impacted_ids, row["id"])
            self.assertGreater(row["reduction"]["affected"], 0, row["id"])
            self.assertGreater(row["reduction"]["critical"], 0, row["id"])
            self.assertTrue(row["assumption"])
        self.assertEqual(result["best_intervention"], "priority-path")
        self.assertEqual(
            [row["id"] for row in result["interventions"] if row["best"]],
            ["priority-path"],
        )

    def test_vpn_exploit_scenario(self):
        scenario = self.by_id["vpn-exploit"]
        self.assertEqual(scenario["duration_min"], 240)
        self.assertEqual(scenario["failures"], ["vpn-hub"])
        result = evaluate_scenario(self.inventory, scenario)
        baseline = result["baseline"]
        self.assertEqual(
            [row["asset_id"] for row in baseline["impacted"]], ["forgejo"]
        )
        self.assertEqual(baseline["affected_count"], 2)
        self.assertEqual(baseline["critical_affected"], 2)
        rows = {row["id"]: row for row in result["interventions"]}
        self.assertEqual(rows["patch-vpn"]["reduction"], {"affected": 2, "critical": 2})
        self.assertEqual(rows["patch-vpn"]["type"], "prevent")
        self.assertEqual(rows["cut-path"]["reduction"], {"affected": 1, "critical": 1})
        self.assertEqual(rows["cut-path"]["type"], "protect")
        self.assertEqual(result["best_intervention"], "patch-vpn")


class WhatIfCliTests(unittest.TestCase):
    def make_root(self, tmp, scenarios=None):
        root = Path(tmp)
        feeds = root / "feeds"
        (feeds / "scenarios").mkdir(parents=True)
        for name in ("assets.csv", "dependencies.csv"):
            shutil.copyfile(REPO / "feeds" / name, feeds / name)
        for filename, data in (scenarios or {}).items():
            text = data if isinstance(data, str) else json.dumps(data)
            (feeds / "scenarios" / filename).write_text(text, encoding="utf-8")
        return root

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / "whatif.py"), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=30,
        )

    def test_json_single_scenario(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(
                tmp,
                {
                    "fiber-cut.json": json.loads(
                        (REPO / "feeds" / "scenarios" / "fiber-cut.json").read_text(
                            encoding="utf-8"
                        )
                    )
                },
            )
            path = root / "feeds" / "scenarios" / "fiber-cut.json"
            res = self.run_cli("--root", str(root), "--scenario", str(path), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertIsInstance(payload, dict)
            self.assertEqual(payload["id"], "fiber-cut")
            self.assertEqual(payload["duration_min"], 720)
            self.assertEqual(payload["baseline"]["affected_count"], 8)
            self.assertEqual(payload["best_intervention"], "priority-path")
            self.assertNotIn("scenarios", payload)

    def test_json_all_scenarios(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(
                tmp,
                {
                    "fiber-cut.json": json.loads(
                        (REPO / "feeds" / "scenarios" / "fiber-cut.json").read_text(
                            encoding="utf-8"
                        )
                    ),
                    "vpn-exploit.json": json.loads(
                        (REPO / "feeds" / "scenarios" / "vpn-exploit.json").read_text(
                            encoding="utf-8"
                        )
                    ),
                },
            )
            res = self.run_cli("--root", str(root), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(list(payload), ["scenarios"])
            self.assertEqual(
                [item["id"] for item in payload["scenarios"]],
                ["fiber-cut", "vpn-exploit"],
            )

    def test_text_mode_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(
                tmp,
                {
                    "fiber-cut.json": json.loads(
                        (REPO / "feeds" / "scenarios" / "fiber-cut.json").read_text(
                            encoding="utf-8"
                        )
                    )
                },
            )
            path = root / "feeds" / "scenarios" / "fiber-cut.json"
            res = self.run_cli("--root", str(root), "--scenario", str(path))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(
                "fiber-cut: baseline affected=8 critical=6 horizon=720m", res.stdout
            )
            self.assertIn("backup-link (protect): reduction affected=2 critical=2", res.stdout)
            self.assertIn("priority-path (protect): reduction affected=5 critical=5 [best]", res.stdout)
            self.assertIn("best: priority-path", res.stdout)
            self.assertNotIn("Traceback", res.stderr)

    def test_empty_scenarios_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp, {})
            res_json = self.run_cli("--root", str(root), "--json")
            self.assertEqual(res_json.returncode, 0, res_json.stderr)
            self.assertEqual(json.loads(res_json.stdout), {"scenarios": []})
            res_text = self.run_cli("--root", str(root))
            self.assertEqual(res_text.returncode, 0, res_text.stderr)
            self.assertIn("no scenarios", res_text.stdout)

    def test_errors_are_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(
                tmp,
                {
                    "bad.json": "{not json",
                    "schema.json": scenario_data(failures=["ghost"]),
                },
            )
            cases = [
                ([str(root / "feeds" / "scenarios" / "bad.json")], "bad.json"),
                ([str(root / "feeds" / "scenarios" / "schema.json")], "ghost"),
                ([str(root / "feeds" / "scenarios" / "missing.json")], "missing.json"),
            ]
            for paths, expected in cases:
                with self.subTest(expected=expected):
                    res = self.run_cli("--root", str(root), "--scenario", *paths, "--json")
                    self.assertEqual(res.returncode, 1)
                    self.assertEqual(res.stdout, "")
                    self.assertTrue(res.stderr.startswith("whatif: error: "), res.stderr)
                    self.assertIn(expected, res.stderr)
                    self.assertNotIn("Traceback", res.stderr)

    def test_invalid_inventory_is_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "assets.csv").write_text("id,name\n", encoding="utf-8")
            res = self.run_cli("--root", str(root), "--json")
            self.assertEqual(res.returncode, 1)
            self.assertTrue(res.stderr.startswith("whatif: error: "), res.stderr)
            self.assertNotIn("Traceback", res.stderr)


if __name__ == "__main__":
    unittest.main()
