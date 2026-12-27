"""Offline tests for hour-by-hour spread over feeds/access.csv."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.attackpath import AccessEdge, parse_access_csv
from watchpost.inventory import Asset, Dependency, Inventory, load_inventory
from watchpost.spread import (
    ASSUMPTIONS,
    DEFAULT_HOURS,
    DEFAULT_WEIGHT_HOURS,
    MAX_HOURS,
    TECHNIQUE_WEIGHT_HOURS,
    SpreadError,
    edge_weight_hours,
    spread_over_time,
)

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


def sample_edges():
    return parse_access_csv(
        "from,to,technique,reason,source\n"
        "s,a,T1190,exploit portal,test\n"
        "a,b,T1021.004,ssh hop,test\n"
        "b,c,T1078,valid accounts,test\n"
        "c,d,T1021,remote service,test\n",
        "access.csv",
    )


def sample_inventory():
    return make_inventory(
        [("s", 5), ("a", 4), ("b", 3), ("c", 4), ("d", 2)]
    )


class TestSpreadRoadmapContract(unittest.TestCase):
    """The five ROADMAP contract tests for Spread over time."""

    def test_hour_zero_equals_current_state(self):
        inv = sample_inventory()
        edges = sample_edges()
        result = spread_over_time(inv, edges, ["s"], hours=72)
        snap0 = result["snapshots"][0]
        self.assertEqual(snap0["hour"], 0)
        self.assertEqual(snap0["affected"], ["s"])
        self.assertEqual(snap0["affected_count"], 1)
        self.assertEqual(snap0["critical_affected"], 1)
        self.assertEqual(snap0["new_affected"], ["s"])
        zero = spread_over_time(inv, edges, ["s"], hours=0)
        self.assertEqual(zero["snapshots"], [snap0])

    def test_affected_count_never_falls(self):
        inv = sample_inventory()
        edges = sample_edges()
        for interventions in (
            (),
            (
                {
                    "id": "protect-a",
                    "name": "Protect A",
                    "type": "protect",
                    "assets": ["a"],
                    "apply_hour": 2,
                },
            ),
        ):
            with self.subTest(interventions=interventions):
                result = spread_over_time(
                    inv, edges, ["s"], hours=72, interventions=interventions
                )
                snapshots = result["snapshots"]
                self.assertEqual(len(snapshots), 73)
                previous = set()
                previous_count = 0
                previous_critical = 0
                for snap in snapshots:
                    current = set(snap["affected"])
                    self.assertTrue(previous <= current)
                    self.assertGreaterEqual(snap["affected_count"], previous_count)
                    self.assertGreaterEqual(
                        snap["critical_affected"], previous_critical
                    )
                    self.assertEqual(snap["affected_count"], len(snap["affected"]))
                    previous = current
                    previous_count = snap["affected_count"]
                    previous_critical = snap["critical_affected"]

    def test_24_hour_run_equals_first_24_hours_of_72(self):
        inv = sample_inventory()
        edges = sample_edges()
        intervention = {
            "id": "protect-a",
            "name": "Protect A",
            "type": "protect",
            "assets": ["a"],
        }
        for interventions in ((), (intervention,)):
            with self.subTest(interventions=interventions):
                run24 = spread_over_time(
                    inv,
                    edges,
                    ["s"],
                    hours=24,
                    interventions=interventions,
                    apply_hour=0,
                )
                run72 = spread_over_time(
                    inv,
                    edges,
                    ["s"],
                    hours=72,
                    interventions=interventions,
                    apply_hour=0,
                )
                self.assertEqual(len(run24["snapshots"]), 25)
                self.assertEqual(run24["snapshots"], run72["snapshots"][:25])

    def test_applying_intervention_twice_equals_once(self):
        inv = sample_inventory()
        edges = sample_edges()
        intervention = {
            "id": "protect-a",
            "name": "Block A",
            "type": "protect",
            "assets": ["a"],
            "assumption": "A stays up.",
        }
        once = spread_over_time(
            inv, edges, ["s"], hours=24, interventions=[intervention]
        )
        twice = spread_over_time(
            inv,
            edges,
            ["s"],
            hours=24,
            interventions=[intervention, copy.deepcopy(intervention)],
        )
        self.assertEqual(json.dumps(once, sort_keys=True), json.dumps(twice, sort_keys=True))
        self.assertEqual(len(once["interventions"]), 1)
        self.assertEqual(len(twice["interventions"]), 1)
        self.assertEqual(once["snapshots"][-1]["affected"], ["s"])

    def test_two_runs_on_same_input_give_same_bytes(self):
        inv = sample_inventory()
        edges = sample_edges()
        interventions = [
            {
                "id": "protect-a",
                "name": "Block A",
                "type": "protect",
                "assets": ["a"],
                "apply_hour": 2,
            },
            {
                "id": "prevent-s",
                "name": "Prevent S",
                "type": "prevent",
                "assets": ["s"],
                "apply_hour": 1,
            },
        ]

        def run_bytes():
            result = spread_over_time(
                inv, edges, ["s"], hours=72, interventions=interventions
            )
            return json.dumps(
                result, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")

        self.assertEqual(run_bytes(), run_bytes())


class TestSpreadModel(unittest.TestCase):
    def test_weighted_movement_hours_and_weights_are_not_probabilities(self):
        inv = sample_inventory()
        result = spread_over_time(inv, sample_edges(), ["s"], hours=72)
        self.assertEqual(result["classification"], "SIMULATED")
        self.assertEqual(result["hours"], 72)
        self.assertEqual(result["entries"], ["s"])
        by_hour = {
            snap["hour"]: snap for snap in result["snapshots"] if snap["new_affected"]
        }
        self.assertEqual(sorted(by_hour), [0, 1, 3, 9, 11])
        self.assertEqual(by_hour[0]["affected"], ["s"])
        self.assertEqual(by_hour[1]["new_affected"], ["a"])
        self.assertEqual(by_hour[3]["new_affected"], ["b"])
        self.assertEqual(by_hour[9]["new_affected"], ["c"])
        self.assertEqual(by_hour[11]["new_affected"], ["d"])
        self.assertEqual(result["snapshots"][-1]["affected"], ["a", "b", "c", "d", "s"])
        self.assertEqual(result["summary"]["affected_count"], 5)
        self.assertEqual(result["summary"]["critical_affected"], 3)
        self.assertEqual(result["summary"]["first_spread_hour"], 1)
        self.assertEqual(result["summary"]["new_after_hour_zero"], 4)

        weights = result["weights"]
        self.assertEqual(weights["unit"], "hours")
        self.assertIn("not probabilities", weights["note"].lower())
        self.assertEqual(weights["by_technique"], dict(sorted(TECHNIQUE_WEIGHT_HOURS.items())))
        self.assertEqual(weights["default_hours"], DEFAULT_WEIGHT_HOURS)
        self.assertTrue(
            any("not probabilities" in line.lower() for line in result["assumptions"])
        )
        self.assertEqual(result["assumptions"], list(ASSUMPTIONS))
        self.assertEqual(edge_weight_hours("T1190"), 1)
        self.assertEqual(edge_weight_hours("T1021.004"), 2)
        self.assertEqual(edge_weight_hours("T1021.999"), 2)
        self.assertEqual(edge_weight_hours("T1078.001"), 6)
        self.assertEqual(edge_weight_hours("T9999"), DEFAULT_WEIGHT_HOURS)
        self.assertEqual(edge_weight_hours(None), DEFAULT_WEIGHT_HOURS)

    def test_snapshot_and_result_shape(self):
        result = spread_over_time(sample_inventory(), sample_edges(), ["s"], hours=2)
        self.assertEqual(
            set(result),
            {
                "classification",
                "hours",
                "entries",
                "apply_hour",
                "interventions",
                "weights",
                "snapshots",
                "summary",
                "assumptions",
            },
        )
        self.assertEqual(len(result["snapshots"]), 3)
        for snap in result["snapshots"]:
            self.assertEqual(
                set(snap),
                {"hour", "affected", "affected_count", "critical_affected", "new_affected"},
            )
        self.assertEqual(
            set(result["summary"]),
            {
                "entry_count",
                "affected_count",
                "critical_affected",
                "new_after_hour_zero",
                "first_spread_hour",
            },
        )

    def test_unknown_entries_ignored_and_empty_state_kept(self):
        inv = sample_inventory()
        result = spread_over_time(inv, sample_edges(), ["ghost", "s", "s"], hours=0)
        self.assertEqual(result["entries"], ["s"])
        self.assertEqual(result["snapshots"][0]["affected"], ["s"])
        empty = spread_over_time(inv, sample_edges(), ["ghost"], hours=2)
        self.assertEqual(empty["entries"], [])
        self.assertEqual(len(empty["snapshots"]), 3)
        self.assertTrue(all(s["affected"] == [] for s in empty["snapshots"]))
        self.assertIsNone(empty["summary"]["first_spread_hour"])

    def test_cycles_are_safe(self):
        inv = make_inventory([("s", 5), ("a", 3), ("b", 3)])
        edges = parse_access_csv(
            "from,to,technique,reason,source\n"
            "s,a,T1190,,test\n"
            "a,b,T1021,,test\n"
            "b,a,T1021,,test\n",
            "access.csv",
        )
        result = spread_over_time(inv, edges, ["s"], hours=6)
        self.assertEqual(result["snapshots"][-1]["affected"], ["a", "b", "s"])
        self.assertEqual(result["summary"]["first_spread_hour"], 1)

    def test_intervention_protect_blocks_spread_at_hour_zero(self):
        inv = sample_inventory()
        intervention = {
            "id": "protect-a",
            "name": "Protect A",
            "type": "protect",
            "assets": ["a"],
            "assumption": "A stays up.",
        }
        result = spread_over_time(
            inv, sample_edges(), ["s"], hours=72, interventions=[intervention]
        )
        self.assertEqual(result["snapshots"][-1]["affected"], ["s"])
        self.assertEqual(result["interventions"][0]["id"], "protect-a")
        self.assertEqual(result["interventions"][0]["apply_hour"], 0)

    def test_prevent_removes_entry_at_hour_zero(self):
        inv = sample_inventory()
        intervention = {
            "id": "patch-s",
            "name": "Patch S",
            "type": "prevent",
            "assets": ["s"],
        }
        result = spread_over_time(
            inv, sample_edges(), ["s"], hours=72, interventions=[intervention]
        )
        self.assertTrue(all(s["affected"] == [] for s in result["snapshots"]))
        self.assertEqual(result["summary"]["affected_count"], 0)

    def test_intervention_applied_at_chosen_hour(self):
        inv = sample_inventory()
        edges = sample_edges()
        cases = [
            (
                {"type": "protect", "assets": ["a"], "apply_hour": 1},
                ["s"],
            ),
            (
                {"type": "protect", "assets": ["a"], "apply_hour": 2},
                ["a", "s"],
            ),
            (
                {"type": "protect", "assets": ["b"], "apply_hour": 4},
                ["a", "b", "s"],
            ),
            (
                {"type": "prevent", "assets": ["s"], "apply_hour": 1},
                ["s"],
            ),
        ]
        for intervention, expected in cases:
            with self.subTest(intervention=intervention):
                result = spread_over_time(
                    inv,
                    edges,
                    ["s"],
                    hours=12,
                    interventions=[intervention],
                )
                self.assertEqual(result["snapshots"][-1]["affected"], expected)
                self.assertEqual(result["interventions"][0]["apply_hour"], intervention["apply_hour"])

    def test_global_apply_hour_is_used_when_intervention_has_none(self):
        inv = sample_inventory()
        intervention = {"id": "cut", "name": "Cut B", "type": "protect", "assets": ["b"]}
        at_zero = spread_over_time(
            inv, sample_edges(), ["s"], hours=12, interventions=[intervention], apply_hour=0
        )
        at_two = spread_over_time(
            inv, sample_edges(), ["s"], hours=12, interventions=[intervention], apply_hour=2
        )
        at_four = spread_over_time(
            inv, sample_edges(), ["s"], hours=12, interventions=[intervention], apply_hour=4
        )
        self.assertEqual(at_zero["snapshots"][-1]["affected"], ["a", "s"])
        self.assertEqual(at_two["snapshots"][-1]["affected"], ["a", "s"])
        self.assertEqual(at_four["snapshots"][-1]["affected"], ["a", "b", "s"])

    def test_intervention_apply_hour_after_horizon_has_no_effect(self):
        inv = sample_inventory()
        intervention = {"type": "protect", "assets": ["a"], "apply_hour": 48}
        result = spread_over_time(
            inv, sample_edges(), ["s"], hours=24, interventions=[intervention]
        )
        baseline = spread_over_time(inv, sample_edges(), ["s"], hours=24)
        self.assertEqual(result["snapshots"], baseline["snapshots"])

    def test_unknown_intervention_assets_are_ignored(self):
        inv = sample_inventory()
        intervention = {
            "id": "ghost-cut",
            "name": "Ghost",
            "type": "protect",
            "assets": ["ghost"],
        }
        result = spread_over_time(
            inv, sample_edges(), ["s"], hours=12, interventions=[intervention]
        )
        baseline = spread_over_time(inv, sample_edges(), ["s"], hours=12)
        self.assertEqual(result["snapshots"], baseline["snapshots"])
        self.assertEqual(result["interventions"][0]["assets"], [])

    def test_validation_errors(self):
        inv = sample_inventory()
        edges = sample_edges()
        bad_hours = [True, False, -1, MAX_HOURS + 1, 1.5, "72", None]
        for value in bad_hours:
            with self.subTest(hours=value):
                with self.assertRaises(SpreadError) as ctx:
                    spread_over_time(inv, edges, ["s"], hours=value)
                self.assertIn("hours", str(ctx.exception))
        for value in (0, 1, 24, DEFAULT_HOURS, MAX_HOURS):
            with self.subTest(valid_hours=value):
                result = spread_over_time(inv, edges, ["s"], hours=value)
                self.assertEqual(len(result["snapshots"]), value + 1)
        for value in (True, -1, MAX_HOURS + 1, 1.5, "0", None):
            with self.subTest(apply_hour=value):
                with self.assertRaises(SpreadError) as ctx:
                    spread_over_time(
                        inv, edges, ["s"], hours=12, apply_hour=value
                    )
                self.assertIn("apply_hour", str(ctx.exception))

    def test_intervention_validation_errors(self):
        inv = sample_inventory()
        edges = sample_edges()
        good = {"id": "cut", "name": "Cut", "type": "protect", "assets": ["a"]}
        cases = [
            ("not list", {"type": "protect"}),
            ("not object", ["x"]),
            ("missing type", [{k: v for k, v in good.items() if k != "type"}]),
            ("bad type", [dict(good, type="ignore")]),
            ("type not string", [dict(good, type=2)]),
            ("missing assets", [{k: v for k, v in good.items() if k != "assets"}]),
            ("assets not list", [dict(good, assets="a")]),
            ("assets empty", [dict(good, assets=[])]),
            ("asset item type", [dict(good, assets=["a", 2])]),
            ("bad apply_hour", [dict(good, apply_hour=True)]),
            ("bad apply_hour range", [dict(good, apply_hour=-1)]),
            ("bad name", [dict(good, name=2)]),
            ("bad assumption", [dict(good, assumption=2)]),
            (
                "duplicate id different effect",
                [good, dict(good, type="prevent", assets=["s"])],
            ),
        ]
        for label, interventions in cases:
            with self.subTest(label=label):
                with self.assertRaises(SpreadError):
                    spread_over_time(
                        inv, edges, ["s"], hours=24, interventions=interventions
                    )

    def test_interventions_sorted_and_deduplicated(self):
        inv = sample_inventory()
        interventions = [
            {"id": "z", "name": "Z", "type": "protect", "assets": ["a"], "apply_hour": 1},
            {"id": "a", "name": "A", "type": "protect", "assets": ["b"], "apply_hour": 0},
            {"id": "z", "name": "Z", "type": "protect", "assets": ["a"], "apply_hour": 1},
        ]
        result = spread_over_time(
            inv, sample_edges(), ["s"], hours=12, interventions=interventions
        )
        self.assertEqual(
            [(row["id"], row["apply_hour"]) for row in result["interventions"]],
            [("a", 0), ("z", 1)],
        )

    def test_mapping_and_object_edges_accepted_and_validated(self):
        inv = sample_inventory()
        edges = [
            {"from": "s", "to": "a", "technique": "T1190"},
            AccessEdge("a", "b", "T1021.004"),
            AccessEdge("b", "ghost", "T1078"),
            AccessEdge("s", "s", "T1078"),
            {"from": "s", "to": "b", "technique": None},
        ]
        result = spread_over_time(inv, edges, ["s"], hours=4)
        self.assertEqual(result["snapshots"][-1]["affected"], ["a", "b", "s"])
        with self.assertRaises(SpreadError):
            spread_over_time({"assets": "bad"}, edges, ["s"], hours=4)

    def test_no_internal_asset_fields_leak(self):
        result = spread_over_time(sample_inventory(), sample_edges(), ["s"], hours=12)
        forbidden = {
            "owner",
            "location",
            "software",
            "packages",
            "cpes",
            "indicators",
            "tags",
            "cves",
            "asns",
            "source",
        }
        seen = set()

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


class TestSpreadCli(unittest.TestCase):
    def make_root(self, tmp):
        root = Path(tmp)
        feeds = root / "feeds"
        feeds.mkdir(parents=True)
        for name in ("assets.csv", "dependencies.csv", "access.csv"):
            shutil.copyfile(REPO / "feeds" / name, feeds / name)
        scenario = root / "scenario.json"
        scenario.write_text(
            json.dumps(
                {
                    "id": "vpn-exploit",
                    "name": "VPN hub exploited",
                    "failures": ["vpn-hub"],
                    "interventions": [
                        {
                            "id": "patch-vpn",
                            "name": "Patch VPN",
                            "type": "prevent",
                            "assets": ["vpn-hub"],
                        },
                        {
                            "id": "cut-path",
                            "name": "Cut path",
                            "type": "protect",
                            "assets": ["forgejo"],
                        },
                    ],
                }
            ),
            encoding="utf-8",
        )
        return root, scenario

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / "spread.py"), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=30,
        )

    def test_json_single_entry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _scenario = self.make_root(tmp)
            res = self.run_cli(
                "--root", str(root), "--entry", "vpn-hub", "--hours", "24", "--json"
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["classification"], "SIMULATED")
            self.assertEqual(payload["hours"], 24)
            self.assertEqual(payload["entries"], ["vpn-hub"])
            self.assertEqual(payload["snapshots"][-1]["affected_count"], 5)
            self.assertEqual(payload["summary"]["first_spread_hour"], 6)
            self.assertNotIn("scenarios", payload)

    def test_scenario_mode_and_apply_hour(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scenario = self.make_root(tmp)
            res = self.run_cli(
                "--root",
                str(root),
                "--scenario",
                str(scenario),
                "--apply-hour",
                "0",
                "--hours",
                "24",
                "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["scenario_id"], "vpn-exploit")
            self.assertEqual(payload["classification"], "SIMULATED")
            self.assertEqual(payload["base"]["snapshots"][-1]["affected_count"], 5)
            rows = {row["id"]: row for row in payload["interventions"]}
            self.assertEqual(rows["patch-vpn"]["result"]["snapshots"][-1]["affected_count"], 0)
            self.assertEqual(rows["cut-path"]["result"]["snapshots"][-1]["affected"], ["vpn-hub"])
            self.assertNotIn("best_intervention", payload)
            self.assertEqual(payload["apply_hour"], 0)

    def test_text_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _scenario = self.make_root(tmp)
            res = self.run_cli(
                "--root", str(root), "--entry", "vpn-hub", "--hours", "12"
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("spread: entries=1 hours=12", res.stdout)
            self.assertIn("first_spread=6", res.stdout)
            self.assertIn("T+6H", res.stdout)
            self.assertNotIn("Traceback", res.stderr)

    def test_clean_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, _scenario = self.make_root(tmp)
            cases = [
                (["--root", str(root), "--entry", "vpn-hub", "--hours", "999"], "hours"),
                (["--root", str(root), "--entry", "vpn-hub", "--apply-hour", "-1"], "apply_hour"),
                (["--root", str(root)], "no entries"),
                (["--root", str(root), "--scenario", str(root / "missing.json")], "missing.json"),
            ]
            for args, expected in cases:
                with self.subTest(args=args):
                    res = self.run_cli(*args)
                    self.assertEqual(res.returncode, 1)
                    self.assertEqual(res.stdout, "")
                    self.assertTrue(res.stderr.startswith("spread: error: "), res.stderr)
                    self.assertIn(expected, res.stderr)
                    self.assertNotIn("Traceback", res.stderr)


class TestSpreadBoardAndUi(unittest.TestCase):
    def build_board(self, root: Path) -> dict:
        from tools import demo_data
        from watchpost.aggregate import build, parse_now

        web = root / "web"
        web.mkdir(parents=True)
        for name in ("shell.html", "app.css", "app.js"):
            shutil.copyfile(REPO / "web" / name, web / name)
        demo_data.generate(root, parse_now(NOW), seed=1)
        build(root, now=NOW)
        return json.loads((root / "data" / "board.json").read_text(encoding="utf-8"))

    def test_board_spread_matches_correlated_state_and_wall_omits_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            board = self.build_board(root)
            spread = board["spread"]
            self.assertEqual(spread["classification"], "SIMULATED")
            self.assertEqual(spread["hours"], 72)
            self.assertEqual(len(spread["snapshots"]), 73)
            entries = sorted({row["asset_id"] for row in board["correlations"]})
            self.assertEqual(spread["entries"], entries)
            self.assertEqual(spread["snapshots"][0]["affected"], entries)
            self.assertEqual(spread["snapshots"][1]["new_affected"], ["internal-app"])
            self.assertEqual(spread["snapshots"][2]["new_affected"], ["mail-relay"])
            self.assertEqual(spread["snapshots"][6]["new_affected"], ["forgejo"])
            self.assertEqual(spread["summary"]["affected_count"], 10)
            self.assertEqual(spread["summary"]["critical_affected"], 9)
            self.assertEqual(spread["summary"]["first_spread_hour"], 1)
            self.assertIn("not probabilities", spread["weights"]["note"].lower())
            summary = board["spread_summary"]
            self.assertEqual(
                set(summary),
                {
                    "hours",
                    "entries",
                    "affected",
                    "critical_affected",
                    "new_after_hour_zero",
                    "first_spread_hour",
                },
            )
            self.assertEqual(summary["hours"], 72)
            self.assertEqual(summary["entries"], len(entries))
            self.assertEqual(summary["affected"], 10)
            self.assertEqual(summary["critical_affected"], 9)

            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            wall = json.loads(wall_text)
            self.assertNotIn("spread", wall)
            for key in (
                "spread",
                "spread_summary",
                "snapshots",
                "new_affected",
                "weights",
                "first_spread_hour",
            ):
                self.assertNotIn(f'"{key}"', wall_text, key)
            for asset_id in entries:
                self.assertNotIn(f'"{asset_id}"', wall_text)

    def test_ui_and_docs_static_contract(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        docs = (REPO / "docs" / "SPREAD.md").read_text(encoding="utf-8")
        for token in (
            "function normSpreadSnapshot(",
            "function normSpread(",
            "function spreadBlock(",
            "Array.isArray(WP.spread.snapshots)",
            "WP.spread",
            "SPREAD OVER TIME",
            "NOT PROBABILITIES",
            "HOUR 0 = CURRENT STATE",
            "feeds/access.csv",
            "NO SPREAD TIMELINE",
            "spreadSummary.affected_count",
            "spreadSummary.critical_affected",
            "spreadBlock()",
            "SIMULATED",
        ):
            self.assertIn(token, js, token)
        for token in (
            ".spread-block",
            ".spread-head",
            ".spread-note",
            ".spread-entries",
            ".spread-wrap",
            ".spread-table",
            ".spread-row",
            ".spread-hour",
            ".spread-new",
        ):
            self.assertIn(token, css, token)
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1
        )[0]
        for token in (
            "spread",
            "normSpread",
            "spreadBlock",
            "spreadSummary",
            "snapshots",
            "first_spread_hour",
            "apply_hour",
            "new_affected",
        ):
            self.assertNotIn(token, wall_block, token)
        for token in (
            "SIMULATED",
            "not probabilities",
            "72",
            "Hour 0",
            "feeds/access.csv",
            "apply_hour",
            "spread_over_time",
            "tools/spread.py",
        ):
            self.assertIn(token, docs)
        self.assertIn("spread", (REPO / "docs" / "CONSEQUENCE.md").read_text(encoding="utf-8").lower())


if __name__ == "__main__":
    unittest.main()
