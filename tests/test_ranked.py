"""Offline tests for ranked interventions over the spread model."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.attackpath import parse_access_csv
from watchpost.inventory import Asset, Dependency, Inventory
from watchpost.spread import (
    ASSUMPTIONS,
    DEFAULT_BUDGET,
    DEFAULT_HOURS,
    MAX_BUDGET,
    SpreadError,
    rank_interventions,
    spread_effect,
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


def fork_inventory():
    # Two routes from s to c: s->a->c (3h) and s->b->c (8h).
    return make_inventory(
        [("s", 5), ("a", 4), ("b", 3), ("c", 4)]
    )


def fork_edges():
    return parse_access_csv(
        "from,to,technique,reason,source\n"
        "s,a,T1190,exploit portal,test\n"
        "a,c,T1021,remote hop,test\n"
        "s,b,T1078,valid accounts,test\n"
        "b,c,T1021,remote hop,test\n",
        "access.csv",
    )


def fork_interventions():
    return [
        {
            "id": "protect-a",
            "name": "Protect A",
            "type": "protect",
            "assets": ["a"],
            "apply_hour": 0,
        },
        {
            "id": "protect-b",
            "name": "Protect B",
            "type": "protect",
            "assets": ["b"],
            "apply_hour": 0,
        },
        {
            "id": "protect-c",
            "name": "Protect C",
            "type": "protect",
            "assets": ["c"],
            "apply_hour": 0,
        },
    ]


def split_inventory():
    return make_inventory(
        [("s", 5), ("a", 4), ("b", 3), ("x", 4), ("y", 3)]
    )


def split_edges():
    return parse_access_csv(
        "from,to,technique,reason,source\n"
        "s,a,T1190,exploit portal,test\n"
        "a,x,T1190,second hop,test\n"
        "s,b,T1190,exploit backup,test\n"
        "b,y,T1190,second hop,test\n",
        "access.csv",
    )


def brute_force_first(inventory, edges, entries, interventions, hours, apply_hour=0):
    baseline = spread_over_time(
        inventory, edges, entries, hours=hours, apply_hour=apply_hour
    )
    best_id = None
    best_key = (0, 0, 0, 0)
    for intervention in sorted(
        interventions,
        key=lambda row: (
            row.get("apply_hour", 0),
            row["type"],
            row["id"],
            tuple(sorted(row["assets"])),
            row["name"],
            row.get("assumption", ""),
        ),
    ):
        result = spread_over_time(
            inventory,
            edges,
            entries,
            hours=hours,
            interventions=[intervention],
            apply_hour=apply_hour,
        )
        effect = spread_effect(baseline, result)
        key = (
            effect["critical_reduction"],
            effect["affected_reduction"],
            effect["delay_hours"],
            effect["critical_delay_hours"],
        )
        if key > (0, 0, 0, 0) and key > best_key:
            best_key = key
            best_id = intervention["id"]
    return best_id


class TestRankedRoadmapContract(unittest.TestCase):
    """The ROADMAP contract tests for Ranked interventions."""

    def test_first_pick_equals_brute_force_on_small_graph(self):
        inv = fork_inventory()
        edges = fork_edges()
        interventions = fork_interventions()
        ranked = rank_interventions(
            inv,
            edges,
            ["s"],
            interventions=interventions,
            budget=3,
            hours=12,
        )
        expected = brute_force_first(inv, edges, ["s"], interventions, 12)
        self.assertEqual(expected, "protect-a")
        self.assertEqual(ranked["picks"][0]["id"], expected)

    def test_two_runs_on_same_input_give_same_bytes(self):
        inv = fork_inventory()
        edges = fork_edges()
        interventions = fork_interventions()

        def run_bytes():
            result = rank_interventions(
                inv,
                edges,
                ["s"],
                interventions=copy.deepcopy(interventions),
                budget=2,
                hours=12,
            )
            return json.dumps(
                result, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")

        self.assertEqual(run_bytes(), run_bytes())

    def test_ranked_picks_preserve_spread_contract(self):
        inv = fork_inventory()
        edges = fork_edges()
        ranked = rank_interventions(
            inv, edges, ["s"], interventions=fork_interventions(), budget=3, hours=72
        )
        chosen = [
            row for row in ranked["candidates"] if row["id"] in {
                pick["id"] for pick in ranked["picks"]
            }
        ]
        final = spread_over_time(inv, edges, ["s"], hours=72, interventions=chosen)
        self.assertEqual(final["snapshots"][0]["affected"], ["s"])
        self.assertEqual(final["snapshots"][0]["hour"], 0)
        previous = 0
        for snap in final["snapshots"]:
            self.assertGreaterEqual(snap["affected_count"], previous)
            previous = snap["affected_count"]
        run24 = spread_over_time(inv, edges, ["s"], hours=24, interventions=chosen)
        self.assertEqual(run24["snapshots"], final["snapshots"][:25])
        twice = spread_over_time(
            inv,
            edges,
            ["s"],
            hours=72,
            interventions=chosen + copy.deepcopy(chosen),
        )
        self.assertEqual(
            json.dumps(final, sort_keys=True), json.dumps(twice, sort_keys=True)
        )


class TestRankedSearch(unittest.TestCase):
    def test_delay_reward_ranks_when_nothing_stops_spread(self):
        inv = fork_inventory()
        edges = fork_edges()
        interventions = [
            {
                "id": "late-block-a",
                "name": "Contain A after compromise",
                "type": "protect",
                "assets": ["a"],
                "apply_hour": 2,
            },
            {
                "id": "noop-c",
                "name": "Protect C too late",
                "type": "protect",
                "assets": ["c"],
                "apply_hour": 12,
            },
        ]
        baseline = spread_over_time(inv, edges, ["s"], hours=12)
        delay_result = spread_over_time(
            inv, edges, ["s"], hours=12, interventions=[interventions[0]]
        )
        effect = spread_effect(baseline, delay_result)
        self.assertEqual(effect["affected_reduction"], 0)
        self.assertEqual(effect["critical_reduction"], 0)
        self.assertEqual(effect["delay_hours"], 5)
        self.assertEqual(
            delay_result["snapshots"][-1]["affected_count"],
            baseline["snapshots"][-1]["affected_count"],
        )
        ranked = rank_interventions(
            inv, edges, ["s"], interventions=interventions, budget=2, hours=12
        )
        self.assertEqual([pick["id"] for pick in ranked["picks"]], ["late-block-a"])
        self.assertEqual(ranked["picks"][0]["marginal"]["delay_hours"], 5)
        self.assertEqual(ranked["total"]["delay_hours"], 5)
        self.assertEqual(ranked["outcome"]["affected_count"], 4)
        self.assertEqual(ranked["outcome"]["unpicked_ids"], ["noop-c"])

    def test_rescores_after_each_pick_and_collapses_overlap(self):
        inv = split_inventory()
        edges = split_edges()
        interventions = [
            {
                "id": "a-only",
                "name": "Protect A",
                "type": "protect",
                "assets": ["a"],
            },
            {
                "id": "b-only",
                "name": "Protect B",
                "type": "protect",
                "assets": ["b"],
            },
            {
                "id": "both",
                "name": "Protect A and B",
                "type": "protect",
                "assets": ["a", "b"],
            },
        ]
        ranked = rank_interventions(
            inv, edges, ["s"], interventions=interventions, budget=2, hours=12
        )
        # "both" covers the two paths, so the single-path picks add nothing after it.
        self.assertEqual([pick["id"] for pick in ranked["picks"]], ["both"])
        self.assertEqual(ranked["picks"][0]["marginal"]["affected_reduction"], 4)
        self.assertEqual(ranked["outcome"]["remaining_budget"], 1)
        self.assertEqual(ranked["outcome"]["unpicked_ids"], ["a-only", "b-only"])

    def test_budget_picks_several_distinct_interventions(self):
        inv = split_inventory()
        edges = split_edges()
        interventions = [
            {
                "id": "a-only",
                "name": "Protect A",
                "type": "protect",
                "assets": ["a"],
            },
            {
                "id": "b-only",
                "name": "Protect B",
                "type": "protect",
                "assets": ["b"],
            },
        ]
        ranked = rank_interventions(
            inv, edges, ["s"], interventions=interventions, budget=2, hours=12
        )
        self.assertEqual(
            [pick["id"] for pick in ranked["picks"]], ["a-only", "b-only"]
        )
        self.assertEqual([pick["rank"] for pick in ranked["picks"]], [1, 2])
        self.assertEqual(ranked["budget"], 2)
        self.assertEqual(ranked["picks_count"], 2)
        self.assertEqual(ranked["outcome"]["remaining_budget"], 0)
        self.assertEqual(
            ranked["picks"][1]["marginal"]["affected_reduction"], 2
        )
        self.assertEqual(ranked["total"]["affected_reduction"], 4)

    def test_budget_zero_keeps_baseline_and_shape(self):
        inv = fork_inventory()
        edges = fork_edges()
        ranked = rank_interventions(
            inv, edges, ["s"], interventions=fork_interventions(), budget=0, hours=12
        )
        self.assertEqual(ranked["classification"], "SIMULATED")
        self.assertEqual(ranked["picks"], [])
        self.assertEqual(ranked["picks_count"], 0)
        self.assertEqual(ranked["budget"], 0)
        self.assertEqual(ranked["outcome"]["affected_count"], 4)
        self.assertEqual(
            ranked["outcome"]["unpicked_ids"], ["protect-a", "protect-b", "protect-c"]
        )
        self.assertEqual(ranked["total"]["affected_reduction"], 0)
        self.assertEqual(ranked["total"]["delay_hours"], 0)
        self.assertEqual(
            set(ranked),
            {
                "classification",
                "hours",
                "entries",
                "apply_hour",
                "budget",
                "picks_count",
                "candidates",
                "baseline",
                "picks",
                "outcome",
                "total",
                "weights",
                "assumptions",
            },
        )
        self.assertEqual(ranked["assumptions"][: len(ASSUMPTIONS)], list(ASSUMPTIONS))
        self.assertIn("not probabilities", ranked["weights"]["note"].lower())
        self.assertTrue(
            any("not probabilities" in line.lower() for line in ranked["assumptions"])
        )
        self.assertEqual(ranked["hours"], 12)
        self.assertEqual(ranked["apply_hour"], 0)

    def test_no_improvement_picks_nothing(self):
        inv = fork_inventory()
        edges = fork_edges()
        interventions = [
            {
                "id": "late-c",
                "name": "Protect C too late",
                "type": "protect",
                "assets": ["c"],
                "apply_hour": 12,
            }
        ]
        ranked = rank_interventions(
            inv, edges, ["s"], interventions=interventions, budget=2, hours=12
        )
        self.assertEqual(ranked["picks"], [])
        self.assertEqual(ranked["outcome"]["unpicked_ids"], ["late-c"])

    def test_duplicate_candidates_collapse_and_entry_order_is_irrelevant(self):
        inv = fork_inventory()
        edges = fork_edges()
        interventions = fork_interventions()
        base = rank_interventions(
            inv, edges, ["s"], interventions=interventions, budget=2, hours=12
        )
        shuffled = rank_interventions(
            inv,
            edges,
            ["s"],
            interventions=list(reversed(interventions))
            + [copy.deepcopy(interventions[0])],
            budget=2,
            hours=12,
        )
        self.assertEqual(
            json.dumps(base, sort_keys=True), json.dumps(shuffled, sort_keys=True)
        )
        self.assertEqual(len(shuffled["candidates"]), 3)

    def test_defaults_and_validation_errors(self):
        inv = fork_inventory()
        edges = fork_edges()
        default = rank_interventions(inv, edges, ["s"], interventions=fork_interventions())
        self.assertEqual(default["budget"], DEFAULT_BUDGET)
        self.assertEqual(default["hours"], DEFAULT_HOURS)
        for value in (True, False, -1, MAX_BUDGET + 1, 1.5, "2", None):
            with self.subTest(budget=value):
                with self.assertRaises(SpreadError) as ctx:
                    rank_interventions(
                        inv, edges, ["s"], interventions=fork_interventions(), budget=value
                    )
                self.assertIn("budget", str(ctx.exception))
        with self.assertRaises(SpreadError):
            rank_interventions(
                inv,
                edges,
                ["s"],
                interventions=[{"id": "bad", "type": "ignore", "assets": ["a"]}],
                budget=1,
            )
        with self.assertRaises(SpreadError) as ctx:
            rank_interventions(
                {"assets": "bad"}, edges, ["s"], interventions=fork_interventions()
            )
        self.assertIn("inventory", str(ctx.exception))


class TestRankedCli(unittest.TestCase):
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
            [sys.executable, str(REPO / "tools" / "ranked.py"), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=30,
        )

    def test_json_single_scenario_and_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scenario = self.make_root(tmp)
            res = self.run_cli(
                "--root",
                str(root),
                "--scenario",
                str(scenario),
                "--budget",
                "2",
                "--hours",
                "24",
                "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["scenario_id"], "vpn-exploit")
            self.assertEqual(payload["classification"], "SIMULATED")
            self.assertEqual(payload["budget"], 2)
            self.assertEqual(payload["hours"], 24)
            self.assertEqual(payload["picks"][0]["id"], "patch-vpn")
            self.assertEqual(payload["picks_count"], 1)
            self.assertEqual(payload["outcome"]["affected_count"], 0)

    def test_all_scenarios_text_and_clean_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, scenario = self.make_root(tmp)
            scenario_dir = root / "feeds" / "scenarios"
            scenario_dir.mkdir(parents=True)
            shutil.copyfile(scenario, scenario_dir / "vpn-exploit.json")
            res = self.run_cli("--root", str(root), "--budget", "1")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("ranked vpn-exploit:", res.stdout)
            self.assertIn("patch-vpn", res.stdout)
            self.assertIn("delay", res.stdout.lower())
            res_json = self.run_cli("--root", str(root), "--json")
            self.assertEqual(res_json.returncode, 0, res_json.stderr)
            payload = json.loads(res_json.stdout)
            self.assertEqual([row["scenario_id"] for row in payload["scenarios"]],
                             ["vpn-exploit"])
            cases = [
                (["--root", str(root), "--scenario", str(root / "missing.json")], "missing.json"),
                (["--root", str(root), "--budget", "-1"], "budget"),
                (["--root", str(root), "--hours", "999"], "hours"),
            ]
            for args, expected in cases:
                with self.subTest(args=args):
                    res = self.run_cli(*args)
                    self.assertEqual(res.returncode, 1)
                    self.assertEqual(res.stdout, "")
                    self.assertTrue(res.stderr.startswith("ranked: error: "), res.stderr)
                    self.assertIn(expected, res.stderr)
                    self.assertNotIn("Traceback", res.stderr)


class TestRankedBoardAndUi(unittest.TestCase):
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

    def test_board_ranked_scenario_and_wall_omits_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            board = self.build_board(root)
            scenarios = {row["id"]: row for row in board["scenarios"]}
            for scenario in scenarios.values():
                ranked = scenario["ranked"]
                self.assertEqual(ranked["classification"], "SIMULATED")
                self.assertEqual(ranked["hours"], 72)
                self.assertEqual(ranked["budget"], DEFAULT_BUDGET)
                self.assertIn("not probabilities", ranked["weights"]["note"].lower())
            vpn = scenarios["vpn-exploit"]["ranked"]
            self.assertEqual(vpn["picks"][0]["id"], "patch-vpn")
            self.assertEqual(vpn["picks_count"], 1)
            self.assertEqual(vpn["outcome"]["affected_count"], 0)
            fiber = scenarios["fiber-cut"]["ranked"]
            self.assertEqual(fiber["picks"], [])

            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            wall = json.loads(wall_text)
            self.assertNotIn("ranked", wall)
            for key in ("ranked", "picks", "delay_hours", "unpicked_ids", "marginal"):
                self.assertNotIn(f'"{key}"', wall_text, key)

    def test_ui_docs_and_wall_static_contract(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        docs = (REPO / "docs" / "SPREAD.md").read_text(encoding="utf-8")
        consequence = (REPO / "docs" / "CONSEQUENCE.md").read_text(encoding="utf-8")
        roadmap = (REPO / "ROADMAP.md").read_text(encoding="utf-8")
        for token in (
            "function normRankedEffect(",
            "function normRankedPick(",
            "function normRanked(",
            "function rankedBlock(",
            "ranked: normRanked(",
            "RANKED INTERVENTIONS",
            "DELAY H",
            "rankedBlock(sc.ranked)",
            "NOT PROBABILITIES",
            "SCORES RE-RUN AFTER EACH PICK",
        ):
            self.assertIn(token, js, token)
        for token in (
            ".ranked-block",
            ".ranked-head",
            ".ranked-note",
            ".ranked-wrap",
            ".ranked-table",
            ".ranked-row",
            ".ranked-rank",
            ".ranked-delay",
        ):
            self.assertIn(token, css, token)
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1
        )[0]
        for token in (
            "ranked",
            "normRanked",
            "rankedBlock",
            "delay_hours",
            "picks",
            "marginal",
            "unpicked_ids",
        ):
            self.assertNotIn(token, wall_block, token)
        for token in (
            "Ranked interventions",
            "rank_interventions",
            "budget",
            "delay",
            "tools/ranked.py",
            "SIMULATED",
            "not probabilities",
            "MAX_BUDGET",
        ):
            self.assertIn(token, docs, token)
        self.assertIn("ranked", consequence.lower())
        self.assertIn("Ranked interventions", roadmap)
        self.assertIn("shipped 2026-12-27", roadmap)


if __name__ == "__main__":
    unittest.main()
