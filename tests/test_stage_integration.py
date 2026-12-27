"""Stage 1/2/3 integration checks against the deterministic demo data."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import demo_data
from watchpost.aggregate import build, parse_now
from watchpost.consequence import ASSUMPTIONS

NOW = "2026-12-23T12:00:00Z"
REPO = Path(__file__).resolve().parent.parent


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


class TestStageIntegration(unittest.TestCase):
    def test_demo_asset_correlation_and_consequence_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            summary = build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            wall_text = (root / "data" / "wall.json").read_text()

            self.assertEqual(set(board["asset_summary"]),
                             {"total", "critical", "correlated_assets", "correlations", "by_kind", "spofs"})
            self.assertEqual(board["consequence_summary"]["events"], summary["assessments"])
            self.assertGreater(board["asset_summary"]["critical"], 0)
            self.assertGreater(len(board["asset_summary"]["spofs"]), 0)
            self.assertTrue(any(e["kind"] == "powered_by" for e in board["asset_edges"]))

            assets = {a["id"]: a for a in board["assets"]}
            vpn = assets["vpn-hub"]
            self.assertEqual(vpn["criticality"], 5)
            self.assertEqual(vpn["cves"], ["CVE-2026-12034"])
            self.assertIn("office-fiber", [d["id"] for d in vpn["dependencies"]])
            self.assertIn("forgejo", vpn["dependents"])
            impact_ids = {row["asset_id"] for row in vpn["impact"]}
            self.assertIn("forgejo", impact_ids)
            chain = next(row for row in vpn["impact"] if row["asset_id"] == "forgejo")
            self.assertEqual(chain["depth"], 1)
            self.assertEqual(chain["path"], ["vpn-hub", "forgejo"])
            fiber = assets["office-fiber"]
            fiber_impact = {row["asset_id"]: row for row in fiber["impact"]}
            self.assertIn("vpn-hub", fiber_impact)
            self.assertEqual(fiber_impact["forgejo"]["path"], ["office-fiber", "internal-db", "forgejo"])

            corr = {(c["asset_id"], c["event_id"]): c for c in board["correlations"]}
            self.assertIn(("vpn-hub", "CVE-2026-12034"), corr)
            self.assertEqual(corr[("vpn-hub", "CVE-2026-12034")]["rule"], "cve_explicit")
            self.assertEqual(corr[("vpn-hub", "CVE-2026-12034")]["classification"], "CORRELATED")
            self.assertEqual(corr[("vpn-hub", "CVE-2026-12034")]["confidence"], 0.95)
            self.assertTrue(corr[("vpn-hub", "CVE-2026-12034")]["prov"])
            self.assertIn(("edge-gw-01", "CVE-2026-11002"), corr)
            self.assertIn(("build-01", "demo-news-indicator"), corr)
            self.assertEqual(corr[("build-01", "demo-news-indicator")]["rule"], "indicator_match")
            self.assertEqual(corr[("build-01", "demo-news-indicator")]["confidence"], 0.80)
            self.assertIn(("office-fiber", "demo-fiber-cut"), corr)
            self.assertEqual(corr[("office-fiber", "demo-fiber-cut")]["rule"], "indicator_match")
            self.assertEqual(corr[("office-fiber", "demo-fiber-cut")]["confidence"], 0.80)

            items = {i["id"]: i for i in board["items"]}
            self.assertIn("vpn-hub", items["CVE-2026-12034"]["matched_assets"])
            self.assertEqual(items["CVE-2026-12034"]["classification"], "OBSERVED")
            self.assertTrue(items["demo-news-indicator"]["priv"])
            self.assertIn("build-01", items["demo-news-indicator"]["matched_assets"])
            self.assertTrue(items["demo-fiber-cut"]["priv"])
            self.assertIn("office-fiber", items["demo-fiber-cut"]["matched_assets"])

            assessments = {a["event_id"]: a for a in board["assessments"]}
            kev_assessment = assessments["CVE-2026-12034"]
            self.assertEqual(kev_assessment["classification"], "SIMULATED")
            self.assertIn("vpn-hub", kev_assessment["matched_assets"])
            impacted = {row["asset_id"] for row in kev_assessment["impacted"]}
            self.assertIn("forgejo", impacted)
            self.assertEqual(kev_assessment["assumptions"], list(ASSUMPTIONS))
            self.assertTrue(kev_assessment["evidence"])
            self.assertIn("office-fiber", board["asset_summary"]["spofs"])

            # Stage 3 attack paths: deterministic modeled movement over access.csv.
            self.assertGreater(len(board["attack_paths"]), 0)
            path_keys = {"entry", "target", "path", "techniques", "depth",
                         "target_criticality", "classification", "assumptions"}
            for row in board["attack_paths"]:
                self.assertEqual(set(row), path_keys)
                self.assertEqual(row["classification"], "SIMULATED")
                self.assertEqual(row["depth"], len(row["path"]) - 1)
                self.assertEqual(len(row["techniques"]), row["depth"])
                self.assertEqual(row["path"][0], row["entry"])
                self.assertEqual(row["path"][-1], row["target"])
                self.assertTrue(set(row["path"]) <= set(assets))
                for technique in row["techniques"]:
                    self.assertRegex(technique, r"^T\d{4}(\.\d{3})?$")
                self.assertTrue(row["assumptions"])
            self.assertEqual(set(board["attack_summary"]),
                             {"paths", "entries", "targets", "max_depth", "techniques"})
            self.assertEqual(board["attack_summary"]["paths"], len(board["attack_paths"]))

            # Stage 3 compound incidents: fiber cut groups with overlapping events.
            self.assertGreaterEqual(len(board["incidents"]), 1)
            inc = next(i for i in board["incidents"]
                       if "demo-fiber-cut" in i["event_ids"] and "demo-board-1" in i["event_ids"])
            self.assertEqual(inc["classification"], "INFERRED")
            self.assertTrue(inc["id"].startswith("INC-"))
            self.assertTrue(inc["basis"])
            self.assertIn("forgejo", inc["shared_assets"])
            self.assertTrue(inc["assumptions"])
            for event_row in inc["events"]:
                self.assertEqual(set(event_row), {
                    "event_id", "title", "ts", "hot", "category", "source",
                    "matched_assets", "impacted_assets",
                })
            self.assertEqual(set(board["incident_summary"]),
                             {"count", "events", "affected_assets", "max_depth"})
            self.assertEqual(board["incident_summary"]["count"], len(board["incidents"]))

            # Stage 4 What-If: scenarios compare baseline against interventions.
            scenarios = {row["id"]: row for row in board["scenarios"]}
            self.assertIn("fiber-cut", scenarios)
            self.assertIn("vpn-exploit", scenarios)
            for scenario in scenarios.values():
                self.assertEqual(set(scenario), {
                    "id", "name", "description", "duration_min", "failures", "classification",
                    "baseline", "interventions", "best_intervention", "assumptions", "recovery",
                    "ranked",
                })
                self.assertEqual(scenario["classification"], "SIMULATED")
                baseline = scenario["baseline"]
                self.assertEqual(baseline["classification"], "SIMULATED")
                self.assertLessEqual(set(scenario["failures"]), set(assets))
                best_rows = [row for row in scenario["interventions"] if row["best"]]
                if scenario["best_intervention"] is None:
                    self.assertEqual(best_rows, [])
                else:
                    self.assertEqual(len(best_rows), 1)
                    self.assertEqual(best_rows[0]["id"], scenario["best_intervention"])
                    self.assertGreater(best_rows[0]["reduction"]["affected"]
                                       + best_rows[0]["reduction"]["critical"], 0)
                    self.assertEqual(best_rows[0]["reduction"]["affected"],
                                     baseline["affected_count"] - best_rows[0]["result"]["affected_count"])
                self.assertTrue(scenario["assumptions"])
            fiber_scenario = scenarios["fiber-cut"]
            self.assertGreater(fiber_scenario["baseline"]["affected_count"], 1)
            self.assertIsNotNone(fiber_scenario["best_intervention"])
            self.assertEqual(board["scenario_summary"]["count"], len(scenarios))
            self.assertEqual(board["scenario_summary"]["with_improvement"],
                             sum(1 for s in scenarios.values() if s["best_intervention"]))
            self.assertEqual(board["scenario_summary"]["with_downtime_improvement"],
                             sum(1 for s in scenarios.values()
                                 if s["recovery"]["best_downtime_intervention"]))

            # Stage 4 recovery planning: deterministic minute timeline from feeds/recovery.csv.
            fiber = scenarios["fiber-cut"]
            self.assertEqual(fiber["duration_min"], 720)
            fiber_rec = fiber["recovery"]
            self.assertEqual(fiber_rec["scenario_id"], "fiber-cut")
            self.assertEqual(fiber_rec["horizon_min"], 720)
            self.assertEqual(fiber_rec["classification"], "SIMULATED")
            self.assertTrue(fiber_rec["assumptions"])
            fbase = fiber_rec["baseline"]
            self.assertEqual(len(fbase["affected"]), 8)
            self.assertEqual(fbase["downtime_minutes"], 5760)
            self.assertEqual(fbase["critical_downtime_minutes"], 4320)
            self.assertEqual(fbase["asset_hours"], 96.0)
            self.assertEqual(fbase["critical_asset_hours"], 72.0)
            self.assertEqual(fbase["full_recovery_min"], 720)
            self.assertEqual(fbase["first_recovery_min"], 720)
            self.assertEqual(fbase["unrecovered"], [])
            self.assertEqual(fbase["unknown_recovery"], [])
            self.assertEqual([row["minute"] for row in fbase["timeline"]], [0, 720])
            self.assertEqual(fbase["timeline"][0]["down_count"], 8)
            self.assertEqual(fbase["timeline"][0]["critical_count"], 6)
            self.assertEqual(fbase["timeline"][1]["down_count"], 0)
            self.assertTrue(all(row["status"] == "recovered" for row in fbase["assets"]))
            self.assertEqual(fiber_rec["best_downtime_intervention"], "priority-path")
            f_rows = {row["id"]: row for row in fiber_rec["interventions"]}
            self.assertEqual(f_rows["priority-path"]["downtime_reduction_minutes"], 3600)
            self.assertEqual(f_rows["priority-path"]["critical_downtime_reduction_minutes"], 3600)

            vpn_scenario = scenarios["vpn-exploit"]
            self.assertEqual(vpn_scenario["duration_min"], 240)
            vrec = vpn_scenario["recovery"]
            vbase = vrec["baseline"]
            self.assertEqual(vbase["affected"], ["forgejo", "vpn-hub"])
            self.assertEqual(vbase["downtime_minutes"], 240)
            self.assertEqual(vbase["critical_downtime_minutes"], 240)
            self.assertEqual(vbase["asset_hours"], 4.0)
            self.assertEqual(vbase["critical_asset_hours"], 4.0)
            self.assertEqual(vbase["first_recovery_min"], 120)
            self.assertEqual(vbase["full_recovery_min"], 120)
            self.assertEqual([row["minute"] for row in vbase["timeline"]], [0, 120, 240])
            self.assertEqual(vrec["best_downtime_intervention"], "patch-vpn")
            v_rows = {row["id"]: row for row in vrec["interventions"]}
            self.assertEqual(v_rows["patch-vpn"]["downtime_reduction_minutes"], 240)
            self.assertEqual(v_rows["cut-path"]["downtime_reduction_minutes"], 120)
            self.assertEqual(v_rows["cut-path"]["result"]["affected"], ["vpn-hub"])

            # Stage 5 Operational Memory: snapshots, outcome comparison and guard.
            mem = board["memory"]
            mem_sum = mem["summary"]
            self.assertEqual(board["memory_summary"], mem_sum)
            self.assertEqual(mem_sum["predictions"],
                             len(board["assessments"]) + len(board["incidents"]) + len(board["scenarios"]))
            self.assertEqual(mem_sum["outcomes"], 2)
            self.assertEqual(mem_sum["compared"], 2)
            self.assertEqual(mem_sum["matched"], 1)
            self.assertEqual(mem_sum["mismatched"], 1)
            self.assertEqual(mem_sum["unmatched_outcomes"], 0)
            self.assertEqual(mem_sum["corrections"], 1)
            self.assertEqual(mem_sum["min_validation_sample"], 20)
            self.assertEqual(mem_sum["validation_status"], "insufficient_data")
            self.assertFalse(mem_sum["accuracy_claim"])
            self.assertTrue(mem_sum["caveat"])
            comps = {row["outcome_id"]: row for row in mem["comparisons"]}
            self.assertEqual(comps["OUT-DEMO-001"]["status"], "mismatch")
            self.assertEqual(comps["OUT-DEMO-001"]["missed_affected"], ["build-01"])
            self.assertEqual(comps["OUT-DEMO-001"]["false_affected"], [])
            self.assertEqual(comps["OUT-DEMO-002"]["status"], "match")
            self.assertEqual(comps["OUT-DEMO-002"]["missed_affected"], [])
            self.assertEqual(comps["OUT-DEMO-002"]["false_affected"], [])
            corr_row = mem["corrections"][0]
            self.assertEqual(corr_row["type"], "missed_impact")
            self.assertEqual(corr_row["asset_id"], "build-01")
            self.assertTrue(corr_row["review_only"])
            self.assertTrue(corr_row["id"].startswith("COR-"))
            self.assertIn("build-01", corr_row["suggestion"])
            self.assertTrue((root / "data" / "memory" / "predictions.jsonl").exists())
            self.assertTrue((root / "data" / "memory" / "outcomes.jsonl").exists())

            # Stage 5 historical backtesting and calibration without lookahead.
            stored = [json.loads(line) for line in
                      (root / "data" / "memory" / "predictions.jsonl").read_text().splitlines()]
            by_subject = {row["subject_id"]: row for row in stored}
            self.assertEqual(by_subject["demo-fiber-cut"]["recorded_at"], "2026-12-23T11:00:00Z")
            self.assertEqual(by_subject["CVE-2026-11002"]["recorded_at"], "2026-12-23T11:00:00Z")
            self.assertLess(by_subject["demo-fiber-cut"]["recorded_at"], "2026-12-23T11:30:00Z")
            self.assertLess(by_subject["CVE-2026-11002"]["recorded_at"], "2026-12-23T11:40:00Z")
            bt = board["backtest"]
            self.assertEqual(set(bt), {"id", "summary", "comparisons", "corrections", "calibration"})
            self.assertTrue(bt["id"].startswith("BT-"))
            self.assertEqual(board["backtest_summary"], bt["summary"])
            self.assertEqual(board["calibration"], bt["calibration"])
            bts = bt["summary"]
            self.assertEqual(bts["predictions"], mem_sum["predictions"])
            self.assertEqual(bts["outcomes"], 2)
            self.assertEqual(bts["compared"], 2)
            self.assertEqual(bts["matched"], 1)
            self.assertEqual(bts["mismatched"], 1)
            self.assertEqual(bts["skipped_lookahead"], 0)
            self.assertEqual(bts["unmatched_outcomes"], 0)
            self.assertEqual(bts["corrections"], 1)
            self.assertEqual(bts["min_validation_sample"], 20)
            self.assertEqual(bts["validation_status"], "insufficient_data")
            self.assertEqual(bts["calibration_status"], "insufficient_data")
            self.assertIs(bts["accuracy_claim"], False)
            self.assertEqual(bts["as_of"], NOW)
            self.assertEqual(bts["asset_counts"], {
                "true_positive": 11, "false_positive": 0, "false_negative": 1})
            self.assertEqual(bts["lead_minutes"], {"min": 30, "median": 35.0, "max": 40})
            bt_comps = {row["outcome_id"]: row for row in bt["comparisons"]}
            self.assertEqual(bt_comps["OUT-DEMO-001"]["status"], "mismatch")
            self.assertEqual(bt_comps["OUT-DEMO-001"]["missed_affected"], ["build-01"])
            self.assertEqual(bt_comps["OUT-DEMO-001"]["false_affected"], [])
            self.assertEqual(bt_comps["OUT-DEMO-001"]["lead_minutes"], 30)
            self.assertEqual(bt_comps["OUT-DEMO-002"]["status"], "match")
            self.assertEqual(bt_comps["OUT-DEMO-002"]["lead_minutes"], 40)
            cal = board["calibration"]
            self.assertEqual(cal["status"], "insufficient_data")
            self.assertEqual(cal["min_bin_sample"], 20)
            self.assertEqual(cal["confidence_missing"], 0)
            self.assertIs(cal["accuracy_claim"], False)
            self.assertTrue(cal["caveat"])
            self.assertEqual(len(cal["bins"]), 4)
            self.assertTrue(all(row["status"] == "insufficient_data" for row in cal["bins"]))
            self.assertTrue(all(row["observed_match_fraction"] is None for row in cal["bins"]))
            bt_corr = bt["corrections"][0]
            self.assertIs(bt_corr["review_only"], True)
            self.assertEqual(bt_corr["type"], "missed_impact")
            self.assertEqual(bt_corr["asset_id"], "build-01")
            self.assertIn("build-01", bt_corr["suggestion"])

            # Stage 6 Federation foundation: sanitized quarantine inbox summary.
            fed = board["federation"]
            self.assertEqual(fed["count"], 1)
            self.assertEqual(fed["peers"], ["demo-peer"])
            self.assertEqual(len(fed["items"]), 1)
            fed_item = fed["items"][0]
            self.assertEqual(set(fed_item), {"id", "peer", "received_at", "origin_generated_at",
                                            "ts", "domain", "category", "hot"})
            self.assertRegex(fed_item["id"], r"^FED-[0-9a-f]{16}$")
            self.assertEqual(fed_item["peer"], "demo-peer")
            self.assertEqual(fed_item["domain"], "cyber")
            self.assertEqual(fed_item["category"], "scene")
            self.assertEqual(fed_item["hot"], 74)
            inbox_text = (root / "data" / "federation" / "inbox.jsonl").read_text()
            for leaked in (demo_data.SENTINEL, demo_data.ASSET_SENTINEL,
                           "build-01.example.invalid", "office-fiber.example.invalid"):
                self.assertNotIn(leaked, inbox_text)

            # Stage 6 peer key status is exposed on the board without secrets.
            status = board["federation_status"]
            self.assertEqual(set(status), {"local_peer", "local_key_id", "keys", "peers"})
            self.assertEqual(status, {"local_peer": None, "local_key_id": None,
                                      "keys": [], "peers": []})

            # Private item, asset internals and indicators stay out of the wall.
            self.assertNotIn(demo_data.SENTINEL, wall_text)
            self.assertNotIn(demo_data.ASSET_SENTINEL, wall_text)
            self.assertNotIn("build-01.example.invalid", wall_text)
            self.assertNotIn("office-fiber.example.invalid", wall_text)
            self.assertNotIn("demo-fiber-cut", wall_text)
            self.assertNotIn("vpn-hub", wall_text)
            self.assertNotIn("CVE-2026-12034", wall_text)
            for key in ("attack_paths", "attack_summary", "incidents", "incident_summary",
                        "scenarios", "scenario_summary", "recovery", "duration_min",
                        "memory", "memory_summary", "federation", "comparisons",
                        "corrections", "predictions", "backtest", "backtest_summary",
                        "calibration", "federation_status", "skipped_lookahead",
                        "lead_minutes", "local_peer", "local_key_id", "fingerprint",
                        "has_file", "token_configured", "key_ids", "confidence_missing",
                        "observed_match_fraction", "asset_counts", "bins"):
                self.assertNotIn(f'"{key}"', wall_text)

    def test_board_cli_reports_bad_recovery_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            (root / "feeds" / "recovery.csv").write_text(
                "asset_id,restore_min,reason,source\nvpn-hub,abc,bad,seed\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [sys.executable, str(REPO / "board.py"), "--root", str(root), "--now", NOW],
                capture_output=True, text=True, cwd=str(REPO),
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("board: error:", res.stderr)
            self.assertIn("recovery.csv", res.stderr)
            self.assertNotIn("Traceback", res.stderr)

    def test_board_cli_reports_bad_inventory_without_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            (root / "feeds" / "assets.csv").write_text(
                "id,name,kind,criticality,owner,location,software,indicators,tags,cves,source\n"
                + ",".join(["bad-id", "Bad", "server", "9", "", "", "", "", "", "", ""]) + "\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [sys.executable, str(REPO / "board.py"), "--root", str(root), "--now", NOW],
                capture_output=True, text=True, cwd=str(REPO),
            )
            self.assertEqual(res.returncode, 1)
            self.assertIn("board: error:", res.stderr)
            self.assertIn("assets.csv", res.stderr)
            self.assertNotIn("Traceback", res.stderr)


if __name__ == "__main__":
    unittest.main()
