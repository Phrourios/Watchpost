"""Aggregation, payload and wall-stripping tests."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from tools import demo_data
from watchpost.aggregate import build, parse_now

NOW = "2026-12-23T12:00:00Z"
REPO = Path(__file__).resolve().parent.parent


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


class TestAggregate(unittest.TestCase):
    def test_demo_build_and_wall_allowlist(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            summary = build(root, now=NOW)
            self.assertGreater(summary["items"], 5)
            self.assertEqual(summary["build"], 1)
            board = json.loads((root / "data" / "board.json").read_text())
            wall_text = (root / "data" / "wall.json").read_text()
            wall = json.loads(wall_text)
            wall_html = (root / "web" / "wall.html").read_text()
            board_html = (root / "web" / "index.html").read_text()

            self.assertEqual(set(board), {"schema", "generated_at", "node", "build", "items", "feeds",
                                          "services", "actors", "locations", "hist", "assets",
                                          "asset_edges", "correlations", "asset_summary",
                                          "assessments", "consequence_summary", "hits", "hit_summary",
                                          "exposure", "exposure_summary", "verify", "verify_summary",
                                          "enrich", "enrich_summary", "providers", "providers_summary",
                                          "attack_paths", "attack_summary", "spread", "spread_summary",
                                          "incidents", "incident_summary",
                                          "scenarios", "scenario_summary", "memory",
                                          "memory_summary", "federation", "backtest",
                                          "backtest_summary", "calibration", "federation_status",
                                          "engagements", "engagement_summary", "sef",
                                          "pir", "footprint", "cot"})
            self.assertEqual(board["schema"], 0)
            self.assertEqual(board["node"], "POST-01")
            self.assertTrue(board["pir"]["present"])
            self.assertEqual(board["pir"]["api"], "watchpost-pir/1")
            self.assertTrue(board["pir"]["pirs"])
            self.assertTrue(board["footprint"]["present"])
            self.assertEqual(board["footprint"]["api"], "watchpost-footprint/1")
            self.assertTrue(board["footprint"]["principals"])
            self.assertTrue(board["cot"]["present"])
            self.assertEqual(board["cot"]["api"], "watchpost-cot/1")
            self.assertTrue(board["cot"]["source_configured"])
            self.assertTrue(any(i["priv"] for i in board["items"]))
            self.assertIn(demo_data.SENTINEL, json.dumps(board))
            self.assertIn(demo_data.SENTINEL, board_html)

            # Stage 1/2/3 payload: assets, correlations, consequences; wall stays clean.
            self.assertGreater(summary["assets"], 0)
            self.assertGreater(summary["correlations"], 0)
            self.assertGreater(summary["assessments"], 0)
            self.assertTrue(board["assets"])
            self.assertTrue(board["asset_edges"])
            self.assertEqual(board["asset_summary"]["total"], len(board["assets"]))
            self.assertEqual(board["asset_summary"]["correlations"], len(board["correlations"]))
            self.assertTrue(any(i["matched_assets"] for i in board["items"]))
            # Hits payload: every hit has matches and a blast radius, and the
            # summary counts agree with the rows.
            self.assertEqual(summary["hits"], len(board["hits"]))
            self.assertEqual(board["hit_summary"]["total"], len(board["hits"]))
            self.assertTrue(board["hits"])
            correlated_event_ids = {
                row["event_id"] for row in board["correlations"]
            }
            for hit in board["hits"]:
                self.assertTrue(hit["matches"])
                self.assertEqual(hit["matched_count"], len(hit["matches"]))
                self.assertIn(hit["id"], correlated_event_ids)
                blast = hit["blast_radius"]
                self.assertGreaterEqual(blast["affected_count"], hit["matched_count"])
                impacted_ids = {row["asset_id"] for row in blast["impacted"]}
                matched_ids = {row["asset_id"] for row in hit["matches"]}
                self.assertFalse(impacted_ids & matched_ids)
            asset_by_id = {row["id"]: row for row in board["assets"]}
            for row in board["assets"]:
                self.assertIn("packages", row)
                self.assertIn("cpes", row)
                self.assertIn("asns", row)
            self.assertIn("openssh-server", asset_by_id["build-01"]["packages"])
            self.assertTrue(asset_by_id["build-01"]["cpes"])
            self.assertEqual(asset_by_id["isp-upstream"]["asns"], ["AS64512"])
            for item in board["items"]:
                self.assertEqual(item["classification"], "OBSERVED")
                self.assertIsInstance(item["matched_assets"], list)
            for assessment in board["assessments"]:
                self.assertEqual(assessment["classification"], "SIMULATED")
                self.assertTrue(assessment["assumptions"])
            for scenario in board["scenarios"]:
                self.assertIn("duration_min", scenario)
                self.assertIn("recovery", scenario)
                self.assertEqual(scenario["recovery"]["classification"], "SIMULATED")
            mem = board["memory"]
            self.assertEqual(set(mem), {"summary", "comparisons", "corrections"})
            self.assertEqual(board["memory_summary"], mem["summary"])
            mem_sum = mem["summary"]
            self.assertEqual(mem_sum["predictions"],
                             len(board["assessments"]) + len(board["incidents"]) + len(board["scenarios"]))
            self.assertEqual(mem_sum["outcomes"], 2)
            self.assertEqual(mem_sum["compared"], 2)
            self.assertEqual(mem_sum["matched"], 1)
            self.assertEqual(mem_sum["mismatched"], 1)
            self.assertEqual(mem_sum["corrections"], 1)
            self.assertFalse(mem_sum["accuracy_claim"])
            self.assertEqual(mem_sum["validation_status"], "insufficient_data")
            fed = board["federation"]
            self.assertEqual(fed["count"], 1)
            self.assertEqual(fed["peers"], ["demo-peer"])
            self.assertEqual(len(fed["items"]), 1)
            self.assertRegex(fed["items"][0]["id"], r"^FED-[0-9a-f]{16}$")
            self.assertEqual(board["federation_status"], {
                "local_peer": None, "local_key_id": None, "keys": [], "peers": []})
            bt = board["backtest"]
            self.assertEqual(set(bt), {"id", "summary", "comparisons", "corrections", "calibration"})
            self.assertTrue(bt["id"].startswith("BT-"))
            self.assertEqual(board["backtest_summary"], bt["summary"])
            self.assertEqual(board["calibration"], bt["calibration"])
            bt_sum = bt["summary"]
            self.assertEqual(set(bt_sum), {
                "predictions", "outcomes", "compared", "matched", "mismatched",
                "skipped_lookahead", "unmatched_outcomes", "corrections",
                "min_validation_sample", "validation_status", "calibration_status",
                "accuracy_claim", "caveat", "as_of", "asset_counts", "lead_minutes"})
            self.assertEqual(bt_sum["predictions"], mem_sum["predictions"])
            self.assertEqual(bt_sum["outcomes"], 2)
            self.assertGreaterEqual(bt_sum["compared"], 1)
            self.assertEqual(bt_sum["compared"], 2)
            self.assertEqual(bt_sum["matched"], 1)
            self.assertEqual(bt_sum["mismatched"], 1)
            self.assertEqual(bt_sum["skipped_lookahead"], 0)
            self.assertEqual(bt_sum["unmatched_outcomes"], 0)
            self.assertEqual(bt_sum["corrections"], 1)
            self.assertIs(bt_sum["accuracy_claim"], False)
            self.assertEqual(bt_sum["validation_status"], "insufficient_data")
            self.assertEqual(bt_sum["calibration_status"], "insufficient_data")
            self.assertEqual(bt_sum["as_of"], NOW)
            self.assertEqual(set(bt_sum["asset_counts"]),
                             {"true_positive", "false_positive", "false_negative"})
            self.assertEqual(bt_sum["asset_counts"]["false_negative"], 1)
            self.assertGreaterEqual(bt_sum["lead_minutes"]["min"], 0)
            cal = board["calibration"]
            self.assertIs(cal["accuracy_claim"], False)
            self.assertEqual(cal["status"], "insufficient_data")
            self.assertEqual(cal["min_bin_sample"], 20)
            self.assertEqual(len(cal["bins"]), 4)
            for bin_row in cal["bins"]:
                self.assertEqual(bin_row["status"], "insufficient_data")
                self.assertIsNone(bin_row["observed_match_fraction"])
            for row in bt["corrections"]:
                self.assertIs(row["review_only"], True)
                self.assertTrue(row["suggestion"])
            self.assertEqual(summary["backtest_compared"], bt_sum["compared"])
            for asset in board["assets"]:
                self.assertIsInstance(asset["impact"], list)
                self.assertIsInstance(asset["correlations"], list)
            self.assertIn(demo_data.ASSET_SENTINEL, json.dumps(board))

            # Wall payload: private sentinel and asset internals absent from JSON and HTML bytes.
            self.assertNotIn(demo_data.SENTINEL, wall_text)
            self.assertNotIn(demo_data.SENTINEL, wall_html)
            self.assertNotIn(demo_data.ASSET_SENTINEL, wall_text)
            self.assertNotIn(demo_data.ASSET_SENTINEL, wall_html)
            for key in ("assets", "asset_edges", "correlations", "asset_summary",
                        "assessments", "consequence_summary", "matched_assets", "classification",
                        "attack_paths", "attack_summary", "incidents", "incident_summary",
                        "scenarios", "scenario_summary", "recovery", "duration_min",
                        "memory", "memory_summary", "federation", "comparisons",
                        "corrections", "predictions", "backtest", "backtest_summary",
                        "calibration", "federation_status", "skipped_lookahead",
                        "lead_minutes", "local_peer", "local_key_id", "key_ids",
                        "engagements", "engagement_summary", "by_technique",
                        "operations_with_missed", "coverage_fraction",
                        "exposure", "exposure_summary", "snapshot_id", "certs_expiring",
                        "pir", "footprint", "cot", "exportable_items", "public_items",
                        "shareable", "lenses"):
                self.assertNotIn(f'"{key}"', wall_text)
            for asset in board["assets"]:
                self.assertNotIn(asset["id"], wall_text)
                self.assertNotIn(asset["id"], wall_html)
                if asset["indicators"]:
                    self.assertNotIn(asset["indicators"][0], wall_text)
            self.assertTrue(wall["wall"])
            self.assertEqual(set(wall), {"schema", "wall", "generated_at", "node", "build",
                                         "items", "feeds", "service_summary", "hist"})
            allowed_item = {"src", "cat", "dom", "title", "ts", "hot", "ll"}
            self.assertTrue(wall["items"])
            for item in wall["items"]:
                self.assertEqual(set(item), allowed_item)
            allowed_feed = {"name", "interval", "ageMin", "health", "pulls"}
            for feed in wall["feeds"]:
                self.assertEqual(set(feed), allowed_feed)
            self.assertEqual(set(wall["service_summary"]), {"up", "down", "unknown", "total"})
            for bad in ("prov", "entities", "locations", "actors", "services", "source", "priv"):
                self.assertNotIn(f'"{bad}"', wall_text)
            # private-only counts never reach wall hist
            self.assertLessEqual(sum(sum(v) for v in wall["hist"].values()),
                                 sum(sum(v) for v in board["hist"].values()))
            self.assertEqual(set(board["hist"]), {"news", "vuln", "scene", "raw"})
            for vals in board["hist"].values():
                self.assertEqual(len(vals), 14)

            by_name = {s["name"]: s for s in board["services"]}
            self.assertEqual(by_name["edge-gw-01"]["state"], "UP")
            self.assertEqual(by_name["mail-relay"]["state"], "DOWN")
            self.assertIsNone(by_name["mail-relay"]["ms"])
            self.assertEqual(wall["service_summary"]["down"], 1)
            feeds = {f["id"]: f for f in board["feeds"]}
            self.assertGreaterEqual(feeds["adv"]["ageMin"], 590)
            self.assertEqual(feeds["adv"]["health"], "warn")
            self.assertEqual(feeds["news"]["health"], "ok")
            actors = {a["name"]: a for a in board["actors"]}
            self.assertGreater(actors["NIGHTBRIDGE"]["items24"], 0)
            self.assertTrue(actors["NIGHTBRIDGE"]["links"]["cves"])
            self.assertEqual(len(actors["NIGHTBRIDGE"]["spark"]), 10)

            # Idempotent rebuild: build increments, events count stays.
            summary2 = build(root, now=NOW)
            self.assertEqual(summary2["build"], 2)
            self.assertEqual(summary2["events"], summary["events"])
            self.assertEqual(summary2["memory_outcomes"], summary["memory_outcomes"])
            self.assertEqual(summary2["federation_inbox"], summary["federation_inbox"])
            board2 = json.loads((root / "data" / "board.json").read_text())
            self.assertEqual(board2["memory_summary"]["predictions"], mem_sum["predictions"])
            self.assertEqual(board2["memory_summary"]["compared"], mem_sum["compared"])
            self.assertEqual(board2["backtest"], board["backtest"])
            self.assertEqual(board2["backtest_summary"], board["backtest_summary"])
            self.assertEqual(board2["calibration"], board["calibration"])
            self.assertEqual(board2["federation_status"], board["federation_status"])

    def test_empty_and_malformed_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "feeds.txt").write_text(
                "news\tSEC NEWS WIRE\trss\thttps://example.invalid/f.xml\t15\n", encoding="utf-8")
            (root / "feeds" / "checks.txt").write_text(
                "web\tweb\tHTTP\thttps://example.invalid/\t5\n", encoding="utf-8")
            (root / "feeds" / "actors.tsv").write_text("", encoding="utf-8")
            copy_web(root)
            summary = build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            wall = json.loads((root / "data" / "wall.json").read_text())
            self.assertEqual(summary["items"], 0)
            self.assertEqual(board["assets"], [])
            self.assertEqual(board["correlations"], [])
            self.assertEqual(board["assessments"], [])
            self.assertEqual(board["asset_summary"]["total"], 0)
            self.assertEqual(board["attack_paths"], [])
            self.assertEqual(board["incidents"], [])
            self.assertEqual(board["scenarios"], [])
            self.assertEqual(board["memory"]["summary"]["predictions"], 0)
            self.assertEqual(board["memory"]["summary"]["outcomes"], 0)
            self.assertEqual(board["memory"]["comparisons"], [])
            self.assertEqual(board["memory"]["corrections"], [])
            self.assertEqual(board["federation"], {"count": 0, "peers": [], "items": []})
            self.assertEqual(board["federation_status"], {
                "local_peer": None, "local_key_id": None, "keys": [], "peers": []})
            self.assertEqual(board["backtest_summary"]["compared"], 0)
            self.assertEqual(board["backtest_summary"]["predictions"], 0)
            self.assertEqual(board["backtest_summary"]["skipped_lookahead"], 0)
            self.assertIs(board["backtest_summary"]["accuracy_claim"], False)
            self.assertEqual(board["calibration"]["status"], "insufficient_data")
            self.assertIs(board["calibration"]["accuracy_claim"], False)
            self.assertEqual(board["feeds"][0]["ageMin"], None)
            self.assertEqual(board["feeds"][0]["health"], "err")
            self.assertEqual(board["feeds"][0]["pulls"], "")
            self.assertEqual(board["services"][0]["state"], "UNKNOWN")
            self.assertEqual(wall["service_summary"]["unknown"], 1)
            # malformed raw line is rejected, build still succeeds
            raw_dir = root / "data" / "raw"
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / "rss.jsonl").write_text(
                "{not json}\n" + json.dumps({
                    "v": 0, "kind": "event", "collector": "rss", "source": "news",
                    "id": "demo-1", "run_id": "r1", "fetched_at": NOW,
                    "raw": {"title": "Hello", "link": "https://example.invalid/1",
                            "summary": "World", "published": NOW, "categories": ["A"],
                            "feed": {"title": "F", "link": "https://example.invalid/"}},
                }) + "\n", encoding="utf-8")
            summary2 = build(root, now=NOW)
            self.assertEqual(summary2["items"], 1)
            self.assertGreaterEqual(summary2["rejected"], 1)
            self.assertTrue((root / "data" / "rejected.jsonl").read_text().strip())
            board2 = json.loads((root / "data" / "board.json").read_text())
            item = board2["items"][0]
            self.assertEqual(item["title"], "Hello")
            self.assertFalse(item["priv"])
            self.assertEqual(item["src"], "SEC NEWS WIRE")

    def test_exposure_report_in_board(self):
        from watchpost.exposure import save_snapshot
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "feeds.txt").write_text(
                "news\tSEC NEWS WIRE\trss\thttps://example.invalid/f.xml\t15\n", encoding="utf-8")
            (root / "feeds" / "checks.txt").write_text(
                "web\tweb\tHTTP\thttps://example.invalid/\t5\n", encoding="utf-8")
            (root / "feeds" / "actors.tsv").write_text("", encoding="utf-8")
            (root / "feeds" / "exposure.json").write_text(json.dumps({
                "domains": ["example.invalid"], "auto_probe": False}), encoding="utf-8")
            copy_web(root)
            saved = save_snapshot(root, {
                "observed_at": NOW,
                "dns": {"example.invalid": {
                    "a": ["203.0.113.7"], "aaaa": [], "ptr": {}, "error": None}},
            })
            summary = build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            wall_text = (root / "data" / "wall.json").read_text()
            self.assertTrue(board["exposure"]["configured"])
            self.assertEqual(board["exposure"]["snapshot_id"], saved["id"])
            self.assertEqual(board["exposure_summary"], board["exposure"]["summary"])
            self.assertEqual(board["exposure_summary"]["domains"], 1)
            self.assertEqual(board["exposure"]["dns"]["example.invalid"]["a"], ["203.0.113.7"])
            self.assertEqual(summary["exposure_changes"], 0)
            self.assertEqual(summary["exposure_findings"], 0)
            self.assertNotIn('"exposure"', wall_text)
            self.assertNotIn('"exposure_summary"', wall_text)


if __name__ == "__main__":
    unittest.main()
