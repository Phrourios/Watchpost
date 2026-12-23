"""Independent hardening tests for Stage 4 recovery, Stage 5 memory and Stage 6 federation."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import demo_data
from watchpost.aggregate import build, parse_now
from watchpost.federation import (
    FederationError,
    build_bundle,
    import_bundle,
    inbox_report,
    validate_bundle,
)
from watchpost.inventory import Asset, Dependency, Inventory, load_inventory
from watchpost.memory import (
    MemoryError,
    load_outcomes,
    load_predictions,
    record_outcomes,
    report,
    snapshot_board,
)
from watchpost.recovery import (
    RecoveryError,
    RestoreTime,
    load_recovery,
    parse_recovery_csv,
    recovery_plan,
)
from watchpost.whatif import evaluate_scenario, load_scenarios, parse_scenario

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


def make_inventory(assets, edges=()):
    asset_map = {
        ident: Asset(ident, ident.upper(), "server", criticality)
        for ident, criticality in assets
    }
    return Inventory(asset_map, tuple(Dependency(*edge) for edge in edges))


def times(**minutes):
    return {
        asset_id: RestoreTime(asset_id, value)
        for asset_id, value in minutes.items()
    }


def make_scenario(inventory, failures, interventions=(), duration_min=None):
    data = {
        "id": "hardening",
        "name": "Hardening scenario",
        "failures": list(failures),
        "interventions": list(interventions),
    }
    if duration_min is not None:
        data["duration_min"] = duration_min
    return parse_scenario(data, inventory)


def intervention(ident, kind, assets):
    return {"id": ident, "name": ident.title(), "type": kind, "assets": list(assets)}


def toy_board(affected=("a", "b"), critical=1, assumptions=("Assumption.",)):
    return {
        "generated_at": NOW,
        "scenarios": [
            {
                "id": "sc-1",
                "name": "Scenario One",
                "description": "toy scenario",
                "failures": ["a"],
                "duration_min": 60,
                "baseline": {
                    "affected": list(affected),
                    "critical_affected": critical,
                },
                "interventions": [
                    {
                        "id": "iv-1",
                        "name": "Protect b",
                        "type": "protect",
                        "assets": ["b"],
                        "reduction": {"affected": 1, "critical": 1},
                        "best": True,
                    }
                ],
                "best_intervention": "iv-1",
                "assumptions": list(assumptions),
            }
        ],
    }


def expected_prediction_id(
    kind, subject_id, predicted_affected, predicted_critical, assumptions, confidence
):
    basis = {
        "kind": kind,
        "subject_id": subject_id,
        "predicted_affected": predicted_affected,
        "predicted_critical": predicted_critical,
        "assumptions": assumptions,
        "confidence": confidence,
    }
    raw = json.dumps(
        basis, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
    return "PRED-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


def fed_event(**overrides):
    event = {
        "id": "evt-1",
        "ts": "2026-12-23T10:00:00Z",
        "source": "SOURCE-SENTINEL",
        "domain": "cyber",
        "category": "vuln",
        "title": "PUBLIC-TITLE-SENTINEL",
        "body": "BODY-SENTINEL",
        "tags": ["TAG-SENTINEL"],
        "entities": ["cve-2026-12034", "example.com"],
        "ll": [40.0, -105.0],
        "hot": 83,
        "confidence": 0.9,
        "priv": False,
        "prov": {
            "collector": "COLLECTOR-SENTINEL",
            "run_id": "RUN-SENTINEL",
            "fetched_at": "2026-12-23T10:01:00Z",
            "raw_ref": "RAWREF-SENTINEL",
        },
        "asset_id": "ASSET-SENTINEL",
    }
    event.update(overrides)
    return event


def federation_id(peer, ident):
    digest = hashlib.sha256((peer + "\x00" + ident).encode("utf-8")).hexdigest()
    return "FED-" + digest[:16]


def canonical_core_bytes(bundle):
    core = {
        "format": bundle["format"],
        "peer": bundle["peer"],
        "generated_at": bundle["generated_at"],
        "records": bundle["records"],
    }
    return json.dumps(
        core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


class RecoveryHardeningTests(unittest.TestCase):
    def test_direct_impacted_max_dependencies_cycle_and_math(self):
        inv = make_inventory(
            [("f1", 5), ("f2", 3), ("a", 4), ("c", 2), ("iso", 1)],
            [("a", "f1"), ("a", "f2"), ("c", "a")],
        )
        scenario = make_scenario(inv, ["f1", "f2"], duration_min=600)
        plan = recovery_plan(inv, scenario, times(f1=60, f2=180))
        base = plan["baseline"]
        self.assertEqual(base["affected"], ["a", "c", "f1", "f2"])
        self.assertEqual(base["failed"], ["f1", "f2"])
        rows = {row["asset_id"]: row for row in base["assets"]}
        self.assertEqual(rows["f1"]["recovered_at_min"], 60)
        self.assertEqual(rows["f2"]["recovered_at_min"], 180)
        self.assertEqual(rows["a"]["recovered_at_min"], 180)
        self.assertEqual(rows["c"]["recovered_at_min"], 180)
        self.assertTrue(rows["f1"]["direct_failed"])
        self.assertFalse(rows["a"]["direct_failed"])
        self.assertEqual(rows["a"]["downtime_min"], 180)
        self.assertEqual(
            [p["minute"] for p in base["timeline"]], [0, 60, 180, 600]
        )
        self.assertEqual(
            base["timeline"][0]["down"], ["a", "c", "f1", "f2"]
        )
        self.assertEqual(base["timeline"][0]["critical_down"], ["a", "f1"])
        self.assertEqual(base["timeline"][1]["down"], ["a", "c", "f2"])
        self.assertEqual(base["timeline"][1]["critical_down"], ["a"])
        self.assertEqual(base["timeline"][2]["down"], [])
        self.assertEqual(base["downtime_minutes"], 600)
        self.assertEqual(base["critical_downtime_minutes"], 240)
        self.assertEqual(base["asset_hours"], 10.0)
        self.assertEqual(base["critical_asset_hours"], 4.0)
        self.assertEqual(base["first_recovery_min"], 60)
        self.assertEqual(base["full_recovery_min"], 180)
        self.assertEqual(base["unrecovered"], [])
        self.assertEqual(base["unknown_recovery"], [])
        self.assertEqual(
            sum(row["downtime_min"] for row in base["assets"]), 600
        )

        cycle_inv = make_inventory(
            [("f", 5), ("a", 3), ("b", 4)],
            [("a", "f"), ("a", "b"), ("b", "a")],
        )
        cycle_scenario = make_scenario(cycle_inv, ["f"], duration_min=300)
        known = recovery_plan(cycle_inv, cycle_scenario, times(f=100))["baseline"]
        self.assertEqual(known["affected"], ["a", "b", "f"])
        self.assertEqual(
            {row["asset_id"]: row["recovered_at_min"] for row in known["assets"]},
            {"a": 100, "b": 100, "f": 100},
        )
        self.assertEqual(known["full_recovery_min"], 100)
        unknown = recovery_plan(cycle_inv, cycle_scenario, {})["baseline"]
        self.assertEqual(unknown["unknown_recovery"], ["a", "b", "f"])
        self.assertEqual(unknown["unrecovered"], ["a", "b", "f"])
        self.assertEqual(
            {row["status"] for row in unknown["assets"]}, {"unknown"}
        )
        self.assertEqual([p["minute"] for p in unknown["timeline"]], [0, 300])
        self.assertEqual(unknown["downtime_minutes"], 900)
        self.assertEqual(unknown["critical_downtime_minutes"], 600)

    def test_unknown_after_horizon_exact_horizon_and_snapshots(self):
        inv = make_inventory([("f", 5), ("a", 4)], [("a", "f")])
        scenario = make_scenario(inv, ["f"], duration_min=120)

        unknown = recovery_plan(inv, scenario, {})["baseline"]
        for row in unknown["assets"]:
            self.assertEqual(row["status"], "unknown")
            self.assertIsNone(row["recovered_at_min"])
            self.assertEqual(row["downtime_min"], 120)
        self.assertEqual(
            [(p["minute"], p["down"], p["down_count"]) for p in unknown["timeline"]],
            [(0, ["a", "f"], 2), (120, ["a", "f"], 2)],
        )
        self.assertEqual(unknown["downtime_minutes"], 240)
        self.assertEqual(unknown["critical_downtime_minutes"], 240)
        self.assertIsNone(unknown["first_recovery_min"])
        self.assertIsNone(unknown["full_recovery_min"])
        self.assertEqual(unknown["unrecovered"], ["a", "f"])
        self.assertEqual(unknown["unknown_recovery"], ["a", "f"])

        after = recovery_plan(inv, scenario, times(f=121))["baseline"]
        rows = {row["asset_id"]: row for row in after["assets"]}
        for asset_id in ("a", "f"):
            self.assertEqual(rows[asset_id]["status"], "after_horizon")
            self.assertEqual(rows[asset_id]["recovered_at_min"], 121)
            self.assertEqual(rows[asset_id]["downtime_min"], 120)
        self.assertEqual(after["unrecovered"], ["a", "f"])
        self.assertEqual(after["unknown_recovery"], [])
        self.assertEqual(
            [(p["minute"], p["down_count"]) for p in after["timeline"]],
            [(0, 2), (120, 2)],
        )
        self.assertEqual(after["downtime_minutes"], 240)
        self.assertIsNone(after["full_recovery_min"])

        exact = recovery_plan(inv, scenario, times(f=120))["baseline"]
        rows = {row["asset_id"]: row for row in exact["assets"]}
        for asset_id in ("a", "f"):
            self.assertEqual(rows[asset_id]["status"], "recovered")
            self.assertEqual(rows[asset_id]["recovered_at_min"], 120)
        self.assertEqual(
            [(p["minute"], p["down"]) for p in exact["timeline"]],
            [(0, ["a", "f"]), (120, [])],
        )
        self.assertEqual(exact["downtime_minutes"], 240)
        self.assertEqual(exact["first_recovery_min"], 120)
        self.assertEqual(exact["full_recovery_min"], 120)
        self.assertEqual(exact["unrecovered"], [])

        before = recovery_plan(inv, scenario, times(f=119))["baseline"]
        self.assertEqual(
            [(p["minute"], p["down_count"]) for p in before["timeline"]],
            [(0, 2), (119, 0), (120, 0)],
        )
        self.assertEqual(before["downtime_minutes"], 238)

    def test_protect_prevent_reductions_best_and_horizon_validation(self):
        inv = make_inventory(
            [("f", 5), ("a", 4), ("b", 4), ("c", 2), ("iso", 1)],
            [("a", "f"), ("b", "f"), ("c", "a")],
        )
        interventions = [
            intervention("protect-a", "protect", ["a"]),
            intervention("protect-a-2", "protect", ["a"]),
            intervention("prevent-f", "prevent", ["f"]),
            intervention("protect-iso", "protect", ["iso"]),
        ]
        scenario = make_scenario(inv, ["f"], interventions, duration_min=600)
        plan = recovery_plan(inv, scenario, times(f=300))
        self.assertEqual(plan["baseline"]["downtime_minutes"], 1200)
        self.assertEqual(plan["baseline"]["critical_downtime_minutes"], 900)
        rows = {row["id"]: row for row in plan["interventions"]}
        protect = rows["protect-a"]
        self.assertEqual(protect["result"]["affected"], ["b", "f"])
        self.assertNotIn("c", protect["result"]["affected"])
        self.assertEqual(protect["result"]["downtime_minutes"], 600)
        self.assertEqual(protect["result"]["critical_downtime_minutes"], 600)
        self.assertEqual(protect["downtime_reduction_minutes"], 600)
        self.assertEqual(protect["critical_downtime_reduction_minutes"], 300)
        prevent = rows["prevent-f"]
        self.assertEqual(prevent["result"]["affected"], [])
        self.assertEqual(prevent["downtime_reduction_minutes"], 1200)
        self.assertEqual(prevent["critical_downtime_reduction_minutes"], 900)
        self.assertEqual(rows["protect-iso"]["downtime_reduction_minutes"], 0)
        self.assertEqual(rows["protect-iso"]["critical_downtime_reduction_minutes"], 0)
        self.assertEqual(plan["best_downtime_intervention"], "prevent-f")

        tie = make_scenario(
            inv,
            ["f"],
            [
                intervention("first", "protect", ["a"]),
                intervention("second", "protect", ["a"]),
                intervention("noop", "protect", ["iso"]),
            ],
            duration_min=600,
        )
        self.assertEqual(
            recovery_plan(inv, tie, times(f=300))["best_downtime_intervention"],
            "first",
        )
        noop = make_scenario(inv, ["f"], [intervention("noop", "protect", ["iso"])], 600)
        self.assertIsNone(
            recovery_plan(inv, noop, times(f=300))["best_downtime_intervention"]
        )

        plain = make_scenario(inv, ["f"])
        self.assertEqual(recovery_plan(inv, plain, times(f=30))["horizon_min"], 720)
        for value in (15, 43200):
            self.assertEqual(
                recovery_plan(inv, plain, times(f=30), horizon_min=value)[
                    "horizon_min"
                ],
                value,
            )
        timed = make_scenario(inv, ["f"], duration_min=240)
        self.assertEqual(
            recovery_plan(inv, timed, times(f=30))["horizon_min"], 240
        )
        self.assertEqual(
            recovery_plan(inv, timed, times(f=30), horizon_min=60)["horizon_min"], 60
        )
        for bad in (True, False, 14, 43201, 0, -5, 12.5, "60", [60]):
            with self.subTest(horizon=bad):
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, plain, times(f=30), horizon_min=bad)
                self.assertIn("horizon_min", str(ctx.exception))
                self.assertIn("15..43200", str(ctx.exception))
        for bad in (True, 14, 43201, 12.5, "60"):
            with self.subTest(duration_min=bad):
                raw = {
                    "id": "bad",
                    "failures": ["f"],
                    "interventions": [],
                    "duration_min": bad,
                }
                with self.assertRaises(RecoveryError) as ctx:
                    recovery_plan(inv, raw, times(f=30))
                self.assertIn("duration_min", str(ctx.exception))

    def test_seed_recovery_baseline_matches_whatif_and_docs(self):
        inventory = load_inventory(REPO)
        recovery = load_recovery(REPO, inventory)
        scenarios = {row["id"]: row for row in load_scenarios(REPO, inventory)}
        self.assertEqual(
            {sid: row["duration_min"] for sid, row in scenarios.items()},
            {"fiber-cut": 720, "vpn-exploit": 240},
        )
        self.assertEqual(recovery["office-fiber"].restore_min, 720)
        self.assertEqual(recovery["vpn-hub"].restore_min, 120)
        for sid, scenario in scenarios.items():
            evaluated = evaluate_scenario(inventory, scenario)
            plan = recovery_plan(inventory, scenario, recovery)
            self.assertEqual(plan["horizon_min"], scenario["duration_min"])
            self.assertEqual(
                plan["baseline"]["affected"], evaluated["baseline"]["affected"]
            )
            self.assertEqual(
                plan["baseline"]["failed"], evaluated["baseline"]["failed"]
            )
            self.assertEqual(plan["classification"], "SIMULATED")

        fiber = recovery_plan(inventory, scenarios["fiber-cut"], recovery)
        fbase = fiber["baseline"]
        self.assertEqual(len(fbase["affected"]), 8)
        self.assertEqual(fbase["downtime_minutes"], 5760)
        self.assertEqual(fbase["critical_downtime_minutes"], 4320)
        self.assertEqual(fbase["asset_hours"], 96.0)
        self.assertEqual(fbase["critical_asset_hours"], 72.0)
        self.assertEqual(
            [p["minute"] for p in fbase["timeline"]], [0, 720]
        )
        self.assertEqual(fbase["timeline"][1]["down_count"], 0)
        self.assertEqual(fiber["best_downtime_intervention"], "priority-path")
        self.assertTrue(all(r["recovered_at_min"] == 720 for r in fbase["assets"]))

        vpn = recovery_plan(inventory, scenarios["vpn-exploit"], recovery)
        vbase = vpn["baseline"]
        self.assertEqual(vbase["affected"], ["forgejo", "vpn-hub"])
        self.assertEqual(vbase["downtime_minutes"], 240)
        self.assertEqual(vbase["critical_downtime_minutes"], 240)
        self.assertEqual(vbase["asset_hours"], 4.0)
        self.assertEqual(vbase["critical_asset_hours"], 4.0)
        self.assertEqual([p["minute"] for p in vbase["timeline"]], [0, 120, 240])
        self.assertEqual(vbase["first_recovery_min"], 120)
        self.assertEqual(vbase["full_recovery_min"], 120)
        self.assertEqual(vpn["best_downtime_intervention"], "patch-vpn")
        vrows = {row["id"]: row for row in vpn["interventions"]}
        self.assertEqual(vrows["patch-vpn"]["downtime_reduction_minutes"], 240)
        self.assertEqual(vrows["cut-path"]["downtime_reduction_minutes"], 120)
        self.assertEqual(vrows["cut-path"]["result"]["affected"], ["vpn-hub"])

    def test_recovery_huge_restore_min_raises_recovery_error(self):
        text = (
            "asset_id,restore_min,reason,source\n"
            + "vpn-hub,"
            + "9" * 5000
            + ",bad,seed\n"
        )
        # Doc contract: schema errors raise RecoveryError.
        with self.assertRaises(RecoveryError) as ctx:
            parse_recovery_csv(text, "feeds/recovery.csv")
        self.assertIn("feeds/recovery.csv", str(ctx.exception))


class MemoryHardeningTests(unittest.TestCase):
    def test_accuracy_claim_false_min_sample_unmatched_and_report_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = report(root, min_sample=1)
            self.assertEqual(empty["comparisons"], [])
            self.assertEqual(empty["corrections"], [])
            summary = empty["summary"]
            self.assertEqual(
                set(summary),
                {
                    "predictions",
                    "outcomes",
                    "compared",
                    "matched",
                    "mismatched",
                    "unmatched_outcomes",
                    "corrections",
                    "min_validation_sample",
                    "validation_status",
                    "accuracy_claim",
                    "caveat",
                },
            )
            self.assertIs(summary["accuracy_claim"], False)
            self.assertEqual(summary["validation_status"], "insufficient_data")
            self.assertNotIn("%", json.dumps(summary))
            self.assertIn("correlation signals", summary["caveat"])
            self.assertIn("backtesting", summary["caveat"])
            self.assertIn("calibration", summary["caveat"])

            snapshot_board(root, toy_board())
            record_outcomes(
                root,
                [
                    {
                        "id": "o-unmatched",
                        "kind": "incident",
                        "subject_id": "INC-MISSING",
                        "observed_at": "2026-12-23T12:00:00+00:00",
                        "actual_affected": [],
                    },
                    {
                        "id": "o-match",
                        "kind": "whatif",
                        "subject_id": "sc-1",
                        "observed_at": "2026-12-23T12:00:00+00:00",
                        "actual_affected": ["a", "b"],
                    },
                ],
            )
            below = report(root, min_sample=20)["summary"]
            self.assertEqual(below["compared"], 1)
            self.assertEqual(below["matched"], 1)
            self.assertEqual(below["mismatched"], 0)
            self.assertEqual(below["unmatched_outcomes"], 1)
            self.assertEqual(below["validation_status"], "insufficient_data")
            self.assertIs(below["accuracy_claim"], False)
            observing = report(root, min_sample=1)["summary"]
            self.assertEqual(observing["validation_status"], "observing_only")
            self.assertIs(observing["accuracy_claim"], False)
            for bad in (True, False, 0, -1, 10001, "5", 1.5, None):
                with self.subTest(min_sample=bad):
                    with self.assertRaises(MemoryError) as ctx:
                        report(root, min_sample=bad)
                    self.assertIn("min_sample", str(ctx.exception))

    def test_malformed_jsonl_skipped_and_validation_before_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot_board(root, toy_board(), recorded_at=NOW)
            record_outcomes(
                root,
                {
                    "id": "o-valid",
                    "kind": "whatif",
                    "subject_id": "sc-1",
                    "observed_at": "2026-12-23T14:00:00+02:00",
                    "actual_affected": ["a", "b"],
                },
            )
            memory_dir = root / "data" / "memory"
            pred_path = memory_dir / "predictions.jsonl"
            out_path = memory_dir / "outcomes.jsonl"
            pred_path.write_text(
                pred_path.read_text(encoding="utf-8")
                + "not json\n"
                + "\n"
                + "[1, 2]\n"
                + '{"id": "PRED-000000000000"}\n'
                + '{"id": "PRED-zzzzzzzzzzzz", "kind": "bogus", "subject_id": "x", '
                  '"recorded_at": "2026-12-23T12:00:00Z", "predicted_affected": [], '
                  '"predicted_critical": 0, "assumptions": [], "observed": {}, '
                  '"inferred": {}}\n',
                encoding="utf-8",
            )
            out_path.write_text(
                out_path.read_text(encoding="utf-8")
                + "{broken\n"
                + '{"id": "bad id", "kind": "whatif", "subject_id": "sc-1", '
                  '"observed_at": "2026-12-23T12:00:00Z", "actual_affected": []}\n'
                + '{"id": "missing"}\n'
                + '{"id": "o-bogus", "kind": "bogus", "subject_id": "sc-1", '
                  '"observed_at": "2026-12-23T12:00:00Z", "actual_affected": []}\n',
                encoding="utf-8",
            )
            self.assertEqual(len(load_predictions(root)), 1)
            outcomes = load_outcomes(root)
            self.assertEqual([row["id"] for row in outcomes], ["o-valid"])
            self.assertEqual(outcomes[0]["observed_at"], "2026-12-23T12:00:00Z")

            before = out_path.read_bytes()
            with self.assertRaises(MemoryError):
                record_outcomes(
                    root,
                    [
                        {
                            "id": "o-new",
                            "kind": "whatif",
                            "subject_id": "sc-1",
                            "observed_at": NOW,
                            "actual_affected": [],
                        },
                        {
                            "id": "o-invalid",
                            "kind": "whatif",
                            "subject_id": "sc-1",
                            "observed_at": NOW,
                            "actual_affected": [],
                            "unknown": True,
                        },
                    ],
                )
            self.assertEqual(out_path.read_bytes(), before)

    def test_corrections_review_only_and_no_feed_or_board_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "assets.csv").write_text("id,name\na,A\nb,B\nc,C\n", encoding="utf-8")
            (feeds / "dependencies.csv").write_text(
                "from,to,kind,reason,source\nb,a,depends_on,test,manual\n",
                encoding="utf-8",
            )
            (root / "data").mkdir()
            (root / "data" / "board.json").write_text(
                json.dumps(toy_board()), encoding="utf-8"
            )
            snapshot_board(root, toy_board(), recorded_at=NOW)
            record_outcomes(
                root,
                [
                    {
                        "id": "o-match",
                        "kind": "whatif",
                        "subject_id": "sc-1",
                        "observed_at": NOW,
                        "actual_affected": ["b", "a"],
                        "notes": "observed",
                    },
                    {
                        "id": "o-mismatch",
                        "kind": "whatif",
                        "subject_id": "sc-1",
                        "observed_at": NOW,
                        "actual_affected": ["b", "c"],
                    },
                ],
            )
            outside_before = {
                str(path.relative_to(root)): path.read_bytes()
                for path in sorted(root.rglob("*"))
                if path.is_file() and "data/memory" not in str(path.relative_to(root))
            }
            first = report(root)
            second = report(root)
            self.assertEqual(first, second)
            outside_after = {
                str(path.relative_to(root)): path.read_bytes()
                for path in sorted(root.rglob("*"))
                if path.is_file() and "data/memory" not in str(path.relative_to(root))
            }
            self.assertEqual(outside_before, outside_after)
            self.assertEqual(
                sorted(path.name for path in (root / "data" / "memory").iterdir()),
                ["outcomes.jsonl", "predictions.jsonl"],
            )
            comparisons = {row["outcome_id"]: row for row in first["comparisons"]}
            self.assertEqual(comparisons["o-match"]["status"], "match")
            self.assertEqual(comparisons["o-mismatch"]["status"], "mismatch")
            self.assertEqual(comparisons["o-mismatch"]["missed_affected"], ["c"])
            self.assertEqual(comparisons["o-mismatch"]["false_affected"], ["a"])
            corrections = first["corrections"]
            self.assertEqual(
                [(row["type"], row["asset_id"]) for row in corrections],
                [("false_impact", "a"), ("missed_impact", "c")],
            )
            for row in corrections:
                expected_id = "COR-" + hashlib.sha256(
                    (row["outcome_id"] + row["type"] + row["asset_id"]).encode("utf-8")
                ).hexdigest()[:10]
                self.assertEqual(row["id"], expected_id)
                self.assertIs(row["review_only"], True)
                self.assertEqual(
                    set(row),
                    {
                        "id",
                        "outcome_id",
                        "prediction_id",
                        "kind",
                        "subject_id",
                        "type",
                        "asset_id",
                        "suggestion",
                        "review_only",
                    },
                )
                self.assertIn(row["asset_id"], row["suggestion"])

    def test_prediction_id_content_and_board_demo_snapshot_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            board = toy_board(affected=("b", "a"), critical=2)
            records = snapshot_board(root, board, recorded_at="2026-12-24T00:00:00Z")
            self.assertEqual(len(records), 1)
            record = records[0]
            self.assertEqual(
                set(record),
                {
                    "id",
                    "kind",
                    "subject_id",
                    "recorded_at",
                    "classification",
                    "confidence",
                    "observed",
                    "inferred",
                    "predicted_affected",
                    "predicted_critical",
                    "assumptions",
                },
            )
            self.assertEqual(
                record["id"],
                expected_prediction_id(
                    "whatif", "sc-1", ["a", "b"], 2, ["Assumption."], None
                ),
            )
            self.assertEqual(record["predicted_affected"], ["a", "b"])
            self.assertEqual(record["predicted_critical"], 2)
            self.assertEqual(record["classification"], "SIMULATED")
            self.assertIsNone(record["confidence"])
            self.assertEqual(
                record["observed"], {"failures": ["a"], "duration_min": 60}
            )
            self.assertEqual(
                record["inferred"],
                {
                    "best_intervention": "iv-1",
                    "interventions": [
                        {
                            "id": "iv-1",
                            "type": "protect",
                            "reduction": {"affected": 1, "critical": 1},
                            "best": True,
                        }
                    ],
                },
            )
            renamed = copy.deepcopy(board)
            renamed["scenarios"][0]["name"] = "Renamed only"
            renamed_records = snapshot_board(
                root, renamed, recorded_at="2026-12-24T01:00:00Z"
            )
            self.assertEqual(renamed_records[0]["id"], record["id"])
            self.assertEqual(len(load_predictions(root)), 1)
            self.assertEqual(
                load_predictions(root)[0]["recorded_at"], "2026-12-24T01:00:00Z"
            )
            changed = toy_board(affected=("a", "c"), critical=2)
            changed_records = snapshot_board(
                root, changed, recorded_at="2026-12-24T02:00:00Z"
            )
            self.assertNotEqual(changed_records[0]["id"], record["id"])
            self.assertEqual(len(load_predictions(root)), 2)

        with tempfile.TemporaryDirectory() as tmp:
            demo_root = Path(tmp)
            copy_web(demo_root)
            demo_data.generate(demo_root, parse_now(NOW), seed=1)
            res = subprocess.run(
                [
                    sys.executable,
                    str(REPO / "board.py"),
                    "--root",
                    str(demo_root),
                    "--now",
                    NOW,
                ],
                capture_output=True,
                text=True,
                cwd=str(REPO),
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            board_data = json.loads(
                (demo_root / "data" / "board.json").read_text(encoding="utf-8")
            )
            summary = board_data["memory"]["summary"]
            self.assertEqual(board_data["memory_summary"], summary)
            self.assertEqual(
                summary["predictions"],
                len(board_data["assessments"])
                + len(board_data["incidents"])
                + len(board_data["scenarios"]),
            )
            self.assertEqual(summary["outcomes"], 2)
            self.assertEqual(summary["compared"], 2)
            self.assertEqual(summary["matched"], 1)
            self.assertEqual(summary["mismatched"], 1)
            self.assertEqual(summary["corrections"], 1)
            self.assertIs(summary["accuracy_claim"], False)
            self.assertEqual(summary["validation_status"], "insufficient_data")
            predictions_file = (
                demo_root / "data" / "memory" / "predictions.jsonl"
            )
            self.assertTrue(predictions_file.exists())
            self.assertEqual(
                len(predictions_file.read_text(encoding="utf-8").splitlines()),
                summary["predictions"],
            )
            result = report(demo_root)
            self.assertEqual(result["summary"], summary)
            comparisons = {row["outcome_id"]: row for row in result["comparisons"]}
            self.assertEqual(comparisons["OUT-DEMO-001"]["status"], "mismatch")
            self.assertEqual(
                comparisons["OUT-DEMO-001"]["missed_affected"], ["build-01"]
            )
            self.assertEqual(comparisons["OUT-DEMO-001"]["false_affected"], [])
            self.assertEqual(comparisons["OUT-DEMO-002"]["status"], "match")
            self.assertEqual(len(result["corrections"]), 1)
            correction = result["corrections"][0]
            self.assertEqual(correction["type"], "missed_impact")
            self.assertEqual(correction["asset_id"], "build-01")
            self.assertIs(correction["review_only"], True)

    def test_invalid_prediction_schema_skipped_on_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            valid = snapshot_board(root, toy_board(), recorded_at=NOW)[0]
            missing_classification = dict(valid)
            missing_classification["id"] = "PRED-cccccccccccc"
            del missing_classification["classification"]
            extra_field = dict(valid)
            extra_field["id"] = "PRED-aaaaaaaaaaaa"
            extra_field["extra"] = "leak"
            wrong_classification = dict(valid)
            wrong_classification["id"] = "PRED-bbbbbbbbbbbb"
            wrong_classification["classification"] = "BOGUS"
            pred_path = root / "data" / "memory" / "predictions.jsonl"
            pred_path.write_text(
                "\n".join(
                    json.dumps(row, sort_keys=True)
                    for row in (
                        valid,
                        missing_classification,
                        extra_field,
                        wrong_classification,
                    )
                )
                + "\n",
                encoding="utf-8",
            )
            # Doc: prediction records have exactly the listed fields and invalid
            # old records are skipped on load.
            loaded = load_predictions(root)
            self.assertEqual([row["id"] for row in loaded], [valid["id"]])

    def test_latest_prediction_uses_chronological_recorded_at(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = snapshot_board(
                root,
                toy_board(affected=("old",)),
                recorded_at="2026-12-23T14:00:00+02:00",
            )[0]
            new = snapshot_board(
                root,
                toy_board(affected=("new",)),
                recorded_at="2026-12-23T12:30:00Z",
            )[0]
            record_outcomes(
                root,
                {
                    "id": "o-latest",
                    "kind": "whatif",
                    "subject_id": "sc-1",
                    "observed_at": NOW,
                    "actual_affected": ["new"],
                },
            )
            comparison = report(root)["comparisons"][0]
            self.assertEqual(comparison["prediction_id"], new["id"])
            self.assertEqual(comparison["predicted_affected"], ["new"])
            self.assertEqual(comparison["status"], "match")
            self.assertNotEqual(old["id"], new["id"])


class FederationHardeningTests(unittest.TestCase):
    def test_private_sentinel_never_exported_and_default_allowlist(self):
        events = [
            fed_event(id="pub-1", priv=False),
            fed_event(id="p-true", priv=True, title="PRIVATE-SENTINEL-true"),
            fed_event(id="p-none", priv=None, title="PRIVATE-SENTINEL-none"),
            fed_event(id="p-zero", priv=0, title="PRIVATE-SENTINEL-zero"),
            fed_event(id="p-one", priv=1, title="PRIVATE-SENTINEL-one"),
            fed_event(id="p-str", priv="false", title="PRIVATE-SENTINEL-str"),
        ]
        missing = fed_event(id="p-missing", title="PRIVATE-SENTINEL-missing")
        del missing["priv"]
        events.append(missing)

        bundle = build_bundle(
            events, peer="peer-a", generated_at="2026-12-23T12:00:00Z"
        )
        self.assertEqual(
            set(bundle),
            {"format", "peer", "generated_at", "count", "records", "checksum"},
        )
        self.assertEqual(bundle["count"], 1)
        record = bundle["records"][0]
        self.assertEqual(
            set(record),
            {"id", "ts", "domain", "category", "hot", "confidence", "entities"},
        )
        self.assertEqual(record["id"], federation_id("peer-a", "pub-1"))
        self.assertEqual(record["entities"], ["CVE-2026-12034"])
        text = json.dumps(bundle, ensure_ascii=False)
        for marker in (
            "PRIVATE-SENTINEL",
            "PUBLIC-TITLE-SENTINEL",
            "BODY-SENTINEL",
            "SOURCE-SENTINEL",
            "TAG-SENTINEL",
            "COLLECTOR-SENTINEL",
            "RUN-SENTINEL",
            "RAWREF-SENTINEL",
            "ASSET-SENTINEL",
            "example.com",
        ):
            self.assertNotIn(marker, text)
        for key in ("source", "body", "prov", "priv", "title", "tags", "ll"):
            self.assertNotIn(key, record)

    def test_strict_fields_checksum_and_optional_roundtrip(self):
        bundle = build_bundle(
            [fed_event()], peer="peer-a", generated_at="2026-12-23T12:00:00Z"
        )
        original = copy.deepcopy(bundle)
        validated = validate_bundle(bundle)
        self.assertEqual(validated, bundle)
        self.assertEqual(bundle, original)
        self.assertIsNot(validated, bundle)
        self.assertIsNot(validated["records"][0], bundle["records"][0])

        for key in (
            "extra",
            "source",
            "body",
            "prov",
            "priv",
            "collector",
            "raw_ref",
            "asset_id",
        ):
            with self.subTest(bundle_field=key):
                bad = copy.deepcopy(bundle)
                bad[key] = "leak"
                with self.assertRaises(FederationError) as ctx:
                    validate_bundle(bad)
                self.assertIn(key, str(ctx.exception))
        for field in (
            "extra",
            "source",
            "body",
            "prov",
            "priv",
            "collector",
            "raw_ref",
            "raw_refs",
            "asset_id",
            "asset_ids",
            "run_id",
            "fetched_at",
        ):
            with self.subTest(record_field=field):
                bad = copy.deepcopy(bundle)
                bad["records"][0][field] = "leak"
                with self.assertRaises(FederationError) as ctx:
                    validate_bundle(bad)
                message = str(ctx.exception)
                self.assertIn(field, message)
                self.assertIn("records[0]", message)
        for label, mutate in (
            ("missing category", lambda b: b["records"][0].pop("category")),
            ("missing checksum", lambda b: b.pop("checksum")),
            ("wrong format", lambda b: b.__setitem__("format", "watchpost-federation/9.9")),
            ("bad count", lambda b: b.__setitem__("count", 2)),
            ("bad record id", lambda b: b["records"][0].__setitem__("id", "FED-XYZ")),
            ("bad domain", lambda b: b["records"][0].__setitem__("domain", "other")),
            ("bool hot", lambda b: b["records"][0].__setitem__("hot", True)),
            ("bad confidence", lambda b: b["records"][0].__setitem__("confidence", 1.1)),
            ("leading space title", lambda b: b["records"][0].__setitem__("title", " x")),
            ("unsorted tags", lambda b: b["records"][0].__setitem__("tags", ["b", "a"])),
            ("bad ll", lambda b: b["records"][0].__setitem__("ll", [91, 0])),
            (
                "noncanonical entity",
                lambda b: b["records"][0].__setitem__("entities", ["cve-2026-12034"]),
            ),
        ):
            with self.subTest(case=label):
                bad = copy.deepcopy(bundle)
                mutate(bad)
                with self.assertRaises(FederationError):
                    validate_bundle(bad)

        bad = copy.deepcopy(bundle)
        bad["checksum"] = "0" * 64
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bad)
        self.assertIn("checksum", str(ctx.exception))
        bad = copy.deepcopy(bundle)
        bad["records"][0]["hot"] = 99
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bad)
        self.assertIn("checksum", str(ctx.exception))
        bad = copy.deepcopy(bundle)
        bad["checksum"] = 123
        with self.assertRaises(FederationError):
            validate_bundle(bad)

        event = fed_event(
            title="  Clean  ",
            tags=[" zeta ", "Alpha", "alpha", "x" * 40, "", "Beta", "Beta"],
            ll=[40.5, -105.25],
            entities=[
                "CVE-2026-12034",
                "Example.COM",
                "203.0.113.10",
                "A" * 40,
                "https://Example.com/p",
            ],
        )
        optional = build_bundle(
            [event],
            peer="peer-a",
            generated_at="2026-12-23T12:00:00Z",
            entity_types=("cve", "domain", "ip", "hash", "url"),
            include_tags=True,
            include_titles=True,
            include_location=True,
        )
        record = optional["records"][0]
        self.assertEqual(record["title"], "Clean")
        self.assertEqual(record["tags"], ["Alpha", "Beta", "alpha", "x" * 32, "zeta"])
        self.assertEqual(record["ll"], [40.5, -105.25])
        self.assertEqual(
            record["entities"],
            sorted(
                [
                    "CVE-2026-12034",
                    "example.com",
                    "203.0.113.10",
                    "a" * 40,
                    "https://Example.com/p",
                ]
            ),
        )
        self.assertEqual(validate_bundle(optional), optional)

    def test_hmac_tamper_wrong_and_missing_key_rejection(self):
        key = b"shared-secret-bytes"
        keyed = build_bundle(
            [fed_event()],
            peer="peer-a",
            generated_at="2026-12-23T12:00:00Z",
            key=key,
        )
        unkeyed = build_bundle(
            [fed_event()], peer="peer-a", generated_at="2026-12-23T12:00:00Z"
        )
        self.assertEqual(keyed["auth"]["scheme"], "hmac-sha256")
        self.assertEqual(
            keyed["auth"]["value"],
            hmac.new(key, canonical_core_bytes(keyed), hashlib.sha256).hexdigest(),
        )
        validated = validate_bundle(keyed, key=key)
        self.assertEqual(validated, keyed)
        self.assertIsNot(validated, keyed)
        self.assertEqual(validate_bundle(keyed, key=key.decode()), validated)

        for kwargs in ({}, {"key": b"wrong-key-bytes"}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(FederationError) as ctx:
                    validate_bundle(keyed, **kwargs)
                message = str(ctx.exception)
                self.assertNotIn("shared-secret-bytes", message)
                self.assertNotIn("wrong-key-bytes", message)
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(unkeyed, key=key)
        self.assertIn("auth", str(ctx.exception))
        for bad_key in (b"", "", 123, []):
            with self.subTest(bad_key=bad_key):
                with self.assertRaises(FederationError):
                    validate_bundle(keyed, key=bad_key)

        mutations = (
            lambda b: b["auth"].__setitem__("value", "f" * 64),
            lambda b: b["auth"].__setitem__("scheme", "md5"),
            lambda b: b["auth"].pop("value"),
            lambda b: b["auth"].__setitem__("extra", "x"),
            lambda b: b["auth"].__setitem__("value", "A" * 64),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(mutation=index):
                bad = copy.deepcopy(keyed)
                mutate(bad)
                with self.assertRaises(FederationError) as ctx:
                    validate_bundle(bad, key=key)
                self.assertNotIn("shared-secret-bytes", str(ctx.exception))

        bad = copy.deepcopy(keyed)
        bad["records"][0]["hot"] = 99
        bad["checksum"] = hashlib.sha256(
            canonical_core_bytes(bad)
        ).hexdigest()
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bad, key=key)
        self.assertIn("HMAC", str(ctx.exception))
        bad = copy.deepcopy(keyed)
        bad["checksum"] = "0" * 64
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bad, key=key)
        self.assertIn("checksum", str(ctx.exception))

    def test_import_quarantine_isolation_upsert_and_report_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events_file = root / "data" / "events.jsonl"
            events_file.parent.mkdir(parents=True)
            events_file.write_text(
                json.dumps(fed_event(id="stored", priv=True, title="LOCAL-SENTINEL"))
                + "\n",
                encoding="utf-8",
            )
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "assets.csv").write_text("sentinel-assets\n", encoding="utf-8")
            (feeds / "feeds.txt").write_text("sentinel-feeds\n", encoding="utf-8")
            (feeds / "recovery.csv").write_text(
                "asset_id,restore_min,reason,source\n", encoding="utf-8"
            )
            before = {
                path: path.read_bytes()
                for path in sorted(root.rglob("*"))
                if path.is_file()
            }
            bundle = build_bundle(
                [
                    fed_event(id="e1", ts="2026-12-23T09:00:00Z"),
                    fed_event(id="e2", ts="2026-12-23T10:00:00Z", hot=55),
                ],
                peer="peer-a",
                generated_at="2026-12-23T12:00:00Z",
                include_titles=True,
            )
            first = import_bundle(root, bundle, received_at="2026-12-23T12:00:00Z")
            self.assertEqual(
                first, {"count": 2, "added": 2, "updated": 0, "inbox_total": 2}
            )
            for path, content in before.items():
                self.assertEqual(path.read_bytes(), content)
            self.assertEqual(sorted(p.name for p in feeds.iterdir()),
                             ["assets.csv", "feeds.txt", "recovery.csv"])
            files = sorted(
                str(path.relative_to(root))
                for path in root.rglob("*")
                if path.is_file()
            )
            self.assertEqual(
                files,
                [
                    "data/events.jsonl",
                    "data/federation/inbox.jsonl",
                    "feeds/assets.csv",
                    "feeds/feeds.txt",
                    "feeds/recovery.csv",
                ],
            )
            inbox = root / "data" / "federation" / "inbox.jsonl"
            rows = [
                json.loads(line)
                for line in inbox.read_text(encoding="utf-8").splitlines()
            ]
            for row in rows:
                self.assertEqual(
                    set(row),
                    {"id", "peer", "received_at", "origin_generated_at", "record"},
                )
                self.assertEqual(row["peer"], "peer-a")
                self.assertTrue(
                    set(row["record"]) <= {
                        "id", "ts", "domain", "category", "hot", "confidence",
                        "entities", "title", "tags", "ll",
                    }
                )
                for forbidden in ("source", "body", "prov", "priv", "asset_id"):
                    self.assertNotIn(forbidden, row["record"])
            self.assertEqual(
                [(row["peer"], row["id"]) for row in rows],
                sorted((row["peer"], row["id"]) for row in rows),
            )

            bundle_b = build_bundle(
                [
                    fed_event(id="e2", ts="2026-12-23T10:00:00Z", hot=66),
                    fed_event(id="e3", ts="2026-12-23T11:00:00Z"),
                ],
                peer="peer-a",
                generated_at="2026-12-23T13:00:00Z",
            )
            second = import_bundle(
                root, bundle_b, received_at="2026-12-23T13:30:00+00:00"
            )
            self.assertEqual(
                second, {"count": 2, "added": 1, "updated": 1, "inbox_total": 3}
            )
            with open(inbox, "a", encoding="utf-8") as handle:
                handle.write("{not valid json\n")
                handle.write('{"id": "FED-0000000000000000"}\n')
                handle.write(
                    '{"id": 5, "peer": "x", "received_at": "bad", '
                    '"origin_generated_at": "bad", "record": {}}\n'
                )
            report_data = inbox_report(root)
            self.assertEqual(report_data["count"], 3)
            self.assertEqual(report_data["peers"], ["peer-a"])
            self.assertEqual(len(report_data["items"]), 3)
            for item in report_data["items"]:
                self.assertEqual(
                    set(item),
                    {
                        "id",
                        "peer",
                        "received_at",
                        "origin_generated_at",
                        "ts",
                        "domain",
                        "category",
                        "hot",
                    },
                )
                self.assertNotIn("record", item)
                self.assertNotIn("title", item)
            self.assertEqual(
                [(item["received_at"], item["id"]) for item in report_data["items"]],
                sorted(
                    ((item["received_at"], item["id"]) for item in report_data["items"]),
                    reverse=True,
                ),
            )
            limited = inbox_report(root, limit=2)
            self.assertEqual(limited["count"], 3)
            self.assertEqual(limited["items"], report_data["items"][:2])
            for bad_limit in (0, 501, True, "5", 1.5):
                with self.subTest(limit=bad_limit):
                    with self.assertRaises(FederationError):
                        inbox_report(root, limit=bad_limit)

            fresh = root / "fresh"
            tampered = copy.deepcopy(bundle)
            tampered["checksum"] = "0" * 64
            with self.assertRaises(FederationError):
                import_bundle(fresh, tampered, received_at=NOW)
            self.assertFalse((fresh / "data").exists())

            third = import_bundle(
                root, bundle_b, received_at="2026-12-23T14:00:00Z"
            )
            self.assertEqual(third["inbox_total"], 3)
            lines = inbox.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 3)
            for line in lines:
                self.assertIsInstance(json.loads(line), dict)

    def test_build_bundle_over_max_records_rejected(self):
        events = [
            {
                "id": f"e{index:05d}",
                "ts": "2026-12-23T10:00:00Z",
                "domain": "cyber",
                "category": "vuln",
                "hot": 50,
                "confidence": 0.5,
                "priv": False,
                "entities": [],
            }
            for index in range(10001)
        ]
        # Doc: maximum 10000 records per bundle; a built bundle must obey it.
        with self.assertRaises(FederationError):
            build_bundle(
                events, peer="peer-a", generated_at="2026-12-23T12:00:00Z"
            )

    def test_build_omits_invalid_tag_list_value(self):
        ok = build_bundle(
            [fed_event(tags=["b", "a", "a"])],
            peer="peer-a",
            generated_at="2026-12-23T12:00:00Z",
            include_tags=True,
        )
        self.assertEqual(ok["records"][0]["tags"], ["a", "b"])
        for bad in ("not-a-list", 5, {"k": "v"}):
            with self.subTest(tags=bad):
                # Doc: an invalid tag list is omitted.
                bundle = build_bundle(
                    [fed_event(tags=bad)],
                    peer="peer-a",
                    generated_at="2026-12-23T12:00:00Z",
                    include_tags=True,
                )
                self.assertNotIn("tags", bundle["records"][0])


class AggregateWallHardeningTests(unittest.TestCase):
    def test_board_summaries_and_wall_payload_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            build(root, now=NOW)
            board = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            wall = json.loads(wall_text)
            wall_html = (root / "web" / "wall.html").read_text(encoding="utf-8")

            for scenario in board["scenarios"]:
                self.assertEqual(set(scenario["recovery"]["baseline"]) & {
                    "affected", "failed"
                }, {"affected", "failed"})
                self.assertEqual(
                    scenario["recovery"]["baseline"]["affected"],
                    scenario["baseline"]["affected"],
                )
                self.assertEqual(
                    scenario["recovery"]["baseline"]["failed"],
                    scenario["baseline"]["failed"],
                )
                self.assertEqual(
                    scenario["recovery"]["classification"], "SIMULATED"
                )
            self.assertEqual(
                board["scenario_summary"]["with_downtime_improvement"],
                sum(
                    1
                    for row in board["scenarios"]
                    if row["recovery"]["best_downtime_intervention"]
                ),
            )
            memory = board["memory"]
            self.assertEqual(set(memory), {"summary", "comparisons", "corrections"})
            self.assertEqual(board["memory_summary"], memory["summary"])
            self.assertIs(memory["summary"]["accuracy_claim"], False)
            self.assertEqual(
                memory["summary"]["validation_status"], "insufficient_data"
            )
            self.assertEqual(memory["summary"]["outcomes"], 2)
            self.assertEqual(memory["summary"]["compared"], 2)
            self.assertEqual(
                memory["summary"]["predictions"],
                len(board["assessments"])
                + len(board["incidents"])
                + len(board["scenarios"]),
            )
            federation = board["federation"]
            self.assertEqual(federation["count"], 1)
            self.assertEqual(federation["peers"], ["demo-peer"])
            self.assertEqual(
                set(federation["items"][0]),
                {
                    "id",
                    "peer",
                    "received_at",
                    "origin_generated_at",
                    "ts",
                    "domain",
                    "category",
                    "hot",
                },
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
            self.assertIs(wall["wall"], True)
            self.assertTrue(wall["items"])
            for item in wall["items"]:
                self.assertEqual(
                    set(item), {"src", "cat", "dom", "title", "ts", "hot", "ll"}
                )
            for feed in wall["feeds"]:
                self.assertEqual(
                    set(feed), {"name", "interval", "ageMin", "health", "pulls"}
                )
            self.assertEqual(
                set(wall["service_summary"]), {"up", "down", "unknown", "total"}
            )

            prefix = "window.WP_PAYLOAD = "
            start = wall_html.index(prefix) + len(prefix)
            payload, _end = json.JSONDecoder().raw_decode(wall_html[start:])
            self.assertEqual(payload, wall)

            for text in (wall_text, wall_html):
                self.assertNotIn(demo_data.SENTINEL, text)
                self.assertNotIn(demo_data.ASSET_SENTINEL, text)
                for asset in board["assets"]:
                    self.assertNotIn(asset["id"], text)
                    for indicator in asset["indicators"]:
                        self.assertNotIn(indicator, text)
            new_keys = (
                "recovery",
                "duration_min",
                "memory",
                "memory_summary",
                "federation",
                "assets",
                "asset_edges",
                "correlations",
                "asset_summary",
                "assessments",
                "consequence_summary",
                "attack_paths",
                "attack_summary",
                "incidents",
                "incident_summary",
                "scenarios",
                "scenario_summary",
                "horizon_min",
                "downtime_minutes",
                "critical_downtime_minutes",
                "asset_hours",
                "critical_asset_hours",
                "first_recovery_min",
                "full_recovery_min",
                "unrecovered",
                "unknown_recovery",
                "comparisons",
                "corrections",
                "predictions",
                "validation_status",
                "min_validation_sample",
                "accuracy_claim",
            )
            for key in new_keys:
                self.assertNotIn(f'"{key}"', wall_text, key)
                self.assertNotIn(f'"{key}":', wall_html, key)

    def test_invalid_recovery_csv_board_cli_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            cases = (
                (
                    "bad header",
                    "id,restore_min,reason,source\nvpn-hub,120,x,seed\n",
                    "recovery.csv",
                ),
                (
                    "unknown asset",
                    "asset_id,restore_min,reason,source\nghost-asset,15,x,seed\n",
                    "unknown asset id",
                ),
                ("bad utf8", b"\xff\xfe\x00", "UTF-8"),
            )
            for label, content, needle in cases:
                with self.subTest(case=label):
                    path = root / "feeds" / "recovery.csv"
                    if isinstance(content, bytes):
                        path.write_bytes(content)
                    else:
                        path.write_text(content, encoding="utf-8")
                    res = subprocess.run(
                        [
                            sys.executable,
                            str(REPO / "board.py"),
                            "--root",
                            str(root),
                            "--now",
                            NOW,
                        ],
                        capture_output=True,
                        text=True,
                        cwd=str(REPO),
                    )
                    self.assertEqual(res.returncode, 1)
                    self.assertIn("board: error:", res.stderr)
                    self.assertIn(needle, res.stderr)
                    self.assertNotIn("Traceback", res.stderr)
                    self.assertFalse((root / "data" / "board.json").exists())


class UiStaticSafetyTests(unittest.TestCase):
    def test_static_ui_safety_views_empty_states_and_wall_scene(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        shell = (REPO / "web" / "shell.html").read_text(encoding="utf-8")

        for token in (
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
            "new Function",
            "fetch(",
            "XMLHttpRequest",
            "WebSocket",
            "EventSource",
            "sendBeacon",
            "importScripts",
        ):
            self.assertNotIn(token, js, token)
        urls = set(re.findall(r"https?://[A-Za-z0-9._/:%-]+", js))
        self.assertEqual(urls, {"http://www.w3.org/2000/svg"})
        for token in ("url(", "@import", "http://", "https://"):
            self.assertNotIn(token, css, token)
        for token in ("http://", "https://", "<link", "<script src", "@import"):
            self.assertNotIn(token, shell.lower(), token)

        for token in (
            '["memory", "MEMORY"',
            '["federation", "FEDERATION"',
            "function viewMemory(",
            "function viewFederation(",
            "memory: viewMemory",
            "federation: viewFederation",
            "NO OPERATIONAL MEMORY",
            "NO COMPARISONS RECORDED",
            "NO CORRECTIONS SUGGESTED",
            "NO FEDERATED INBOX",
            "NOTHING IS MERGED INTO EVENTS AUTOMATICALLY",
            "INBOX ONLY",
            "REVIEW ONLY / NOT APPLIED",
            "NOT A VALIDATED ACCURACY CLAIM",
            "function recoveryBlock(",
            "NO RECOVERY BASELINE",
            "NO RECOVERY INTERVENTIONS DEFINED",
            "RECOVERY PLANNING",
        ):
            self.assertIn(token, js, token)
        for token in (
            ".recovery-block",
            ".memory-guard",
            ".memory-kpis",
            ".memory-compare",
            ".memory-correction",
            ".federation-notice",
            ".review-badge",
        ):
            self.assertIn(token, css, token)

        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1
        )[0]
        self.assertIn("filter((i) => !i.priv)", wall_block)
        for token in (
            "recovery",
            "memory",
            "federation",
            "duration_min",
            "horizon_min",
            "downtime",
            "asset_hours",
            "unrecovered",
            "unknown_recovery",
            "validation_status",
            "min_validation_sample",
            "comparisons",
            "corrections",
            "predictions",
            "best_downtime_intervention",
            "origin_generated_at",
            "received_at",
            "review_only",
            "accuracy_claim",
            "assetChip",
            "assetName",
        ):
            self.assertNotIn(token, wall_block, token)


if __name__ == "__main__":
    unittest.main()
