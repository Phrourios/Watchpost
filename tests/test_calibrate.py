"""Offline deterministic tests for the Watchpost spread calibration report."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.backtest import CAVEAT, replay_backtest
from watchpost.calibrate import (
    CalibrationError,
    FORMAT,
    run_calibration,
)
from watchpost.memory import record_outcomes, snapshot_board

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "calibrate.py"
RECORDED_AT = "2026-12-23T12:00:00Z"


def add_spread_prediction(root, subject_id, affected, recorded_at,
                          hours=24):
    board = {
        "generated_at": recorded_at,
        "scenarios": [
            {
                "id": subject_id,
                "failures": ["s"],
                "spread": {
                    "classification": "SIMULATED",
                    "hours": hours,
                    "entries": ["s"],
                    "apply_hour": 0,
                    "interventions": [],
                    "weights": {
                        "unit": "hours",
                        "note": (
                            "Modeled traversal hours, not probabilities; "
                            "calibrate against recorded outcomes."
                        ),
                    },
                    "snapshots": [
                        {
                            "hour": 0,
                            "affected": ["s"],
                            "affected_count": 1,
                            "critical_affected": 1,
                            "new_affected": ["s"],
                        },
                        {
                            "hour": hours,
                            "affected": list(affected),
                            "affected_count": len(affected),
                            "critical_affected": len(affected),
                            "new_affected": list(affected),
                        },
                    ],
                    "summary": {
                        "entry_count": 1,
                        "affected_count": len(affected),
                        "critical_affected": len(affected),
                        "new_after_hour_zero": max(0, len(affected) - 1),
                        "first_spread_hour": 0 if len(affected) > 1 else None,
                    },
                    "assumptions": [
                        "Weights are modeled traversal hours, not probabilities."
                    ],
                },
            }
        ],
    }
    records = snapshot_board(root, board, recorded_at=recorded_at)
    spread = next(row for row in records if row["kind"] == "spread")
    return spread["id"]


def add_consequence_prediction(root, event_id, affected, recorded_at,
                               confidence=0.8):
    board = {
        "generated_at": recorded_at,
        "assessments": [
            {
                "event_id": event_id,
                "title": f"Event {event_id}",
                "ts": "2026-12-23T08:00:00Z",
                "source": "rss",
                "category": "news",
                "hot": 50,
                "matched_assets": list(affected),
                "impacted": [],
                "critical_affected": 0,
                "spofs": [],
                "evidence": [],
                "assumptions": [],
                "confidence": confidence,
            }
        ],
    }
    records = snapshot_board(root, board, recorded_at=recorded_at)
    return records[0]["id"]


def add_outcome(root, outcome_id, subject_id, observed_at, actual,
                kind="spread", notes="", prediction_id=None):
    record = {
        "id": outcome_id,
        "kind": kind,
        "subject_id": subject_id,
        "observed_at": observed_at,
        "actual_affected": list(actual),
        "notes": notes,
    }
    if prediction_id is not None:
        record["prediction_id"] = prediction_id
    record_outcomes(root, record)
    return record


def expected_id(result):
    payload = {key: value for key, value in result.items() if key != "id"}
    raw = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return "CAL-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


class TestCalibration(unittest.TestCase):
    def test_empty_root_is_read_only_and_guarded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = sorted(p.relative_to(root) for p in root.rglob("*"))
            result = run_calibration(root)
            after = sorted(p.relative_to(root) for p in root.rglob("*"))
            self.assertEqual(before, after)
            self.assertEqual(set(result), {"format", "id", "summary", "rows"})
            self.assertEqual(result["format"], FORMAT)
            self.assertEqual(result["id"], expected_id(result))
            self.assertRegex(result["id"], r"^CAL-[0-9a-f]{12}$")
            summary = result["summary"]
            self.assertEqual(
                set(summary),
                {
                    "predictions", "outcomes", "compared", "matched",
                    "mismatched", "skipped_lookahead", "unmatched_outcomes",
                    "min_sample", "status", "observed_match_fraction",
                    "coverage", "accuracy_claim", "caveat", "as_of",
                },
            )
            self.assertEqual(summary["predictions"], 0)
            self.assertEqual(summary["outcomes"], 0)
            self.assertEqual(summary["compared"], 0)
            self.assertEqual(summary["matched"], 0)
            self.assertEqual(summary["mismatched"], 0)
            self.assertEqual(summary["skipped_lookahead"], 0)
            self.assertEqual(summary["unmatched_outcomes"], 0)
            self.assertEqual(summary["min_sample"], 20)
            self.assertEqual(summary["status"], "insufficient_data")
            self.assertIsNone(summary["observed_match_fraction"])
            self.assertIs(summary["accuracy_claim"], False)
            self.assertEqual(summary["caveat"], CAVEAT)
            self.assertIsNone(summary["as_of"])
            coverage = summary["coverage"]
            self.assertEqual(
                set(coverage),
                {"covered", "partial", "coverage_fraction", "modeled_hours"},
            )
            self.assertEqual(coverage["covered"], 0)
            self.assertEqual(coverage["partial"], 0)
            self.assertIsNone(coverage["coverage_fraction"])
            self.assertEqual(
                coverage["modeled_hours"],
                {"min": None, "median": None, "max": None},
            )
            self.assertEqual(result["rows"], [])

    def test_synthetic_summary_is_deterministic_and_coverage_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = add_spread_prediction(
                root, "s1", ["a", "b"], RECORDED_AT, hours=24
            )
            p2 = add_spread_prediction(
                root, "s2", ["a", "b"], RECORDED_AT, hours=24
            )
            p3 = add_spread_prediction(
                root, "s3", ["a", "b", "c"], RECORDED_AT, hours=48
            )
            p4 = add_spread_prediction(
                root, "s4", ["a"], RECORDED_AT, hours=0
            )
            add_outcome(
                root, "o1", "s1", "2026-12-24T12:00:00Z", ["b", "a"],
                notes="at horizon",
            )
            add_outcome(
                root, "o2", "s2", "2026-12-24T11:59:00Z", ["a", "c"],
                notes="one minute early",
            )
            add_outcome(
                root, "o3", "s3", "2026-12-24T12:00:00Z", ["a", "b", "c"],
            )
            add_outcome(
                root, "o4", "s4", RECORDED_AT, ["a"],
            )
            add_outcome(
                root, "o-before", "s1", "2026-12-23T11:59:00Z", ["a", "b"],
            )
            add_outcome(
                root, "o-unmatched", "missing", "2026-12-24T12:00:00Z", ["a"],
            )
            add_consequence_prediction(
                root, "evt-1", ["a"], RECORDED_AT, confidence=0.8
            )
            add_outcome(
                root, "o-consequence", "evt-1", "2026-12-24T12:00:00Z",
                ["a"], kind="consequence",
            )

            pred_path = root / "data" / "memory" / "predictions.jsonl"
            out_path = root / "data" / "memory" / "outcomes.jsonl"
            pred_bytes = pred_path.read_bytes()
            out_bytes = out_path.read_bytes()

            first = run_calibration(root, min_sample=4)
            second = run_calibration(root, min_sample=4)
            self.assertEqual(first, second)
            self.assertEqual(first["id"], expected_id(first))
            self.assertEqual(pred_path.read_bytes(), pred_bytes)
            self.assertEqual(out_path.read_bytes(), out_bytes)
            self.assertFalse(
                (root / "data" / "memory" / "calibrations").exists()
            )

            summary = first["summary"]
            self.assertEqual(summary["predictions"], 4)
            self.assertEqual(summary["outcomes"], 6)
            self.assertEqual(summary["compared"], 4)
            self.assertEqual(summary["matched"], 3)
            self.assertEqual(summary["mismatched"], 1)
            self.assertEqual(summary["skipped_lookahead"], 1)
            self.assertEqual(summary["unmatched_outcomes"], 1)
            self.assertEqual(summary["min_sample"], 4)
            self.assertEqual(summary["status"], "observing_only")
            self.assertEqual(summary["observed_match_fraction"], 0.75)
            self.assertIs(summary["accuracy_claim"], False)
            self.assertEqual(summary["caveat"], CAVEAT)
            coverage = summary["coverage"]
            self.assertEqual(coverage["covered"], 2)
            self.assertEqual(coverage["partial"], 2)
            self.assertEqual(coverage["coverage_fraction"], 0.5)
            self.assertEqual(
                coverage["modeled_hours"],
                {"min": 0, "median": 24.0, "max": 48},
            )

            rows = first["rows"]
            self.assertEqual(
                [row["outcome_id"] for row in rows],
                ["o4", "o2", "o1", "o3"],
            )
            for row in rows:
                self.assertEqual(
                    set(row),
                    {
                        "outcome_id", "prediction_id", "subject_id",
                        "prediction_recorded_at", "observed_at",
                        "lead_minutes", "modeled_hours", "coverage",
                        "predicted_affected", "actual_affected",
                        "missed_affected", "false_affected", "status",
                    },
                )
                self.assertNotIn("confidence", row)
            by_outcome = {row["outcome_id"]: row for row in rows}
            self.assertEqual(by_outcome["o1"]["prediction_id"], p1)
            self.assertEqual(by_outcome["o1"]["lead_minutes"], 1440)
            self.assertEqual(by_outcome["o1"]["modeled_hours"], 24)
            self.assertEqual(by_outcome["o1"]["coverage"], "covered")
            self.assertEqual(by_outcome["o1"]["status"], "match")
            self.assertEqual(by_outcome["o2"]["prediction_id"], p2)
            self.assertEqual(by_outcome["o2"]["lead_minutes"], 1439)
            self.assertEqual(by_outcome["o2"]["modeled_hours"], 24)
            self.assertEqual(by_outcome["o2"]["coverage"], "partial")
            self.assertEqual(by_outcome["o2"]["status"], "mismatch")
            self.assertEqual(by_outcome["o2"]["missed_affected"], ["c"])
            self.assertEqual(by_outcome["o2"]["false_affected"], ["b"])
            self.assertEqual(by_outcome["o3"]["prediction_id"], p3)
            self.assertEqual(by_outcome["o3"]["modeled_hours"], 48)
            self.assertEqual(by_outcome["o3"]["lead_minutes"], 1440)
            self.assertEqual(by_outcome["o3"]["coverage"], "partial")
            self.assertEqual(by_outcome["o4"]["prediction_id"], p4)
            self.assertEqual(by_outcome["o4"]["modeled_hours"], 0)
            self.assertEqual(by_outcome["o4"]["lead_minutes"], 0)
            self.assertEqual(by_outcome["o4"]["coverage"], "covered")
            self.assertEqual(by_outcome["o4"]["status"], "match")

    def test_below_threshold_reports_insufficient_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_spread_prediction(
                root, "s1", ["a", "b"], RECORDED_AT, hours=24
            )
            add_outcome(
                root, "o1", "s1", "2026-12-24T12:00:00Z", ["a", "b"]
            )
            result = run_calibration(root, min_sample=2)
            summary = result["summary"]
            self.assertEqual(summary["compared"], 1)
            self.assertEqual(summary["matched"], 1)
            self.assertEqual(summary["status"], "insufficient_data")
            self.assertIsNone(summary["observed_match_fraction"])
            self.assertEqual(summary["coverage"]["covered"], 1)
            self.assertEqual(summary["coverage"]["partial"], 0)
            self.assertIsNone(summary["coverage"]["coverage_fraction"])
            self.assertEqual(
                summary["coverage"]["modeled_hours"],
                {"min": 24, "median": 24, "max": 24},
            )
            self.assertEqual(len(result["rows"]), 1)

            boundary = run_calibration(root, min_sample=1)
            self.assertEqual(boundary["summary"]["status"], "observing_only")
            self.assertEqual(
                boundary["summary"]["observed_match_fraction"], 1.0
            )
            self.assertEqual(
                boundary["summary"]["coverage"]["coverage_fraction"], 1.0
            )

    def test_non_spread_records_are_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_consequence_prediction(
                root, "evt-1", ["a"], RECORDED_AT, confidence=0.8
            )
            add_outcome(
                root, "o-1", "evt-1", "2026-12-23T13:00:00Z", ["a"],
                kind="consequence",
            )
            result = run_calibration(root, min_sample=1)
            summary = result["summary"]
            self.assertEqual(summary["predictions"], 0)
            self.assertEqual(summary["outcomes"], 0)
            self.assertEqual(summary["compared"], 0)
            self.assertEqual(summary["status"], "insufficient_data")
            self.assertEqual(result["rows"], [])

    def test_as_of_filters_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_spread_prediction(
                root, "s1", ["a"], "2026-12-23T12:00:00Z", hours=24
            )
            add_outcome(
                root, "o1", "s1", "2026-12-23T13:00:00Z", ["a"]
            )
            result = run_calibration(
                root, as_of="2026-12-23T08:30:00-04:00", min_sample=1
            )
            summary = result["summary"]
            self.assertEqual(summary["as_of"], "2026-12-23T12:30:00Z")
            self.assertEqual(summary["predictions"], 1)
            self.assertEqual(summary["outcomes"], 0)
            self.assertEqual(summary["compared"], 0)
            self.assertEqual(summary["status"], "insufficient_data")

            before = run_calibration(
                root, as_of="2026-12-23T11:00:00Z", min_sample=1
            )
            self.assertEqual(before["summary"]["predictions"], 0)
            self.assertEqual(before["summary"]["outcomes"], 0)
            self.assertEqual(before["summary"]["compared"], 0)

            self.assertTrue(issubclass(CalibrationError, ValueError))
            for bad_as_of in ("", "  ", "yesterday", "2026-13-01T00:00:00Z",
                              123, True):
                with self.subTest(as_of=bad_as_of):
                    with self.assertRaises(CalibrationError):
                        run_calibration(root, as_of=bad_as_of)
            for bad in (True, False, 0, -1, 10001, 20.0, "20", None):
                with self.subTest(min_sample=bad):
                    with self.assertRaises(CalibrationError):
                        run_calibration(root, min_sample=bad)

    def test_malformed_stored_lines_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            memory = root / "data" / "memory"
            memory.mkdir(parents=True)
            (memory / "predictions.jsonl").write_text(
                "not json\n", encoding="utf-8"
            )
            (memory / "outcomes.jsonl").write_text(
                '{"id":"o1","kind":"spread"}\n', encoding="utf-8"
            )
            result = run_calibration(root)
            summary = result["summary"]
            self.assertEqual(summary["predictions"], 0)
            self.assertEqual(summary["outcomes"], 0)
            self.assertEqual(summary["compared"], 0)
            self.assertEqual(summary["status"], "insufficient_data")
            self.assertEqual(result["rows"], [])

    def test_replay_backtest_validates_record_lists(self):
        with self.assertRaises(ValueError):
            replay_backtest("not a list", [])
        with self.assertRaises(ValueError):
            replay_backtest([], ["not an object"])

    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
        )

    def test_cli_text_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_spread_prediction(
                root, "s1", ["a", "b"], RECORDED_AT, hours=24
            )
            add_spread_prediction(
                root, "s2", ["a", "b"], RECORDED_AT, hours=24
            )
            add_outcome(
                root, "o1", "s1", "2026-12-24T12:00:00Z", ["a", "b"]
            )
            add_outcome(
                root, "o2", "s2", "2026-12-24T11:00:00Z", ["a", "c"]
            )
            before = sorted(
                p.relative_to(root) for p in root.rglob("*")
            )

            proc = self._run_cli(
                "run", "--root", str(root), "--min-sample", "2", "--json"
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            payload = json.loads(proc.stdout)
            self.assertEqual(
                payload, run_calibration(root, min_sample=2)
            )
            self.assertEqual(payload["summary"]["status"], "observing_only")
            self.assertEqual(
                payload["summary"]["observed_match_fraction"], 0.5
            )
            self.assertEqual(payload["summary"]["coverage"]["covered"], 1)
            self.assertEqual(payload["summary"]["coverage"]["partial"], 1)

            text = self._run_cli(
                "run", "--root", str(root), "--min-sample", "2"
            )
            self.assertEqual(text.returncode, 0, text.stderr)
            self.assertEqual(text.stderr, "")
            self.assertIn("calibrate: run ", text.stdout)
            self.assertIn("id=CAL-", text.stdout)
            self.assertIn("predictions=2", text.stdout)
            self.assertIn("outcomes=2", text.stdout)
            self.assertIn("compared=2", text.stdout)
            self.assertIn("matched=1", text.stdout)
            self.assertIn("mismatched=1", text.stdout)
            self.assertIn("min_sample=2", text.stdout)
            self.assertIn("status=observing_only", text.stdout)
            self.assertIn("observed_match_fraction=0.5", text.stdout)
            self.assertIn("covered=1", text.stdout)
            self.assertIn("partial=1", text.stdout)
            self.assertIn("coverage_fraction=0.5", text.stdout)
            self.assertIn("accuracy_claim=false", text.stdout)
            self.assertNotIn("probability", text.stdout.lower())

            after = sorted(
                p.relative_to(root) for p in root.rglob("*")
            )
            self.assertEqual(before, after)

    def test_cli_below_threshold_and_errors_are_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_spread_prediction(
                root, "s1", ["a"], RECORDED_AT, hours=24
            )
            add_outcome(
                root, "o1", "s1", "2026-12-24T12:00:00Z", ["a"]
            )
            proc = self._run_cli("run", "--root", str(root))
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertIn("status=insufficient_data", proc.stdout)
            self.assertIn("observed_match_fraction=null", proc.stdout)
            self.assertIn("coverage_fraction=null", proc.stdout)
            self.assertIn("accuracy_claim=false", proc.stdout)

            cases = [
                ("run", "--root", str(root), "--min-sample", "0"),
                ("run", "--root", str(root), "--min-sample", "10001"),
                ("run", "--root", str(root), "--as-of", "yesterday"),
                ("run", "--root", str(root), "--min-sample", "abc"),
                (),
            ]
            for args in cases:
                with self.subTest(args=args):
                    failed = self._run_cli(*args)
                    self.assertEqual(failed.returncode, 1)
                    self.assertEqual(failed.stdout, "")
                    self.assertTrue(
                        failed.stderr.startswith("calibrate: error:"),
                        failed.stderr,
                    )
                    self.assertNotIn("Traceback", failed.stderr)
            self.assertFalse(
                (root / "data" / "memory" / "calibrations").exists()
            )


if __name__ == "__main__":
    unittest.main()
