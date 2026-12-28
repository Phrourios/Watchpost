"""Offline deterministic tests for Watchpost historical backtesting."""

from __future__ import annotations

import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.backtest import (
    BacktestError,
    CAVEAT,
    FORMAT,
    run_backtest,
    save_backtest,
)
from watchpost.memory import record_outcomes, snapshot_board

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "backtest.py"


def _assessment(event_id, affected, confidence=0.8, assumptions=None):
    return {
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
        "assumptions": list(assumptions or []),
        "confidence": confidence,
    }


def add_prediction(root, event_id, affected, recorded_at, confidence=0.8,
                   assumptions=None):
    board = {
        "generated_at": recorded_at,
        "assessments": [
            _assessment(event_id, affected, confidence, assumptions)
        ],
    }
    records = snapshot_board(root, board, recorded_at=recorded_at)
    return records[0]["id"]


def add_incident_prediction(root, subject_id, affected, recorded_at):
    board = {
        "generated_at": recorded_at,
        "incidents": [
            {
                "id": subject_id,
                "event_ids": ["evt-1"],
                "events": [
                    {
                        "event_id": "evt-1",
                        "title": "Event",
                        "ts": "2026-12-23T08:00:00Z",
                        "source": "rss",
                        "category": "news",
                        "hot": 10,
                    }
                ],
                "affected_assets": list(affected),
                "critical_impacted": 0,
                "shared_assets": [],
                "max_depth": 1,
                "spofs": [],
                "basis": [],
                "assumptions": [],
            }
        ],
    }
    records = snapshot_board(root, board, recorded_at=recorded_at)
    return records[0]["id"]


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


def add_outcome(root, outcome_id, kind, subject_id, observed_at, actual,
                notes="", prediction_id=None):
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
    return "BT-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


class TestBacktest(unittest.TestCase):
    def test_empty_root_is_read_only_and_guarded(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            before = sorted(p.relative_to(root) for p in root.rglob("*"))
            result = run_backtest(root)
            after = sorted(p.relative_to(root) for p in root.rglob("*"))
            self.assertEqual(before, after)
            self.assertEqual(
                set(result),
                {"format", "id", "summary", "comparisons", "corrections",
                 "calibration"},
            )
            self.assertEqual(result["format"], FORMAT)
            self.assertEqual(result["id"], expected_id(result))
            self.assertRegex(result["id"], r"^BT-[0-9a-f]{12}$")
            summary = result["summary"]
            self.assertEqual(
                set(summary),
                {
                    "predictions", "outcomes", "compared", "matched",
                    "mismatched", "skipped_lookahead", "unmatched_outcomes",
                    "corrections", "min_validation_sample",
                    "validation_status", "calibration_status",
                    "accuracy_claim", "caveat", "as_of", "asset_counts",
                    "lead_minutes",
                },
            )
            self.assertEqual(summary["predictions"], 0)
            self.assertEqual(summary["outcomes"], 0)
            self.assertEqual(summary["compared"], 0)
            self.assertEqual(summary["matched"], 0)
            self.assertEqual(summary["mismatched"], 0)
            self.assertEqual(summary["skipped_lookahead"], 0)
            self.assertEqual(summary["unmatched_outcomes"], 0)
            self.assertEqual(summary["corrections"], 0)
            self.assertEqual(summary["min_validation_sample"], 20)
            self.assertEqual(summary["validation_status"], "insufficient_data")
            self.assertEqual(summary["calibration_status"], "insufficient_data")
            self.assertIs(summary["accuracy_claim"], False)
            self.assertEqual(summary["caveat"], CAVEAT)
            self.assertIsNone(summary["as_of"])
            self.assertEqual(
                summary["asset_counts"],
                {"true_positive": 0, "false_positive": 0, "false_negative": 0},
            )
            self.assertEqual(
                summary["lead_minutes"],
                {"min": None, "median": None, "max": None},
            )
            self.assertEqual(result["comparisons"], [])
            self.assertEqual(result["corrections"], [])
            calibration = result["calibration"]
            self.assertEqual(
                set(calibration),
                {"status", "min_bin_sample", "bins", "confidence_missing",
                 "accuracy_claim", "caveat"},
            )
            self.assertEqual(calibration["status"], "insufficient_data")
            self.assertEqual(calibration["min_bin_sample"], 20)
            self.assertEqual(calibration["confidence_missing"], 0)
            self.assertIs(calibration["accuracy_claim"], False)
            self.assertEqual(calibration["caveat"], CAVEAT)
            self.assertEqual(
                [bin_row["label"] for bin_row in calibration["bins"]],
                ["0.00-0.25", "0.25-0.50", "0.50-0.75", "0.75-1.00"],
            )
            for bin_row in calibration["bins"]:
                self.assertEqual(
                    set(bin_row),
                    {"label", "lower", "upper", "upper_inclusive", "compared",
                     "matched", "mismatched", "status",
                     "observed_match_fraction"},
                )
                self.assertEqual(bin_row["compared"], 0)
                self.assertEqual(bin_row["matched"], 0)
                self.assertEqual(bin_row["mismatched"], 0)
                self.assertEqual(bin_row["status"], "insufficient_data")
                self.assertIsNone(bin_row["observed_match_fraction"])

    def test_pinned_future_prediction_counts_skipped_lookahead(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prediction_id = add_prediction(
                root, "evt-1", ["a"], "2026-12-23T10:00:00Z"
            )
            add_outcome(
                root, "o-future", "consequence", "evt-1",
                "2026-12-23T09:00:00Z", ["a"], prediction_id=prediction_id,
            )
            result = run_backtest(root)
            summary = result["summary"]
            self.assertEqual(summary["predictions"], 1)
            self.assertEqual(summary["outcomes"], 1)
            self.assertEqual(summary["skipped_lookahead"], 1)
            self.assertEqual(summary["unmatched_outcomes"], 0)
            self.assertEqual(summary["compared"], 0)
            self.assertEqual(result["comparisons"], [])
            self.assertEqual(result["corrections"], [])

    def test_pinned_missing_or_mismatched_counts_unmatched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prediction_id = add_prediction(
                root, "evt-1", ["a"], "2026-12-23T10:00:00Z"
            )
            add_outcome(
                root, "o-missing", "consequence", "evt-1",
                "2026-12-23T11:00:00Z", ["a"],
                prediction_id="PRED-000000000000",
            )
            add_outcome(
                root, "o-kind", "incident", "evt-1",
                "2026-12-23T11:00:00Z", ["a"], prediction_id=prediction_id,
            )
            add_outcome(
                root, "o-subject", "consequence", "evt-2",
                "2026-12-23T11:00:00Z", ["a"], prediction_id=prediction_id,
            )
            result = run_backtest(root)
            summary = result["summary"]
            self.assertEqual(summary["outcomes"], 3)
            self.assertEqual(summary["unmatched_outcomes"], 3)
            self.assertEqual(summary["skipped_lookahead"], 0)
            self.assertEqual(summary["compared"], 0)
            self.assertEqual(result["comparisons"], [])
            self.assertEqual(result["corrections"], [])

    def test_latest_eligible_prediction_ignores_later_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            early = add_prediction(
                root, "evt-1", ["a"], "2026-12-23T10:00:00Z"
            )
            later = add_prediction(
                root, "evt-1", ["a", "b"], "2026-12-23T12:00:00Z"
            )
            self.assertNotEqual(early, later)
            add_outcome(
                root, "o-early", "consequence", "evt-1",
                "2026-12-23T11:00:00Z", ["a"],
            )
            add_outcome(
                root, "o-late", "consequence", "evt-1",
                "2026-12-23T13:00:00Z", ["a", "b"],
            )
            result = run_backtest(root)
            summary = result["summary"]
            self.assertEqual(summary["compared"], 2)
            self.assertEqual(summary["matched"], 2)
            self.assertEqual(summary["mismatched"], 0)
            self.assertEqual(summary["skipped_lookahead"], 0)
            self.assertEqual(summary["unmatched_outcomes"], 0)
            comparisons = result["comparisons"]
            self.assertEqual(
                [row["prediction_id"] for row in comparisons],
                [early, later],
            )
            self.assertEqual(
                [row["prediction_recorded_at"] for row in comparisons],
                ["2026-12-23T10:00:00Z", "2026-12-23T12:00:00Z"],
            )
            self.assertEqual(
                [row["lead_minutes"] for row in comparisons], [60, 60]
            )
            self.assertEqual(
                summary["lead_minutes"],
                {"min": 60, "median": 60, "max": 60},
            )

    def test_future_only_prediction_counts_skipped_lookahead(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(root, "evt-1", ["a"], "2026-12-23T12:00:00Z")
            add_outcome(
                root, "o-early", "consequence", "evt-1",
                "2026-12-23T11:00:00Z", ["a"],
            )
            result = run_backtest(root)
            summary = result["summary"]
            self.assertEqual(summary["skipped_lookahead"], 1)
            self.assertEqual(summary["unmatched_outcomes"], 0)
            self.assertEqual(summary["compared"], 0)

    def test_unmatched_when_no_prediction_matches_kind_and_subject(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(root, "evt-1", ["a"], "2026-12-23T10:00:00Z")
            add_outcome(
                root, "o-subject", "consequence", "evt-other",
                "2026-12-23T11:00:00Z", ["a"],
            )
            add_outcome(
                root, "o-kind", "incident", "evt-1",
                "2026-12-23T11:00:00Z", ["a"],
            )
            result = run_backtest(root)
            summary = result["summary"]
            self.assertEqual(summary["unmatched_outcomes"], 2)
            self.assertEqual(summary["skipped_lookahead"], 0)
            self.assertEqual(summary["compared"], 0)

    def test_offset_timestamps_compare_by_instant_and_normalize(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            early = add_prediction(
                root, "evt-1", ["a"], "2026-12-23T13:00:00+02:00"
            )
            later = add_prediction(
                root, "evt-1", ["b"], "2026-12-23T11:30:00Z"
            )
            add_outcome(
                root, "o-one", "consequence", "evt-1",
                "2026-12-23T07:00:00-04:00", ["a"],
            )
            add_outcome(
                root, "o-two", "consequence", "evt-1",
                "2026-12-23T13:00:00+01:00", ["b"],
            )
            result = run_backtest(root)
            comparisons = result["comparisons"]
            self.assertEqual(
                [row["prediction_id"] for row in comparisons],
                [early, later],
            )
            self.assertEqual(
                comparisons[0]["prediction_recorded_at"],
                "2026-12-23T11:00:00Z",
            )
            self.assertEqual(
                comparisons[0]["observed_at"], "2026-12-23T11:00:00Z"
            )
            self.assertEqual(comparisons[0]["lead_minutes"], 0)
            self.assertEqual(comparisons[0]["status"], "match")
            self.assertEqual(comparisons[1]["lead_minutes"], 30)
            self.assertEqual(comparisons[1]["status"], "match")
            summary = result["summary"]
            self.assertEqual(summary["compared"], 2)
            self.assertEqual(summary["matched"], 2)
            self.assertEqual(summary["skipped_lookahead"], 0)

    def test_tie_on_recorded_at_uses_descending_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            id_a = add_prediction(
                root, "evt-1", ["a"], "2026-12-23T10:00:00Z"
            )
            id_b = add_prediction(
                root, "evt-1", ["b"], "2026-12-23T10:00:00Z"
            )
            actual_by_id = {id_a: ["a"], id_b: ["b"]}
            expected = max(id_a, id_b)
            add_outcome(
                root, "o-1", "consequence", "evt-1",
                "2026-12-23T11:00:00Z", actual_by_id[expected],
            )
            result = run_backtest(root)
            comparison = result["comparisons"][0]
            self.assertEqual(comparison["prediction_id"], expected)
            self.assertEqual(comparison["status"], "match")

    def test_match_mismatch_asset_counts_and_corrections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(
                root, "evt-match", ["a", "b"], "2026-12-23T10:00:00Z",
                confidence=0.8,
            )
            add_prediction(
                root, "evt-miss", ["a", "c"], "2026-12-23T11:00:00Z",
                confidence=0.25,
            )
            add_outcome(
                root, "o-match", "consequence", "evt-match",
                "2026-12-23T10:05:59Z", ["b", "a"], notes="ok",
            )
            add_outcome(
                root, "o-miss", "consequence", "evt-miss",
                "2026-12-23T11:02:00Z", ["a", "b", "d"], notes="partial",
            )
            pred_path = root / "data" / "memory" / "predictions.jsonl"
            out_path = root / "data" / "memory" / "outcomes.jsonl"
            pred_bytes = pred_path.read_bytes()
            out_bytes = out_path.read_bytes()

            result = run_backtest(root)
            self.assertEqual(pred_path.read_bytes(), pred_bytes)
            self.assertEqual(out_path.read_bytes(), out_bytes)
            self.assertFalse(
                (root / "data" / "memory" / "backtests").exists()
            )

            comparisons = result["comparisons"]
            self.assertEqual(len(comparisons), 2)
            for row in comparisons:
                self.assertEqual(
                    set(row),
                    {
                        "outcome_id", "prediction_id", "kind", "subject_id",
                        "prediction_recorded_at", "observed_at",
                        "lead_minutes", "predicted_affected",
                        "actual_affected", "missed_affected",
                        "false_affected", "status", "confidence", "notes",
                        "asset_counts",
                    },
                )
            match_row = comparisons[0]
            self.assertEqual(match_row["outcome_id"], "o-match")
            self.assertEqual(match_row["status"], "match")
            self.assertEqual(match_row["predicted_affected"], ["a", "b"])
            self.assertEqual(match_row["actual_affected"], ["b", "a"])
            self.assertEqual(match_row["missed_affected"], [])
            self.assertEqual(match_row["false_affected"], [])
            self.assertEqual(match_row["lead_minutes"], 5)
            self.assertEqual(match_row["confidence"], 0.8)
            self.assertEqual(match_row["notes"], "ok")
            self.assertEqual(
                match_row["asset_counts"],
                {"true_positive": 2, "false_positive": 0,
                 "false_negative": 0},
            )
            miss_row = comparisons[1]
            self.assertEqual(miss_row["outcome_id"], "o-miss")
            self.assertEqual(miss_row["status"], "mismatch")
            self.assertEqual(miss_row["predicted_affected"], ["a", "c"])
            self.assertEqual(miss_row["actual_affected"], ["a", "b", "d"])
            self.assertEqual(miss_row["missed_affected"], ["b", "d"])
            self.assertEqual(miss_row["false_affected"], ["c"])
            self.assertEqual(miss_row["lead_minutes"], 2)
            self.assertEqual(miss_row["confidence"], 0.25)
            self.assertEqual(miss_row["notes"], "partial")
            self.assertEqual(
                miss_row["asset_counts"],
                {"true_positive": 1, "false_positive": 1,
                 "false_negative": 2},
            )

            summary = result["summary"]
            self.assertEqual(summary["compared"], 2)
            self.assertEqual(summary["matched"], 1)
            self.assertEqual(summary["mismatched"], 1)
            self.assertEqual(summary["corrections"], 3)
            self.assertEqual(
                summary["asset_counts"],
                {"true_positive": 3, "false_positive": 1,
                 "false_negative": 2},
            )
            self.assertEqual(
                summary["lead_minutes"],
                {"min": 2, "median": 3.5, "max": 5},
            )

            corrections = result["corrections"]
            self.assertEqual(
                [(row["outcome_id"], row["type"], row["asset_id"])
                 for row in corrections],
                [
                    ("o-miss", "false_impact", "c"),
                    ("o-miss", "missed_impact", "b"),
                    ("o-miss", "missed_impact", "d"),
                ],
            )
            for row in corrections:
                self.assertEqual(
                    set(row),
                    {"id", "outcome_id", "prediction_id", "kind",
                     "subject_id", "type", "asset_id", "suggestion",
                     "review_only"},
                )
                self.assertIs(row["review_only"], True)
                raw = row["outcome_id"] + row["type"] + row["asset_id"]
                expected = (
                    "COR-"
                    + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]
                )
                self.assertEqual(row["id"], expected)
                self.assertIn(row["asset_id"], row["suggestion"])

    def test_as_of_filters_predictions_and_outcomes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(root, "evt-early", ["a"], "2026-12-23T10:00:00Z")
            add_prediction(root, "evt-late", ["b"], "2026-12-23T12:00:00Z")
            add_outcome(
                root, "o-early", "consequence", "evt-early",
                "2026-12-23T11:00:00Z", ["a"],
            )
            add_outcome(
                root, "o-late", "consequence", "evt-late",
                "2026-12-23T13:00:00Z", ["b"],
            )
            result = run_backtest(
                root, as_of="2026-12-23T07:30:00-04:00",
                min_sample=1, min_bin_sample=1,
            )
            summary = result["summary"]
            self.assertEqual(summary["as_of"], "2026-12-23T11:30:00Z")
            self.assertEqual(summary["predictions"], 1)
            self.assertEqual(summary["outcomes"], 1)
            self.assertEqual(summary["compared"], 1)
            self.assertEqual(summary["matched"], 1)
            self.assertEqual(result["comparisons"][0]["outcome_id"], "o-early")

            boundary = run_backtest(
                root, as_of="2026-12-23T14:00:00+02:00",
                min_sample=1, min_bin_sample=1,
            )
            boundary_summary = boundary["summary"]
            self.assertEqual(boundary_summary["as_of"], "2026-12-23T12:00:00Z")
            self.assertEqual(boundary_summary["predictions"], 2)
            self.assertEqual(boundary_summary["outcomes"], 1)
            self.assertEqual(boundary_summary["compared"], 1)
            self.assertNotEqual(result["id"], boundary["id"])

    def test_input_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertTrue(issubclass(BacktestError, ValueError))
            for bad_as_of in ("", "  ", "yesterday", "2026-13-01T00:00:00Z",
                              123, True):
                with self.subTest(as_of=bad_as_of):
                    with self.assertRaises(BacktestError):
                        run_backtest(root, as_of=bad_as_of)
            for field in ("min_sample", "min_bin_sample"):
                for bad in (True, False, 0, -1, 10001, 20.0, "20", None):
                    with self.subTest(field=field, value=bad):
                        kwargs = {field: bad}
                        with self.assertRaises(BacktestError):
                            run_backtest(root, **kwargs)
            result = run_backtest(
                root, min_sample=1, min_bin_sample=10000
            )
            self.assertEqual(result["summary"]["min_validation_sample"], 1)
            self.assertEqual(result["calibration"]["min_bin_sample"], 10000)

    def test_calibration_bin_boundaries_and_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            confidences = [0.0, 0.25, 0.5, 0.75, 1.0]
            for index, confidence in enumerate(confidences):
                subject = f"evt-{index}"
                add_prediction(
                    root, subject, ["a"], "2026-12-23T10:00:00Z",
                    confidence=confidence,
                )
            add_outcome(
                root, "o-0", "consequence", "evt-0",
                "2026-12-23T10:01:00Z", ["a"],
            )
            add_outcome(
                root, "o-1", "consequence", "evt-1",
                "2026-12-23T10:01:00Z", ["a"],
            )
            add_outcome(
                root, "o-2", "consequence", "evt-2",
                "2026-12-23T10:01:00Z", ["b"],
            )
            add_outcome(
                root, "o-3", "consequence", "evt-3",
                "2026-12-23T10:01:00Z", ["a"],
            )
            add_outcome(
                root, "o-4", "consequence", "evt-4",
                "2026-12-23T10:01:00Z", [],
            )
            result = run_backtest(root, min_sample=1, min_bin_sample=1)
            calibration = result["calibration"]
            self.assertEqual(calibration["status"], "observing_only")
            self.assertEqual(calibration["confidence_missing"], 0)
            self.assertIs(calibration["accuracy_claim"], False)
            bins = calibration["bins"]
            self.assertEqual(
                [
                    (b["label"], b["lower"], b["upper"],
                     b["upper_inclusive"], b["compared"], b["matched"],
                     b["mismatched"], b["status"],
                     b["observed_match_fraction"])
                    for b in bins
                ],
                [
                    ("0.00-0.25", 0.0, 0.25, False, 1, 1, 0,
                     "observing_only", 1.0),
                    ("0.25-0.50", 0.25, 0.5, False, 1, 1, 0,
                     "observing_only", 1.0),
                    ("0.50-0.75", 0.5, 0.75, False, 1, 0, 1,
                     "observing_only", 0.0),
                    ("0.75-1.00", 0.75, 1.0, True, 2, 1, 1,
                     "observing_only", 0.5),
                ],
            )
            summary = result["summary"]
            self.assertEqual(summary["compared"], 5)
            self.assertEqual(summary["matched"], 3)
            self.assertEqual(summary["mismatched"], 2)
            self.assertEqual(summary["validation_status"], "observing_only")
            self.assertEqual(summary["calibration_status"], "observing_only")

    def test_calibration_insufficient_and_missing_confidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(
                root, "evt-1", ["a"], "2026-12-23T10:00:00Z",
                confidence=0.8,
            )
            add_prediction(
                root, "evt-2", ["a"], "2026-12-23T10:00:00Z",
                confidence=0.9,
            )
            add_incident_prediction(
                root, "INC-1", ["x"], "2026-12-23T10:00:00Z"
            )
            add_outcome(
                root, "o-1", "consequence", "evt-1",
                "2026-12-23T10:01:00Z", ["a"],
            )
            add_outcome(
                root, "o-2", "consequence", "evt-2",
                "2026-12-23T10:01:00Z", ["b"],
            )
            add_outcome(
                root, "o-3", "incident", "INC-1",
                "2026-12-23T10:01:00Z", ["x"],
            )
            result = run_backtest(root, min_sample=3, min_bin_sample=2)
            summary = result["summary"]
            self.assertEqual(summary["predictions"], 3)
            self.assertEqual(summary["outcomes"], 3)
            self.assertEqual(summary["compared"], 3)
            self.assertEqual(summary["matched"], 2)
            self.assertEqual(summary["mismatched"], 1)
            self.assertEqual(summary["validation_status"], "observing_only")
            self.assertEqual(summary["calibration_status"],
                             "insufficient_data")
            calibration = result["calibration"]
            self.assertEqual(calibration["status"], "insufficient_data")
            self.assertEqual(calibration["confidence_missing"], 1)
            bin3 = calibration["bins"][3]
            self.assertEqual(bin3["compared"], 2)
            self.assertEqual(bin3["matched"], 1)
            self.assertEqual(bin3["mismatched"], 1)
            self.assertEqual(bin3["status"], "observing_only")
            self.assertEqual(bin3["observed_match_fraction"], 0.5)
            for bin_row in calibration["bins"][:3]:
                self.assertEqual(bin_row["status"], "insufficient_data")
                self.assertIsNone(bin_row["observed_match_fraction"])

            other = run_backtest(root, min_sample=2, min_bin_sample=3)
            self.assertEqual(other["summary"]["validation_status"],
                             "observing_only")
            self.assertEqual(other["calibration"]["status"],
                             "observing_only")
            self.assertEqual(other["summary"]["calibration_status"],
                             "observing_only")
            other_bin3 = other["calibration"]["bins"][3]
            self.assertEqual(other_bin3["compared"], 2)
            self.assertEqual(other_bin3["status"], "insufficient_data")
            self.assertIsNone(other_bin3["observed_match_fraction"])
            self.assertEqual(other["calibration"]["confidence_missing"], 1)

    def test_spread_prediction_no_lookahead_comparison_and_corrections(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            early = add_spread_prediction(
                root, "fiber-spread", ["a", "b"],
                "2026-12-23T12:00:00Z",
            )
            add_outcome(
                root, "o-before", "spread", "fiber-spread",
                "2026-12-23T11:59:00Z", ["a", "b"],
            )
            add_outcome(
                root, "o-match", "spread", "fiber-spread",
                "2026-12-23T12:30:00Z", ["b", "a"], notes="seen",
            )
            add_outcome(
                root, "o-miss", "spread", "fiber-spread",
                "2026-12-23T13:00:00Z", ["a", "c"], notes="partial",
            )
            result = run_backtest(root, min_sample=1, min_bin_sample=1)
            summary = result["summary"]
            self.assertEqual(summary["predictions"], 2)
            self.assertEqual(summary["outcomes"], 3)
            self.assertEqual(summary["skipped_lookahead"], 1)
            self.assertEqual(summary["unmatched_outcomes"], 0)
            self.assertEqual(summary["compared"], 2)
            self.assertEqual(summary["matched"], 1)
            self.assertEqual(summary["mismatched"], 1)
            self.assertEqual(summary["corrections"], 2)
            comparisons = {row["outcome_id"]: row for row in result["comparisons"]}
            self.assertEqual(set(comparisons), {"o-match", "o-miss"})
            match = comparisons["o-match"]
            self.assertEqual(match["kind"], "spread")
            self.assertEqual(match["prediction_id"], early)
            self.assertEqual(match["status"], "match")
            self.assertIsNone(match["confidence"])
            self.assertEqual(match["lead_minutes"], 30)
            miss = comparisons["o-miss"]
            self.assertEqual(miss["status"], "mismatch")
            self.assertEqual(miss["predicted_affected"], ["a", "b"])
            self.assertEqual(miss["actual_affected"], ["a", "c"])
            self.assertEqual(miss["missed_affected"], ["c"])
            self.assertEqual(miss["false_affected"], ["b"])
            self.assertEqual(miss["lead_minutes"], 60)
            for row in result["corrections"]:
                self.assertIs(row["review_only"], True)
                self.assertEqual(row["kind"], "spread")
            self.assertEqual(
                [(row["outcome_id"], row["type"], row["asset_id"])
                 for row in result["corrections"]],
                [
                    ("o-miss", "false_impact", "b"),
                    ("o-miss", "missed_impact", "c"),
                ],
            )
            calibration = result["calibration"]
            self.assertEqual(calibration["confidence_missing"], 2)
            self.assertEqual(calibration["status"], "insufficient_data")
            self.assertEqual(
                sum(bin_row["compared"] for bin_row in calibration["bins"]), 0
            )
            for bin_row in calibration["bins"]:
                self.assertEqual(bin_row["status"], "insufficient_data")
                self.assertIsNone(bin_row["observed_match_fraction"])
            path = save_backtest(root, result)
            self.assertTrue(path.is_file())

    def test_spread_pinned_future_prediction_is_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            prediction_id = add_spread_prediction(
                root, "fiber-spread", ["a"], "2026-12-23T12:00:00Z"
            )
            add_outcome(
                root, "o-pinned", "spread", "fiber-spread",
                "2026-12-23T11:00:00Z", ["a"],
                prediction_id=prediction_id,
            )
            result = run_backtest(root)
            self.assertEqual(result["summary"]["skipped_lookahead"], 1)
            self.assertEqual(result["summary"]["compared"], 0)
            self.assertEqual(result["comparisons"], [])
            self.assertEqual(result["corrections"], [])

    def test_result_is_deterministic_and_id_hashes_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(
                root, "evt-1", ["a", "b"], "2026-12-23T10:00:00Z",
                confidence=0.5,
            )
            add_outcome(
                root, "o-1", "consequence", "evt-1",
                "2026-12-23T10:10:00Z", ["a", "c"],
            )
            first = run_backtest(root, min_sample=1, min_bin_sample=1)
            second = run_backtest(root, min_sample=1, min_bin_sample=1)
            self.assertEqual(first, second)
            self.assertEqual(first["id"], expected_id(first))
            self.assertRegex(first["id"], r"^BT-[0-9a-f]{12}$")
            add_outcome(
                root, "o-2", "consequence", "evt-1",
                "2026-12-23T10:20:00Z", ["a", "b"],
            )
            third = run_backtest(root, min_sample=1, min_bin_sample=1)
            self.assertNotEqual(first["id"], third["id"])
            self.assertEqual(third["id"], expected_id(third))

    def test_save_backtest_writes_canonical_artifact_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(root, "evt-1", ["a"], "2026-12-23T10:00:00Z")
            add_outcome(
                root, "o-1", "consequence", "evt-1",
                "2026-12-23T10:05:00Z", ["a"],
            )
            pred_path = root / "data" / "memory" / "predictions.jsonl"
            out_path = root / "data" / "memory" / "outcomes.jsonl"
            pred_bytes = pred_path.read_bytes()
            out_bytes = out_path.read_bytes()

            result = run_backtest(root, min_sample=1, min_bin_sample=1)
            path = save_backtest(root, result)
            expected_path = (
                root / "data" / "memory" / "backtests"
                / f"{result['id']}.json"
            )
            self.assertEqual(path, expected_path)
            self.assertTrue(path.is_file())
            raw = path.read_text(encoding="utf-8")
            canonical = json.dumps(
                result,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
            self.assertEqual(raw, canonical + "\n")
            self.assertEqual(json.loads(raw), result)
            self.assertEqual(pred_path.read_bytes(), pred_bytes)
            self.assertEqual(out_path.read_bytes(), out_bytes)
            self.assertEqual(
                sorted(p.name for p in path.parent.iterdir()),
                [f"{result['id']}.json"],
            )
            self.assertFalse((root / "data" / "memory" / "predictions").exists())
            again = save_backtest(root, result)
            self.assertEqual(again, path)
            self.assertEqual(path.read_text(encoding="utf-8"), raw)

    def test_save_backtest_rejects_invalid_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(root, "evt-1", ["a"], "2026-12-23T10:00:00Z")
            add_outcome(
                root, "o-1", "consequence", "evt-1",
                "2026-12-23T10:05:00Z", ["a"],
            )
            valid = run_backtest(root, min_sample=1, min_bin_sample=1)
            cases = []
            wrong_format = copy.deepcopy(valid)
            wrong_format["format"] = "watchpost-backtest/2"
            cases.append(wrong_format)
            wrong_id = copy.deepcopy(valid)
            wrong_id["id"] = "BT-000000000000"
            cases.append(wrong_id)
            tampered = copy.deepcopy(valid)
            tampered["summary"]["compared"] = 2
            cases.append(tampered)
            missing = copy.deepcopy(valid)
            del missing["calibration"]
            cases.append(missing)
            extra = copy.deepcopy(valid)
            extra["extra"] = True
            cases.append(extra)
            bad_cal = copy.deepcopy(valid)
            bad_cal["calibration"]["bins"] = []
            cases.append(bad_cal)
            for index, case in enumerate(cases):
                with self.subTest(index=index):
                    with self.assertRaises(BacktestError):
                        save_backtest(root, case)
            with self.assertRaises(BacktestError):
                save_backtest(root, "not a result")
            self.assertFalse(
                (root / "data" / "memory" / "backtests").exists()
            )

    def _cli_root(self, root):
        add_prediction(root, "evt-1", ["a"], "2026-12-23T10:00:00Z")
        add_outcome(
            root, "o-1", "consequence", "evt-1",
            "2026-12-23T10:05:00Z", ["a"],
        )

    def _run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
        )

    def test_cli_text_mode_prints_counts_without_saving(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._cli_root(root)
            proc = self._run_cli(
                "run", "--root", str(root),
                "--min-sample", "1", "--min-bin-sample", "1",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertIn("backtest: run ", proc.stdout)
            self.assertIn("id=BT-", proc.stdout)
            self.assertIn("predictions=1", proc.stdout)
            self.assertIn("outcomes=1", proc.stdout)
            self.assertIn("compared=1", proc.stdout)
            self.assertIn("matched=1", proc.stdout)
            self.assertIn("mismatched=0", proc.stdout)
            self.assertIn("skipped_lookahead=0", proc.stdout)
            self.assertIn("unmatched=0", proc.stdout)
            self.assertIn("corrections=0", proc.stdout)
            self.assertIn("status=observing_only", proc.stdout)
            self.assertIn("calibration=observing_only", proc.stdout)
            self.assertIn("accuracy_claim=false", proc.stdout)
            self.assertNotIn("backtest: saved", proc.stdout)
            self.assertFalse(
                (root / "data" / "memory" / "backtests").exists()
            )

    def test_cli_json_and_save_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._cli_root(root)
            proc = self._run_cli(
                "run", "--root", str(root), "--json", "--save",
                "--min-sample", "1", "--min-bin-sample", "1",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            payload = json.loads(proc.stdout)
            expected = run_backtest(
                root, min_sample=1, min_bin_sample=1
            )
            self.assertEqual(payload, expected)
            saved = (
                root / "data" / "memory" / "backtests"
                / f"{expected['id']}.json"
            )
            self.assertTrue(saved.is_file())
            self.assertEqual(json.loads(saved.read_text()), expected)

            text = self._run_cli(
                "run", "--root", str(root), "--save",
                "--min-sample", "1", "--min-bin-sample", "1",
            )
            self.assertEqual(text.returncode, 0, text.stderr)
            self.assertEqual(text.stderr, "")
            self.assertIn("backtest: saved ", text.stdout)
            self.assertIn(str(saved), text.stdout)

    def test_cli_runs_spread_backtest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_spread_prediction(
                root, "fiber-spread", ["a", "b"], "2026-12-23T12:00:00Z"
            )
            add_outcome(
                root, "o-1", "spread", "fiber-spread",
                "2026-12-23T12:30:00Z", ["a", "b"],
            )
            proc = self._run_cli(
                "run", "--root", str(root), "--json",
                "--min-sample", "1", "--min-bin-sample", "1",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["summary"]["compared"], 1)
            self.assertEqual(payload["summary"]["matched"], 1)
            self.assertEqual(payload["comparisons"][0]["kind"], "spread")
            self.assertIsNone(payload["comparisons"][0]["confidence"])
            self.assertEqual(payload["calibration"]["confidence_missing"], 1)
            self.assertEqual(
                sum(row["compared"] for row in payload["calibration"]["bins"]),
                0,
            )
            self.assertIs(payload["summary"]["accuracy_claim"], False)

    def test_cli_error_paths_are_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._cli_root(root)
            cases = [
                ("run", "--root", str(root), "--min-sample", "0"),
                ("run", "--root", str(root), "--min-bin-sample", "10001"),
                ("run", "--root", str(root), "--as-of", "yesterday"),
                ("run", "--root", str(root), "--min-sample", "abc"),
                (),
            ]
            for args in cases:
                with self.subTest(args=args):
                    proc = self._run_cli(*args)
                    self.assertEqual(proc.returncode, 1)
                    self.assertEqual(proc.stdout, "")
                    self.assertTrue(
                        proc.stderr.startswith("backtest: error:"),
                        proc.stderr,
                    )
                    self.assertNotIn("Traceback", proc.stderr)
            self.assertFalse(
                (root / "data" / "memory" / "backtests").exists()
            )


if __name__ == "__main__":
    unittest.main()
