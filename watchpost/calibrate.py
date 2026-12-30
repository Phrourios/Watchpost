"""Spread calibration report for Operational Memory.

Reads stored spread predictions and spread outcomes with the backtest matching
rules and reports observed match counts, a guarded observed match fraction and
modeled-hour coverage. The report is deterministic and read-only. It never
assigns a probability, never puts spread rows into confidence bins and never
claims accuracy.
"""

from __future__ import annotations

import hashlib
import json
import statistics
from collections.abc import Mapping

from .backtest import BacktestError, replay_backtest
from .memory import CAVEAT, load_outcomes, load_predictions


class CalibrationError(ValueError):
    """Raised when calibration input is invalid."""


FORMAT = "watchpost-calibration/1"

STATUS_INSUFFICIENT = "insufficient_data"
STATUS_OBSERVING = "observing_only"
STATUSES = frozenset((STATUS_INSUFFICIENT, STATUS_OBSERVING))

SUMMARY_KEYS = frozenset(
    (
        "predictions",
        "outcomes",
        "compared",
        "matched",
        "mismatched",
        "skipped_lookahead",
        "unmatched_outcomes",
        "min_sample",
        "status",
        "observed_match_fraction",
        "coverage",
        "accuracy_claim",
        "caveat",
        "as_of",
    )
)
COVERAGE_KEYS = frozenset(
    ("covered", "partial", "coverage_fraction", "modeled_hours")
)
HOURS_KEYS = frozenset(("min", "median", "max"))
ROW_KEYS = frozenset(
    (
        "outcome_id",
        "prediction_id",
        "subject_id",
        "prediction_recorded_at",
        "observed_at",
        "lead_minutes",
        "modeled_hours",
        "coverage",
        "predicted_affected",
        "actual_affected",
        "missed_affected",
        "false_affected",
        "status",
    )
)
RESULT_KEYS = frozenset(("format", "id", "summary", "rows"))


def _canonical_json(value) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _calibration_id(payload: dict) -> str:
    raw = _canonical_json(payload)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"CAL-{digest}"


def _validate_sample(value) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 1
        or value > 10000
    ):
        raise CalibrationError(
            "min_sample: must be an integer between 1 and 10000"
        )


def _modeled_hours(prediction: Mapping) -> int:
    observed = prediction.get("observed")
    hours = observed.get("hours") if isinstance(observed, Mapping) else None
    if (
        isinstance(hours, bool)
        or not isinstance(hours, int)
        or hours < 0
    ):
        raise CalibrationError(
            f"prediction {prediction.get('id', '?')}: "
            "observed.hours must be a non-negative integer"
        )
    return hours


def _stats(values: list[int]) -> dict:
    if not values:
        return {"min": None, "median": None, "max": None}
    return {
        "min": min(values),
        "median": statistics.median(values),
        "max": max(values),
    }


def run_calibration(root, as_of=None, min_sample: int = 20) -> dict:
    """Build a deterministic, read-only spread calibration report."""
    _validate_sample(min_sample)

    predictions = [
        row
        for row in load_predictions(root)
        if row.get("kind") == "spread"
    ]
    outcomes = [
        row
        for row in load_outcomes(root)
        if row.get("kind") == "spread"
    ]

    try:
        replay = replay_backtest(
            predictions,
            outcomes,
            as_of=as_of,
            min_sample=min_sample,
            min_bin_sample=1,
        )
    except BacktestError as exc:
        raise CalibrationError(str(exc)) from None

    by_id = {row["id"]: row for row in predictions}
    rows: list[dict] = []
    covered = 0
    partial = 0
    hours_values: list[int] = []
    for comparison in replay["comparisons"]:
        prediction = by_id.get(comparison["prediction_id"])
        if prediction is None:
            raise CalibrationError(
                "comparison references missing prediction "
                f"{comparison['prediction_id']}"
            )
        hours = _modeled_hours(prediction)
        lead_minutes = comparison["lead_minutes"]
        coverage = (
            "covered" if lead_minutes >= hours * 60 else "partial"
        )
        if coverage == "covered":
            covered += 1
        else:
            partial += 1
        hours_values.append(hours)
        rows.append(
            {
                "outcome_id": comparison["outcome_id"],
                "prediction_id": comparison["prediction_id"],
                "subject_id": comparison["subject_id"],
                "prediction_recorded_at": comparison[
                    "prediction_recorded_at"
                ],
                "observed_at": comparison["observed_at"],
                "lead_minutes": lead_minutes,
                "modeled_hours": hours,
                "coverage": coverage,
                "predicted_affected": comparison["predicted_affected"],
                "actual_affected": comparison["actual_affected"],
                "missed_affected": comparison["missed_affected"],
                "false_affected": comparison["false_affected"],
                "status": comparison["status"],
            }
        )

    compared = len(rows)
    matched = sum(1 for row in rows if row["status"] == "match")
    mismatched = compared - matched
    status = (
        STATUS_INSUFFICIENT
        if compared < min_sample
        else STATUS_OBSERVING
    )
    if status == STATUS_OBSERVING:
        observed_match_fraction = matched / compared
        coverage_fraction = covered / compared
    else:
        observed_match_fraction = None
        coverage_fraction = None

    summary = {
        "predictions": replay["summary"]["predictions"],
        "outcomes": replay["summary"]["outcomes"],
        "compared": compared,
        "matched": matched,
        "mismatched": mismatched,
        "skipped_lookahead": replay["summary"]["skipped_lookahead"],
        "unmatched_outcomes": replay["summary"]["unmatched_outcomes"],
        "min_sample": min_sample,
        "status": status,
        "observed_match_fraction": observed_match_fraction,
        "coverage": {
            "covered": covered,
            "partial": partial,
            "coverage_fraction": coverage_fraction,
            "modeled_hours": _stats(hours_values),
        },
        "accuracy_claim": False,
        "caveat": CAVEAT,
        "as_of": replay["summary"]["as_of"],
    }
    payload = {
        "format": FORMAT,
        "summary": summary,
        "rows": rows,
    }
    return {
        "format": FORMAT,
        "id": _calibration_id(payload),
        "summary": summary,
        "rows": rows,
    }


__all__ = [
    "CalibrationError",
    "FORMAT",
    "run_calibration",
]
