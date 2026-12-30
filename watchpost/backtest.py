"""Historical backtesting and deterministic calibration for operational memory.

Backtests replay stored predictions and outcomes in chronological order while
refusing to let a prediction see an outcome that happened before the prediction
was recorded. Results are deterministic, never claim accuracy and never modify
predictions, outcomes, feeds or the board.
"""

from __future__ import annotations

import hashlib
import json
import math
import statistics
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

from .memory import CAVEAT, KINDS, load_outcomes, load_predictions
from .store import write_text_atomic


class BacktestError(ValueError):
    """Raised when backtest input or a backtest result is invalid."""


FORMAT = "watchpost-backtest/1"

STATUS_INSUFFICIENT = "insufficient_data"
STATUS_OBSERVING = "observing_only"
STATUSES = frozenset((STATUS_INSUFFICIENT, STATUS_OBSERVING))

BIN_SPECS = (
    ("0.00-0.25", 0.0, 0.25, False),
    ("0.25-0.50", 0.25, 0.5, False),
    ("0.50-0.75", 0.5, 0.75, False),
    ("0.75-1.00", 0.75, 1.0, True),
)

SUMMARY_KEYS = frozenset(
    (
        "predictions",
        "outcomes",
        "compared",
        "matched",
        "mismatched",
        "skipped_lookahead",
        "unmatched_outcomes",
        "corrections",
        "min_validation_sample",
        "validation_status",
        "calibration_status",
        "accuracy_claim",
        "caveat",
        "as_of",
        "asset_counts",
        "lead_minutes",
    )
)
COMPARISON_KEYS = frozenset(
    (
        "outcome_id",
        "prediction_id",
        "kind",
        "subject_id",
        "prediction_recorded_at",
        "observed_at",
        "lead_minutes",
        "predicted_affected",
        "actual_affected",
        "missed_affected",
        "false_affected",
        "status",
        "confidence",
        "notes",
        "asset_counts",
    )
)
CORRECTION_KEYS = frozenset(
    (
        "id",
        "outcome_id",
        "prediction_id",
        "kind",
        "subject_id",
        "type",
        "asset_id",
        "suggestion",
        "review_only",
    )
)
CALIBRATION_KEYS = frozenset(
    (
        "status",
        "min_bin_sample",
        "bins",
        "confidence_missing",
        "accuracy_claim",
        "caveat",
    )
)
BIN_KEYS = frozenset(
    (
        "label",
        "lower",
        "upper",
        "upper_inclusive",
        "compared",
        "matched",
        "mismatched",
        "status",
        "observed_match_fraction",
    )
)
RESULT_KEYS = frozenset(
    ("format", "id", "summary", "comparisons", "corrections", "calibration")
)
ASSET_COUNT_KEYS = frozenset(("true_positive", "false_positive", "false_negative"))
LEAD_KEYS = frozenset(("min", "median", "max"))


def _parse_iso(value, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise BacktestError(f"{field}: must be a non-empty ISO-8601 timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise BacktestError(f"{field}: must be an ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _utc_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _canonical_json(value) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _backtest_id(payload: dict) -> str:
    raw = _canonical_json(payload)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"BT-{digest}"


def _validate_sample(value, field: str) -> None:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 1
        or value > 10000
    ):
        raise BacktestError(f"{field}: must be an integer between 1 and 10000")


def _correction_id(outcome_id: str, correction_type: str, asset_id: str) -> str:
    raw = outcome_id + correction_type + asset_id
    return "COR-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def _lead_minutes(recorded: datetime, observed: datetime) -> int:
    delta = observed - recorded
    if delta.days < 0:
        return 0
    return (delta.days * 86400 + delta.seconds) // 60


def _confidence_value(value):
    if value is None or isinstance(value, bool):
        return None
    if not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or not 0 <= number <= 1:
        return None
    return number


def _build_comparison(outcome: dict, prediction: dict, recorded: datetime,
                      observed: datetime) -> dict:
    predicted_affected = sorted(
        {
            item
            for item in prediction.get("predicted_affected", [])
            if isinstance(item, str)
        }
    )
    actual_affected = list(outcome["actual_affected"])
    predicted_set = set(predicted_affected)
    actual_set = set(actual_affected)
    missed = sorted(actual_set - predicted_set)
    false = sorted(predicted_set - actual_set)
    status = "match" if not missed and not false else "mismatch"
    return {
        "outcome_id": outcome["id"],
        "prediction_id": prediction["id"],
        "kind": outcome["kind"],
        "subject_id": outcome["subject_id"],
        "prediction_recorded_at": _utc_z(recorded),
        "observed_at": _utc_z(observed),
        "lead_minutes": _lead_minutes(recorded, observed),
        "predicted_affected": predicted_affected,
        "actual_affected": actual_affected,
        "missed_affected": missed,
        "false_affected": false,
        "status": status,
        "confidence": _confidence_value(prediction.get("confidence")),
        "notes": outcome["notes"],
        "asset_counts": {
            "true_positive": len(predicted_set & actual_set),
            "false_positive": len(false),
            "false_negative": len(missed),
        },
    }


def _append_corrections(corrections: list[dict], outcome: dict,
                        prediction: dict, missed: list[str],
                        false: list[str]) -> None:
    base = {
        "outcome_id": outcome["id"],
        "prediction_id": prediction["id"],
        "kind": outcome["kind"],
        "subject_id": outcome["subject_id"],
        "review_only": True,
    }
    for asset_id in missed:
        corrections.append(
            {
                "id": _correction_id(outcome["id"], "missed_impact", asset_id),
                **base,
                "type": "missed_impact",
                "asset_id": asset_id,
                "suggestion": (
                    f"Review the dependency model and correlation rules for "
                    f"asset {asset_id}, or confirm whether the actual impact "
                    f"occurred."
                ),
            }
        )
    for asset_id in false:
        corrections.append(
            {
                "id": _correction_id(outcome["id"], "false_impact", asset_id),
                **base,
                "type": "false_impact",
                "asset_id": asset_id,
                "suggestion": (
                    f"Review the dependency edge and event scope for asset "
                    f"{asset_id}, or confirm whether the impact occurred."
                ),
            }
        )


def _calibration(comparisons: list[dict], min_sample: int,
                 min_bin_sample: int) -> dict:
    bins = [
        {
            "label": label,
            "lower": lower,
            "upper": upper,
            "upper_inclusive": upper_inclusive,
            "compared": 0,
            "matched": 0,
            "mismatched": 0,
            "status": STATUS_INSUFFICIENT,
            "observed_match_fraction": None,
        }
        for label, lower, upper, upper_inclusive in BIN_SPECS
    ]
    confidence_missing = 0
    for row in comparisons:
        confidence = row.get("confidence")
        if (
            isinstance(confidence, bool)
            or not isinstance(confidence, (int, float))
            or not math.isfinite(confidence)
            or not 0 <= confidence <= 1
        ):
            confidence_missing += 1
            continue
        for bin_row, (_label, lower, upper, upper_inclusive) in zip(
            bins, BIN_SPECS
        ):
            if upper_inclusive:
                inside = lower <= confidence <= upper
            else:
                inside = lower <= confidence < upper
            if inside:
                bin_row["compared"] += 1
                if row["status"] == "match":
                    bin_row["matched"] += 1
                else:
                    bin_row["mismatched"] += 1
                break

    total_calibrated = 0
    for bin_row in bins:
        compared = bin_row["compared"]
        total_calibrated += compared
        if compared >= min_bin_sample and compared > 0:
            bin_row["status"] = STATUS_OBSERVING
            bin_row["observed_match_fraction"] = (
                bin_row["matched"] / compared
            )
        else:
            bin_row["status"] = STATUS_INSUFFICIENT
            bin_row["observed_match_fraction"] = None

    status = (
        STATUS_INSUFFICIENT
        if total_calibrated < min_sample
        else STATUS_OBSERVING
    )
    return {
        "status": status,
        "min_bin_sample": min_bin_sample,
        "bins": bins,
        "confidence_missing": confidence_missing,
        "accuracy_claim": False,
        "caveat": CAVEAT,
    }


def _validate_inputs(as_of, min_sample, min_bin_sample):
    _validate_sample(min_sample, "min_sample")
    _validate_sample(min_bin_sample, "min_bin_sample")
    as_of_dt = None
    as_of_text = None
    if as_of is not None:
        as_of_dt = _parse_iso(as_of, "as_of")
        as_of_text = _utc_z(as_of_dt)
    return as_of_dt, as_of_text


def _replay_records(predictions, outcomes, as_of_dt, as_of_text,
                    min_sample, min_bin_sample):
    prediction_stamps: dict[str, datetime] = {}
    kept_predictions: list[dict] = []
    for prediction in predictions:
        recorded = _parse_iso(prediction["recorded_at"], "recorded_at")
        if as_of_dt is not None and recorded > as_of_dt:
            continue
        prediction_stamps[prediction["id"]] = recorded
        kept_predictions.append(prediction)
    predictions = kept_predictions

    outcome_rows: list[tuple[datetime, str, dict]] = []
    for outcome in outcomes:
        observed = _parse_iso(outcome["observed_at"], "observed_at")
        if as_of_dt is not None and observed > as_of_dt:
            continue
        outcome_rows.append((observed, outcome["id"], outcome))
    outcome_rows.sort(key=lambda row: (row[0], row[1]))
    kept_outcomes = [row[2] for row in outcome_rows]

    by_prediction_id = {row["id"]: row for row in predictions}
    by_subject: dict[tuple[str, str], list[tuple[datetime, str, dict]]] = {}
    for prediction in predictions:
        key = (prediction["kind"], prediction["subject_id"])
        by_subject.setdefault(key, []).append(
            (prediction_stamps[prediction["id"]], prediction["id"], prediction)
        )

    comparisons: list[dict] = []
    corrections: list[dict] = []
    skipped_lookahead = 0
    unmatched = 0

    for observed, _outcome_id, outcome in outcome_rows:
        kind = outcome["kind"]
        subject_id = outcome["subject_id"]
        pinned = outcome.get("prediction_id")
        prediction = None
        recorded = None
        if pinned:
            candidate = by_prediction_id.get(pinned)
            if (
                candidate is None
                or candidate.get("kind") != kind
                or candidate.get("subject_id") != subject_id
            ):
                unmatched += 1
                continue
            candidate_recorded = prediction_stamps[candidate["id"]]
            if candidate_recorded > observed:
                skipped_lookahead += 1
                continue
            prediction = candidate
            recorded = candidate_recorded
        else:
            candidates = by_subject.get((kind, subject_id), [])
            eligible = [row for row in candidates if row[0] <= observed]
            if not eligible:
                if candidates:
                    skipped_lookahead += 1
                else:
                    unmatched += 1
                continue
            eligible.sort(key=lambda row: (row[0], row[1]), reverse=True)
            recorded, _prediction_id_value, prediction = eligible[0]

        comparison = _build_comparison(outcome, prediction, recorded, observed)
        comparisons.append(comparison)
        _append_corrections(
            corrections,
            outcome,
            prediction,
            comparison["missed_affected"],
            comparison["false_affected"],
        )

    corrections.sort(
        key=lambda row: (row["outcome_id"], row["type"], row["asset_id"])
    )

    calibration = _calibration(comparisons, min_sample, min_bin_sample)

    compared = len(comparisons)
    matched = sum(1 for row in comparisons if row["status"] == "match")
    mismatched = compared - matched

    asset_counts = {
        "true_positive": 0,
        "false_positive": 0,
        "false_negative": 0,
    }
    for row in comparisons:
        for key in asset_counts:
            asset_counts[key] += row["asset_counts"][key]

    leads = [row["lead_minutes"] for row in comparisons]
    if leads:
        lead_summary = {
            "min": min(leads),
            "median": statistics.median(leads),
            "max": max(leads),
        }
    else:
        lead_summary = {"min": None, "median": None, "max": None}

    summary = {
        "predictions": len(predictions),
        "outcomes": len(kept_outcomes),
        "compared": compared,
        "matched": matched,
        "mismatched": mismatched,
        "skipped_lookahead": skipped_lookahead,
        "unmatched_outcomes": unmatched,
        "corrections": len(corrections),
        "min_validation_sample": min_sample,
        "validation_status": (
            STATUS_INSUFFICIENT if compared < min_sample else STATUS_OBSERVING
        ),
        "calibration_status": calibration["status"],
        "accuracy_claim": False,
        "caveat": CAVEAT,
        "as_of": as_of_text,
        "asset_counts": asset_counts,
        "lead_minutes": lead_summary,
    }

    payload = {
        "format": FORMAT,
        "summary": summary,
        "comparisons": comparisons,
        "corrections": corrections,
        "calibration": calibration,
    }
    ident = _backtest_id(payload)
    return {
        "format": FORMAT,
        "id": ident,
        "summary": summary,
        "comparisons": comparisons,
        "corrections": corrections,
        "calibration": calibration,
    }


def run_backtest(root, as_of=None, min_sample: int = 20,
                 min_bin_sample: int = 20) -> dict:
    """Replay stored predictions and outcomes as of a cutoff without look-ahead."""
    as_of_dt, as_of_text = _validate_inputs(as_of, min_sample, min_bin_sample)
    predictions = load_predictions(root)
    outcomes = load_outcomes(root)
    return _replay_records(
        predictions,
        outcomes,
        as_of_dt,
        as_of_text,
        min_sample,
        min_bin_sample,
    )


def replay_backtest(predictions, outcomes, as_of=None, min_sample: int = 20,
                    min_bin_sample: int = 20) -> dict:
    """Run the backtest rules over already-loaded prediction and outcome records."""
    if not isinstance(predictions, list) or not all(
        isinstance(row, Mapping) for row in predictions
    ):
        raise BacktestError("predictions: must be a list of objects")
    if not isinstance(outcomes, list) or not all(
        isinstance(row, Mapping) for row in outcomes
    ):
        raise BacktestError("outcomes: must be a list of objects")
    as_of_dt, as_of_text = _validate_inputs(as_of, min_sample, min_bin_sample)
    return _replay_records(
        predictions,
        outcomes,
        as_of_dt,
        as_of_text,
        min_sample,
        min_bin_sample,
    )


# --- result validation for saving -----------------------------------------

def _is_int(value) -> bool:
    return not isinstance(value, bool) and isinstance(value, int)


def _is_number(value) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
    )


def _check_asset_counts(value, field: str) -> None:
    if not isinstance(value, Mapping) or set(value) != ASSET_COUNT_KEYS:
        raise BacktestError(f"{field}: must contain true_positive, false_positive and false_negative")
    for key in ASSET_COUNT_KEYS:
        if not _is_int(value[key]) or value[key] < 0:
            raise BacktestError(f"{field}.{key}: must be a non-negative integer")


def _check_summary(summary) -> None:
    if not isinstance(summary, Mapping) or set(summary) != SUMMARY_KEYS:
        raise BacktestError("result.summary: invalid fields")
    for key in (
        "predictions",
        "outcomes",
        "compared",
        "matched",
        "mismatched",
        "skipped_lookahead",
        "unmatched_outcomes",
        "corrections",
    ):
        if not _is_int(summary[key]) or summary[key] < 0:
            raise BacktestError(f"result.summary.{key}: must be a non-negative integer")
    min_sample = summary["min_validation_sample"]
    _validate_sample(min_sample, "result.summary.min_validation_sample")
    for key in ("validation_status", "calibration_status"):
        if summary[key] not in STATUSES:
            raise BacktestError(f"result.summary.{key}: invalid status")
    if summary["accuracy_claim"] is not False:
        raise BacktestError("result.summary.accuracy_claim: must be false")
    if not isinstance(summary["caveat"], str):
        raise BacktestError("result.summary.caveat: must be a string")
    if summary["as_of"] is not None:
        if not isinstance(summary["as_of"], str):
            raise BacktestError("result.summary.as_of: must be a string or null")
        _parse_iso(summary["as_of"], "result.summary.as_of")
    _check_asset_counts(summary["asset_counts"], "result.summary.asset_counts")
    leads = summary["lead_minutes"]
    if not isinstance(leads, Mapping) or set(leads) != LEAD_KEYS:
        raise BacktestError("result.summary.lead_minutes: invalid fields")
    for key in LEAD_KEYS:
        if leads[key] is not None and not _is_number(leads[key]):
            raise BacktestError(f"result.summary.lead_minutes.{key}: must be a number or null")


def _check_comparisons(comparisons) -> None:
    if not isinstance(comparisons, list):
        raise BacktestError("result.comparisons: must be a list")
    for index, row in enumerate(comparisons):
        field = f"result.comparisons[{index}]"
        if not isinstance(row, Mapping) or set(row) != COMPARISON_KEYS:
            raise BacktestError(f"{field}: invalid fields")
        for key in ("outcome_id", "prediction_id", "kind", "subject_id",
                    "prediction_recorded_at", "observed_at", "status", "notes"):
            if not isinstance(row[key], str):
                raise BacktestError(f"{field}.{key}: must be a string")
        if row["kind"] not in KINDS:
            raise BacktestError(f"{field}.kind: invalid prediction kind")
        if row["status"] not in ("match", "mismatch"):
            raise BacktestError(f"{field}.status: must be match or mismatch")
        _parse_iso(row["prediction_recorded_at"], f"{field}.prediction_recorded_at")
        _parse_iso(row["observed_at"], f"{field}.observed_at")
        if not _is_int(row["lead_minutes"]) or row["lead_minutes"] < 0:
            raise BacktestError(f"{field}.lead_minutes: must be a non-negative integer")
        for key in ("predicted_affected", "actual_affected",
                    "missed_affected", "false_affected"):
            if not isinstance(row[key], list) or not all(
                isinstance(item, str) for item in row[key]
            ):
                raise BacktestError(f"{field}.{key}: must be a list of strings")
        confidence = row["confidence"]
        if confidence is not None:
            if not _is_number(confidence) or not 0 <= confidence <= 1:
                raise BacktestError(f"{field}.confidence: must be a number in 0..1 or null")
        _check_asset_counts(row["asset_counts"], f"{field}.asset_counts")


def _check_corrections(corrections) -> None:
    if not isinstance(corrections, list):
        raise BacktestError("result.corrections: must be a list")
    for index, row in enumerate(corrections):
        field = f"result.corrections[{index}]"
        if not isinstance(row, Mapping) or set(row) != CORRECTION_KEYS:
            raise BacktestError(f"{field}: invalid fields")
        for key in ("id", "outcome_id", "prediction_id", "kind",
                    "subject_id", "type", "asset_id", "suggestion"):
            if not isinstance(row[key], str):
                raise BacktestError(f"{field}.{key}: must be a string")
        if row["kind"] not in KINDS:
            raise BacktestError(f"{field}.kind: invalid prediction kind")
        if row["type"] not in ("missed_impact", "false_impact"):
            raise BacktestError(f"{field}.type: invalid correction type")
        if row["review_only"] is not True:
            raise BacktestError(f"{field}.review_only: must be true")


def _check_calibration(calibration) -> None:
    if not isinstance(calibration, Mapping) or set(calibration) != CALIBRATION_KEYS:
        raise BacktestError("result.calibration: invalid fields")
    if calibration["status"] not in STATUSES:
        raise BacktestError("result.calibration.status: invalid status")
    _validate_sample(calibration["min_bin_sample"], "result.calibration.min_bin_sample")
    if not _is_int(calibration["confidence_missing"]) or calibration["confidence_missing"] < 0:
        raise BacktestError("result.calibration.confidence_missing: must be a non-negative integer")
    if calibration["accuracy_claim"] is not False:
        raise BacktestError("result.calibration.accuracy_claim: must be false")
    if not isinstance(calibration["caveat"], str):
        raise BacktestError("result.calibration.caveat: must be a string")
    bins = calibration["bins"]
    if not isinstance(bins, list) or len(bins) != len(BIN_SPECS):
        raise BacktestError("result.calibration.bins: must contain four bins")
    for index, bin_row in enumerate(bins):
        field = f"result.calibration.bins[{index}]"
        if not isinstance(bin_row, Mapping) or set(bin_row) != BIN_KEYS:
            raise BacktestError(f"{field}: invalid fields")
        if not isinstance(bin_row["label"], str):
            raise BacktestError(f"{field}.label: must be a string")
        if not _is_number(bin_row["lower"]) or not _is_number(bin_row["upper"]):
            raise BacktestError(f"{field}: bounds must be numbers")
        if not isinstance(bin_row["upper_inclusive"], bool):
            raise BacktestError(f"{field}.upper_inclusive: must be a boolean")
        for key in ("compared", "matched", "mismatched"):
            if not _is_int(bin_row[key]) or bin_row[key] < 0:
                raise BacktestError(f"{field}.{key}: must be a non-negative integer")
        if bin_row["status"] not in STATUSES:
            raise BacktestError(f"{field}.status: invalid status")
        fraction = bin_row["observed_match_fraction"]
        if fraction is not None and not _is_number(fraction):
            raise BacktestError(f"{field}.observed_match_fraction: must be a number or null")


def _validate_result(result) -> dict:
    if not isinstance(result, Mapping):
        raise BacktestError("result: must be an object")
    if set(result) != RESULT_KEYS:
        raise BacktestError("result: invalid fields")
    if result["format"] != FORMAT:
        raise BacktestError(f"result.format: must be {FORMAT}")
    ident = result["id"]
    if not isinstance(ident, str) or not ident.startswith("BT-") or len(ident) != 15:
        raise BacktestError("result.id: must be BT- followed by 12 lowercase hex characters")
    if any(ch not in "0123456789abcdef" for ch in ident[3:]):
        raise BacktestError("result.id: must be BT- followed by 12 lowercase hex characters")
    _check_summary(result["summary"])
    _check_comparisons(result["comparisons"])
    _check_corrections(result["corrections"])
    _check_calibration(result["calibration"])
    payload = {
        key: result[key] for key in ("format", "summary", "comparisons",
                                     "corrections", "calibration")
    }
    try:
        expected = _backtest_id(payload)
    except (TypeError, ValueError):
        raise BacktestError("result: must be canonical JSON data") from None
    if ident != expected:
        raise BacktestError("result.id: does not match result content")
    return dict(result)


def save_backtest(root, result) -> Path:
    """Validate a backtest result and save it under data/memory/backtests."""
    clean = _validate_result(result)
    path = Path(root) / "data" / "memory" / "backtests" / f"{clean['id']}.json"
    write_text_atomic(path, _canonical_json(clean) + "\n")
    return path


__all__ = [
    "BacktestError",
    "FORMAT",
    "CAVEAT",
    "run_backtest",
    "replay_backtest",
    "save_backtest",
]
