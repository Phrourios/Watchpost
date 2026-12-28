"""Operational Memory: record predictions and outcomes, compare and review.

Predictions are snapshots of consequence assessments, compound incidents,
What-If scenarios and spread over time results. Outcomes are observed results
supplied later. Matching is a correlation signal only; this module never claims
accuracy and never edits feeds or auto-applies corrections.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

from .store import read_jsonl, write_text_atomic


class MemoryError(ValueError):
    """Raised when memory input, schema or stored data is invalid."""


KINDS = ("consequence", "incident", "whatif", "spread")
CLASSIFICATIONS = {
    "consequence": "SIMULATED",
    "whatif": "SIMULATED",
    "incident": "INFERRED",
    "spread": "SIMULATED",
}

SPREAD_WEIGHTS_NOTE = (
    "Modeled traversal hours, not probabilities; calibrate against recorded "
    "outcomes before reading them as likelihoods."
)

OUTCOME_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
OUTCOME_FIELDS = {
    "id",
    "kind",
    "subject_id",
    "observed_at",
    "actual_affected",
    "notes",
    "prediction_id",
}
OUTCOME_REQUIRED = ("id", "kind", "subject_id", "observed_at", "actual_affected")

CAVEAT = (
    "Observed outcomes are correlation signals; a handful of outcomes does not "
    "establish accuracy. Historical backtesting and calibration are required "
    "before any accuracy claim."
)


def _memory_dir(root) -> Path:
    return Path(root) / "data" / "memory"


def _predictions_path(root) -> Path:
    return _memory_dir(root) / "predictions.jsonl"


def _outcomes_path(root) -> Path:
    return _memory_dir(root) / "outcomes.jsonl"


def _jsonl_text(records: list[dict]) -> str:
    if not records:
        return ""
    lines = [
        json.dumps(
            record,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        for record in records
    ]
    return "\n".join(lines) + "\n"


def _write_records(path: Path, records: dict[str, dict]) -> None:
    ordered = [records[key] for key in sorted(records)]
    write_text_atomic(path, _jsonl_text(ordered))


def _parse_iso(value, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise MemoryError(f"{field}: must be a non-empty ISO-8601 timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise MemoryError(f"{field}: must be an ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _utc_z(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _text(value, default: str = "") -> str:
    return value if isinstance(value, str) else default


def _count(value, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return default
    return value if value >= 0 else default


def _number(value, default=0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if not math.isfinite(value):
        return default
    return value


def _confidence(value) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    number = float(value)
    if not math.isfinite(number):
        return 0.0
    return number


def _string_list(value, *, sort: bool = True, unique: bool = True) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item:
            continue
        if unique:
            if item in seen:
                continue
            seen.add(item)
        out.append(item)
    if sort:
        out.sort()
    return out


def _copy_json_list(value) -> list:
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        if isinstance(item, (dict, list)):
            out.append(copy.deepcopy(item))
        else:
            out.append(item)
    return out


def _prediction_id(
    kind: str,
    subject_id: str,
    predicted_affected: list[str],
    predicted_critical: int,
    assumptions: list[str],
    confidence,
) -> str:
    basis = {
        "kind": kind,
        "subject_id": subject_id,
        "predicted_affected": predicted_affected,
        "predicted_critical": predicted_critical,
        "assumptions": assumptions,
        "confidence": confidence,
    }
    raw = json.dumps(
        basis,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"PRED-{digest}"


def _prediction_record(
    *,
    kind: str,
    subject_id: str,
    recorded_at: str,
    confidence,
    observed: dict,
    inferred: dict,
    predicted_affected: list[str],
    predicted_critical: int,
    assumptions: list[str],
) -> dict:
    affected = sorted(set(predicted_affected))
    assumptions_clean = [item for item in assumptions if isinstance(item, str)]
    return {
        "id": _prediction_id(
            kind,
            subject_id,
            affected,
            predicted_critical,
            assumptions_clean,
            confidence,
        ),
        "kind": kind,
        "subject_id": subject_id,
        "recorded_at": recorded_at,
        "classification": CLASSIFICATIONS[kind],
        "confidence": confidence,
        "observed": observed,
        "inferred": inferred,
        "predicted_affected": affected,
        "predicted_critical": predicted_critical,
        "assumptions": assumptions_clean,
    }


def _record_from_assessment(assessment, recorded_at: str) -> dict | None:
    if not isinstance(assessment, Mapping):
        return None
    event_id = assessment.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        return None

    matched = _string_list(assessment.get("matched_assets"), sort=True)
    impacted: list[dict] = []
    raw_impacted = assessment.get("impacted")
    if isinstance(raw_impacted, list):
        for row in raw_impacted:
            if not isinstance(row, Mapping):
                continue
            asset_id = row.get("asset_id")
            if not isinstance(asset_id, str) or not asset_id:
                continue
            path = row.get("path")
            path_list = (
                [item for item in path if isinstance(item, str)]
                if isinstance(path, (list, tuple))
                else []
            )
            impacted.append(
                {
                    "asset_id": asset_id,
                    "depth": _count(row.get("depth")),
                    "path": path_list,
                    "criticality": _count(row.get("criticality")),
                }
            )

    observed = {
        "title": _text(assessment.get("title")),
        "ts": _text(assessment.get("ts")),
        "source": _text(assessment.get("source")),
        "category": _text(assessment.get("category")),
        "hot": _number(assessment.get("hot"), 0),
        "matched_assets": matched,
    }
    inferred = {
        "impacted": impacted,
        "evidence": _copy_json_list(assessment.get("evidence")),
        "spofs": _string_list(assessment.get("spofs"), sort=True),
    }
    predicted_affected = sorted(
        set(matched) | {row["asset_id"] for row in impacted}
    )
    return _prediction_record(
        kind="consequence",
        subject_id=event_id,
        recorded_at=recorded_at,
        confidence=_confidence(assessment.get("confidence")),
        observed=observed,
        inferred=inferred,
        predicted_affected=predicted_affected,
        predicted_critical=_count(assessment.get("critical_affected")),
        assumptions=_string_list(
            assessment.get("assumptions"), sort=False, unique=False
        ),
    )


def _record_from_incident(incident, recorded_at: str) -> dict | None:
    if not isinstance(incident, Mapping):
        return None
    incident_id = incident.get("id")
    if not isinstance(incident_id, str) or not incident_id:
        return None

    events: list[dict] = []
    raw_events = incident.get("events")
    if isinstance(raw_events, list):
        for row in raw_events:
            if not isinstance(row, Mapping):
                continue
            event_id = row.get("event_id")
            if not isinstance(event_id, str) or not event_id:
                continue
            events.append(
                {
                    "event_id": event_id,
                    "title": _text(row.get("title")),
                    "ts": _text(row.get("ts")),
                    "source": _text(row.get("source")),
                    "category": _text(row.get("category")),
                    "hot": _number(row.get("hot"), 0),
                }
            )

    raw_ids = incident.get("event_ids")
    if isinstance(raw_ids, list):
        event_ids = _string_list(raw_ids, sort=True)
    else:
        event_ids = sorted({row["event_id"] for row in events})

    observed = {"event_ids": event_ids, "events": events}
    inferred = {
        "basis": _copy_json_list(incident.get("basis")),
        "shared_assets": _string_list(
            incident.get("shared_assets"), sort=True
        ),
        "max_depth": _count(incident.get("max_depth")),
        "spofs": _string_list(incident.get("spofs"), sort=True),
    }
    return _prediction_record(
        kind="incident",
        subject_id=incident_id,
        recorded_at=recorded_at,
        confidence=None,
        observed=observed,
        inferred=inferred,
        predicted_affected=_string_list(
            incident.get("affected_assets"), sort=True
        ),
        predicted_critical=_count(incident.get("critical_impacted")),
        assumptions=_string_list(
            incident.get("assumptions"), sort=False, unique=False
        ),
    )


def _record_from_scenario(scenario, recorded_at: str) -> dict | None:
    if not isinstance(scenario, Mapping):
        return None
    scenario_id = scenario.get("id")
    if not isinstance(scenario_id, str) or not scenario_id:
        return None

    baseline = scenario.get("baseline")
    if not isinstance(baseline, Mapping):
        baseline = {}

    observed: dict = {
        "failures": _string_list(scenario.get("failures"), sort=True),
    }
    duration = None
    if "duration_min" in scenario and scenario.get("duration_min") is not None:
        duration = scenario.get("duration_min")
    elif "duration_min" in baseline and baseline.get("duration_min") is not None:
        duration = baseline.get("duration_min")
    if duration is not None:
        number = _number(duration, None)
        if number is not None:
            observed["duration_min"] = number

    interventions: list[dict] = []
    raw_interventions = scenario.get("interventions")
    if isinstance(raw_interventions, list):
        for row in raw_interventions:
            if not isinstance(row, Mapping):
                continue
            reduction = row.get("reduction")
            reduction_value = (
                copy.deepcopy(dict(reduction))
                if isinstance(reduction, Mapping)
                else {}
            )
            interventions.append(
                {
                    "id": _text(row.get("id")),
                    "type": _text(row.get("type")),
                    "reduction": reduction_value,
                    "best": bool(row.get("best", False)),
                }
            )

    best = scenario.get("best_intervention")
    if not isinstance(best, str) or not best:
        best = None
    inferred = {
        "best_intervention": best,
        "interventions": interventions,
    }
    return _prediction_record(
        kind="whatif",
        subject_id=scenario_id,
        recorded_at=recorded_at,
        confidence=None,
        observed=observed,
        inferred=inferred,
        predicted_affected=_string_list(baseline.get("affected"), sort=True),
        predicted_critical=_count(baseline.get("critical_affected")),
        assumptions=_string_list(
            scenario.get("assumptions"), sort=False, unique=False
        ),
    )


def _record_from_spread_scenario(scenario, recorded_at: str) -> dict | None:
    if not isinstance(scenario, Mapping):
        return None
    scenario_id = scenario.get("id")
    if not isinstance(scenario_id, str) or not scenario_id:
        return None
    raw_spread = scenario.get("spread")
    if not isinstance(raw_spread, Mapping):
        raw_spread = scenario.get("spread_result")
    if not isinstance(raw_spread, Mapping):
        return None
    spread = raw_spread
    if not isinstance(spread.get("snapshots"), list):
        base = spread.get("base")
        if isinstance(base, Mapping) and isinstance(base.get("snapshots"), list):
            spread = base
        else:
            return None
    snapshots: list[tuple[int, list[str], int]] = []
    for snap in spread.get("snapshots"):
        if not isinstance(snap, Mapping):
            continue
        hour = snap.get("hour")
        if isinstance(hour, bool) or not isinstance(hour, int) or hour < 0:
            continue
        if not isinstance(snap.get("affected"), list):
            continue
        snapshots.append(
            (
                hour,
                _string_list(snap.get("affected"), sort=True),
                _count(snap.get("critical_affected")),
            )
        )
    if not snapshots:
        return None
    raw_hours = spread.get("hours")
    if (
        isinstance(raw_hours, bool)
        or not isinstance(raw_hours, int)
        or raw_hours < 0
    ):
        hours = max(item[0] for item in snapshots)
    else:
        hours = raw_hours
    at_horizon = [item for item in snapshots if item[0] == hours]
    if at_horizon:
        final_hour, final_affected, final_critical = at_horizon[-1]
    else:
        final_hour, final_affected, final_critical = max(
            snapshots, key=lambda item: item[0]
        )

    summary_raw = spread.get("summary")
    if not isinstance(summary_raw, Mapping):
        summary_raw = {}
    critical = summary_raw.get("critical_affected")
    if (
        isinstance(critical, bool)
        or not isinstance(critical, int)
        or critical < 0
    ):
        critical = final_critical
    entries = _string_list(spread.get("entries"), sort=True)
    apply_hour = spread.get("apply_hour", 0)
    if (
        isinstance(apply_hour, bool)
        or not isinstance(apply_hour, int)
        or apply_hour < 0
    ):
        apply_hour = 0
    summary = {
        "entry_count": _count(
            summary_raw.get("entry_count"), len(entries)
        ),
        "affected_count": _count(
            summary_raw.get("affected_count"), len(final_affected)
        ),
        "critical_affected": critical,
        "new_after_hour_zero": _count(
            summary_raw.get("new_after_hour_zero")
        ),
        "first_spread_hour": None,
    }
    first_spread = summary_raw.get("first_spread_hour")
    if (
        not isinstance(first_spread, bool)
        and isinstance(first_spread, int)
        and first_spread >= 0
    ):
        summary["first_spread_hour"] = first_spread

    weights = spread.get("weights")
    note = ""
    if isinstance(weights, Mapping) and isinstance(weights.get("note"), str):
        note = weights.get("note")
    if not note:
        note = SPREAD_WEIGHTS_NOTE
    assumptions = _string_list(
        spread.get("assumptions"), sort=False, unique=False
    )
    if not assumptions:
        assumptions = _string_list(
            scenario.get("assumptions"), sort=False, unique=False
        )
    return _prediction_record(
        kind="spread",
        subject_id=scenario_id,
        recorded_at=recorded_at,
        confidence=None,
        observed={
            "scenario_id": scenario_id,
            "hours": hours,
            "apply_hour": apply_hour,
            "entries": entries,
        },
        inferred={
            "hour": final_hour,
            "final_affected": final_affected,
            "summary": summary,
            "weights_note": note,
        },
        predicted_affected=final_affected,
        predicted_critical=critical,
        assumptions=assumptions,
    )


PREDICTION_FIELDS = frozenset(
    (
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
    )
)
PREDICTION_ID_RE = re.compile(r"^PRED-[0-9a-f]{12}$")


def _valid_prediction(record) -> bool:
    if not isinstance(record, Mapping):
        return False
    if set(record) != PREDICTION_FIELDS:
        return False
    ident = record.get("id")
    if not isinstance(ident, str) or not PREDICTION_ID_RE.fullmatch(ident):
        return False
    kind = record.get("kind")
    if kind not in KINDS:
        return False
    if record.get("classification") != CLASSIFICATIONS[kind]:
        return False
    subject_id = record.get("subject_id")
    if not isinstance(subject_id, str) or not subject_id:
        return False
    recorded_at = record.get("recorded_at")
    if not isinstance(recorded_at, str) or not recorded_at:
        return False
    try:
        _parse_iso(recorded_at, "recorded_at")
    except MemoryError:
        return False
    confidence = record.get("confidence")
    if confidence is not None:
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
            return False
        if not math.isfinite(confidence) or not 0 <= confidence <= 1:
            return False
    affected = record.get("predicted_affected")
    if not isinstance(affected, list) or not all(
        isinstance(item, str) for item in affected
    ):
        return False
    if affected != sorted(set(affected)):
        return False
    critical = record.get("predicted_critical")
    if isinstance(critical, bool) or not isinstance(critical, int) or critical < 0:
        return False
    assumptions = record.get("assumptions")
    if not isinstance(assumptions, list) or not all(
        isinstance(item, str) for item in assumptions
    ):
        return False
    observed = record.get("observed")
    inferred = record.get("inferred")
    if not isinstance(observed, Mapping) or not isinstance(inferred, Mapping):
        return False
    if kind == "spread":
        if confidence is not None:
            return False
        expected = _prediction_id(
            kind,
            subject_id,
            affected,
            critical,
            assumptions,
            None,
        )
        if ident != expected:
            return False
        if observed.get("scenario_id") != subject_id:
            return False
        hours = observed.get("hours")
        if (
            isinstance(hours, bool)
            or not isinstance(hours, int)
            or hours < 0
        ):
            return False
        final = inferred.get("final_affected")
        if not isinstance(final, list) or not all(
            isinstance(item, str) for item in final
        ):
            return False
        if final != affected:
            return False
        if not isinstance(inferred.get("summary"), Mapping):
            return False
        note = inferred.get("weights_note")
        if not isinstance(note, str) or not note:
            return False
    return True


def _load_predictions_map(root) -> dict[str, dict]:
    records, _rejected = read_jsonl(_predictions_path(root))
    by_id: dict[str, dict] = {}
    for record in records:
        if _valid_prediction(record):
            by_id[record["id"]] = dict(record)
    return by_id


def load_predictions(root) -> list[dict]:
    """Load stored predictions, skipping malformed lines and records."""
    by_id = _load_predictions_map(root)
    return [by_id[key] for key in sorted(by_id)]


def _validate_outcome(raw, prefix: str) -> dict:
    if not isinstance(raw, Mapping):
        raise MemoryError(f"{prefix}: must be an object")
    unknown = sorted(set(raw) - OUTCOME_FIELDS)
    if unknown:
        raise MemoryError(f"{prefix}.{unknown[0]}: unknown field")
    for field in OUTCOME_REQUIRED:
        if field not in raw:
            raise MemoryError(f"{prefix}.{field}: missing required field")

    ident = raw.get("id")
    if not isinstance(ident, str):
        raise MemoryError(f"{prefix}.id: must be a string")
    if not OUTCOME_ID_RE.fullmatch(ident):
        raise MemoryError(
            f"{prefix}.id: must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,63}}$"
        )

    kind = raw.get("kind")
    if not isinstance(kind, str) or kind not in KINDS:
        raise MemoryError(
            f"{prefix}.kind: must be one of: {', '.join(KINDS)}"
        )

    subject_id = raw.get("subject_id")
    if not isinstance(subject_id, str):
        raise MemoryError(f"{prefix}.subject_id: must be a string")
    if not subject_id.strip():
        raise MemoryError(f"{prefix}.subject_id: must not be empty")
    if len(subject_id) > 128:
        raise MemoryError(f"{prefix}.subject_id: must be at most 128 characters")

    observed_dt = _parse_iso(raw.get("observed_at"), f"{prefix}.observed_at")
    observed_at = _utc_z(observed_dt)

    raw_affected = raw.get("actual_affected")
    if not isinstance(raw_affected, list):
        raise MemoryError(f"{prefix}.actual_affected: must be a list")
    affected: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(raw_affected):
        where = f"{prefix}.actual_affected[{index}]"
        if not isinstance(item, str):
            raise MemoryError(f"{where}: must be a string")
        if not item.strip():
            raise MemoryError(f"{where}: must not be empty")
        if len(item) > 128:
            raise MemoryError(f"{where}: must be at most 128 characters")
        if item in seen:
            raise MemoryError(f"{where}: duplicate asset id: {item}")
        seen.add(item)
        affected.append(item)

    notes = raw.get("notes", "")
    if not isinstance(notes, str):
        raise MemoryError(f"{prefix}.notes: must be a string")
    if len(notes) > 1000:
        raise MemoryError(f"{prefix}.notes: must be at most 1000 characters")

    prediction_id = raw.get("prediction_id")
    if prediction_id is not None:
        if not isinstance(prediction_id, str):
            raise MemoryError(
                f"{prefix}.prediction_id: must be a string or null"
            )
        if not prediction_id.strip():
            raise MemoryError(f"{prefix}.prediction_id: must not be empty")

    return {
        "id": ident,
        "kind": kind,
        "subject_id": subject_id,
        "observed_at": observed_at,
        "actual_affected": affected,
        "notes": notes,
        "prediction_id": prediction_id,
    }


def _load_outcomes_map(root) -> dict[str, dict]:
    records, _rejected = read_jsonl(_outcomes_path(root))
    by_id: dict[str, dict] = {}
    for index, record in enumerate(records):
        try:
            clean = _validate_outcome(record, f"stored[{index}]")
        except MemoryError:
            continue
        by_id[clean["id"]] = clean
    return by_id


def load_outcomes(root) -> list[dict]:
    """Load stored outcomes, skipping malformed lines and records."""
    by_id = _load_outcomes_map(root)
    return [by_id[key] for key in sorted(by_id)]


def snapshot_board(root, board, recorded_at=None) -> list[dict]:
    """Build prediction records from a board and upsert them into memory."""
    if not isinstance(board, Mapping):
        raise MemoryError("board: must be an object")
    raw_recorded = recorded_at or board.get("generated_at")
    if not isinstance(raw_recorded, str) or not raw_recorded.strip():
        raise MemoryError("recorded_at: must be a non-empty ISO-8601 string")
    value = raw_recorded.strip()
    _parse_iso(value, "recorded_at")

    built: dict[str, dict] = {}
    sections = (
        ("assessments", _record_from_assessment),
        ("incidents", _record_from_incident),
        ("scenarios", _record_from_scenario),
    )
    for section, builder in sections:
        rows = board.get(section)
        if not isinstance(rows, list):
            continue
        for row in rows:
            record = builder(row, value)
            if record is not None:
                built[record["id"]] = record
            if section == "scenarios":
                spread_record = _record_from_spread_scenario(row, value)
                if spread_record is not None:
                    built[spread_record["id"]] = spread_record

    existing = _load_predictions_map(root)
    existing.update(built)
    _write_records(_predictions_path(root), existing)
    return list(built.values())


def record_outcomes(root, outcomes) -> list[dict]:
    """Validate outcomes and upsert them into outcomes.jsonl."""
    if isinstance(outcomes, Mapping):
        items = [outcomes]
    elif isinstance(outcomes, list):
        items = outcomes
    else:
        raise MemoryError("outcomes: must be an object or array of objects")

    built: list[dict] = []
    seen: set[str] = set()
    for index, raw in enumerate(items):
        prefix = f"outcomes[{index}]"
        record = _validate_outcome(raw, prefix)
        if record["id"] in seen:
            raise MemoryError(
                f"{prefix}.id: duplicate outcome id: {record['id']}"
            )
        seen.add(record["id"])
        built.append(record)

    existing = _load_outcomes_map(root)
    for record in built:
        existing[record["id"]] = record
    _write_records(_outcomes_path(root), existing)
    return built


def _latest_prediction(
    predictions: list[dict], kind: str, subject_id: str
) -> dict | None:
    candidates = [
        row
        for row in predictions
        if row.get("kind") == kind and row.get("subject_id") == subject_id
    ]
    if not candidates:
        return None
    def _sort_key(row):
        try:
            stamp = _parse_iso(row.get("recorded_at"), "recorded_at")
        except MemoryError:
            stamp = datetime.min.replace(tzinfo=timezone.utc)
        return (stamp, str(row.get("id", "")))

    candidates.sort(key=_sort_key, reverse=True)
    return candidates[0]


def _correction_id(outcome_id: str, correction_type: str, asset_id: str) -> str:
    raw = outcome_id + correction_type + asset_id
    return "COR-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:10]


def report(root, min_sample: int = 20) -> dict:
    """Compare outcomes with predictions and return review-only corrections."""
    if (
        isinstance(min_sample, bool)
        or not isinstance(min_sample, int)
        or min_sample < 1
        or min_sample > 10000
    ):
        raise MemoryError(
            "min_sample: must be an integer between 1 and 10000"
        )

    predictions = load_predictions(root)
    outcomes = load_outcomes(root)
    by_prediction_id = {row["id"]: row for row in predictions}

    comparisons: list[dict] = []
    corrections: list[dict] = []
    unmatched = 0

    for outcome in outcomes:
        pinned = outcome.get("prediction_id")
        prediction = None
        if pinned:
            prediction = by_prediction_id.get(pinned)
        else:
            prediction = _latest_prediction(
                predictions, outcome["kind"], outcome["subject_id"]
            )
        if prediction is None:
            unmatched += 1
            continue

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

        comparison = {
            "outcome_id": outcome["id"],
            "prediction_id": prediction["id"],
            "kind": outcome["kind"],
            "subject_id": outcome["subject_id"],
            "observed_at": outcome["observed_at"],
            "predicted_affected": predicted_affected,
            "actual_affected": actual_affected,
            "missed_affected": missed,
            "false_affected": false,
            "status": status,
            "notes": outcome["notes"],
        }
        comparisons.append(comparison)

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
                    "id": _correction_id(
                        outcome["id"], "missed_impact", asset_id
                    ),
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
                    "id": _correction_id(
                        outcome["id"], "false_impact", asset_id
                    ),
                    **base,
                    "type": "false_impact",
                    "asset_id": asset_id,
                    "suggestion": (
                        f"Review the dependency edge and event scope for asset "
                        f"{asset_id}, or confirm whether the impact occurred."
                    ),
                }
            )

    comparisons.sort(key=lambda row: row["outcome_id"])
    corrections.sort(
        key=lambda row: (row["outcome_id"], row["type"], row["asset_id"])
    )
    compared = len(comparisons)
    matched = sum(1 for row in comparisons if row["status"] == "match")
    mismatched = compared - matched
    summary = {
        "predictions": len(predictions),
        "outcomes": len(outcomes),
        "compared": compared,
        "matched": matched,
        "mismatched": mismatched,
        "unmatched_outcomes": unmatched,
        "corrections": len(corrections),
        "min_validation_sample": min_sample,
        "validation_status": (
            "insufficient_data" if compared < min_sample else "observing_only"
        ),
        "accuracy_claim": False,
        "caveat": CAVEAT,
    }
    return {
        "summary": summary,
        "comparisons": comparisons,
        "corrections": corrections,
    }


__all__ = [
    "MemoryError",
    "SPREAD_WEIGHTS_NOTE",
    "snapshot_board",
    "record_outcomes",
    "load_predictions",
    "load_outcomes",
    "report",
]
