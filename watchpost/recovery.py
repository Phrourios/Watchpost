"""Time-dependent recovery planning over the Watchpost asset graph.

Stage 4 recovery planning adds a time horizon to What-If scenarios. A scenario
names failed assets and interventions. ``feeds/recovery.csv`` supplies an
operator-estimated restore time per asset. Direct failures recover at their
restore time. Impacted assets recover when every dependency that is down in
the variant has recovered. Every result is deterministic and labelled
``SIMULATED``: the model has no repair crews, sequencing or probability.

``feeds/recovery.csv`` header (exact order)::

    asset_id,restore_min,reason,source

Blank lines and rows whose first cell starts with ``#`` are skipped, and the
header is the first non-blank, non-comment row. ``asset_id`` follows the
inventory rule ``^[a-z0-9][a-z0-9_.-]{0,63}$`` and must exist in the inventory
when one is supplied. ``restore_min`` is an integer 1..43200. ``reason`` is
plain text up to 200 characters. ``source`` is up to 64 characters and
defaults to ``manual`` when blank. Duplicate asset ids are rejected.

Optional ``feeds/costs.csv`` header (exact order)::

    asset_id,cost_per_hour,currency,source

The same blank, comment, header, duplicate and unknown-asset rules apply.
``cost_per_hour`` is a decimal 0..1000000 with at most two decimal places.
``currency`` is three uppercase ASCII letters. ``source`` is up to 64
characters and defaults to ``manual`` when blank. Downtime cost is SIMULATED
model arithmetic, not probability. Missing cost rows stay unknown and no
currency conversion is applied.
"""

from __future__ import annotations

import csv
import io
import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path

from .pace import PACE_ASSUMPTIONS, availability, is_down, normalize_intervals
from .whatif import (
    DEFAULT_CREWS,
    DEFAULT_DURATION_MIN,
    MAX_CREWS,
    MIN_CREWS,
    simulate,
)

RECOVERY_HEADER = ("asset_id", "restore_min", "reason", "source")
COSTS_HEADER = ("asset_id", "cost_per_hour", "currency", "source")

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_INT_RE = re.compile(r"^[0-9]+$")
_COST_RE = re.compile(r"^[0-9]{1,7}(?:\.[0-9]{1,2})?$")
_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")

MIN_RESTORE_MIN = 1
MAX_RESTORE_MIN = 43200
MIN_HORIZON_MIN = 15
MAX_HORIZON_MIN = 43200
MIN_COST_PER_HOUR = Decimal("0")
MAX_COST_PER_HOUR = Decimal("1000000")

MAX_REASON = 200
MAX_SOURCE = 64

DEFAULT_SOURCE = "manual"
DEFAULT_HORIZON_MIN = DEFAULT_DURATION_MIN
COST_CLASSIFICATION_LABEL = "SIMULATED model arithmetic, not probability."

ASSUMPTIONS = (
    "Failures start at minute 0.",
    "Direct restore times from feeds/recovery.csv are operator estimates.",
    "Impacted assets recover when all failed upstream dependencies recover.",
    "Protect interventions hold for the whole horizon.",
    "Unknown restore times stay down for the whole horizon.",
    "No repair sequencing or probability is modeled.",
)

CREW_PRIORITY_RULE = (
    "Direct-failed assets are scheduled by criticality high to low, then asset id A to Z. "
    "Direct-failed assets without a restore time stay unknown and are not scheduled."
)
CREW_ASSUMPTIONS = (
    "Crew scheduling is SIMULATED, not a prediction.",
    "Crews do not travel; travel time is zero.",
    "Crews have no skills, tools or probability model; any crew can restore any direct-failed asset.",
    "One direct-failed asset needs one crew for its restore_min; one crew restores one asset at a time.",
    "Direct-failed assets are scheduled criticality high first, then asset id; unknown restore times stay unknown and down.",
    "Impacted assets recover when all failed upstream dependencies recover, using crew-scheduled direct restore times.",
)
CREW_PLAN_ASSUMPTIONS = tuple(
    item
    for item in ASSUMPTIONS
    if item != "No repair sequencing or probability is modeled."
) + CREW_ASSUMPTIONS

COST_ASSUMPTIONS = (
    "Downtime cost is SIMULATED model arithmetic, not probability.",
    "Hourly costs from feeds/costs.csv are operator estimates.",
    "Downtime cost = asset downtime minutes / 60 * cost_per_hour; no cost model is validated.",
    "No currency conversion is applied; subtotals are reported per currency.",
    "Missing cost rows stay unknown and contribute nothing to cost subtotals.",
)


class RecoveryError(ValueError):
    """Raised when recovery data or a recovery-plan argument is invalid."""


@dataclass(frozen=True)
class RestoreTime:
    asset_id: str
    restore_min: int
    reason: str = ""
    source: str = DEFAULT_SOURCE


@dataclass(frozen=True)
class CostRate:
    asset_id: str
    cost_per_hour: Decimal
    currency: str
    source: str = DEFAULT_SOURCE


def _err(filename: str, lineno: int, message: str) -> RecoveryError:
    return RecoveryError(f"{filename}:{lineno}: {message}")


def _iter_csv_records(text: str, filename: str):
    if text.startswith("\ufeff"):
        text = text[1:]
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    while True:
        start_line = reader.line_num + 1
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:
            raise _err(filename, reader.line_num, f"malformed CSV: {exc}") from None
        if not row:
            continue
        if all(cell.strip() == "" for cell in row):
            continue
        if row[0].lstrip().startswith("#"):
            continue
        yield start_line, row


def _parse_recovery(
    text: str, filename: str, asset_ids=None
) -> dict[str, RestoreTime]:
    if not isinstance(text, str):
        raise RecoveryError(f"{filename}: expected CSV text")
    records = _iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return {}
    header_line, header_row = header
    if tuple(cell.strip() for cell in header_row) != RECOVERY_HEADER:
        expected = ",".join(RECOVERY_HEADER)
        raise _err(
            filename,
            header_line,
            f"invalid recovery header; expected {expected}",
        )
    known = None if asset_ids is None else set(asset_ids)
    parsed: dict[str, RestoreTime] = {}
    for lineno, row in records:
        err = lambda message, _f=filename, _l=lineno: _err(_f, _l, message)
        if len(row) != len(RECOVERY_HEADER):
            raise err(f"expected {len(RECOVERY_HEADER)} columns, got {len(row)}")
        asset_id, restore_text, reason, source = (cell.strip() for cell in row)
        if not ID_RE.fullmatch(asset_id):
            raise err("invalid asset id")
        if asset_id in parsed:
            raise err(f"duplicate asset id: {asset_id}")
        if known is not None and asset_id not in known:
            raise err(f"unknown asset id: {asset_id}")
        if not _INT_RE.fullmatch(restore_text) or len(restore_text) > 5:
            raise err("restore_min must be an integer 1..43200")
        try:
            restore_min = int(restore_text)
        except ValueError:
            raise err("restore_min must be an integer 1..43200") from None
        if not MIN_RESTORE_MIN <= restore_min <= MAX_RESTORE_MIN:
            raise err("restore_min must be an integer 1..43200")
        if len(reason) > MAX_REASON:
            raise err(f"reason exceeds {MAX_REASON} characters")
        if len(source) > MAX_SOURCE:
            raise err(f"source exceeds {MAX_SOURCE} characters")
        parsed[asset_id] = RestoreTime(
            asset_id=asset_id,
            restore_min=restore_min,
            reason=reason,
            source=source or DEFAULT_SOURCE,
        )
    return {asset_id: parsed[asset_id] for asset_id in sorted(parsed)}


def parse_recovery_csv(
    text: str, filename: str = "recovery.csv"
) -> dict[str, RestoreTime]:
    """Parse recovery estimates from CSV text, raising RecoveryError."""
    return _parse_recovery(text, filename)


def _parse_costs(
    text: str, filename: str, asset_ids=None
) -> dict[str, CostRate]:
    if not isinstance(text, str):
        raise RecoveryError(f"{filename}: expected CSV text")
    records = _iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return {}
    header_line, header_row = header
    if tuple(cell.strip() for cell in header_row) != COSTS_HEADER:
        expected = ",".join(COSTS_HEADER)
        raise _err(
            filename,
            header_line,
            f"invalid costs header; expected {expected}",
        )
    known = None if asset_ids is None else set(asset_ids)
    parsed: dict[str, CostRate] = {}
    for lineno, row in records:
        err = lambda message, _f=filename, _l=lineno: _err(_f, _l, message)
        if len(row) != len(COSTS_HEADER):
            raise err(f"expected {len(COSTS_HEADER)} columns, got {len(row)}")
        asset_id, cost_text, currency, source = (cell.strip() for cell in row)
        if not ID_RE.fullmatch(asset_id):
            raise err("invalid asset id")
        if asset_id in parsed:
            raise err(f"duplicate asset id: {asset_id}")
        if known is not None and asset_id not in known:
            raise err(f"unknown asset id: {asset_id}")
        if not _COST_RE.fullmatch(cost_text):
            raise err(
                "cost_per_hour must be a decimal 0..1000000 with at most 2 decimal places"
            )
        try:
            value = Decimal(cost_text)
        except InvalidOperation:
            raise err(
                "cost_per_hour must be a decimal 0..1000000 with at most 2 decimal places"
            ) from None
        if not MIN_COST_PER_HOUR <= value <= MAX_COST_PER_HOUR:
            raise err(
                "cost_per_hour must be a decimal 0..1000000 with at most 2 decimal places"
            )
        if not _CURRENCY_RE.fullmatch(currency):
            raise err("currency must be 3 uppercase letters")
        if len(source) > MAX_SOURCE:
            raise err(f"source exceeds {MAX_SOURCE} characters")
        parsed[asset_id] = CostRate(
            asset_id=asset_id,
            cost_per_hour=value,
            currency=currency,
            source=source or DEFAULT_SOURCE,
        )
    return {asset_id: parsed[asset_id] for asset_id in sorted(parsed)}


def parse_costs_csv(
    text: str, filename: str = "costs.csv"
) -> dict[str, CostRate]:
    """Parse hourly cost rows from CSV text, raising RecoveryError."""
    return _parse_costs(text, filename)


def _read_text(path: Path, display: str):
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read()
    except FileNotFoundError:
        return None
    except OSError:
        raise RecoveryError(f"{display}: cannot read file") from None
    except UnicodeDecodeError:
        raise RecoveryError(f"{display}: not valid UTF-8") from None


def _inventory_asset_ids(inventory):
    if inventory is None:
        return None
    assets = getattr(inventory, "assets", None)
    if assets is None and isinstance(inventory, Mapping):
        candidate = inventory.get("assets")
        assets = candidate if isinstance(candidate, Mapping) else inventory
    if not isinstance(assets, Mapping):
        raise RecoveryError("inventory: expected an inventory with assets")
    return set(assets)


def load_recovery(root, inventory=None) -> dict[str, RestoreTime]:
    """Read ``root/feeds/recovery.csv``. A missing file yields an empty mapping."""
    display = "feeds/recovery.csv"
    text = _read_text(Path(root) / display, display)
    if text is None:
        return {}
    asset_ids = _inventory_asset_ids(inventory)
    return _parse_recovery(text, display, asset_ids=asset_ids)


def load_costs(root, inventory=None) -> dict[str, CostRate]:
    """Read ``root/feeds/costs.csv``. A missing file yields an empty mapping."""
    display = "feeds/costs.csv"
    text = _read_text(Path(root) / display, display)
    if text is None:
        return {}
    asset_ids = _inventory_asset_ids(inventory)
    return _parse_costs(text, display, asset_ids=asset_ids)


def _validate_horizon(value, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecoveryError(f"{label}: must be an integer 15..43200")
    if not MIN_HORIZON_MIN <= value <= MAX_HORIZON_MIN:
        raise RecoveryError(f"{label}: must be an integer 15..43200")
    return value


def validate_crews(value, label: str = "crews") -> int:
    """Validate a crew count: an integer from 1 to 16."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise RecoveryError(f"{label}: must be an integer 1..16")
    if not MIN_CREWS <= value <= MAX_CREWS:
        raise RecoveryError(f"{label}: must be an integer 1..16")
    return value


def _restore_min_for(recovery_times, asset_id: str):
    if asset_id not in recovery_times:
        return None
    entry = recovery_times[asset_id]
    if not isinstance(entry, RestoreTime):
        raise RecoveryError(f"recovery_times[{asset_id}]: expected RestoreTime")
    restore_min = entry.restore_min
    if isinstance(restore_min, bool) or not isinstance(restore_min, int):
        raise RecoveryError(
            f"recovery_times[{asset_id}]: restore_min must be an integer 1..43200"
        )
    if not MIN_RESTORE_MIN <= restore_min <= MAX_RESTORE_MIN:
        raise RecoveryError(
            f"recovery_times[{asset_id}]: restore_min must be an integer 1..43200"
        )
    return restore_min


def _coerce_cost_value(value) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise RecoveryError("cost_per_hour must be a decimal 0..1000000")
    if isinstance(value, Decimal):
        result = value
    elif isinstance(value, int):
        result = Decimal(value)
    elif isinstance(value, str):
        if not _COST_RE.fullmatch(value.strip()):
            raise RecoveryError(
                "cost_per_hour must be a decimal 0..1000000 with at most 2 decimal places"
            )
        try:
            result = Decimal(value.strip())
        except InvalidOperation:
            raise RecoveryError(
                "cost_per_hour must be a decimal 0..1000000 with at most 2 decimal places"
            ) from None
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise RecoveryError("cost_per_hour must be a decimal 0..1000000")
        result = Decimal(str(value))
    else:
        raise RecoveryError("cost_per_hour must be a decimal 0..1000000")
    if not result.is_finite():
        raise RecoveryError("cost_per_hour must be a decimal 0..1000000")
    if result < MIN_COST_PER_HOUR or result > MAX_COST_PER_HOUR:
        raise RecoveryError("cost_per_hour must be a decimal 0..1000000")
    if result.as_tuple().exponent < -2:
        raise RecoveryError(
            "cost_per_hour must be a decimal 0..1000000 with at most 2 decimal places"
        )
    return result


def _validate_cost_entry(asset_id: str, entry) -> tuple[Decimal, str]:
    if not isinstance(entry, CostRate):
        raise RecoveryError(f"costs[{asset_id}]: expected CostRate")
    if entry.asset_id != asset_id:
        raise RecoveryError(f"costs[{asset_id}]: asset_id mismatch")
    if not ID_RE.fullmatch(asset_id):
        raise RecoveryError(f"costs[{asset_id}]: invalid asset id")
    rate = _coerce_cost_value(entry.cost_per_hour)
    currency = entry.currency
    if not isinstance(currency, str) or not _CURRENCY_RE.fullmatch(currency):
        raise RecoveryError(f"costs[{asset_id}]: currency must be 3 uppercase letters")
    source = entry.source
    if not isinstance(source, str) or len(source) > MAX_SOURCE:
        raise RecoveryError(f"costs[{asset_id}]: source exceeds {MAX_SOURCE} characters")
    return rate, currency


def _validate_costs(inventory, costs):
    if costs is None:
        return None
    if not isinstance(costs, Mapping):
        raise RecoveryError("costs: must be a mapping")
    assets = getattr(inventory, "assets", None)
    known = None if assets is None else set(assets)
    validated: dict[str, CostRate] = {}
    for asset_id in sorted(costs):
        if not isinstance(asset_id, str) or not ID_RE.fullmatch(asset_id):
            raise RecoveryError(f"costs[{asset_id}]: invalid asset id")
        entry = costs[asset_id]
        _validate_cost_entry(asset_id, entry)
        if known is not None and asset_id not in known:
            raise RecoveryError(f"costs[{asset_id}]: unknown asset id")
        validated[asset_id] = entry
    return validated


def _cost_money(value: Decimal) -> float:
    return float(value.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def _cost_report(rows: list[dict], costs: Mapping[str, CostRate]) -> dict:
    unknown_assets: list[str] = []
    unknown_critical_assets: list[str] = []
    buckets: dict[str, dict] = {}
    for row in rows:
        asset_id = row["asset_id"]
        if asset_id not in costs:
            unknown_assets.append(asset_id)
            if row["critical"]:
                unknown_critical_assets.append(asset_id)
            continue
        rate, currency = _validate_cost_entry(asset_id, costs[asset_id])
        bucket = buckets.setdefault(
            currency,
            {
                "downtime_cost": Decimal("0"),
                "critical_downtime_cost": Decimal("0"),
                "downtime_minutes": 0,
                "critical_downtime_minutes": 0,
                "known_assets": [],
            },
        )
        downtime = row["downtime_min"]
        amount = Decimal(downtime) * rate / Decimal(60)
        bucket["downtime_minutes"] += downtime
        bucket["downtime_cost"] += amount
        bucket["known_assets"].append(asset_id)
        if row["critical"]:
            bucket["critical_downtime_minutes"] += downtime
            bucket["critical_downtime_cost"] += amount
    currencies = sorted(buckets)
    by_currency = {}
    for currency in currencies:
        bucket = buckets[currency]
        by_currency[currency] = {
            "downtime_cost": _cost_money(bucket["downtime_cost"]),
            "critical_downtime_cost": _cost_money(
                bucket["critical_downtime_cost"]
            ),
            "asset_hours": round(bucket["downtime_minutes"] / 60, 2),
            "critical_asset_hours": round(
                bucket["critical_downtime_minutes"] / 60, 2
            ),
            "downtime_minutes": bucket["downtime_minutes"],
            "critical_downtime_minutes": bucket["critical_downtime_minutes"],
            "known_assets": sorted(bucket["known_assets"]),
        }
    return {
        "classification": "SIMULATED",
        "label": COST_CLASSIFICATION_LABEL,
        "affected_count": len(rows),
        "currencies": currencies,
        "by_currency": by_currency,
        "mixed_currencies": len(currencies) > 1,
        "unknown_assets": sorted(unknown_assets),
        "unknown_critical_assets": sorted(unknown_critical_assets),
        "assumptions": list(COST_ASSUMPTIONS),
    }


def _has_pace(inventory) -> bool:
    getter = getattr(inventory, "pace_groups", None)
    return bool(tuple(getter())) if getter is not None else False


def _pace_asset_role(intervals, horizon: int) -> tuple[str, int | None]:
    intervals = normalize_intervals(intervals)
    if is_down(intervals, horizon):
        for start, end in intervals:
            if start <= horizon and (end is None or horizon < end):
                if end is None:
                    return "unknown", None
                return "after_horizon", end
    if not intervals:
        return "unknown", None
    last_end = max(
        (end for _start, end in intervals if end is not None),
        default=None,
    )
    if last_end is None:
        return "unknown", None
    return "recovered", last_end


def _intervals_downtime(intervals, horizon: int) -> int:
    total = 0
    for start, end in normalize_intervals(intervals):
        left = max(0, start)
        right = horizon if end is None else min(end, horizon)
        if right > left:
            total += right - left
    return total


def _build_variant_pace(
    inventory,
    sim: dict,
    horizon: int,
    direct_values: dict[str, int | None],
    costs=None,
) -> dict:
    failed = sorted(sim["failed"])
    protected = list(sim.get("protected", ()))
    direct_down = {}
    for asset_id in failed:
        restore = direct_values.get(asset_id)
        direct_down[asset_id] = [(0, None if restore is None else restore)]
    down, pace_block = availability(
        inventory,
        direct_down,
        protected=protected,
        horizon_min=horizon,
    )
    affected = sorted(
        asset_id
        for asset_id, intervals in down.items()
        if any(start <= horizon for start, _end in normalize_intervals(intervals))
    )
    failed_set = set(failed)
    rows: list[dict] = []
    critical_map: dict[str, bool] = {}
    for asset_id in affected:
        intervals = normalize_intervals(down.get(asset_id, ()))
        asset = inventory.assets[asset_id]
        criticality = asset.criticality
        critical = criticality >= 4
        critical_map[asset_id] = critical
        status, recovered_at = _pace_asset_role(intervals, horizon)
        downtime = _intervals_downtime(intervals, horizon)
        rows.append(
            {
                "asset_id": asset_id,
                "direct_failed": asset_id in failed_set,
                "criticality": criticality,
                "recovered_at_min": recovered_at,
                "status": status,
                "downtime_min": downtime,
                "critical": critical,
                "down_intervals": [
                    {"start_min": start, "end_min": end}
                    for start, end in intervals
                    if start <= horizon
                ],
            }
        )

    points = {0, horizon}
    for row in rows:
        for interval in row["down_intervals"]:
            for value in (interval["start_min"], interval["end_min"]):
                if isinstance(value, int) and 1 <= value <= horizon:
                    points.add(value)

    timeline: list[dict] = []
    row_intervals = {
        row["asset_id"]: normalize_intervals(down.get(row["asset_id"], ()))
        for row in rows
    }
    for minute in sorted(points):
        down_ids = [
            row["asset_id"]
            for row in rows
            if is_down(row_intervals[row["asset_id"]], minute)
        ]
        critical_down = [
            asset_id for asset_id in down_ids if critical_map[asset_id]
        ]
        timeline.append(
            {
                "minute": minute,
                "down": down_ids,
                "down_count": len(down_ids),
                "critical_down": critical_down,
                "critical_count": len(critical_down),
            }
        )

    downtime_minutes = 0
    critical_downtime_minutes = 0
    for index in range(len(timeline) - 1):
        start = timeline[index]
        span = timeline[index + 1]["minute"] - start["minute"]
        downtime_minutes += start["down_count"] * span
        critical_downtime_minutes += start["critical_count"] * span

    recovered_rows = [row for row in rows if row["status"] == "recovered"]
    first_recovery_min = (
        min(row["recovered_at_min"] for row in recovered_rows)
        if recovered_rows
        else None
    )
    if rows and len(recovered_rows) == len(rows):
        full_recovery_min = max(row["recovered_at_min"] for row in recovered_rows)
    else:
        full_recovery_min = None
    unrecovered = sorted(
        row["asset_id"] for row in rows if row["status"] != "recovered"
    )
    unknown_recovery = sorted(
        row["asset_id"] for row in rows if row["status"] == "unknown"
    )

    variant = {
        "affected": affected,
        "failed": failed,
        "assets": rows,
        "timeline": timeline,
        "downtime_minutes": downtime_minutes,
        "critical_downtime_minutes": critical_downtime_minutes,
        "asset_hours": round(downtime_minutes / 60, 2),
        "critical_asset_hours": round(critical_downtime_minutes / 60, 2),
        "first_recovery_min": first_recovery_min,
        "full_recovery_min": full_recovery_min,
        "unrecovered": unrecovered,
        "unknown_recovery": unknown_recovery,
        "classification": "SIMULATED",
        "pace": pace_block,
    }
    if costs is not None:
        variant["cost"] = _cost_report(rows, costs)
    return variant


def _build_variant(
    inventory,
    sim: dict,
    horizon: int,
    direct_values: dict[str, int | None],
    costs=None,
) -> dict:
    affected = sorted(sim["affected"])
    failed = sorted(sim["failed"])
    affected_set = set(affected)
    direct_failed = set(failed)

    down_edges: dict[str, set[str]] = {}
    for edge in inventory.edges:
        if edge.from_id in affected_set and edge.to_id in affected_set:
            down_edges.setdefault(edge.from_id, set()).add(edge.to_id)

    def resolve_impacted(asset_id: str) -> int | None:
        visited: set[str] = set()
        stack = [asset_id]
        known_values: list[int] = []
        found_direct = False
        unknown = False
        while stack:
            node = stack.pop()
            if node in visited:
                continue
            visited.add(node)
            if node in direct_failed:
                found_direct = True
                value = direct_values[node]
                if value is None:
                    unknown = True
                else:
                    known_values.append(value)
                continue
            for dependency in sorted(down_edges.get(node, ())):
                stack.append(dependency)
        if not found_direct or unknown:
            return None
        return max(known_values)

    rows: list[dict] = []
    critical_map: dict[str, bool] = {}
    for asset_id in affected:
        asset = inventory.assets[asset_id]
        criticality = asset.criticality
        critical = criticality >= 4
        critical_map[asset_id] = critical
        is_direct = asset_id in direct_failed
        if is_direct:
            recovered_at = direct_values[asset_id]
        else:
            recovered_at = resolve_impacted(asset_id)
        if recovered_at is None:
            status = "unknown"
            downtime = horizon
        elif recovered_at > horizon:
            status = "after_horizon"
            downtime = horizon
        else:
            status = "recovered"
            downtime = max(0, recovered_at)
        rows.append(
            {
                "asset_id": asset_id,
                "direct_failed": is_direct,
                "criticality": criticality,
                "recovered_at_min": recovered_at,
                "status": status,
                "downtime_min": downtime,
                "critical": critical,
            }
        )

    points = {0, horizon}
    for row in rows:
        recovered_at = row["recovered_at_min"]
        if recovered_at is not None and 1 <= recovered_at <= horizon:
            points.add(recovered_at)

    timeline: list[dict] = []
    for minute in sorted(points):
        down = []
        for row in rows:
            recovered_at = row["recovered_at_min"]
            if (
                row["status"] == "unknown"
                or recovered_at is None
                or recovered_at > minute
            ):
                down.append(row["asset_id"])
        critical_down = [asset_id for asset_id in down if critical_map[asset_id]]
        timeline.append(
            {
                "minute": minute,
                "down": down,
                "down_count": len(down),
                "critical_down": critical_down,
                "critical_count": len(critical_down),
            }
        )

    downtime_minutes = 0
    critical_downtime_minutes = 0
    for index in range(len(timeline) - 1):
        start = timeline[index]
        span = timeline[index + 1]["minute"] - start["minute"]
        downtime_minutes += start["down_count"] * span
        critical_downtime_minutes += start["critical_count"] * span

    recovered_rows = [row for row in rows if row["status"] == "recovered"]
    first_recovery_min = (
        min(row["recovered_at_min"] for row in recovered_rows)
        if recovered_rows
        else None
    )
    if rows and len(recovered_rows) == len(rows):
        full_recovery_min = max(row["recovered_at_min"] for row in recovered_rows)
    else:
        full_recovery_min = None

    unrecovered = sorted(
        row["asset_id"] for row in rows if row["status"] != "recovered"
    )
    unknown_recovery = sorted(
        row["asset_id"] for row in rows if row["status"] == "unknown"
    )

    variant = {
        "affected": affected,
        "failed": failed,
        "assets": rows,
        "timeline": timeline,
        "downtime_minutes": downtime_minutes,
        "critical_downtime_minutes": critical_downtime_minutes,
        "asset_hours": round(downtime_minutes / 60, 2),
        "critical_asset_hours": round(critical_downtime_minutes / 60, 2),
        "first_recovery_min": first_recovery_min,
        "full_recovery_min": full_recovery_min,
        "unrecovered": unrecovered,
        "unknown_recovery": unknown_recovery,
        "classification": "SIMULATED",
    }
    if costs is not None:
        variant["cost"] = _cost_report(rows, costs)
    return variant


def _variant(inventory, sim: dict, recovery_times, horizon: int, costs=None) -> dict:
    failed = sorted(sim["failed"])
    direct_values = {
        asset_id: _restore_min_for(recovery_times, asset_id)
        for asset_id in failed
    }
    if _has_pace(inventory):
        return _build_variant_pace(
            inventory, sim, horizon, direct_values, costs=costs
        )
    return _build_variant(
        inventory, sim, horizon, direct_values, costs=costs
    )


def _scheduled_variant(
    inventory,
    sim: dict,
    recovery_times,
    horizon: int,
    crews: int,
    plain: dict,
    costs=None,
) -> dict:
    failed = sorted(sim["failed"])
    priority = sorted(
        failed,
        key=lambda asset_id: (-inventory.assets[asset_id].criticality, asset_id),
    )
    restore_values = {
        asset_id: _restore_min_for(recovery_times, asset_id)
        for asset_id in failed
    }
    available = [0] * crews
    assignments: dict[str, tuple[int, int, int] | None] = {}
    for asset_id in priority:
        restore_min = restore_values[asset_id]
        if restore_min is None:
            assignments[asset_id] = None
            continue
        crew_index = min(range(crews), key=lambda index: (available[index], index))
        start_min = available[crew_index]
        end_min = start_min + restore_min
        available[crew_index] = end_min
        assignments[asset_id] = (crew_index + 1, start_min, end_min)
    direct_values = {
        asset_id: (
            assignments[asset_id][2] if assignments[asset_id] is not None else None
        )
        for asset_id in failed
    }
    if _has_pace(inventory):
        variant = _build_variant_pace(
            inventory, sim, horizon, direct_values, costs=costs
        )
    else:
        variant = _build_variant(
            inventory, sim, horizon, direct_values, costs=costs
        )
    for row in variant["assets"]:
        asset_id = row["asset_id"]
        assignment = assignments.get(asset_id)
        if assignment is None:
            row["crew"] = None
            row["start_min"] = None
            row["end_min"] = None
            row["restore_min"] = restore_values.get(asset_id)
        else:
            crew_id, start_min, end_min = assignment
            row["crew"] = crew_id
            row["start_min"] = start_min
            row["end_min"] = end_min
            row["restore_min"] = restore_values[asset_id]
    if any(restore_values[asset_id] is None for asset_id in failed):
        makespan_min = None
    elif failed:
        makespan_min = max(assignments[asset_id][2] for asset_id in failed)
    else:
        makespan_min = 0
    variant.update(
        {
            "crews": crews,
            "priority": priority,
            "priority_rule": CREW_PRIORITY_RULE,
            "makespan_min": makespan_min,
            "downtime_delta_minutes": (
                variant["downtime_minutes"] - plain["downtime_minutes"]
            ),
            "critical_downtime_delta_minutes": (
                variant["critical_downtime_minutes"]
                - plain["critical_downtime_minutes"]
            ),
            "asset_hours_delta": round(
                variant["asset_hours"] - plain["asset_hours"], 2
            ),
            "critical_asset_hours_delta": round(
                variant["critical_asset_hours"] - plain["critical_asset_hours"], 2
            ),
        }
    )
    return variant

def recovery_plan(
    inventory,
    scenario: dict,
    recovery_times,
    horizon_min=None,
    crews=None,
    costs=None,
) -> dict:
    """Build a time-dependent recovery plan for a scenario.

    Without a crew setting (no ``crews`` argument and no scenario ``crews``
    field) the plan keeps the plain unlimited-crew recovery shape. With a crew
    count, the plan adds a deterministic ``crew_schedule`` block and leaves the
    plain baseline and intervention results unchanged.
    """
    if not isinstance(scenario, dict):
        raise RecoveryError("scenario: must be an object")
    scenario_id = scenario.get("id")
    if not isinstance(scenario_id, str) or not scenario_id:
        raise RecoveryError("scenario: missing id")
    if horizon_min is None:
        raw_horizon = scenario.get("duration_min", DEFAULT_HORIZON_MIN)
        horizon = _validate_horizon(raw_horizon, "duration_min")
    else:
        horizon = _validate_horizon(horizon_min, "horizon_min")

    failures = scenario.get("failures")
    if not isinstance(failures, (list, tuple)):
        raise RecoveryError("scenario: failures must be a list")
    interventions = scenario.get("interventions")
    if not isinstance(interventions, (list, tuple)):
        raise RecoveryError("scenario: interventions must be a list")
    if recovery_times is None:
        times = {}
    elif isinstance(recovery_times, Mapping):
        times = recovery_times
    else:
        raise RecoveryError("recovery_times: must be a mapping")

    cost_map = _validate_costs(inventory, costs)

    scenario_crews = None
    if "crews" in scenario:
        scenario_crews = validate_crews(scenario["crews"], "crews")
    if crews is not None:
        crew_count = validate_crews(crews, "crews")
    elif scenario_crews is not None:
        crew_count = scenario_crews
    else:
        crew_count = None

    baseline_sim = simulate(inventory, failures, horizon_min=horizon)
    baseline = _variant(
        inventory, baseline_sim, times, horizon, costs=cost_map
    )
    crew_baseline = None
    if crew_count is not None:
        crew_baseline = _scheduled_variant(
            inventory,
            baseline_sim,
            times,
            horizon,
            crew_count,
            baseline,
            costs=cost_map,
        )
    rows: list[dict] = []
    crew_interventions: list[dict] = []
    for intervention in interventions:
        if not isinstance(intervention, dict):
            raise RecoveryError("scenario: intervention must be an object")
        item_id = intervention.get("id")
        item_name = intervention.get("name")
        item_type = intervention.get("type")
        assets = intervention.get("assets")
        if not isinstance(item_id, str) or not isinstance(item_name, str):
            raise RecoveryError("scenario: intervention missing id or name")
        if not isinstance(assets, (list, tuple)):
            raise RecoveryError(f"intervention {item_id}: assets must be a list")
        if item_type == "protect":
            simulated = simulate(
                inventory, failures, protect=assets, horizon_min=horizon
            )
        elif item_type == "prevent":
            simulated = simulate(
                inventory, failures, prevent=assets, horizon_min=horizon
            )
        else:
            raise RecoveryError(f"intervention {item_id}: invalid type")
        result = _variant(
            inventory, simulated, times, horizon, costs=cost_map
        )
        rows.append(
            {
                "id": item_id,
                "name": item_name,
                "type": item_type,
                "result": result,
                "downtime_reduction_minutes": (
                    baseline["downtime_minutes"] - result["downtime_minutes"]
                ),
                "critical_downtime_reduction_minutes": (
                    baseline["critical_downtime_minutes"]
                    - result["critical_downtime_minutes"]
                ),
            }
        )
        if crew_count is not None:
            crew_interventions.append(
                {
                    "id": item_id,
                    "name": item_name,
                    "type": item_type,
                    "result": _scheduled_variant(
                        inventory,
                        simulated,
                        times,
                        horizon,
                        crew_count,
                        result,
                        costs=cost_map,
                    ),
                }
            )

    best_id = None
    best_key = (0, 0)
    for row in rows:
        key = (
            row["critical_downtime_reduction_minutes"],
            row["downtime_reduction_minutes"],
        )
        if key > best_key:
            best_key = key
            best_id = row["id"]

    plan_assumptions = list(
        ASSUMPTIONS if crew_count is None else CREW_PLAN_ASSUMPTIONS
    )
    if _has_pace(inventory):
        plan_assumptions.extend(PACE_ASSUMPTIONS)
    if cost_map is not None:
        plan_assumptions.extend(COST_ASSUMPTIONS)
    plan = {
        "scenario_id": scenario_id,
        "horizon_min": horizon,
        "baseline": baseline,
        "interventions": rows,
        "best_downtime_intervention": best_id,
        "classification": "SIMULATED",
        "assumptions": plan_assumptions,
    }
    if crew_count is not None:
        plan["crew_schedule"] = {
            "crews": crew_count,
            "priority_rule": CREW_PRIORITY_RULE,
            "baseline": crew_baseline,
            "interventions": crew_interventions,
            "classification": "SIMULATED",
            "assumptions": list(CREW_ASSUMPTIONS),
        }
    return plan


__all__ = [
    "ASSUMPTIONS",
    "COSTS_HEADER",
    "COST_ASSUMPTIONS",
    "COST_CLASSIFICATION_LABEL",
    "CREW_ASSUMPTIONS",
    "CREW_PLAN_ASSUMPTIONS",
    "CREW_PRIORITY_RULE",
    "CostRate",
    "DEFAULT_CREWS",
    "DEFAULT_HORIZON_MIN",
    "MAX_COST_PER_HOUR",
    "MAX_CREWS",
    "MIN_COST_PER_HOUR",
    "MIN_CREWS",
    "RecoveryError",
    "RestoreTime",
    "load_costs",
    "load_recovery",
    "parse_costs_csv",
    "parse_recovery_csv",
    "recovery_plan",
    "validate_crews",
]
