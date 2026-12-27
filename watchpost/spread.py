"""Hour-by-hour modeled attack spread over feeds/access.csv.

The model starts at hour 0 with the current entry assets (for example the
assets currently correlated with active intelligence) and moves along the
operator-modeled access edges. Each edge carries a deterministic traversal
weight in hours derived from its ATT&CK technique label. The weights are model
hours, not probabilities; they need calibration against recorded outcomes
before anyone reads them as likelihoods.

Interventions use the What-If semantics (``prevent`` and ``protect``) and can
be applied at a chosen hour. Applying the same intervention twice is
idempotent. Affected assets never leave the set over time, so the affected
count never falls from one hour to the next. Every result is labelled
``SIMULATED``.
"""

from __future__ import annotations

from collections.abc import Mapping

DEFAULT_HOURS = 72
MIN_HOURS = 0
MAX_HOURS = 720

DEFAULT_BUDGET = 2
MIN_BUDGET = 0
MAX_BUDGET = 12

DEFAULT_WEIGHT_HOURS = 8

# Modeled traversal hours per ATT&CK technique. These are graph time costs,
# not probabilities or measured dwell times.
TECHNIQUE_WEIGHT_HOURS = {
    "T1021": 2,
    "T1021.004": 2,
    "T1072": 4,
    "T1078": 6,
    "T1133": 4,
    "T1190": 1,
}

WEIGHTS_NOTE = (
    "Modeled traversal hours, not probabilities; calibrate against recorded "
    "outcomes before reading them as likelihoods."
)

RANKED_ASSUMPTION = (
    "Ranking is greedy within the responder budget: each pick maximizes the next "
    "marginal critical reduction, affected reduction, delayed asset-hours and "
    "critical delayed asset-hours, in that order; all rewards are model hours "
    "and counts, not probabilities."
)

INTERVENTION_TYPES = ("prevent", "protect")

ASSUMPTIONS = (
    "Movement follows operator-defined edges in feeds/access.csv.",
    "Hour 0 is the current state: entry assets before any modeled movement.",
    "Technique weights are modeled traversal hours, not probabilities; calibrate them against recorded outcomes before reading them as likelihoods.",
    "Once an asset is affected it stays affected; interventions block new compromise and propagation from their apply hour onward.",
    "A technique label is a model tag, not proof that the step works in this environment.",
)


class SpreadError(ValueError):
    """Raised when spread input data or arguments are invalid."""


def edge_weight_hours(technique) -> int:
    """Return the modeled traversal weight in hours for a technique label."""
    if not isinstance(technique, str):
        return DEFAULT_WEIGHT_HOURS
    label = technique.strip()
    if label in TECHNIQUE_WEIGHT_HOURS:
        return TECHNIQUE_WEIGHT_HOURS[label]
    base = label.split(".", 1)[0]
    return TECHNIQUE_WEIGHT_HOURS.get(base, DEFAULT_WEIGHT_HOURS)


def _assets_map(inventory) -> Mapping:
    if inventory is None:
        raise SpreadError("inventory: expected an inventory with assets")
    if isinstance(inventory, Mapping):
        if "assets" in inventory:
            assets = inventory.get("assets")
        else:
            assets = inventory
    else:
        assets = getattr(inventory, "assets", None)
    if not isinstance(assets, Mapping):
        raise SpreadError("inventory: expected an inventory with assets")
    return assets


def _criticality(asset) -> int:
    if isinstance(asset, Mapping):
        value = asset.get("criticality")
    else:
        value = getattr(asset, "criticality", 0)
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return value


def _validate_hour(value, label: str) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not MIN_HOURS <= value <= MAX_HOURS
    ):
        raise SpreadError(f"{label}: must be an integer {MIN_HOURS}..{MAX_HOURS}")
    return value


def _validate_budget(value) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not MIN_BUDGET <= value <= MAX_BUDGET
    ):
        raise SpreadError(
            f"budget: must be an integer {MIN_BUDGET}..{MAX_BUDGET}"
        )
    return value


def _entry_ids(entries, known: set[str]) -> list[str]:
    if entries is None:
        return []
    if isinstance(entries, (str, bytes, Mapping)):
        raise SpreadError("entries: must be a list of asset ids")
    try:
        iterator = iter(entries)
    except TypeError:
        raise SpreadError("entries: must be a list of asset ids") from None
    found: set[str] = set()
    for item in iterator:
        if isinstance(item, str) and item in known:
            found.add(item)
    return sorted(found)


def _edge_parts(edge):
    if isinstance(edge, Mapping):
        from_id = edge.get("from")
        if not isinstance(from_id, str):
            from_id = edge.get("from_id")
        to_id = edge.get("to")
        if not isinstance(to_id, str):
            to_id = edge.get("to_id")
        technique = edge.get("technique")
        return from_id, to_id, technique
    return (
        getattr(edge, "from_id", None),
        getattr(edge, "to_id", None),
        getattr(edge, "technique", None),
    )


def _adjacency(edges, known: set[str]) -> dict[str, list[tuple[str, int]]]:
    if edges is None:
        return {}
    if isinstance(edges, (str, bytes, Mapping)):
        raise SpreadError("edges: must be a list of access edges")
    try:
        iterator = iter(edges)
    except TypeError:
        raise SpreadError("edges: must be a list of access edges") from None
    raw: dict[str, set[tuple[str, int]]] = {}
    for edge in iterator:
        from_id, to_id, technique = _edge_parts(edge)
        if not isinstance(from_id, str) or not isinstance(to_id, str):
            continue
        if from_id == to_id:
            continue
        if from_id not in known or to_id not in known:
            continue
        if not isinstance(technique, str) or not technique.strip():
            continue
        weight = edge_weight_hours(technique)
        raw.setdefault(from_id, set()).add((to_id, weight))
    return {
        asset_id: sorted(value, key=lambda item: (item[1], item[0]))
        for asset_id, value in raw.items()
    }


def _parse_interventions(
    interventions,
    known: set[str],
    default_apply_hour: int,
) -> list[dict]:
    if interventions is None:
        return []
    if isinstance(interventions, (str, bytes, Mapping)):
        raise SpreadError("interventions: must be a list")
    try:
        iterator = iter(interventions)
    except TypeError:
        raise SpreadError("interventions: must be a list") from None
    seen_effects: set[tuple] = set()
    seen_ids: dict[str, tuple] = {}
    rows: list[dict] = []
    for index, raw in enumerate(iterator):
        where = f"interventions[{index}]"
        if not isinstance(raw, Mapping):
            raise SpreadError(f"{where}: must be an object")
        item_type = raw.get("type")
        if not isinstance(item_type, str) or item_type not in INTERVENTION_TYPES:
            raise SpreadError(f"{where}.type: must be one of: prevent, protect")
        assets = raw.get("assets")
        if not isinstance(assets, (list, tuple)):
            raise SpreadError(f"{where}.assets: must be a list")
        if not assets:
            raise SpreadError(f"{where}.assets: must not be empty")
        clean: set[str] = set()
        for asset_index, item in enumerate(assets):
            if not isinstance(item, str):
                raise SpreadError(
                    f"{where}.assets[{asset_index}]: must be a string"
                )
            if item in known:
                clean.add(item)
        sorted_assets = sorted(clean)
        if "apply_hour" in raw and raw["apply_hour"] is not None:
            apply_hour = _validate_hour(
                raw["apply_hour"], f"{where}.apply_hour"
            )
        else:
            apply_hour = default_apply_hour

        def text_field(key: str) -> str:
            if key not in raw or raw[key] is None:
                return ""
            value = raw[key]
            if not isinstance(value, str):
                raise SpreadError(f"{where}.{key}: must be a string")
            return value.strip()

        ident = text_field("id")
        name = text_field("name")
        assumption = text_field("assumption")
        effect_key = (item_type, tuple(sorted_assets), apply_hour)
        if effect_key in seen_effects:
            continue
        if ident and ident in seen_ids:
            if seen_ids[ident] != effect_key:
                raise SpreadError(
                    f"{where}.id: duplicate intervention id: {ident}"
                )
            continue
        seen_effects.add(effect_key)
        if ident:
            seen_ids[ident] = effect_key
        rows.append(
            {
                "id": ident,
                "name": name,
                "type": item_type,
                "assets": sorted_assets,
                "assumption": assumption,
                "apply_hour": apply_hour,
            }
        )
    rows.sort(
        key=lambda row: (
            row["apply_hour"],
            row["type"],
            row["id"],
            tuple(row["assets"]),
            row["name"],
            row["assumption"],
        )
    )
    return rows


def spread_over_time(
    inventory,
    edges,
    entries,
    hours: int = DEFAULT_HOURS,
    interventions=(),
    apply_hour: int = 0,
) -> dict:
    """Model hour-by-hour spread along access edges from entry assets."""
    hours = _validate_hour(hours, "hours")
    apply_hour = _validate_hour(apply_hour, "apply_hour")
    assets = _assets_map(inventory)
    known = {
        asset_id for asset_id in assets if isinstance(asset_id, str)
    }
    criticality = {
        asset_id: _criticality(asset)
        for asset_id, asset in assets.items()
        if isinstance(asset_id, str)
    }
    entry_ids = _entry_ids(entries, known)
    intervention_rows = _parse_interventions(
        interventions, known, apply_hour
    )
    outgoing = _adjacency(edges, known)

    blocks_at: dict[int, set[str]] = {}
    for row in intervention_rows:
        if not row["assets"]:
            continue
        blocks_at.setdefault(row["apply_hour"], set()).update(
            row["assets"]
        )

    pending: dict[int, set[tuple[str, str]]] = {}

    def schedule(asset_id: str, hour: int) -> None:
        for to_id, weight in outgoing.get(asset_id, ()):
            arrival = hour + weight
            if arrival <= hours:
                pending.setdefault(arrival, set()).add((asset_id, to_id))

    blocked: set[str] = set(blocks_at.get(0, ()))
    compromised: set[str] = set()
    for asset_id in entry_ids:
        if asset_id not in blocked:
            compromised.add(asset_id)
    for asset_id in sorted(compromised):
        schedule(asset_id, 0)

    def snapshot(hour: int, new_assets) -> dict:
        affected = sorted(compromised)
        return {
            "hour": hour,
            "affected": affected,
            "affected_count": len(affected),
            "critical_affected": sum(
                1
                for asset_id in affected
                if criticality.get(asset_id, 0) >= 4
            ),
            "new_affected": sorted(new_assets),
        }

    snapshots = [snapshot(0, compromised)]
    for hour in range(1, hours + 1):
        if hour in blocks_at:
            blocked |= blocks_at[hour]
        new_assets: set[str] = set()
        arrivals = pending.pop(hour, set())
        for from_id, to_id in sorted(
            arrivals, key=lambda pair: (pair[1], pair[0])
        ):
            if from_id in blocked or to_id in blocked:
                continue
            if to_id in compromised:
                continue
            compromised.add(to_id)
            new_assets.add(to_id)
            schedule(to_id, hour)
        snapshots.append(snapshot(hour, new_assets))

    final = snapshots[-1]
    first_spread_hour = next(
        (
            row["hour"]
            for row in snapshots[1:]
            if row["new_affected"]
        ),
        None,
    )
    return {
        "classification": "SIMULATED",
        "hours": hours,
        "entries": entry_ids,
        "apply_hour": apply_hour,
        "interventions": intervention_rows,
        "weights": {
            "unit": "hours",
            "note": WEIGHTS_NOTE,
            "by_technique": {
                key: TECHNIQUE_WEIGHT_HOURS[key]
                for key in sorted(TECHNIQUE_WEIGHT_HOURS)
            },
            "default_hours": DEFAULT_WEIGHT_HOURS,
        },
        "snapshots": snapshots,
        "summary": {
            "entry_count": len(entry_ids),
            "affected_count": final["affected_count"],
            "critical_affected": final["critical_affected"],
            "new_after_hour_zero": (
                final["affected_count"]
                - snapshots[0]["affected_count"]
            ),
            "first_spread_hour": first_spread_hour,
        },
        "assumptions": list(ASSUMPTIONS),
    }


def _effect_key(effect: Mapping) -> tuple[int, int, int, int]:
    return (
        effect["critical_reduction"],
        effect["affected_reduction"],
        effect["delay_hours"],
        effect["critical_delay_hours"],
    )


def spread_effect(baseline, result) -> dict:
    """Measure the modeled benefit of a spread result against a baseline.

    Reductions compare the final affected counts. The delay reward sums the
    per-hour difference in affected counts across the whole timeline, which
    is asset-hours of delayed compromise (model hours, not probabilities).
    """
    if not isinstance(baseline, Mapping) or not isinstance(result, Mapping):
        raise SpreadError("spread_effect: baseline and result must be objects")
    base_snaps = baseline.get("snapshots")
    res_snaps = result.get("snapshots")
    if (
        not isinstance(base_snaps, list)
        or not isinstance(res_snaps, list)
        or not base_snaps
        or not res_snaps
    ):
        raise SpreadError(
            "spread_effect: baseline and result must carry snapshots"
        )

    def snapshot_counts(snap, label: str) -> tuple[int, int, int]:
        if not isinstance(snap, Mapping):
            raise SpreadError(f"spread_effect: invalid {label} snapshot")
        hour = snap.get("hour")
        affected = snap.get("affected_count")
        critical = snap.get("critical_affected")
        if (
            isinstance(hour, bool)
            or not isinstance(hour, int)
            or isinstance(affected, bool)
            or not isinstance(affected, int)
            or isinstance(critical, bool)
            or not isinstance(critical, int)
        ):
            raise SpreadError(f"spread_effect: invalid {label} snapshot")
        return hour, affected, critical

    result_by_hour: dict[int, tuple[int, int]] = {}
    for snap in res_snaps:
        hour, affected, critical = snapshot_counts(snap, "result")
        result_by_hour[hour] = (affected, critical)
    delay_hours = 0
    critical_delay_hours = 0
    base_last = None
    for snap in base_snaps:
        hour, affected, critical = snapshot_counts(snap, "baseline")
        if hour not in result_by_hour:
            raise SpreadError("spread_effect: snapshots have different hours")
        res_affected, res_critical = result_by_hour[hour]
        delay_hours += max(0, affected - res_affected)
        critical_delay_hours += max(0, critical - res_critical)
        base_last = (affected, critical)
    if len(result_by_hour) != len(base_snaps) or base_last is None:
        raise SpreadError("spread_effect: snapshots have different hours")
    res_last = snapshot_counts(res_snaps[-1], "result")
    return {
        "affected_reduction": max(0, base_last[0] - res_last[1]),
        "critical_reduction": max(0, base_last[1] - res_last[2]),
        "delay_hours": delay_hours,
        "critical_delay_hours": critical_delay_hours,
    }


def rank_interventions(
    inventory,
    edges,
    entries,
    interventions=(),
    budget: int = DEFAULT_BUDGET,
    hours: int = DEFAULT_HOURS,
    apply_hour: int = 0,
) -> dict:
    """Greedily rank interventions over the spread model within a budget.

    Each pick is the remaining intervention with the largest marginal score
    when added to the already selected set, so overlapping interventions are
    scored again after every pick. The score rewards critical and affected
    reductions first, then delayed compromise in model hours.
    """
    budget = _validate_budget(budget)
    baseline = spread_over_time(
        inventory, edges, entries, hours=hours, apply_hour=apply_hour
    )
    assets = _assets_map(inventory)
    known = {asset_id for asset_id in assets if isinstance(asset_id, str)}
    candidates = _parse_interventions(interventions, known, apply_hour)
    entry_ids = list(baseline["entries"])

    selected: list[dict] = []
    remaining = list(candidates)
    current = baseline
    picks: list[dict] = []
    while len(picks) < budget and remaining:
        best_row = None
        best_trial = None
        best_marginal = None
        best_key = (0, 0, 0, 0)
        for row in remaining:
            trial = spread_over_time(
                inventory,
                edges,
                entry_ids,
                hours=hours,
                interventions=selected + [row],
                apply_hour=apply_hour,
            )
            marginal = spread_effect(current, trial)
            key = _effect_key(marginal)
            if key > best_key:
                best_key = key
                best_row = row
                best_trial = trial
                best_marginal = marginal
        if best_row is None or best_trial is None or best_marginal is None:
            break
        selected.append(best_row)
        remaining.remove(best_row)
        current = best_trial
        picks.append(
            {
                "rank": len(picks) + 1,
                "id": best_row["id"],
                "name": best_row["name"],
                "type": best_row["type"],
                "assets": list(best_row["assets"]),
                "assumption": best_row["assumption"],
                "apply_hour": best_row["apply_hour"],
                "marginal": best_marginal,
                "cumulative": spread_effect(baseline, current),
                "summary": {
                    "affected_count": current["summary"]["affected_count"],
                    "critical_affected": current["summary"]["critical_affected"],
                    "new_after_hour_zero": current["summary"]["new_after_hour_zero"],
                    "first_spread_hour": current["summary"]["first_spread_hour"],
                },
            }
        )

    def summary_of(payload: Mapping) -> dict:
        summary = payload["summary"]
        return {
            "affected_count": summary["affected_count"],
            "critical_affected": summary["critical_affected"],
            "new_after_hour_zero": summary["new_after_hour_zero"],
            "first_spread_hour": summary["first_spread_hour"],
        }

    def candidate_row(row: Mapping) -> dict:
        return {
            "id": row["id"],
            "name": row["name"],
            "type": row["type"],
            "assets": list(row["assets"]),
            "assumption": row["assumption"],
            "apply_hour": row["apply_hour"],
        }

    return {
        "classification": baseline["classification"],
        "hours": baseline["hours"],
        "entries": entry_ids,
        "apply_hour": baseline["apply_hour"],
        "budget": budget,
        "picks_count": len(picks),
        "candidates": [candidate_row(row) for row in candidates],
        "baseline": summary_of(baseline),
        "picks": picks,
        "outcome": {
            "selected_ids": [row["id"] for row in selected],
            "unpicked_ids": [row["id"] for row in remaining],
            "remaining_budget": budget - len(picks),
            **summary_of(current),
        },
        "total": spread_effect(baseline, current),
        "weights": baseline["weights"],
        "assumptions": list(ASSUMPTIONS) + [RANKED_ASSUMPTION],
    }


__all__ = [
    "ASSUMPTIONS",
    "DEFAULT_BUDGET",
    "DEFAULT_HOURS",
    "DEFAULT_WEIGHT_HOURS",
    "INTERVENTION_TYPES",
    "MAX_BUDGET",
    "MAX_HOURS",
    "MIN_BUDGET",
    "MIN_HOURS",
    "RANKED_ASSUMPTION",
    "SpreadError",
    "TECHNIQUE_WEIGHT_HOURS",
    "WEIGHTS_NOTE",
    "edge_weight_hours",
    "rank_interventions",
    "spread_effect",
    "spread_over_time",
]
