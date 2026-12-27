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


__all__ = [
    "ASSUMPTIONS",
    "DEFAULT_HOURS",
    "DEFAULT_WEIGHT_HOURS",
    "INTERVENTION_TYPES",
    "MAX_HOURS",
    "MIN_HOURS",
    "SpreadError",
    "TECHNIQUE_WEIGHT_HOURS",
    "WEIGHTS_NOTE",
    "edge_weight_hours",
    "spread_over_time",
]
