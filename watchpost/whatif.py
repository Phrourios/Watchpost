"""What-If Laboratory scenario parsing, simulation and evaluation.

Scenarios are validated JSON documents that describe a set of asset failures
and optional interventions. Simulations walk the dependency graph in reverse
from the active failures, skipping protected assets and never propagating
through them. Every result is labelled SIMULATED because it is a model under
stated assumptions, not a prediction with time or probability.
"""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path

from .pace import PACE_ASSUMPTIONS, availability

SCENARIO_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")

MAX_NAME = 120
MAX_DESCRIPTION = 500
MAX_ASSUMPTION = 300
MAX_FAILURES = 20
MAX_INTERVENTIONS = 12
MAX_INTERVENTION_ASSETS = 50
MAX_INTERVENTION_ID = 120

DEFAULT_DURATION_MIN = 720
MIN_DURATION_MIN = 15
MAX_DURATION_MIN = 43200

DEFAULT_CREWS = 1
MIN_CREWS = 1
MAX_CREWS = 16

INTERVENTION_TYPES = ("prevent", "protect")

ASSUMPTIONS = (
    "Dependency edges in feeds/dependencies.csv are accurate.",
    "Prevent and protect interventions hold for the whole scenario.",
    "The base impact model has no probability; impact depth is graph distance, not time. Recovery planning uses duration_min separately.",
)

_SCENARIO_KEYS = {"id", "name", "description", "duration_min", "crews", "failures", "interventions"}
_INTERVENTION_KEYS = {"id", "name", "type", "assets", "assumption"}


class ScenarioError(ValueError):
    """Raised when a scenario document or scenario file is invalid."""


def _err(filename: str, field: str, message: str) -> ScenarioError:
    return ScenarioError(f"{filename}: {field}: {message}")


def _require_field(data: dict, field: str, filename: str, label: str | None = None):
    if field not in data:
        if label is not None:
            raise _err(filename, label, "missing required field")
        raise ScenarioError(f"{filename}: missing required field: {field}")
    return data[field]


def _parse_text(
    value,
    field: str,
    filename: str,
    *,
    max_len: int,
    required: bool,
    default: str = "",
) -> str:
    if not isinstance(value, str):
        raise _err(filename, field, "must be a string")
    text = value.strip()
    if required and not text:
        raise _err(filename, field, "must not be empty")
    if len(text) > max_len:
        raise _err(filename, field, f"exceeds {max_len} characters")
    return text if text or required else default


def _parse_duration_min(value, field: str, filename: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _err(filename, field, "must be an integer 15..43200")
    if not MIN_DURATION_MIN <= value <= MAX_DURATION_MIN:
        raise _err(filename, field, "must be an integer 15..43200")
    return value


def _parse_crews(value, field: str, filename: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _err(filename, field, "must be an integer 1..16")
    if not MIN_CREWS <= value <= MAX_CREWS:
        raise _err(filename, field, "must be an integer 1..16")
    return value


def _parse_asset_list(
    value,
    field: str,
    filename: str,
    inventory,
    *,
    max_items: int,
    allow_empty: bool,
) -> list[str]:
    if not isinstance(value, list):
        raise _err(filename, field, "must be a list")
    if not value:
        if allow_empty:
            return []
        raise _err(filename, field, "must not be empty")
    if len(value) > max_items:
        raise _err(filename, field, f"has more than {max_items} items")
    seen: set[str] = set()
    for index, item in enumerate(value):
        where = f"{field}[{index}]"
        if not isinstance(item, str):
            raise _err(filename, where, "must be a string")
        if item not in inventory.assets:
            raise _err(filename, where, f"unknown asset id: {item}")
        if item in seen:
            raise _err(filename, where, f"duplicate asset id: {item}")
        seen.add(item)
    return sorted(seen)


def parse_scenario(data, inventory, filename: str = "scenario") -> dict:
    """Validate scenario data against an inventory and return canonical form."""
    if not isinstance(data, dict):
        raise ScenarioError(f"{filename}: scenario must be a JSON object")
    unknown = sorted(set(data) - _SCENARIO_KEYS)
    if unknown:
        raise _err(filename, unknown[0], "unknown field")

    ident = _require_field(data, "id", filename)
    if not isinstance(ident, str) or not SCENARIO_ID_RE.fullmatch(ident):
        raise _err(filename, "id", "must match ^[a-z0-9][a-z0-9_-]{0,47}$")

    name = _parse_text(
        _require_field(data, "name", filename),
        "name",
        filename,
        max_len=MAX_NAME,
        required=True,
    )

    description = ""
    if "description" in data:
        description = _parse_text(
            data["description"],
            "description",
            filename,
            max_len=MAX_DESCRIPTION,
            required=False,
        )

    duration_min = DEFAULT_DURATION_MIN
    if "duration_min" in data:
        duration_min = _parse_duration_min(data["duration_min"], "duration_min", filename)

    crews = None
    if "crews" in data:
        crews = _parse_crews(data["crews"], "crews", filename)

    failures = _parse_asset_list(
        _require_field(data, "failures", filename),
        "failures",
        filename,
        inventory,
        max_items=MAX_FAILURES,
        allow_empty=False,
    )
    failure_set = set(failures)

    raw_interventions = _require_field(data, "interventions", filename)
    if not isinstance(raw_interventions, list):
        raise _err(filename, "interventions", "must be a list")
    if len(raw_interventions) > MAX_INTERVENTIONS:
        raise _err(
            filename,
            "interventions",
            f"has more than {MAX_INTERVENTIONS} items",
        )

    interventions: list[dict] = []
    seen_ids: set[str] = set()
    for index, raw in enumerate(raw_interventions):
        prefix = f"interventions[{index}]"
        if not isinstance(raw, dict):
            raise _err(filename, prefix, "must be an object")
        unknown = sorted(set(raw) - _INTERVENTION_KEYS)
        if unknown:
            raise _err(filename, f"{prefix}.{unknown[0]}", "unknown field")

        item_id = _parse_text(
            _require_field(raw, "id", filename, f"{prefix}.id"),
            f"{prefix}.id",
            filename,
            max_len=MAX_INTERVENTION_ID,
            required=True,
        )
        if item_id in seen_ids:
            raise _err(filename, f"{prefix}.id", f"duplicate intervention id: {item_id}")
        seen_ids.add(item_id)

        item_name = _parse_text(
            _require_field(raw, "name", filename, f"{prefix}.name"),
            f"{prefix}.name",
            filename,
            max_len=MAX_NAME,
            required=True,
        )

        item_type = _require_field(raw, "type", filename, f"{prefix}.type")
        if not isinstance(item_type, str) or item_type not in INTERVENTION_TYPES:
            raise _err(
                filename,
                f"{prefix}.type",
                "must be one of: prevent, protect",
            )

        assets = _parse_asset_list(
            _require_field(raw, "assets", filename, f"{prefix}.assets"),
            f"{prefix}.assets",
            filename,
            inventory,
            max_items=MAX_INTERVENTION_ASSETS,
            allow_empty=False,
        )
        if item_type == "prevent":
            for asset_id in assets:
                if asset_id not in failure_set:
                    raise _err(
                        filename,
                        f"{prefix}.assets",
                        f"prevent asset is not in failures: {asset_id}",
                    )
        else:
            for asset_id in assets:
                if asset_id in failure_set:
                    raise _err(
                        filename,
                        f"{prefix}.assets",
                        f"protect asset is in failures: {asset_id}",
                    )

        assumption = ""
        if "assumption" in raw:
            assumption = _parse_text(
                raw["assumption"],
                f"{prefix}.assumption",
                filename,
                max_len=MAX_ASSUMPTION,
                required=False,
            )

        interventions.append(
            {
                "id": item_id,
                "name": item_name,
                "type": item_type,
                "assets": assets,
                "assumption": assumption,
            }
        )

    parsed = {
        "id": ident,
        "name": name,
        "description": description,
        "duration_min": duration_min,
        "failures": failures,
        "interventions": interventions,
    }
    if crews is not None:
        parsed["crews"] = crews
    return parsed


def _known_ids(inventory) -> set[str]:
    return set(inventory.assets)


def _reverse_adjacency(inventory, known: set[str]) -> dict[str, list[str]]:
    raw: dict[str, set[str]] = {}
    for edge in inventory.edges:
        if edge.from_id in known and edge.to_id in known:
            raw.setdefault(edge.to_id, set()).add(edge.from_id)
    return {key: sorted(value) for key, value in raw.items()}


def _spof_ids(inventory) -> set[str]:
    ids: set[str] = set()
    for row in inventory.single_points_of_failure():
        if isinstance(row, dict) and isinstance(row.get("asset_id"), str):
            ids.add(row["asset_id"])
    return ids


def _filter_ids(values, known: set[str]) -> set[str]:
    if values is None:
        return set()
    found: set[str] = set()
    for item in values:
        if isinstance(item, str) and item in known:
            found.add(item)
    return found


def _pace_groups(inventory) -> tuple:
    getter = getattr(inventory, "pace_groups", None)
    if getter is None:
        return ()
    return tuple(getter())


def _simulate_pace(
    inventory,
    active_failures: list[str],
    prevented: list[str],
    protected: list[str],
    horizon_min: int,
) -> dict:
    if (
        isinstance(horizon_min, bool)
        or not isinstance(horizon_min, int)
        or horizon_min < 0
    ):
        raise ScenarioError("horizon_min: must be a non-negative integer")
    direct_down = {asset_id: [(0, None)] for asset_id in active_failures}
    protected_set = set(protected)
    active_set = set(active_failures)
    down, pace_block = availability(
        inventory,
        direct_down,
        protected=protected_set,
        horizon_min=horizon_min,
    )
    affected = sorted(
        asset_id
        for asset_id, intervals in down.items()
        if any(start <= horizon_min for start, _end in intervals)
    )
    known = _known_ids(inventory)
    reverse = _reverse_adjacency(inventory, known)
    merged: dict[str, dict] = {}
    via: dict[str, set[str]] = {}
    for source in active_failures:
        paths: dict[str, list[str]] = {source: [source]}
        queue = deque([source])
        while queue:
            node = queue.popleft()
            for nxt in reverse.get(node, ()):
                if nxt in protected_set:
                    continue
                if nxt in paths:
                    continue
                paths[nxt] = paths[node] + [nxt]
                queue.append(nxt)
        for asset_id, path in paths.items():
            if asset_id == source or asset_id in active_set or asset_id in protected_set:
                continue
            if asset_id not in affected:
                continue
            depth = len(path) - 1
            via.setdefault(asset_id, set()).add(source)
            existing = merged.get(asset_id)
            if existing is None or (depth, path) < (
                existing["depth"],
                existing["path"],
            ):
                asset = inventory.assets[asset_id]
                merged[asset_id] = {
                    "asset_id": asset_id,
                    "depth": depth,
                    "path": list(path),
                    "criticality": asset.criticality,
                }
    for asset_id in affected:
        if asset_id in active_set or asset_id in merged:
            continue
        asset = inventory.assets[asset_id]
        merged[asset_id] = {
            "asset_id": asset_id,
            "depth": 0,
            "path": [asset_id],
            "criticality": asset.criticality,
        }
    impacted = []
    for asset_id, row in merged.items():
        row["via"] = sorted(via.get(asset_id, ()))
        impacted.append(row)
    impacted.sort(key=lambda row: (row["depth"], -row["criticality"], row["asset_id"]))
    critical_affected = sum(
        1
        for asset_id in affected
        if inventory.assets[asset_id].criticality >= 4
    )
    max_depth = max((row["depth"] for row in impacted), default=0)
    spofs = sorted(set(affected) & _spof_ids(inventory))
    return {
        "failed": active_failures,
        "prevented": prevented,
        "protected": protected,
        "impacted": impacted,
        "affected": affected,
        "affected_count": len(affected),
        "impacted_count": len(impacted),
        "critical_affected": critical_affected,
        "max_depth": max_depth,
        "spofs": spofs,
        "classification": "SIMULATED",
        "pace": pace_block,
    }


def simulate(
    inventory, failures, protect=(), prevent=(), horizon_min=None
) -> dict:
    """Simulate dependency impact of failures with optional interventions."""
    known = _known_ids(inventory)
    failure_set = _filter_ids(failures, known)
    prevent_set = _filter_ids(prevent, known)
    protect_set = _filter_ids(protect, known)

    active_failures = sorted(failure_set - prevent_set)
    prevented = sorted(failure_set & prevent_set)
    protected = sorted(protect_set - failure_set)
    protected_set = set(protected)
    active_set = set(active_failures)
    if _pace_groups(inventory):
        horizon = DEFAULT_DURATION_MIN if horizon_min is None else horizon_min
        return _simulate_pace(
            inventory, active_failures, prevented, protected, horizon
        )
    reverse = _reverse_adjacency(inventory, known)

    merged: dict[str, dict] = {}
    via: dict[str, set[str]] = {}
    for source in active_failures:
        paths: dict[str, list[str]] = {source: [source]}
        queue = deque([source])
        while queue:
            node = queue.popleft()
            for nxt in reverse.get(node, ()):
                if nxt in protected_set:
                    continue
                if nxt in paths:
                    continue
                paths[nxt] = paths[node] + [nxt]
                queue.append(nxt)
        for asset_id, path in paths.items():
            if asset_id == source or asset_id in active_set or asset_id in protected_set:
                continue
            depth = len(path) - 1
            via.setdefault(asset_id, set()).add(source)
            existing = merged.get(asset_id)
            if existing is None or (depth, path) < (
                existing["depth"],
                existing["path"],
            ):
                asset = inventory.assets[asset_id]
                merged[asset_id] = {
                    "asset_id": asset_id,
                    "depth": depth,
                    "path": list(path),
                    "criticality": asset.criticality,
                }

    impacted = []
    for asset_id, row in merged.items():
        row["via"] = sorted(via.get(asset_id, ()))
        impacted.append(row)
    impacted.sort(key=lambda row: (row["depth"], -row["criticality"], row["asset_id"]))

    affected = sorted(active_set | {row["asset_id"] for row in impacted})
    critical_affected = sum(
        1
        for asset_id in affected
        if inventory.assets[asset_id].criticality >= 4
    )
    max_depth = max((row["depth"] for row in impacted), default=0)
    spofs = sorted(set(affected) & _spof_ids(inventory))

    return {
        "failed": active_failures,
        "prevented": prevented,
        "protected": protected,
        "impacted": impacted,
        "affected": affected,
        "affected_count": len(affected),
        "impacted_count": len(impacted),
        "critical_affected": critical_affected,
        "max_depth": max_depth,
        "spofs": spofs,
        "classification": "SIMULATED",
    }


def evaluate_scenario(inventory, scenario: dict) -> dict:
    """Compare a scenario baseline against each intervention."""
    failures = list(scenario["failures"])
    raw_duration = scenario.get("duration_min", DEFAULT_DURATION_MIN)
    duration_min = _parse_duration_min(raw_duration, "duration_min", "scenario")
    baseline = simulate(inventory, failures, horizon_min=duration_min)
    rows: list[dict] = []
    for intervention in scenario["interventions"]:
        assets = sorted(intervention["assets"])
        if intervention["type"] == "protect":
            result = simulate(
                inventory, failures, protect=assets, horizon_min=duration_min
            )
        else:
            result = simulate(
                inventory, failures, prevent=assets, horizon_min=duration_min
            )
        reduction = {
            "affected": baseline["affected_count"] - result["affected_count"],
            "critical": baseline["critical_affected"] - result["critical_affected"],
        }
        rows.append(
            {
                "id": intervention["id"],
                "name": intervention["name"],
                "type": intervention["type"],
                "assets": assets,
                "assumption": intervention.get("assumption", ""),
                "result": result,
                "reduction": reduction,
                "best": False,
            }
        )

    best_index = None
    best_key = (0, 0)
    for index, row in enumerate(rows):
        key = (row["reduction"]["critical"], row["reduction"]["affected"])
        if key > best_key:
            best_key = key
            best_index = index

    best_id = None
    if best_index is not None:
        rows[best_index]["best"] = True
        best_id = rows[best_index]["id"]

    assumptions = list(ASSUMPTIONS)
    if _pace_groups(inventory):
        assumptions.extend(PACE_ASSUMPTIONS)
    return {
        "id": scenario["id"],
        "name": scenario["name"],
        "description": scenario.get("description", ""),
        "duration_min": duration_min,
        "failures": sorted(failures),
        "classification": "SIMULATED",
        "baseline": baseline,
        "interventions": rows,
        "best_intervention": best_id,
        "assumptions": assumptions,
    }


def load_scenario_file(path, inventory) -> dict:
    """Load and validate one scenario JSON file."""
    scenario_path = Path(path)
    display = scenario_path.name
    try:
        text = scenario_path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise ScenarioError(f"{display}: scenario file not found") from None
    except OSError:
        raise ScenarioError(f"{display}: cannot read scenario file") from None
    except UnicodeDecodeError:
        raise ScenarioError(f"{display}: not valid UTF-8") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ScenarioError(f"{display}:{exc.lineno}: invalid JSON: {exc.msg}") from None
    return parse_scenario(data, inventory, display)


def load_scenarios(root, inventory) -> list[dict]:
    """Load every seed scenario under root/feeds/scenarios sorted by filename."""
    directory = Path(root) / "feeds" / "scenarios"
    if not directory.is_dir():
        return []
    try:
        paths = sorted(directory.glob("*.json"), key=lambda item: item.name)
    except OSError as exc:
        raise ScenarioError(f"{directory}: cannot list scenarios: {exc}") from None
    return [load_scenario_file(path, inventory) for path in paths]


__all__ = [
    "ASSUMPTIONS",
    "DEFAULT_CREWS",
    "DEFAULT_DURATION_MIN",
    "MAX_CREWS",
    "MAX_DURATION_MIN",
    "MIN_CREWS",
    "MIN_DURATION_MIN",
    "ScenarioError",
    "parse_scenario",
    "simulate",
    "evaluate_scenario",
    "load_scenario_file",
    "load_scenarios",
]
