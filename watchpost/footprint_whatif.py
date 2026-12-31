"""Deterministic Footprint What-If simulation over a local Footprint report."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .footprint import build_report
from .footprint_common import (
    SIMULATED,
    FootprintError,
    read_text,
    validate_compartment,
    validate_slug,
)

WHATIF_API = "watchpost-footprint-whatif/1"
WHATIF_CAVEAT = (
    "Simulated removal models local declaration and link arithmetic only. It "
    "does not remove any external value, does not prove provider deletion, "
    "may overstate real-world reduction, and makes no probability or accuracy "
    "claim."
)
SCENARIO_DIR = "feeds/footprint_scenarios"
SCENARIO_VERSION = 1
MAX_TITLE_LEN = 200
MAX_ASSUMPTIONS = 8
MAX_ASSUMPTION_LEN = 200
MAX_ACTIONS = 32
BRIDGE_SUBTYPES = (
    "account", "device", "domain", "email", "handle",
    "identifier", "location", "nameserver", "phone",
)
_BRIDGE_ID_RE = re.compile(r"^BR-[0-9a-f]{10}$")
_TOP_LEVEL_KEYS = ("version", "id", "title", "assumptions", "actions")
_REQUIRED_TOP_LEVEL_KEYS = ("version", "id", "title", "actions")

# Each action type names its single target field. The same table drives
# validation, exact-key checks and matching so the three rules cannot drift.
ACTION_SPECS = {
    "remove_bridge": "bridge_id",
    "remove_subtype": "subtype",
    "remove_compartment_links": "compartment",
}


def _error(filename: str, path: str, message: str) -> FootprintError:
    return FootprintError(f"{filename}: {path}: {message}")


def _normalize_action(raw, path: str, filename: str,
                      known_bridge_ids: set[str]) -> dict:
    if not isinstance(raw, dict):
        raise _error(filename, path, "action must be a JSON object")
    if "type" not in raw:
        raise _error(filename, f"{path}.type", "missing required key")
    action_type = raw["type"]
    if not isinstance(action_type, str):
        raise _error(filename, f"{path}.type", "type must be a string")
    if action_type not in ACTION_SPECS:
        raise _error(filename, f"{path}.type", f"unknown action type: {action_type}")
    field = ACTION_SPECS[action_type]
    allowed = {"type", field}
    for key in sorted(raw):
        if key not in allowed:
            raise _error(filename, f"{path}.{key}", "unknown key")
    if field not in raw:
        raise _error(filename, f"{path}.{field}", "missing required key")
    value = raw[field]
    if not isinstance(value, str):
        raise _error(filename, f"{path}.{field}", f"{field} must be a string")
    value = value.strip()
    if action_type == "remove_bridge":
        if not _BRIDGE_ID_RE.fullmatch(value):
            raise _error(
                filename, f"{path}.{field}",
                "bridge_id must look like BR-<10 lowercase hex characters>")
        if value not in known_bridge_ids:
            raise _error(filename, f"{path}.{field}",
                         f"unknown bridge_id: {value}")
    elif action_type == "remove_subtype":
        if value not in BRIDGE_SUBTYPES:
            raise _error(
                filename, f"{path}.{field}",
                f"unknown bridge subtype: {value}; allowed: "
                f"{', '.join(BRIDGE_SUBTYPES)}")
    else:
        try:
            value = validate_compartment(value)
        except ValueError as exc:
            raise _error(filename, f"{path}.{field}", str(exc)) from None
    return {"type": action_type, field: value}


def parse_scenario_text(text: str, filename: str,
                        known_bridge_ids) -> dict:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise FootprintError(
            f"{filename}: invalid JSON: {exc.msg} "
            f"(line {exc.lineno} column {exc.colno})"
        ) from None
    if not isinstance(data, dict):
        raise _error(filename, "$", "scenario must be a JSON object")
    for key in sorted(data):
        if key not in _TOP_LEVEL_KEYS:
            raise _error(filename, key, "unknown key")
    for key in _REQUIRED_TOP_LEVEL_KEYS:
        if key not in data:
            raise _error(filename, key, "missing required key")
    version = data["version"]
    if (isinstance(version, bool) or not isinstance(version, int)
            or version != SCENARIO_VERSION):
        raise _error(filename, "version", "version must be 1")
    ident = data["id"]
    if not isinstance(ident, str):
        raise _error(filename, "id", "id must be a string")
    try:
        ident = validate_slug(ident)
    except ValueError as exc:
        raise _error(filename, "id", str(exc)) from None
    title = data["title"]
    if not isinstance(title, str):
        raise _error(filename, "title", "title must be a string")
    title = title.strip()
    if not title or len(title) > MAX_TITLE_LEN:
        raise _error(filename, "title",
                     f"title must be 1-{MAX_TITLE_LEN} characters")
    assumptions = []
    if "assumptions" in data:
        raw_assumptions = data["assumptions"]
        if not isinstance(raw_assumptions, list):
            raise _error(filename, "assumptions",
                         "assumptions must be a list")
        if len(raw_assumptions) > MAX_ASSUMPTIONS:
            raise _error(filename, "assumptions",
                         f"assumptions has more than {MAX_ASSUMPTIONS} items")
        for index, raw in enumerate(raw_assumptions):
            path = f"assumptions[{index}]"
            if not isinstance(raw, str):
                raise _error(filename, path, "assumption must be a string")
            item = raw.strip()
            if not item or len(item) > MAX_ASSUMPTION_LEN:
                raise _error(
                    filename, path,
                    f"assumption must be 1-{MAX_ASSUMPTION_LEN} characters")
            assumptions.append(item)
    raw_actions = data["actions"]
    if not isinstance(raw_actions, list):
        raise _error(filename, "actions", "actions must be a list")
    if not raw_actions or len(raw_actions) > MAX_ACTIONS:
        raise _error(filename, "actions",
                     f"actions must have 1-{MAX_ACTIONS} items")
    known = set(known_bridge_ids)
    actions = [
        _normalize_action(raw, f"actions[{index}]", filename, known)
        for index, raw in enumerate(raw_actions)
    ]
    return {
        "version": SCENARIO_VERSION,
        "id": ident,
        "title": title,
        "assumptions": assumptions,
        "actions": actions,
    }


def load_scenarios(root, known_bridge_ids) -> list[dict]:
    directory = Path(root) / "feeds" / "footprint_scenarios"
    if not directory.exists():
        return []
    if not directory.is_dir():
        raise FootprintError(f"{SCENARIO_DIR}: not a directory")
    try:
        names = sorted(
            entry.name for entry in directory.iterdir()
            if entry.is_file() and entry.name.endswith(".json"))
    except OSError:
        raise FootprintError(f"{SCENARIO_DIR}: cannot read directory") from None
    known = set(known_bridge_ids)
    scenarios = []
    seen = {}
    for name in names:
        display = f"{SCENARIO_DIR}/{name}"
        text = read_text(directory / name, display)
        if text is None:
            raise FootprintError(f"{display}: cannot read file")
        scenario = parse_scenario_text(text, display, known)
        if scenario["id"] in seen:
            raise _error(
                display, "id",
                f"duplicate scenario id: {scenario['id']} "
                f"(also in {seen[scenario['id']]})")
        seen[scenario["id"]] = display
        scenarios.append(scenario)
    scenarios.sort(key=lambda item: item["id"])
    return scenarios


def _baseline_and_scenarios(root, now=None):
    baseline = build_report(root, now=now)
    known_ids = [bridge["id"] for bridge in baseline["bridges"]]
    return baseline, load_scenarios(root, known_ids)


def validate_whatif(root, now=None) -> dict:
    _baseline, scenarios = _baseline_and_scenarios(root, now=now)
    return {
        "scenarios": len(scenarios),
        "actions": sum(len(item["actions"]) for item in scenarios),
        "baseline_bridges": len(_baseline["bridges"]),
        "scenario_ids": [item["id"] for item in scenarios],
    }


def list_scenarios(root, now=None) -> list[dict]:
    _baseline, scenarios = _baseline_and_scenarios(root, now=now)
    return scenarios


def _match_remove_bridge(bridges, action):
    return sorted(bridge["id"] for bridge in bridges
                  if bridge["id"] == action["bridge_id"])


def _match_remove_subtype(bridges, action):
    return sorted(bridge["id"] for bridge in bridges
                  if bridge["subtype"] == action["subtype"])


def _match_remove_compartment_links(bridges, action):
    return sorted(bridge["id"] for bridge in bridges
                  if action["compartment"] in bridge["compartments"])


ACTION_MATCHERS = {
    "remove_bridge": _match_remove_bridge,
    "remove_subtype": _match_remove_subtype,
    "remove_compartment_links": _match_remove_compartment_links,
}


def _matched_bridge_ids(bridges, action) -> list[str]:
    matcher = ACTION_MATCHERS.get(action["type"])
    if matcher is None:
        raise FootprintError(f"unknown action type: {action['type']}")
    return matcher(bridges, action)


def _count_by_subtype(bridges) -> dict:
    counts = {}
    for bridge in bridges:
        subtype = bridge["subtype"]
        counts[subtype] = counts.get(subtype, 0) + 1
    return {key: counts[key] for key in sorted(counts)}


def _filter_lenses(lenses, removed_ids: set[str]) -> list[dict]:
    results = []
    for lens in lenses:
        kept = []
        for obs in lens["observations"]:
            evidence = list(obs.get("evidence", ()))
            if any(item in removed_ids for item in evidence):
                continue
            copy = dict(obs)
            copy["evidence"] = evidence
            kept.append(copy)
        result = dict(lens)
        result["observation_count"] = len(kept)
        result["observations"] = kept
        results.append(result)
    return results


def evaluate_scenario(baseline: dict, scenario: dict) -> dict:
    bridges = list(baseline["bridges"])
    bridge_by_id = {bridge["id"]: bridge for bridge in bridges}
    matched_rows = []
    removed_ids: set[str] = set()
    for action in scenario["actions"]:
        ids = _matched_bridge_ids(bridges, action)
        removed_ids.update(ids)
        matched_rows.append({
            "action": dict(action),
            "matched": len(ids),
            "bridge_ids": ids,
        })
    ordered_removed_ids = sorted(removed_ids)
    remaining = [bridge for bridge in bridges
                 if bridge["id"] not in removed_ids]
    removed_by_subtype = _count_by_subtype(
        bridge_by_id[bridge_id] for bridge_id in ordered_removed_ids)
    remaining_by_subtype = _count_by_subtype(remaining)
    lenses = _filter_lenses(baseline["lenses"], removed_ids)
    lens_before = {lens["id"]: lens["observation_count"]
                   for lens in baseline["lenses"]}
    lens_after = {lens["id"]: lens["observation_count"] for lens in lenses}
    lens_total_before = sum(lens_before.values())
    lens_total_after = sum(lens_after.values())
    remaining_summary = {
        "bridges": len(remaining),
        "bridge_by_subtype": remaining_by_subtype,
        "lens_observations": lens_total_after,
        "lens_by_id": lens_after,
    }
    deltas = {
        "bridge_count": {
            "before": len(bridges),
            "after": len(remaining),
            "removed": len(ordered_removed_ids),
        },
        "removed_by_subtype": removed_by_subtype,
        "lens_observation_count": {
            "before": lens_total_before,
            "after": lens_total_after,
            "removed": lens_total_before - lens_total_after,
        },
        "lens_by_id": {
            "before": lens_before,
            "after": lens_after,
        },
        "remaining_bridges": remaining,
    }
    return {
        "id": scenario["id"],
        "title": scenario["title"],
        "classification": SIMULATED,
        "caveat": WHATIF_CAVEAT,
        "assumptions": list(scenario.get("assumptions", ())),
        "actions": [dict(action) for action in scenario["actions"]],
        "matched": matched_rows,
        "removed": {
            "count": len(ordered_removed_ids),
            "bridge_ids": ordered_removed_ids,
            "by_subtype": removed_by_subtype,
            "bridges": [bridge_by_id[bridge_id]
                        for bridge_id in ordered_removed_ids],
        },
        "remaining_summary": remaining_summary,
        "lenses": lenses,
        "deltas": deltas,
    }


def build_whatif_report(root, now=None, scenario_id=None) -> dict:
    baseline, scenarios = _baseline_and_scenarios(root, now=now)
    if scenario_id is not None:
        selected = [item for item in scenarios if item["id"] == scenario_id]
        if not selected:
            raise FootprintError(f"unknown scenario id: {scenario_id}")
        scenarios = selected
    results = [evaluate_scenario(baseline, scenario)
               for scenario in scenarios]
    return {
        "format": WHATIF_API,
        "generated_at": baseline["generated_at"],
        "caveat": WHATIF_CAVEAT,
        "baseline_summary": baseline["summary"],
        "scenarios": results,
    }


__all__ = [
    "ACTION_MATCHERS",
    "ACTION_SPECS",
    "BRIDGE_SUBTYPES",
    "MAX_ACTIONS",
    "MAX_ASSUMPTIONS",
    "MAX_ASSUMPTION_LEN",
    "MAX_TITLE_LEN",
    "SCENARIO_DIR",
    "SCENARIO_VERSION",
    "SIMULATED",
    "WHATIF_API",
    "WHATIF_CAVEAT",
    "build_whatif_report",
    "evaluate_scenario",
    "list_scenarios",
    "load_scenarios",
    "parse_scenario_text",
    "validate_whatif",
]
