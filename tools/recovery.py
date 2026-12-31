#!/usr/bin/env python3
"""Run Watchpost recovery planning and deterministic crew scheduling.

Reads ``root/feeds/assets.csv``, ``root/feeds/dependencies.csv``,
``root/feeds/recovery.csv`` and optional ``root/feeds/costs.csv``. With
``--scenario`` it plans one scenario file; otherwise it plans every JSON
scenario in ``root/feeds/scenarios``. ``--crews`` sets the crew count (1..16;
default 1, or the scenario's ``crews`` field when the option is absent).
``--json`` prints machine-readable output. Downtime cost appears when
``feeds/costs.csv`` has rows and is SIMULATED model arithmetic, not
probability.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.inventory import InventoryError, load_inventory  # noqa: E402
from watchpost.recovery import (  # noqa: E402
    DEFAULT_CREWS,
    RecoveryError,
    load_costs,
    load_recovery,
    recovery_plan,
)
from watchpost.whatif import (  # noqa: E402
    ScenarioError,
    load_scenario_file,
    load_scenarios,
)


def _makespan_text(value) -> str:
    return "unknown" if value is None else f"{value}m"


def _cost_text(cost) -> str:
    if not cost:
        return ""
    parts = []
    for currency in cost["currencies"]:
        bucket = cost["by_currency"].get(currency)
        if not bucket:
            continue
        parts.append(f"{currency} {bucket['downtime_cost']:.2f}")
    if parts:
        text = " cost=" + ",".join(parts)
    elif cost["unknown_assets"]:
        text = " cost=unknown"
    else:
        text = " cost=0.00"
    if cost["mixed_currencies"]:
        text += " mixed_currencies=true"
    if cost["unknown_assets"]:
        text += " cost_unknown=" + ",".join(cost["unknown_assets"])
    return text


def _pace_summary(pace: dict) -> str:
    parts = []
    for group in pace["groups"]:
        timeline = " -> ".join(
            f"{row['tier']}@{row['provider']}:{row['activated_min']}-{row['ended_min']} {row['end_reason']}"
            for row in group["timeline"]
        )
        failure = group["failure_min"]
        parts.append(
            f"{group['group']} consumer={group['consumer']} "
            f"switchover={group['switchover_min']}m timeline=[{timeline}] "
            f"down={group['downtime_min']}m gap={group['total_switchover_gap_min']}m "
            f"failure={failure if failure is not None else 'none'}"
        )
    return " | ".join(parts)


def _format_text(plan: dict) -> str:
    cs = plan.get("crew_schedule")
    if cs is None:
        baseline = plan["baseline"]
        lines = [
            f"{plan['scenario_id']}: horizon={plan['horizon_min']}m "
            f"baseline downtime={baseline['downtime_minutes']}m "
            f"critical={baseline['critical_downtime_minutes']}m"
            f"{_cost_text(baseline.get('cost'))}"
        ]
        if baseline.get("pace"):
            lines.append("  pace: " + _pace_summary(baseline["pace"]))
        for row in plan["interventions"]:
            result = row["result"]
            lines.append(
                f"  {row['id']} ({row['type']}): "
                f"downtime={result['downtime_minutes']}m "
                f"critical={result['critical_downtime_minutes']}m"
                f"{_cost_text(result.get('cost'))}"
            )
            if result.get("pace"):
                lines.append(f"    pace: " + _pace_summary(result["pace"]))
    else:
        baseline = cs["baseline"]
        lines = [
            f"{plan['scenario_id']}: horizon={plan['horizon_min']}m "
            f"crews={cs['crews']} "
            f"baseline downtime={baseline['downtime_minutes']}m "
            f"critical={baseline['critical_downtime_minutes']}m "
            f"makespan={_makespan_text(baseline['makespan_min'])} "
            f"delta_critical={baseline['critical_downtime_delta_minutes']}m"
            f"{_cost_text(baseline.get('cost'))}"
        ]
        for row in baseline["assets"]:
            if not row["direct_failed"]:
                continue
            if row["crew"] is None:
                lines.append(
                    f"  [crew -] {row['asset_id']} status={row['status']}"
                )
            else:
                lines.append(
                    f"  [crew {row['crew']}] {row['asset_id']} "
                    f"start={row['start_min']}m end={row['end_min']}m "
                    f"status={row['status']}"
                )
        if baseline.get("pace"):
            lines.append("  pace: " + _pace_summary(baseline["pace"]))
        for row in cs["interventions"]:
            result = row["result"]
            lines.append(
                f"  {row['id']} ({row['type']}): "
                f"makespan={_makespan_text(result['makespan_min'])} "
                f"critical={result['critical_downtime_minutes']}m "
                f"delta_critical={result['critical_downtime_delta_minutes']}m"
                f"{_cost_text(result.get('cost'))}"
            )
            if result.get("pace"):
                lines.append(f"    pace: " + _pace_summary(result["pace"]))
    best = plan["best_downtime_intervention"]
    lines.append(f"  best: {best if best is not None else 'none'}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run Watchpost recovery planning and crew scheduling."
    )
    parser.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    parser.add_argument(
        "--scenario",
        default=None,
        help="Path to one scenario JSON file (default: all in feeds/scenarios)",
    )
    parser.add_argument(
        "--horizon",
        type=int,
        default=None,
        help="Override recovery horizon in minutes (15..43200)",
    )
    parser.add_argument(
        "--crews",
        type=int,
        default=None,
        help="Crew count 1..16 (default: scenario crews or 1)",
    )
    parser.add_argument(
        "--json", action="store_true", help="Print JSON instead of text"
    )
    args = parser.parse_args(argv)
    root = Path(args.root)

    try:
        inventory = load_inventory(root)
        recovery_times = load_recovery(root, inventory)
        costs = load_costs(root, inventory)
        cost_map = costs if costs else None
        if args.scenario is not None:
            path = Path(args.scenario)
            if not path.is_absolute() and not path.exists():
                candidate = root / path
                if candidate.exists():
                    path = candidate
            scenarios = [load_scenario_file(path, inventory)]
            single = True
        else:
            scenarios = load_scenarios(root, inventory)
            single = False
        plans = []
        for scenario in scenarios:
            crew_count = (
                args.crews
                if args.crews is not None
                else scenario.get("crews", DEFAULT_CREWS)
            )
            plans.append(
                recovery_plan(
                    inventory,
                    scenario,
                    recovery_times,
                    horizon_min=args.horizon,
                    crews=crew_count,
                    costs=cost_map,
                )
            )
    except (ScenarioError, InventoryError, RecoveryError, OSError) as exc:
        print(f"recovery: error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        payload = plans[0] if single else {"scenarios": plans}
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if not plans:
            print("recovery: no scenarios")
        else:
            for plan in plans:
                print(_format_text(plan))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
