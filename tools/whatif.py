#!/usr/bin/env python3
"""Run What-If scenarios against the Watchpost asset inventory.

Reads ``root/feeds/assets.csv`` and ``root/feeds/dependencies.csv``. With
``--scenario`` it evaluates one scenario file; otherwise it evaluates every
JSON scenario in ``root/feeds/scenarios``. ``--json`` prints machine-readable
output. Text output stays short for a terminal or phone screen.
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
from watchpost.whatif import (  # noqa: E402
    ScenarioError,
    evaluate_scenario,
    load_scenario_file,
    load_scenarios,
)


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


def _format_text(result: dict) -> str:
    baseline = result["baseline"]
    lines = [
        f"{result['id']}: baseline affected={baseline['affected_count']} "
        f"critical={baseline['critical_affected']} "
        f"horizon={result['duration_min']}m"
    ]
    if baseline.get("pace"):
        lines.append("  pace: " + _pace_summary(baseline["pace"]))
    for row in result["interventions"]:
        reduction = row["reduction"]
        mark = " [best]" if row["best"] else ""
        lines.append(
            f"  {row['id']} ({row['type']}): reduction "
            f"affected={reduction['affected']} critical={reduction['critical']}{mark}"
        )
        if row["result"].get("pace"):
            lines.append(f"    pace: " + _pace_summary(row["result"]["pace"]))
    best = result["best_intervention"]
    lines.append(f"  best: {best if best is not None else 'none'}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Evaluate Watchpost What-If scenarios against the inventory."
    )
    parser.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    parser.add_argument(
        "--scenario",
        default=None,
        help="Path to one scenario JSON file (default: all in feeds/scenarios)",
    )
    parser.add_argument(
        "--json", action="store_true", help="Print JSON instead of text"
    )
    args = parser.parse_args(argv)
    root = Path(args.root)

    try:
        inventory = load_inventory(root)
        if args.scenario is not None:
            path = Path(args.scenario)
            if not path.is_absolute() and not path.exists():
                candidate = root / path
                if candidate.exists():
                    path = candidate
            scenario = load_scenario_file(path, inventory)
            results = [evaluate_scenario(inventory, scenario)]
            single = True
        else:
            scenarios = load_scenarios(root, inventory)
            results = [evaluate_scenario(inventory, scenario) for scenario in scenarios]
            single = False
    except (ScenarioError, InventoryError, OSError) as exc:
        print(f"whatif: error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        payload = results[0] if single else {"scenarios": results}
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if not results:
            print("whatif: no scenarios")
        else:
            for result in results:
                print(_format_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
