#!/usr/bin/env python3
"""Rank What-If interventions over the Watchpost spread model.

Reads ``root/feeds/assets.csv`` and ``root/feeds/access.csv``. With
``--scenario`` it ranks the interventions of one scenario from its failures;
otherwise it ranks every scenario in ``root/feeds/scenarios``. ``--budget`` is
the responder budget in number of interventions. ``--json`` prints machine-
readable output. All rewards are model hours, not probabilities.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.attackpath import AttackPathError, load_access  # noqa: E402
from watchpost.inventory import InventoryError, load_inventory  # noqa: E402
from watchpost.spread import (  # noqa: E402
    DEFAULT_BUDGET,
    DEFAULT_HOURS,
    SpreadError,
    rank_interventions,
)
from watchpost.whatif import (  # noqa: E402
    ScenarioError,
    load_scenario_file,
    load_scenarios,
)


def _first_text(value):
    return value if value is not None else "none"


def _format_text(result: dict) -> str:
    baseline = result["baseline"]
    lines = [
        f"ranked {result['scenario_id']}: budget={result['budget']} "
        f"picks={result['picks_count']} hours={result['hours']}",
        f"  baseline: affected={baseline['affected_count']} "
        f"critical={baseline['critical_affected']} "
        f"first_spread={_first_text(baseline['first_spread_hour'])}",
    ]
    for pick in result["picks"]:
        marginal = pick["marginal"]
        summary = pick["summary"]
        lines.append(
            f"  {pick['rank']}. {pick['id'] or pick['name']} ({pick['type']}): "
            f"affected={summary['affected_count']} "
            f"critical={summary['critical_affected']} "
            f"marginal reduction affected={marginal['affected_reduction']} "
            f"critical={marginal['critical_reduction']} "
            f"delay={marginal['delay_hours']}h"
        )
        if pick.get("assumption"):
            lines.append(f"     assumption: {pick['assumption']}")
    total = result["total"]
    outcome = result["outcome"]
    if not result["picks"]:
        lines.append("  no improving intervention within budget")
    lines.append(
        f"  outcome: affected={outcome['affected_count']} "
        f"critical={outcome['critical_affected']} "
        f"delay={total['delay_hours']}h"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Rank Watchpost interventions over the spread model."
    )
    parser.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    parser.add_argument(
        "--scenario",
        default=None,
        help="Scenario JSON file (default: all in feeds/scenarios)",
    )
    parser.add_argument(
        "--budget",
        type=int,
        default=DEFAULT_BUDGET,
        help=f"Responder budget in interventions (default {DEFAULT_BUDGET})",
    )
    parser.add_argument(
        "--hours",
        type=int,
        default=DEFAULT_HOURS,
        help=f"Horizon in hours (default {DEFAULT_HOURS})",
    )
    parser.add_argument(
        "--apply-hour",
        type=int,
        default=0,
        help="Hour when interventions take effect (default 0)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    args = parser.parse_args(argv)
    root = Path(args.root)

    try:
        inventory = load_inventory(root)
        edges = load_access(root, asset_ids=set(inventory.assets))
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
        rows = []
        for scenario in scenarios:
            ranked = rank_interventions(
                inventory,
                edges,
                scenario["failures"],
                interventions=scenario["interventions"],
                budget=args.budget,
                hours=args.hours,
                apply_hour=args.apply_hour,
            )
            rows.append({"scenario_id": scenario["id"], **ranked})
    except (
        SpreadError,
        ScenarioError,
        InventoryError,
        AttackPathError,
        OSError,
    ) as exc:
        print(f"ranked: error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        payload = rows[0] if single else {"scenarios": rows}
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        if not rows:
            print("ranked: no scenarios")
        else:
            for row in rows:
                print(_format_text(row))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
