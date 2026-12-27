#!/usr/bin/env python3
"""Model hour-by-hour Watchpost spread over feeds/access.csv.

Reads ``root/feeds/assets.csv`` and ``root/feeds/access.csv``. With
``--scenario`` it starts from the scenario failures and evaluates the baseline
and each scenario intervention at the chosen apply hour. Otherwise
``--entry`` starts from named assets. ``--json`` prints machine-readable
output. Text output lists only the hours where new assets appear.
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
    ASSUMPTIONS,
    DEFAULT_HOURS,
    SpreadError,
    spread_over_time,
)
from watchpost.whatif import ScenarioError, load_scenario_file  # noqa: E402


def _text_single(result: dict) -> str:
    summary = result["summary"]
    first = summary["first_spread_hour"]
    lines = [
        f"spread: entries={summary['entry_count']} hours={result['hours']} "
        f"affected={summary['affected_count']} "
        f"critical={summary['critical_affected']} "
        f"first_spread={first if first is not None else 'none'}"
    ]
    for snap in result["snapshots"]:
        if not snap["new_affected"]:
            continue
        lines.append(
            f"  T+{snap['hour']}H affected={snap['affected_count']} "
            f"critical={snap['critical_affected']} "
            f"new={','.join(snap['new_affected'])}"
        )
    return "\n".join(lines)


def _text_scenario(payload: dict) -> str:
    lines = [
        f"spread scenario {payload['scenario_id']}: hours={payload['hours']} "
        f"apply_hour={payload['apply_hour']}"
    ]
    base = payload["base"]["summary"]
    lines.append(
        f"  base: entries={base['entry_count']} "
        f"affected={base['affected_count']} "
        f"critical={base['critical_affected']} "
        f"first_spread={base['first_spread_hour'] if base['first_spread_hour'] is not None else 'none'}"
    )
    for row in payload["interventions"]:
        summary = row["result"]["summary"]
        lines.append(
            f"  {row['id']} ({row['type']}): "
            f"affected={summary['affected_count']} "
            f"critical={summary['critical_affected']} "
            f"first_spread={summary['first_spread_hour'] if summary['first_spread_hour'] is not None else 'none'}"
        )
    return "\n".join(lines)


def _board_entries(root: Path) -> list[str]:
    board_path = root / "data" / "board.json"
    try:
        board = json.loads(board_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise SpreadError(
            "no entries: pass --entry or --scenario, or build data/board.json"
        ) from None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise SpreadError("no entries: cannot read data/board.json") from None
    spread = board.get("spread") if isinstance(board, dict) else None
    entries = spread.get("entries") if isinstance(spread, dict) else None
    if not isinstance(entries, list) or not entries:
        raise SpreadError(
            "no entries: pass --entry or --scenario, or build data/board.json"
        )
    return [item for item in entries if isinstance(item, str)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Model hour-by-hour Watchpost spread along feeds/access.csv."
    )
    parser.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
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
        help="Hour when scenario interventions take effect (default 0)",
    )
    parser.add_argument(
        "--scenario",
        default=None,
        help="Scenario JSON file: failures are entries and interventions are evaluated",
    )
    parser.add_argument(
        "--entry",
        action="append",
        default=None,
        help="Starting asset id (repeatable)",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON instead of text")
    args = parser.parse_args(argv)
    root = Path(args.root)

    try:
        if args.scenario is not None and args.entry:
            raise SpreadError("use --scenario or --entry, not both")
        inventory = load_inventory(root)
        edges = load_access(root, asset_ids=set(inventory.assets))
        if args.scenario is not None:
            path = Path(args.scenario)
            if not path.is_absolute() and not path.exists():
                candidate = root / path
                if candidate.exists():
                    path = candidate
            scenario = load_scenario_file(path, inventory)
            entries = list(scenario["failures"])
            base = spread_over_time(
                inventory, edges, entries, hours=args.hours,
                apply_hour=args.apply_hour,
            )
            rows = []
            for intervention in scenario["interventions"]:
                rows.append(
                    {
                        "id": intervention["id"],
                        "name": intervention["name"],
                        "type": intervention["type"],
                        "assets": list(intervention["assets"]),
                        "assumption": intervention.get("assumption", ""),
                        "apply_hour": args.apply_hour,
                        "result": spread_over_time(
                            inventory,
                            edges,
                            entries,
                            hours=args.hours,
                            interventions=[intervention],
                            apply_hour=args.apply_hour,
                        ),
                    }
                )
            payload = {
                "scenario_id": scenario["id"],
                "hours": base["hours"],
                "apply_hour": base["apply_hour"],
                "classification": base["classification"],
                "assumptions": list(ASSUMPTIONS),
                "base": base,
                "interventions": rows,
            }
            if args.json:
                print(json.dumps(payload, indent=2, sort_keys=True))
            else:
                print(_text_scenario(payload))
            return 0
        if args.entry:
            entries = list(args.entry)
        else:
            entries = _board_entries(root)
        result = spread_over_time(
            inventory,
            edges,
            entries,
            hours=args.hours,
            apply_hour=args.apply_hour,
        )
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(_text_single(result))
        return 0
    except (
        SpreadError,
        ScenarioError,
        InventoryError,
        AttackPathError,
        OSError,
    ) as exc:
        print(f"spread: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
