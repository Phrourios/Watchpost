#!/usr/bin/env python3
"""Watchpost Footprint What-If CLI: validate, list and report scenarios."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.footprint import FootprintError  # noqa: E402
from watchpost.footprint_whatif import (  # noqa: E402
    build_whatif_report,
    list_scenarios,
    validate_whatif,
)


def _print_json(document: object) -> None:
    print(json.dumps(document, indent=2, sort_keys=True))


def _format_counts(values: dict) -> str:
    if not values:
        return "none"
    return ", ".join(f"{key}={values[key]}" for key in sorted(values))


def _print_validate(counts: dict) -> None:
    print("footprint_whatif validate")
    print(f"scenarios: {counts['scenarios']}")
    print(f"actions: {counts['actions']}")
    print(f"baseline_bridges: {counts['baseline_bridges']}")
    ids = counts["scenario_ids"]
    print("scenario_ids: " + (", ".join(ids) if ids else "none"))


def _print_list(scenarios: list[dict]) -> None:
    print("footprint_whatif scenarios")
    if not scenarios:
        print("scenarios: none")
        return
    for scenario in scenarios:
        print(f"{scenario['id']}: {scenario['title']} "
              f"(actions={len(scenario['actions'])})")


def _print_report(report: dict) -> None:
    baseline = report["baseline_summary"]
    print("footprint_whatif report")
    print(f"format: {report['format']}")
    print(f"generated_at: {report['generated_at']}")
    print(f"baseline: bridges={baseline['bridges']} "
          f"bridge_subtypes={_format_counts(baseline['bridge_by_subtype'])} "
          f"lens_observations={baseline['lens_observations']}")
    print("classification: SIMULATED")
    scenarios = report["scenarios"]
    if not scenarios:
        print("scenarios: none")
    for scenario in scenarios:
        print(f"scenario {scenario['id']} [SIMULATED]: {scenario['title']}")
        for assumption in scenario.get("assumptions", ()):
            print(f"  assumption: {assumption}")
        for row in scenario["matched"]:
            action = row["action"]
            field = next(key for key in action if key != "type")
            print(f"  action {action['type']} {field}={action[field]}: "
                  f"matched {row['matched']}")
        removed = scenario["removed"]
        deltas = scenario["deltas"]
        print(f"  removed: {removed['count']} bridges "
              f"({_format_counts(removed['by_subtype'])})")
        remaining = scenario["remaining_summary"]
        print(f"  remaining: bridges={remaining['bridges']} "
              f"lens_observations={remaining['lens_observations']}")
        bridge_delta = deltas["bridge_count"]
        lens_delta = deltas["lens_observation_count"]
        print(f"  delta bridges: {bridge_delta['before']} -> "
              f"{bridge_delta['after']} (removed {bridge_delta['removed']})")
        print(f"  delta lens observations: {lens_delta['before']} -> "
              f"{lens_delta['after']} (removed {lens_delta['removed']})")
        before = deltas["lens_by_id"]["before"]
        after = deltas["lens_by_id"]["after"]
        for lens_id in before:
            print(f"  lens {lens_id}: {before[lens_id]} -> {after[lens_id]}")
    print(f"caveat: {report['caveat']}")


def _command_validate(args: argparse.Namespace) -> int:
    counts = validate_whatif(args.root, now=args.now)
    if args.json:
        _print_json(counts)
    else:
        _print_validate(counts)
    return 0


def _command_list(args: argparse.Namespace) -> int:
    scenarios = list_scenarios(args.root, now=args.now)
    if args.json:
        _print_json({"scenarios": scenarios})
    else:
        _print_list(scenarios)
    return 0


def _command_report(args: argparse.Namespace) -> int:
    report = build_whatif_report(
        args.root, now=args.now, scenario_id=args.scenario)
    if args.json:
        _print_json(report)
    else:
        _print_report(report)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="footprint_whatif",
        description="Evaluate local Footprint What-If removal scenarios.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser(
        "validate", help="Validate Footprint What-If scenario files.")
    validate.add_argument("--root", default=".")
    validate.add_argument("--now", default=None, help="ISO timestamp override")
    validate.add_argument("--json", action="store_true")
    validate.set_defaults(handler=_command_validate)

    listing = subparsers.add_parser(
        "list", help="List local Footprint What-If scenarios.")
    listing.add_argument("--root", default=".")
    listing.add_argument("--now", default=None, help="ISO timestamp override")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(handler=_command_list)

    report = subparsers.add_parser(
        "report", help="Build the Footprint What-If report.")
    report.add_argument("--root", default=".")
    report.add_argument("--now", default=None, help="ISO timestamp override")
    report.add_argument("--scenario", default=None,
                        help="Evaluate only this scenario id")
    report.add_argument("--json", action="store_true")
    report.set_defaults(handler=_command_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except FootprintError as exc:
        print(f"footprint_whatif: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"footprint_whatif: error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
