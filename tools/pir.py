#!/usr/bin/env python3
"""Validate and evaluate Watchpost PIRs and Indicators & Warnings.

Reads ``<root>/feeds/pirs.json``, ``<root>/feeds/admiralty.csv`` (optional),
``<root>/data/board.json`` and ``<root>/data/health/*.jsonl``. The report
command requires board.json and exits 1 with a clear error when it is missing;
run ``python3 board.py --root <root>`` first. No network call is made.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.pir import (  # noqa: E402
    PirError,
    pir_report,
    validate_pir_config,
)


def _print_json(document: object) -> None:
    print(json.dumps(document, indent=2, sort_keys=True))


def _print_report(report: dict) -> None:
    summary = report["summary"]
    print(f"PIR report checked_at={report['checked_at']}")
    print(
        "summary: "
        + " ".join(
            f"{key}={summary[key]}"
            for key in (
                "pirs", "yes", "no", "unknown", "indicators",
                "indicators_yes", "indicators_no", "indicators_unknown",
                "elevations", "alerts", "disagreements",
            )
        )
    )
    for pir in report["pirs"]:
        print(
            f"{pir['id']} [{pir['status']}] priority={pir['priority']} "
            f"grade={pir['grade']['label']} elevated={'yes' if pir['elevated'] else 'no'} "
            f"{pir['title']}"
        )
        print(f"  {pir['evidence_line']}")
        for gap in pir["collection_gaps"][:5]:
            print(f"  gap: {gap['source'] or 'unknown'} {gap['reason']}: {gap['detail']}")
    if report["elevations"]:
        print(f"elevations: {len(report['elevations'])}")
        for elevation in report["elevations"]:
            print(
                f"  {elevation['id']} domains={','.join(elevation['domains'])} "
                f"indicators={','.join(elevation['indicator_ids'])} "
                f"{elevation['detail']}"
            )
    if report["alerts"]:
        print(f"alerts: {len(report['alerts'])}")
        for alert in report["alerts"]:
            print(
                f"  {alert['kind']} {alert['status']} "
                f"{alert['source_type']}={alert['source']} state={alert['state']} "
                f"last_seen={alert['last_seen'] or 'never'} grade={alert['grade']['label']}"
            )
    if report["disagreements"]:
        print(f"disagreements: {len(report['disagreements'])}")
        for card in report["disagreements"]:
            print(f"  {card['id']} {card['summary']}")
    print(f"caveat: {report['caveat']}")


def _command_validate(args: argparse.Namespace) -> int:
    result = validate_pir_config(args.root)
    if args.json:
        _print_json(result)
    else:
        print(
            f"pir: ok: pirs={result['pirs']} sirs={result['sirs']} "
            f"indicators={result['indicators']} grade_rows={result['grade_rows']}"
        )
    return 0


def _command_report(args: argparse.Namespace) -> int:
    report = pir_report(args.root, now=args.now)
    if args.json:
        _print_json(report)
    else:
        _print_report(report)
    return 0


def _add_report_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--root", default=".")
    parser.add_argument("--now", default=None, help="ISO timestamp override")
    parser.add_argument("--json", action="store_true")
    parser.set_defaults(handler=_command_report)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pir",
        description="Validate and evaluate Watchpost PIRs and indicators.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser(
        "validate", help="Validate feeds/pirs.json and feeds/admiralty.csv.")
    validate.add_argument("--root", default=".")
    validate.add_argument("--json", action="store_true")
    validate.set_defaults(handler=_command_validate)

    report = subparsers.add_parser("report", help="Evaluate every PIR.")
    _add_report_options(report)

    evaluate = subparsers.add_parser(
        "evaluate", help="Evaluate every PIR (alias of report).")
    _add_report_options(evaluate)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except PirError as exc:
        print(f"pir: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # keep error output free of tracebacks and secrets
        print(f"pir: error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
