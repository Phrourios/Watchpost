#!/usr/bin/env python3
"""Spread calibration report CLI for Watchpost Operational Memory."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.calibrate import CalibrationError, run_calibration  # noqa: E402


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise CalibrationError(message)


def _fraction_text(value) -> str:
    return "null" if value is None else json.dumps(value)


def _cmd_run(args) -> int:
    result = run_calibration(
        Path(args.root),
        as_of=args.as_of,
        min_sample=args.min_sample,
    )
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    summary = result["summary"]
    coverage = summary["coverage"]
    print(
        "calibrate: run "
        f"id={result['id']} "
        f"predictions={summary['predictions']} "
        f"outcomes={summary['outcomes']} "
        f"compared={summary['compared']} "
        f"matched={summary['matched']} "
        f"mismatched={summary['mismatched']} "
        f"skipped_lookahead={summary['skipped_lookahead']} "
        f"unmatched={summary['unmatched_outcomes']} "
        f"min_sample={summary['min_sample']} "
        f"status={summary['status']} "
        f"observed_match_fraction="
        f"{_fraction_text(summary['observed_match_fraction'])} "
        f"covered={coverage['covered']} "
        f"partial={coverage['partial']} "
        f"coverage_fraction={_fraction_text(coverage['coverage_fraction'])} "
        f"accuracy_claim={str(summary['accuracy_claim']).lower()}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(
        prog="calibrate",
        description="Watchpost spread calibration report",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="build a spread calibration report")
    run.add_argument("--root", default=".", help="Watchpost root directory")
    run.add_argument(
        "--as-of",
        default=None,
        help="ISO-8601 cutoff timestamp for predictions and outcomes",
    )
    run.add_argument(
        "--min-sample",
        type=int,
        default=20,
        help="minimum compared spread rows before rates are reported",
    )
    run.add_argument("--json", action="store_true", help="print full JSON result")
    run.set_defaults(func=_cmd_run)

    try:
        args = parser.parse_args(argv)
        return args.func(args)
    except CalibrationError as exc:
        print(f"calibrate: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # keep errors free of tracebacks and secrets
        print(f"calibrate: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
