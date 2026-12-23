#!/usr/bin/env python3
"""Historical backtest CLI for Watchpost Operational Memory."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.backtest import (  # noqa: E402
    BacktestError,
    run_backtest,
    save_backtest,
)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise BacktestError(message)


def _cmd_run(args) -> int:
    root = Path(args.root)
    result = run_backtest(
        root,
        as_of=args.as_of,
        min_sample=args.min_sample,
        min_bin_sample=args.min_bin_sample,
    )
    saved_path = None
    if args.save:
        saved_path = save_backtest(root, result)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    summary = result["summary"]
    print(
        "backtest: run "
        f"id={result['id']} "
        f"predictions={summary['predictions']} "
        f"outcomes={summary['outcomes']} "
        f"compared={summary['compared']} "
        f"matched={summary['matched']} "
        f"mismatched={summary['mismatched']} "
        f"skipped_lookahead={summary['skipped_lookahead']} "
        f"unmatched={summary['unmatched_outcomes']} "
        f"corrections={summary['corrections']} "
        f"min_sample={summary['min_validation_sample']} "
        f"status={summary['validation_status']} "
        f"calibration={summary['calibration_status']} "
        f"accuracy_claim={str(summary['accuracy_claim']).lower()}"
    )
    if saved_path is not None:
        print(f"backtest: saved {saved_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="backtest", description="Watchpost historical backtesting")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run a historical backtest")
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
        help="minimum calibrated comparisons before calibration can advance",
    )
    run.add_argument(
        "--min-bin-sample",
        type=int,
        default=20,
        help="minimum compared rows per confidence bin before bin observation",
    )
    run.add_argument("--json", action="store_true", help="print full JSON result")
    run.add_argument(
        "--save",
        action="store_true",
        help="save the result under data/memory/backtests/<id>.json",
    )
    run.set_defaults(func=_cmd_run)

    try:
        args = parser.parse_args(argv)
        return args.func(args)
    except BacktestError as exc:
        print(f"backtest: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # keep errors free of tracebacks and secrets
        print(f"backtest: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
