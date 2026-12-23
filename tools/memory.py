#!/usr/bin/env python3
"""Operational Memory CLI: snapshot board predictions, record outcomes, report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.memory import (  # noqa: E402
    MemoryError,
    load_outcomes,
    load_predictions,
    record_outcomes,
    report,
    snapshot_board,
)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        raise MemoryError(message)


def _load_json_file(path: Path, label: str):
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise MemoryError(f"{label} file not found: {path}") from None
    except UnicodeDecodeError:
        raise MemoryError(f"{label} file is not valid UTF-8: {path}") from None
    except OSError as exc:
        raise MemoryError(f"cannot read {label} file: {exc}") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise MemoryError(
            f"invalid JSON in {label} file at line {exc.lineno} "
            f"column {exc.colno}: {exc.msg}"
        ) from None


def _cmd_snapshot(args) -> int:
    root = Path(args.root)
    board_path = root / "data" / "board.json"
    if not board_path.is_file():
        raise MemoryError(f"board file not found: {board_path}")
    board = _load_json_file(board_path, "board")
    records = snapshot_board(root, board)
    total = len(load_predictions(root))
    print(f"memory: snapshot records={len(records)} total={total}")
    return 0


def _cmd_outcome(args) -> int:
    root = Path(args.root)
    path = Path(args.file)
    if not path.is_absolute() and not path.exists():
        candidate = root / path
        if candidate.exists():
            path = candidate
    payload = _load_json_file(path, "outcome")
    records = record_outcomes(root, payload)
    total = len(load_outcomes(root))
    print(f"memory: outcome records={len(records)} total={total}")
    return 0


def _cmd_report(args) -> int:
    result = report(Path(args.root), min_sample=args.min_sample)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    summary = result["summary"]
    print(
        "memory: report "
        f"predictions={summary['predictions']} "
        f"outcomes={summary['outcomes']} "
        f"compared={summary['compared']} "
        f"matched={summary['matched']} "
        f"mismatched={summary['mismatched']} "
        f"unmatched={summary['unmatched_outcomes']} "
        f"corrections={summary['corrections']} "
        f"min_sample={summary['min_validation_sample']} "
        f"status={summary['validation_status']} "
        f"accuracy_claim={str(summary['accuracy_claim']).lower()}"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="memory", description="Watchpost Operational Memory")
    sub = parser.add_subparsers(dest="command", required=True)

    snap = sub.add_parser("snapshot", help="snapshot predictions from board.json")
    snap.add_argument("--root", default=".", help="Watchpost root directory")
    snap.set_defaults(func=_cmd_snapshot)

    outcome = sub.add_parser("outcome", help="record one outcome or an array")
    outcome.add_argument("--root", default=".", help="Watchpost root directory")
    outcome.add_argument("--file", required=True, help="outcome JSON file")
    outcome.set_defaults(func=_cmd_outcome)

    rep = sub.add_parser("report", help="compare predictions with outcomes")
    rep.add_argument("--root", default=".", help="Watchpost root directory")
    rep.add_argument("--json", action="store_true", help="print JSON")
    rep.add_argument(
        "--min-sample",
        type=int,
        default=20,
        help="minimum compared outcomes before validation can advance",
    )
    rep.set_defaults(func=_cmd_report)

    try:
        args = parser.parse_args(argv)
        return args.func(args)
    except MemoryError as exc:
        print(f"memory: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # keep error output free of tracebacks and secrets
        print(f"memory: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
