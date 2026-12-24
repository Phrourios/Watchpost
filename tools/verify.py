#!/usr/bin/env python3
"""Watchpost verify CLI: probe declared targets, inspect runs and drift."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.verify import (  # noqa: E402
    VerifyError,
    collect_and_save,
    config_template,
    verify_report,
)

MAX_PRINT_ROWS = 20


def _print_json(document: object) -> None:
    print(json.dumps(document, indent=2, sort_keys=True))


def _print_rows(label: str, rows: list[dict]) -> None:
    print(f"{label}: {len(rows)}")
    for row in rows[:MAX_PRINT_ROWS]:
        level = row.get("level", "info")
        kind = row.get("type")
        middle = f"{level} {kind}" if kind else level
        print(f"  {middle} {row.get('target', '')}: {row.get('detail', '')}")
    if len(rows) > MAX_PRINT_ROWS:
        print(f"  ... and {len(rows) - MAX_PRINT_ROWS} more")


def _print_report(report: dict) -> None:
    targets = report.get("targets") or {}
    print("verify status")
    print(f"configured: {'yes' if report.get('configured') else 'no'}")
    print(f"targets: {targets.get('count', 0)}"
          + (f" ({', '.join(targets.get('ids') or [])})" if targets.get("ids") else ""))
    if report.get("run_id"):
        print(f"run: {report['run_id']} observed {report.get('run_at', '')}")
        if report.get("previous_run_id"):
            print(f"compared with: {report['previous_run_id']}")
    else:
        print("run: none stored")
    summary = report.get("summary") or {}
    print("summary: " + " ".join(f"{key}={value}" for key, value in summary.items()))
    _print_rows("changes", report.get("changes") or [])
    _print_rows("findings", report.get("findings") or [])


def _command_status(args: argparse.Namespace) -> int:
    report = verify_report(args.root, now=args.now)
    if args.json:
        _print_json(report)
    else:
        _print_report(report)
    return 0


def _command_collect(args: argparse.Namespace) -> int:
    result = collect_and_save(args.root, now=args.now, dry_run=args.dry_run)
    if args.json:
        _print_json(result["report"])
        return 0
    mode = "dry run, not saved" if args.dry_run else "saved"
    print(f"verify collect ({mode}): {result['run']['id']}")
    _print_report(result["report"])
    return 0


def _command_template(args: argparse.Namespace) -> int:
    _print_json(config_template())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify",
        description="Probe declared Watchpost targets and inspect drift.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    status = subparsers.add_parser("status", help="Print the latest verify report.")
    status.add_argument("--root", default=".")
    status.add_argument("--now", default=None, help="ISO timestamp override")
    status.add_argument("--json", action="store_true")
    status.set_defaults(handler=_command_status)

    collect = subparsers.add_parser("collect", help="Probe every declared target.")
    collect.add_argument("--root", default=".")
    collect.add_argument("--now", default=None, help="ISO timestamp override")
    collect.add_argument("--json", action="store_true")
    collect.add_argument("--dry-run", action="store_true", dest="dry_run")
    collect.set_defaults(handler=_command_collect)

    template = subparsers.add_parser(
        "template", help="Print a starter feeds/verify.json config.")
    template.set_defaults(handler=_command_template)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except VerifyError as exc:
        print(f"verify: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"verify: error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())