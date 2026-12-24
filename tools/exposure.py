#!/usr/bin/env python3
"""Watchpost exposure CLI: collect, inspect and import exposure snapshots."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.exposure import (  # noqa: E402
    ExposureError,
    analyze_exposure,
    collect_and_save,
    config_template,
    exposure_report,
    load_exposure_config,
    load_latest_snapshots,
    normalize_snapshot,
    save_snapshot,
)

MAX_PRINT_ROWS = 20


def _print_json(document: object) -> None:
    print(json.dumps(document, indent=2, sort_keys=True))


def _print_rows(label: str, rows: list[dict]) -> None:
    print(f"{label}: {len(rows)}")
    for row in rows[:MAX_PRINT_ROWS]:
        print(f"  {row.get('level', 'info')} {row.get('target', '')}: "
              f"{row.get('detail', '')}")
    if len(rows) > MAX_PRINT_ROWS:
        print(f"  ... and {len(rows) - MAX_PRINT_ROWS} more")


def _print_report(report: dict) -> None:
    targets = report.get("targets") or {}
    print("exposure status")
    print(f"configured: {'yes' if report.get('configured') else 'no'}")
    print("targets: " + " ".join(
        f"{key}={len(targets.get(key) or [])}"
        for key in ("domains", "ips", "asns", "certs", "endpoints")))
    if report.get("snapshot_id"):
        print(f"snapshot: {report['snapshot_id']} "
              f"observed {report.get('snapshot_at', '')}")
    else:
        print("snapshot: none stored")
    summary = report.get("summary") or {}
    print("summary: " + " ".join(f"{key}={value}"
                                 for key, value in summary.items()))
    _print_rows("changes", report.get("changes") or [])
    _print_rows("findings", report.get("findings") or [])


def _command_status(args: argparse.Namespace) -> int:
    report = exposure_report(args.root, now=args.now)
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
    print(f"exposure collect ({mode}): {result['snapshot']['id']}")
    _print_report(result["report"])
    return 0


def _command_import(args: argparse.Namespace) -> int:
    path = Path(args.file)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        raise ExposureError(f"import: cannot read {args.file}") from None
    except ValueError:
        raise ExposureError("import: file is not valid JSON") from None
    snapshot = normalize_snapshot(raw, filename=args.file)
    config = load_exposure_config(args.root)
    previous_snapshots = load_latest_snapshots(args.root, 1)
    previous = previous_snapshots[0] if previous_snapshots else None
    save_snapshot(args.root, snapshot)
    report = analyze_exposure(config, snapshot, previous, now=args.now)
    if args.json:
        _print_json(report)
        return 0
    print(f"exposure import: stored {snapshot['id']}")
    _print_report(report)
    return 0


def _command_template(args: argparse.Namespace) -> int:
    _print_json(config_template())
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="exposure",
        description="Collect, inspect and import Watchpost exposure snapshots.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    status = subparsers.add_parser("status", help="Print the latest exposure report.")
    status.add_argument("--root", default=".")
    status.add_argument("--now", default=None, help="ISO timestamp override")
    status.add_argument("--json", action="store_true")
    status.set_defaults(handler=_command_status)

    collect = subparsers.add_parser("collect", help="Collect a fresh snapshot.")
    collect.add_argument("--root", default=".")
    collect.add_argument("--now", default=None, help="ISO timestamp override")
    collect.add_argument("--json", action="store_true")
    collect.add_argument("--dry-run", action="store_true", dest="dry_run")
    collect.set_defaults(handler=_command_collect)

    import_parser = subparsers.add_parser(
        "import", help="Import a snapshot JSON file and report against the "
                       "previous stored snapshot.")
    import_parser.add_argument("--file", required=True)
    import_parser.add_argument("--root", default=".")
    import_parser.add_argument("--now", default=None, help="ISO timestamp override")
    import_parser.add_argument("--json", action="store_true")
    import_parser.set_defaults(handler=_command_import)

    template = subparsers.add_parser(
        "template", help="Print a starter feeds/exposure.json config.")
    template.set_defaults(handler=_command_template)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except ExposureError as exc:
        print(f"exposure: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"exposure: error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())