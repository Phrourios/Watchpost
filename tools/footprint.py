#!/usr/bin/env python3
"""Watchpost Footprint CLI: validate, report, lenses and local imports."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.footprint import (  # noqa: E402
    FootprintError,
    build_report,
    load_principals,
    validate_footprint,
)
from watchpost.footprint_common import read_text  # noqa: E402
from watchpost.footprint_mobile import (  # noqa: E402
    parse_mobile_ndjson,
    serialize_mobile_ndjson,
)
from watchpost.footprint_purchases import (  # noqa: E402
    parse_purchases_text,
    serialize_purchases_csv,
)
from watchpost.store import write_text_atomic  # noqa: E402

MAX_PRINT_ROWS = 20
LENSES_API = "watchpost-footprint-lenses/1"


def _print_json(document: object) -> None:
    print(json.dumps(document, indent=2, sort_keys=True))


def _print_validate(counts: dict) -> None:
    print("footprint validate")
    print(f"principals: {counts['principals']}")
    print(f"compartments: {counts['compartments']}")
    print(f"rtb_catalog: {counts['rtb_catalog']}")
    print(f"mcc_rules: {counts['mcc_rules']}")
    print("mobile: " + ("configured" if counts["mobile_configured"] else "not configured")
          + f" records={counts['mobile_records']}")
    print("purchases: " + ("configured" if counts["purchases_configured"]
                           else "not configured")
          + f" rows={counts['purchase_rows']}")


def _print_report(report: dict) -> None:
    summary = report["summary"]
    print("footprint report")
    print(f"generated_at: {report['generated_at']}")
    print(f"principals: {summary['principals']} "
          f"compartments: {summary['compartments']} "
          f"nodes: {summary['nodes']} edges: {summary['edges']}")
    print(f"bridges: {summary['bridges']}")
    print(f"mobile: contacts={summary['mobile_contacts']} "
          f"catalog_matches={summary['mobile_catalog_matches']} "
          f"background_repeats={summary['mobile_background_repeats']}")
    print(f"purchases: rows={summary['purchase_rows']} "
          f"observations={summary['purchase_observations']} "
          f"travel_windows={summary['purchase_travel_windows']} "
          f"cadences={summary['purchase_cadences']} "
          f"security_stack={summary['purchase_security_stack']}")
    print(f"lens observations: {summary['lens_observations']}")
    bridges = report.get("bridges") or []
    if bridges:
        print(f"bridge rows (showing at most {MAX_PRINT_ROWS}):")
        for row in bridges[:MAX_PRINT_ROWS]:
            print(f"  CORRELATED {row['subtype']} {row['value']}: {row['basis']}")
        if len(bridges) > MAX_PRINT_ROWS:
            print(f"  ... and {len(bridges) - MAX_PRINT_ROWS} more")
    for lens in report.get("lenses") or []:
        print(f"  lens {lens['id']}: {lens['observation_count']} observations")
    print(f"caveat: {report['caveat']}")


def _print_lenses(lenses: list[dict]) -> None:
    print("footprint lenses")
    for lens in lenses:
        print(f"lens {lens['id']}: {lens['name']} ({lens['observation_count']} observations)")
        print(f"  scope: {lens['scope']}")
        print(f"  authority: {lens['authority']}")
        for obs in lens["observations"]:
            print(f"  {obs['label']} {obs['rule']}: {obs['summary']}")


def _print_shareable(shareable: dict) -> None:
    print("footprint shareable summary")
    print(f"api: {shareable['api']}")
    print(f"generated_at: {shareable['generated_at']}")
    counts = shareable["counts"]
    for key in sorted(counts):
        print(f"count {key}: {counts[key]}")
    for key in ("bridge_by_subtype", "mobile_categories", "purchase_rules",
                "lens_by_id"):
        values = shareable.get(key) or {}
        text = " ".join(f"{name}={values[name]}" for name in sorted(values))
        print(f"{key}: {text}")
    print(f"caveat: {shareable['caveat']}")


def _command_validate(args: argparse.Namespace) -> int:
    counts = validate_footprint(args.root)
    if args.json:
        _print_json(counts)
    else:
        _print_validate(counts)
    return 0


def _command_report(args: argparse.Namespace) -> int:
    report = build_report(args.root, now=args.now)
    if args.json:
        _print_json(report)
    else:
        _print_report(report)
    return 0


def _command_lenses(args: argparse.Namespace) -> int:
    report = build_report(args.root, now=args.now)
    document = {
        "api": LENSES_API,
        "generated_at": report["generated_at"],
        "lenses": report["lenses"],
        "caveat": report["caveat"],
    }
    if args.json:
        _print_json(document)
    else:
        _print_lenses(document["lenses"])
    return 0


def _command_summary(args: argparse.Namespace) -> int:
    report = build_report(args.root, now=args.now)
    shareable = report["shareable"]
    if args.json:
        _print_json(shareable)
    else:
        _print_shareable(shareable)
    return 0


def _read_import_file(path_text: str) -> str:
    path = Path(path_text)
    text = read_text(path, path_text)
    if text is None:
        raise FootprintError(f"{path_text}: cannot read file")
    return text


def _command_import_mobile(args: argparse.Namespace) -> int:
    principals = load_principals(args.root)
    text = _read_import_file(args.file)
    records = parse_mobile_ndjson(text, args.file, principals)
    target = Path(args.root) / "data" / "footprint" / "mobile_privacy.ndjson"
    write_text_atomic(target, serialize_mobile_ndjson(records))
    result = {
        "stored": "data/footprint/mobile_privacy.ndjson",
        "records": len(records),
        "apps": len({item.app for item in records}),
        "domains": len({item.domain for item in records}),
    }
    if args.json:
        _print_json(result)
    else:
        print(f"footprint import-mobile: stored {result['records']} records "
              f"from {result['apps']} apps and {result['domains']} domains")
    return 0


def _command_import_purchases(args: argparse.Namespace) -> int:
    principals = load_principals(args.root)
    text = _read_import_file(args.file)
    rows = parse_purchases_text(text, args.file, principals)
    target = Path(args.root) / "data" / "footprint" / "purchases.csv"
    write_text_atomic(target, serialize_purchases_csv(rows))
    result = {
        "stored": "data/footprint/purchases.csv",
        "rows": len(rows),
    }
    if args.json:
        _print_json(result)
    else:
        print(f"footprint import-purchases: stored {result['rows']} rows")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="footprint",
        description="Validate, inspect and analyze local Watchpost Footprint data.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate = subparsers.add_parser(
        "validate", help="Validate principals, catalogs and stored local imports.")
    validate.add_argument("--root", default=".")
    validate.add_argument("--json", action="store_true")
    validate.set_defaults(handler=_command_validate)

    report = subparsers.add_parser(
        "report", help="Build the local Footprint report.")
    report.add_argument("--root", default=".")
    report.add_argument("--now", default=None, help="ISO timestamp override")
    report.add_argument("--json", action="store_true")
    report.set_defaults(handler=_command_report)

    lenses = subparsers.add_parser(
        "lenses", help="Evaluate the five Adversary Lens rules.")
    lenses.add_argument("--root", default=".")
    lenses.add_argument("--now", default=None, help="ISO timestamp override")
    lenses.add_argument("--json", action="store_true")
    lenses.set_defaults(handler=_command_lenses)

    summary = subparsers.add_parser(
        "summary", help="Print the shareable summary with no raw personal values.")
    summary.add_argument("--root", default=".")
    summary.add_argument("--now", default=None, help="ISO timestamp override")
    summary.add_argument("--json", action="store_true")
    summary.set_defaults(handler=_command_summary)

    import_mobile = subparsers.add_parser(
        "import-mobile", help="Validate and store a local App Privacy Report NDJSON file.")
    import_mobile.add_argument("--root", default=".")
    import_mobile.add_argument("--file", required=True)
    import_mobile.add_argument("--json", action="store_true")
    import_mobile.set_defaults(handler=_command_import_mobile)

    import_purchases = subparsers.add_parser(
        "import-purchases", help="Validate and store a local purchase CSV or OFX-like file.")
    import_purchases.add_argument("--root", default=".")
    import_purchases.add_argument("--file", required=True)
    import_purchases.add_argument("--json", action="store_true")
    import_purchases.set_defaults(handler=_command_import_purchases)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except FootprintError as exc:
        print(f"footprint: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"footprint: error: {type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
