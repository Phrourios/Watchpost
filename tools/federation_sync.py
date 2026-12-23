#!/usr/bin/env python3
"""Push, pull and inspect Watchpost federation peers over HTTP.

Push exports a signed bundle from stored events and posts it to a peer inbox.
Pull fetches a peer bundle, verifies it with the key ring and imports into the
quarantine inbox. Status reports the registry state without secrets.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost import transport  # noqa: E402
from watchpost.federation import FederationError  # noqa: E402
from watchpost.federation_keys import KeyRingError  # noqa: E402


def _cmd_push(args) -> int:
    result = transport.export_and_push(
        args.root,
        args.peer,
        source=args.source,
        since=args.since,
        until=args.until,
        category=args.category,
        domain=args.domain,
        all_public=args.all_public,
        entity_type=args.entity_type,
        include_tags=args.include_tags,
        include_titles=args.include_titles,
        include_location=args.include_location,
        timeout=args.timeout,
    )
    response = result["response"]
    extras = []
    for key in ("added", "updated", "inbox_total"):
        if key in response:
            extras.append(f"{key}={response[key]}")
    suffix = f" ({' '.join(extras)})" if extras else ""
    print(
        f"federation-sync: pushed {result['count']} records to {result['peer']} "
        f"as {result['key_id']} (status={result['status']}){suffix}"
    )
    return 0


def _cmd_pull(args) -> int:
    result = transport.fetch_bundle(args.root, args.peer, timeout=args.timeout)
    print(
        f"federation-sync: pulled {result['count']} records from {result['peer']} "
        f"(added={result['added']} updated={result['updated']} "
        f"inbox={result['inbox_total']})"
    )
    return 0


def _format_scalar(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "none"
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, list) and all(
        isinstance(item, (str, int, float, bool)) for item in value
    ):
        return ", ".join(_format_scalar(item) for item in value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def _cmd_status(args) -> int:
    report = transport.status_summary(args.root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    for key in sorted(report):
        print(f"{key}: {_format_scalar(report[key])}")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="federation-sync",
        description="Push, pull and inspect Watchpost federation peers.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    push = sub.add_parser("push", help="Export selected events and push a signed bundle.")
    push.add_argument("--root", default=".", help="Watchpost root directory")
    push.add_argument("--peer", required=True, help="Configured peer name")
    push.add_argument("--source", default=None, help="Event source selector")
    push.add_argument("--since", default=None, help="Inclusive UTC lower bound")
    push.add_argument("--until", default=None, help="Inclusive UTC upper bound")
    push.add_argument("--category", default=None, help="Event category selector")
    push.add_argument("--domain", default=None, help="Event domain selector")
    push.add_argument(
        "--all-public", action="store_true", help="Select all public events"
    )
    push.add_argument(
        "--entity-type",
        action="append",
        default=None,
        metavar="TYPE",
        help="Entity type to keep (cve, domain, ip, hash, url); repeatable",
    )
    push.add_argument("--include-tags", action="store_true", help="Include sanitized tags")
    push.add_argument(
        "--include-titles", action="store_true", help="Include sanitized titles"
    )
    push.add_argument(
        "--include-location", action="store_true", help="Include valid coordinates"
    )
    push.add_argument(
        "--timeout",
        type=float,
        default=transport.DEFAULT_TIMEOUT,
        metavar="N",
        help="Request timeout in seconds (0.1 to 60)",
    )
    push.set_defaults(handler=_cmd_push)

    pull = sub.add_parser("pull", help="Fetch, verify and import a peer bundle.")
    pull.add_argument("--root", default=".", help="Watchpost root directory")
    pull.add_argument("--peer", required=True, help="Configured peer name")
    pull.add_argument(
        "--timeout",
        type=float,
        default=transport.DEFAULT_TIMEOUT,
        metavar="N",
        help="Request timeout in seconds (0.1 to 60)",
    )
    pull.set_defaults(handler=_cmd_pull)

    status = sub.add_parser("status", help="Show federation registry status.")
    status.add_argument("--root", default=".", help="Watchpost root directory")
    status.add_argument("--json", action="store_true", help="Print JSON status")
    status.set_defaults(handler=_cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (transport.TransportError, KeyRingError, FederationError) as exc:
        print(f"federation-sync: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"federation-sync: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
