#!/usr/bin/env python3
"""Export, inspect and import Watchpost federation bundles.

Bundles are local JSON files. This tool has no network transport. Export reads
stored events, keeps only public events and applies explicit selectors. Import
writes to the quarantine inbox only and never modifies event or feed data.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost import store  # noqa: E402
from watchpost.federation import (  # noqa: E402
    DEFAULT_ENTITY_TYPES,
    FederationError,
    _format_utc,
    _parse_iso,
    build_bundle,
    import_bundle,
    validate_bundle,
)
from watchpost.federation_keys import (  # noqa: E402
    KeyRingError,
    generate_key,
    import_key,
    load_registry,
    resolve_key,
    revoke_key,
    rotate_key,
    status_report,
)
from watchpost.schema import DOMAINS  # noqa: E402


def _read_key_file(path: str) -> bytes:
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except FileNotFoundError:
        raise FederationError(f"key file not found: {path}") from None
    except OSError:
        raise FederationError(f"cannot read key file: {path}") from None
    if not data:
        raise FederationError(f"key file is empty: {path}")
    return data


def _read_bundle_file(path: str):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except FileNotFoundError:
        raise FederationError(f"bundle file not found: {path}") from None
    except IsADirectoryError:
        raise FederationError(f"bundle path is a directory: {path}") from None
    except UnicodeDecodeError:
        raise FederationError(f"bundle file is not valid UTF-8: {path}") from None
    except OSError:
        raise FederationError(f"cannot read bundle file: {path}") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise FederationError(
            f"bundle file is not valid JSON: {path}: {exc.msg}"
        ) from None


def _load_events(root: str) -> list:
    path = Path(root) / "data" / "events.jsonl"
    if not path.exists():
        raise FederationError("data/events.jsonl: file not found")
    try:
        events, _rejected = store.read_jsonl(path)
    except OSError:
        raise FederationError("data/events.jsonl: cannot read events file") from None
    return events


def _select_events(events, args) -> list:
    since_dt = _parse_iso(args.since, "--since") if args.since is not None else None
    until_dt = _parse_iso(args.until, "--until") if args.until is not None else None
    if args.source is not None and not args.source.strip():
        raise FederationError("--source must not be empty")
    if args.category is not None and not args.category.strip():
        raise FederationError("--category must not be empty")
    if args.domain is not None and args.domain not in DOMAINS:
        raise FederationError("--domain must be one of cyber, geo, net, sensor")

    selected = []
    for event in events:
        if args.source is not None and event.get("source") != args.source:
            continue
        if args.category is not None and event.get("category") != args.category:
            continue
        if args.domain is not None and event.get("domain") != args.domain:
            continue
        if since_dt is not None or until_dt is not None:
            raw_ts = event.get("ts")
            try:
                ts_dt = _parse_iso(raw_ts, "ts")
            except FederationError:
                continue
            if since_dt is not None and ts_dt < since_dt:
                continue
            if until_dt is not None and ts_dt > until_dt:
                continue
        selected.append(event)
    return selected


def _write_bundle_file(path: str, bundle: dict) -> None:
    out = Path(path)
    try:
        store.write_json_atomic(out, bundle)
        os.chmod(out, 0o600)
    except OSError:
        raise FederationError(f"cannot write output file: {path}") from None


def _resolve_export_key(root, key_id) -> bytes:
    key = resolve_key(root, key_id)
    registry = load_registry(root)
    entry = registry["keys"].get(key_id)
    if entry is None:
        raise KeyRingError(f"unknown key id: {key_id}")
    if entry["status"] != "active":
        raise KeyRingError(
            f"key is not active for export: {key_id} (status {entry['status']})"
        )
    return key


def _resolve_bundle_key(root, data, key_file):
    if key_file is not None:
        return _read_key_file(key_file)
    if isinstance(data, Mapping):
        auth = data.get("auth")
        if isinstance(auth, Mapping) and "key_id" in auth:
            return resolve_key(root, auth["key_id"])
    return None


def _cmd_export(args) -> int:
    if not (
        args.all_public
        or args.source is not None
        or args.since is not None
        or args.until is not None
        or args.category is not None
        or args.domain is not None
    ):
        raise FederationError(
            "specify at least one selector (--source, --since, --until, --category, "
            "--domain) or --all-public"
        )
    key_id = None
    if args.key_id is not None:
        key = _resolve_export_key(args.root, args.key_id)
        key_id = args.key_id
    elif args.key_file is not None:
        key = _read_key_file(args.key_file)
    else:
        key = None
    events = _load_events(args.root)
    selected = _select_events(events, args)
    entity_types = tuple(args.entity_type) if args.entity_type else DEFAULT_ENTITY_TYPES
    bundle = build_bundle(
        selected,
        peer=args.peer,
        generated_at=_format_utc(datetime.now(timezone.utc)),
        entity_types=entity_types,
        include_tags=args.include_tags,
        include_titles=args.include_titles,
        include_location=args.include_location,
        key=key,
        key_id=key_id,
    )
    _write_bundle_file(args.out, bundle)
    print(f"federation: exported {bundle['count']} records to {args.out}")
    return 0


def _cmd_inspect(args) -> int:
    data = _read_bundle_file(args.bundle)
    key = _resolve_bundle_key(args.root, data, args.key_file)
    validated = validate_bundle(data, key=key)
    authenticated = "auth" in validated
    summary = {
        "format": validated["format"],
        "peer": validated["peer"],
        "generated_at": validated["generated_at"],
        "count": validated["count"],
        "checksum": validated["checksum"],
        "authenticated": authenticated,
    }
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(f"format: {summary['format']}")
        print(f"peer: {summary['peer']}")
        print(f"generated_at: {summary['generated_at']}")
        print(f"count: {summary['count']}")
        print(f"checksum: {summary['checksum']}")
        print(f"authenticated: {'true' if authenticated else 'false'}")
    return 0


def _cmd_import(args) -> int:
    data = _read_bundle_file(args.bundle)
    key = _resolve_bundle_key(args.root, data, args.key_file)
    result = import_bundle(args.root, data, key=key)
    print(
        f"federation: imported {result['count']} records "
        f"(added={result['added']} updated={result['updated']} "
        f"inbox={result['inbox_total']})"
    )
    return 0


def _print_key_summary(summary) -> None:
    print(
        f"federation: key {summary['id']} status={summary['status']} "
        f"fingerprint={summary['fingerprint']}"
    )


def _cmd_keygen(args) -> int:
    summary = generate_key(args.root, args.key_id, peer=args.peer, local=args.local)
    _print_key_summary(summary)
    return 0


def _cmd_key_import(args) -> int:
    summary = import_key(
        args.root, args.key_id, args.file, peer=args.peer, local=args.local
    )
    _print_key_summary(summary)
    return 0


def _cmd_key_rotate(args) -> int:
    summary = rotate_key(args.root, args.new_key_id)
    _print_key_summary(summary)
    return 0


def _cmd_key_revoke(args) -> int:
    summary = revoke_key(args.root, args.key_id)
    line = f"federation: key {summary['id']} status={summary['status']}"
    if summary.get("fingerprint") is not None:
        line += f" fingerprint={summary['fingerprint']}"
    print(line)
    return 0


def _cmd_keys(args) -> int:
    report = status_report(args.root)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0
    local_peer = report["local_peer"] if report["local_peer"] is not None else "-"
    local_key = report["local_key_id"] if report["local_key_id"] is not None else "-"
    print(f"local_peer: {local_peer}")
    print(f"local_key_id: {local_key}")
    for item in report["keys"]:
        peer = item["peer"] if item["peer"] is not None else "-"
        fingerprint = item["fingerprint"] if item["fingerprint"] is not None else "-"
        has_file = "true" if item["has_file"] else "false"
        print(
            f"key {item['id']}: status={item['status']} "
            f"created_at={item['created_at']} peer={peer} "
            f"fingerprint={fingerprint} has_file={has_file}"
        )
    for item in report["peers"]:
        inbox = item["inbox_url"] if item["inbox_url"] is not None else "-"
        bundle = item["bundle_url"] if item["bundle_url"] is not None else "-"
        token = "true" if item["token_configured"] else "false"
        key_ids = ",".join(item["key_ids"]) if item["key_ids"] else "-"
        print(
            f"peer {item['name']}: inbox_url={inbox} bundle_url={bundle} "
            f"token_configured={token} key_ids={key_ids}"
        )
    return 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="federation",
        description=(
            "Export, inspect and import local Watchpost federation bundles, "
            "and manage the peer keyring."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    export_parser = sub.add_parser(
        "export", help="Build a sanitized bundle from stored events."
    )
    export_parser.add_argument("--root", default=".", help="Watchpost root directory")
    export_parser.add_argument("--peer", required=True, help="Peer name for the bundle")
    export_parser.add_argument("--out", required=True, help="Output bundle path")
    export_parser.add_argument("--source", default=None, help="Event source selector")
    export_parser.add_argument("--since", default=None, help="Inclusive UTC lower bound")
    export_parser.add_argument("--until", default=None, help="Inclusive UTC upper bound")
    export_parser.add_argument("--category", default=None, help="Event category selector")
    export_parser.add_argument("--domain", default=None, help="Event domain selector")
    export_parser.add_argument(
        "--all-public", action="store_true", help="Select all public events"
    )
    export_parser.add_argument(
        "--entity-type",
        action="append",
        default=None,
        metavar="TYPE",
        help="Entity type to keep (cve, domain, ip, hash, url); repeatable",
    )
    export_parser.add_argument(
        "--include-tags", action="store_true", help="Include sanitized tags"
    )
    export_parser.add_argument(
        "--include-titles", action="store_true", help="Include sanitized titles"
    )
    export_parser.add_argument(
        "--include-location", action="store_true", help="Include valid coordinates"
    )
    export_keys = export_parser.add_mutually_exclusive_group()
    export_keys.add_argument("--key-file", default=None, help="HMAC key file path")
    export_keys.add_argument(
        "--key-id", default=None, help="Keyring key id used to sign the bundle"
    )
    export_parser.set_defaults(handler=_cmd_export)

    inspect_parser = sub.add_parser(
        "inspect", help="Validate a bundle and print a summary."
    )
    inspect_parser.add_argument("bundle", help="Bundle JSON path")
    inspect_parser.add_argument("--root", default=".", help="Watchpost root directory")
    inspect_parser.add_argument("--key-file", default=None, help="HMAC key file path")
    inspect_parser.add_argument(
        "--json", action="store_true", help="Print a JSON summary"
    )
    inspect_parser.set_defaults(handler=_cmd_inspect)

    import_parser = sub.add_parser(
        "import", help="Validate a bundle and import records into the quarantine inbox."
    )
    import_parser.add_argument("bundle", help="Bundle JSON path")
    import_parser.add_argument("--root", default=".", help="Watchpost root directory")
    import_parser.add_argument("--key-file", default=None, help="HMAC key file path")
    import_parser.set_defaults(handler=_cmd_import)

    keygen_parser = sub.add_parser(
        "keygen", help="Generate a shared key in the local keyring."
    )
    keygen_parser.add_argument("--root", default=".", help="Watchpost root directory")
    keygen_parser.add_argument("--key-id", required=True, help="New key id")
    keygen_parser.add_argument("--peer", default=None, help="Peer associated with the key")
    keygen_parser.add_argument(
        "--local", action="store_true", help="Set this key as the local signing key"
    )
    keygen_parser.set_defaults(handler=_cmd_keygen)

    key_import_parser = sub.add_parser(
        "key-import", help="Import an external shared key file into the keyring."
    )
    key_import_parser.add_argument("--root", default=".", help="Watchpost root directory")
    key_import_parser.add_argument("--key-id", required=True, help="Key id to register")
    key_import_parser.add_argument("--file", required=True, help="External key file path")
    key_import_parser.add_argument("--peer", default=None, help="Peer associated with the key")
    key_import_parser.add_argument(
        "--local", action="store_true", help="Set this key as the local signing key"
    )
    key_import_parser.set_defaults(handler=_cmd_key_import)

    key_rotate_parser = sub.add_parser(
        "key-rotate", help="Create a new local key and retire the old local key."
    )
    key_rotate_parser.add_argument("--root", default=".", help="Watchpost root directory")
    key_rotate_parser.add_argument("--new-key-id", required=True, help="New local key id")
    key_rotate_parser.set_defaults(handler=_cmd_key_rotate)

    key_revoke_parser = sub.add_parser(
        "key-revoke", help="Revoke a peer key in the local keyring."
    )
    key_revoke_parser.add_argument("--root", default=".", help="Watchpost root directory")
    key_revoke_parser.add_argument("--key-id", required=True, help="Key id to revoke")
    key_revoke_parser.set_defaults(handler=_cmd_key_revoke)

    keys_parser = sub.add_parser(
        "keys", help="Show keyring and peer status without secret material."
    )
    keys_parser.add_argument("--root", default=".", help="Watchpost root directory")
    keys_parser.add_argument("--json", action="store_true", help="Print JSON")
    keys_parser.set_defaults(handler=_cmd_keys)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (FederationError, KeyRingError) as exc:
        print(f"federation: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"federation: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
