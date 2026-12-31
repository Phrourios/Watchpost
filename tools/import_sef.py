#!/usr/bin/env python3
"""Validate and import SEF 1.0 records into Watchpost storage.

Files come from data/inbox/sef/*.json under the root and from repeated
--file PATH arguments. Accepted records are deduplicated by the SHA-256 of
their RFC 8785 canonical JSON and stored in data/sef/records.jsonl. Rejected
files are quarantined in data/sef/rejected.jsonl with a label and reason.
Directories are created only when something is written.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.inventory import InventoryError, load_inventory  # noqa: E402
from watchpost.sef import (  # noqa: E402
    MAX_REJECT_REASON,
    SefError,
    inbox_dir,
    load_rejected_rows,
    load_stored_records,
    parse_json,
    record_sha256,
    report,
    row_for_record,
    validate_record,
    write_records,
    write_rejections,
)


def _label(path: Path) -> str:
    name = path.name or "file"
    cleaned = "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in name)
    return cleaned.strip() or "file"


def _inbox_files(root: Path) -> list[tuple[Path, str, bool]]:
    directory = inbox_dir(root)
    if not directory.exists():
        return []
    if not directory.is_dir():
        raise SefError("inbox path is not a directory: data/inbox/sef")
    files = []
    for path in sorted(directory.iterdir(), key=lambda item: item.name):
        if not path.is_file():
            continue
        if path.name.startswith(".") or path.suffix.lower() != ".json":
            continue
        files.append((path, _label(path), False))
    return files


def _explicit_files(paths) -> list[tuple[Path, str, bool]]:
    files = []
    for raw in paths or ():
        path = Path(raw)
        label = _label(path)
        if not path.exists():
            raise SefError(f"input file not found: {label}")
        if not path.is_file():
            raise SefError(f"input path is not a file: {label}")
        files.append((path, label, True))
    return files


def _load_document(path: Path, label: str, explicit: bool):
    try:
        data = path.read_bytes()
    except OSError:
        if explicit:
            raise SefError(f"cannot read file: {label}") from None
        return None, "cannot read file"
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None, "not valid UTF-8"
    try:
        return parse_json(text), None
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}"
    except ValueError as exc:
        return None, f"invalid JSON: {exc}"


def run_import(root=".", files=None, inventory=None) -> dict:
    """Import inbox and explicit SEF files under root, returning a summary."""
    root_path = Path(root)
    candidates = _inbox_files(root_path) + _explicit_files(files)
    if inventory is None:
        try:
            inventory = load_inventory(root_path)
        except InventoryError as exc:
            raise SefError(f"inventory: {exc}") from None

    records_by_sha: dict[str, dict] = {}
    for row in load_stored_records(root_path):
        rebuilt = row_for_record(row["record"], row["source"], inventory)
        records_by_sha[rebuilt["sha256"]] = rebuilt

    rejected_map = {
        (row["file"], row["reason"]): row for row in load_rejected_rows(root_path)
    }

    processed = 0
    added = 0
    duplicates = 0
    rejected_run = 0
    new_rejections = False

    for path, label, explicit in candidates:
        processed += 1
        document, reason = _load_document(path, label, explicit)
        if reason is None:
            errors = validate_record(document)
            if errors:
                reason = "; ".join(errors)[:MAX_REJECT_REASON]
        if reason is not None:
            rejected_run += 1
            key = (label, reason)
            if key not in rejected_map:
                rejected_map[key] = {"file": label, "reason": reason}
                new_rejections = True
            continue
        try:
            digest = record_sha256(document)
        except (TypeError, ValueError) as exc:
            rejected_run += 1
            reason = f"cannot hash record: {exc}"[:MAX_REJECT_REASON]
            key = (label, reason)
            if key not in rejected_map:
                rejected_map[key] = {"file": label, "reason": reason}
                new_rejections = True
            continue
        if digest in records_by_sha:
            duplicates += 1
            continue
        records_by_sha[digest] = row_for_record(document, label, inventory)
        added += 1

    if added:
        write_records(root_path, list(records_by_sha.values()))
    if new_rejections:
        write_rejections(root_path, list(rejected_map.values()))

    summary = report(root_path, inventory)
    summary["files"] = processed
    summary["new_records"] = added
    summary["duplicates"] = duplicates
    summary["rejected_this_run"] = rejected_run
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate and import SEF 1.0 records into Watchpost."
    )
    parser.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    parser.add_argument(
        "--file",
        action="append",
        dest="files",
        default=[],
        metavar="PATH",
        help="SEF JSON file to import (repeatable); the inbox is also scanned",
    )
    args = parser.parse_args(argv)
    try:
        summary = run_import(args.root, files=args.files)
    except SefError as exc:
        print(f"import_sef: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"import_sef: error: {exc.strerror or exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
