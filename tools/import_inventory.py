#!/usr/bin/env python3
"""Import existing inventory into Watchpost canonical feeds files.

Accepts either:

- JSON: an object with ``assets`` and/or ``dependencies`` lists. Asset fields
  match ``feeds/assets.csv`` (including the optional ``packages``, ``cpes``
  and ``asns`` columns); multi-valued fields accept a JSON list or a
  string separated by ``|`` or ``,``. Dependency fields match
  ``feeds/dependencies.csv`` (``from``/``to`` or ``from_id``/``to_id``).
- Canonical CSV: a file whose header matches the legacy or extended
  ``feeds/assets.csv`` header or ``feeds/dependencies.csv``. The header is
  detected from the first non-comment row.

Default mode merges into ``root/feeds/assets.csv`` and
``root/feeds/dependencies.csv``: new IDs or edges are added, identical rows
are skipped and a differing row with the same key is an ``InventoryError``
conflict. ``--replace`` replaces the asset set and/or dependency set supplied
by the input before validating and writing. ``--source`` supplies the source
label for records that omit it or leave it blank (default
``import:<input filename>``). ``--dry-run`` validates and prints counts
without writing.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.inventory import (  # noqa: E402
    ASSET_HEADER,
    ASSET_HEADER_EXTENDED,
    DEPENDENCY_HEADER,
    Inventory,
    InventoryError,
    _parse_assets,
    _parse_dependencies,
    _validate_asset_values,
    _validate_dependency_values,
    load_inventory,
    serialize_assets_csv,
    serialize_dependencies_csv,
    validate_inventory,
)
from watchpost.store import write_text_atomic  # noqa: E402

_SPLIT_RE = re.compile(r"[|,]")


def _json_multi(obj: dict, field: str, err) -> list:
    if field not in obj or obj[field] is None:
        return []
    value = obj[field]
    if isinstance(value, str):
        return [part.strip() for part in _SPLIT_RE.split(value) if part.strip()]
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            if not isinstance(item, str):
                raise err(f"{field} items must be strings")
            stripped = item.strip()
            if stripped:
                items.append(stripped)
        return items
    raise err(f"{field} must be a list or string")


def _json_source(obj: dict, default_source: str, err) -> str:
    if "source" not in obj or obj["source"] is None:
        return default_source
    value = obj["source"]
    if not isinstance(value, str):
        raise err("source must be a string")
    value = value.strip()
    return value or default_source


def _json_text(obj: dict, field: str, default: str, err) -> str:
    if field not in obj or obj[field] is None:
        return default
    value = obj[field]
    if not isinstance(value, str):
        raise err(f"{field} must be a string")
    return value.strip()


def _parse_json(
    text: str, filename: str, default_source: str
) -> tuple:
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InventoryError(f"{filename}:{exc.lineno}: invalid JSON: {exc.msg}") from None
    if not isinstance(data, dict):
        raise InventoryError(
            f"{filename}: expected a JSON object with assets and/or dependencies"
        )
    if "assets" not in data and "dependencies" not in data:
        raise InventoryError(
            f"{filename}: expected a JSON object with assets and/or dependencies"
        )

    assets = None
    if "assets" in data:
        raw_assets = data["assets"]
        if not isinstance(raw_assets, list):
            raise InventoryError(f"{filename}: assets must be a JSON list")
        assets = {}
        for index, obj in enumerate(raw_assets):
            where = f"{filename}: assets[{index}]"

            def err(message, _where=where):
                return InventoryError(f"{_where}: {message}")

            if not isinstance(obj, dict):
                raise err("asset must be a JSON object")
            for required in ("id", "name", "kind", "criticality"):
                if required not in obj:
                    raise err(f"missing required field: {required}")
            asset = _validate_asset_values(
                ident=_json_text(obj, "id", "", err),
                name=_json_text(obj, "name", "", err),
                kind=_json_text(obj, "kind", "", err),
                criticality=obj["criticality"],
                owner=_json_text(obj, "owner", "", err),
                location=_json_text(obj, "location", "", err),
                software=_json_multi(obj, "software", err),
                indicators=_json_multi(obj, "indicators", err),
                tags=_json_multi(obj, "tags", err),
                cves=_json_multi(obj, "cves", err),
                source=_json_source(obj, default_source, err),
                packages=_json_multi(obj, "packages", err),
                cpes=_json_multi(obj, "cpes", err),
                asns=_json_multi(obj, "asns", err),
                err=err,
            )
            if asset.id in assets:
                raise err(f"duplicate asset id: {asset.id}")
            assets[asset.id] = asset

    dependencies = None
    if "dependencies" in data:
        raw_deps = data["dependencies"]
        if not isinstance(raw_deps, list):
            raise InventoryError(f"{filename}: dependencies must be a JSON list")
        edges = []
        seen = set()
        for index, obj in enumerate(raw_deps):
            where = f"{filename}: dependencies[{index}]"

            def err(message, _where=where):
                return InventoryError(f"{_where}: {message}")

            if not isinstance(obj, dict):
                raise err("dependency must be a JSON object")
            if "from" in obj:
                from_value = obj["from"]
            elif "from_id" in obj:
                from_value = obj["from_id"]
            else:
                raise err("missing required field: from")
            if "to" in obj:
                to_value = obj["to"]
            elif "to_id" in obj:
                to_value = obj["to_id"]
            else:
                raise err("missing required field: to")
            for field_name, value in (("from", from_value), ("to", to_value)):
                if not isinstance(value, str):
                    raise err(f"{field_name} must be a string")
            kind_value = obj.get("kind", "depends_on")
            if kind_value is None:
                kind_value = "depends_on"
            if not isinstance(kind_value, str):
                raise err("kind must be a string")
            reason_value = obj.get("reason", "")
            if reason_value is None:
                reason_value = ""
            if not isinstance(reason_value, str):
                raise err("reason must be a string")
            edge = _validate_dependency_values(
                from_id=from_value.strip(),
                to_id=to_value.strip(),
                kind=kind_value.strip(),
                reason=reason_value.strip(),
                source=_json_source(obj, default_source, err),
                err=err,
                asset_ids=None,
            )
            key = (edge.from_id, edge.to_id, edge.kind)
            if key in seen:
                raise err(
                    f"duplicate dependency: {edge.from_id}->{edge.to_id} ({edge.kind})"
                )
            seen.add(key)
            edges.append(edge)
        dependencies = tuple(edges)

    return assets, dependencies


def _csv_header(text: str):
    if text.startswith("\ufeff"):
        text = text[1:]
    reader = csv.reader(io.StringIO(text, newline=""))
    try:
        for row in reader:
            if not row:
                continue
            if all(cell.strip() == "" for cell in row):
                continue
            if row[0].lstrip().startswith("#"):
                continue
            return tuple(cell.strip() for cell in row), reader.line_num
    except csv.Error as exc:
        raise InventoryError(f"malformed CSV: {exc}") from None
    return None, 0


def _read_input(path: Path, display: str) -> str:
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read()
    except FileNotFoundError:
        raise InventoryError(f"{display}: input file not found") from None
    except OSError:
        raise InventoryError(f"{display}: cannot read input file") from None
    except UnicodeDecodeError:
        raise InventoryError(f"{display}: not valid UTF-8") from None


def _parse_input(path: Path, filename: str, default_source: str) -> tuple:
    text = _read_input(path, filename)
    if path.suffix.lower() == ".json":
        return _parse_json(text, filename, default_source)
    header, line = _csv_header(text)
    if header is None:
        raise InventoryError(f"{filename}: empty input file")
    matches_assets = header in (ASSET_HEADER, ASSET_HEADER_EXTENDED)
    matches_dependencies = header == DEPENDENCY_HEADER
    if matches_assets and matches_dependencies:
        raise InventoryError(f"{filename}:{line}: ambiguous CSV header")
    if matches_assets:
        return _parse_assets(text, filename, default_source), None
    if matches_dependencies:
        return None, _parse_dependencies(text, filename, None, default_source)
    raise InventoryError(f"{filename}:{line}: unrecognized CSV header")


def run_import(
    input_path,
    root=None,
    *,
    replace: bool = False,
    source=None,
    dry_run: bool = False,
) -> dict:
    input_path = Path(input_path)
    root_path = Path(root) if root is not None else ROOT
    filename = str(input_path)
    if source is None:
        default_source = f"import:{input_path.name}"
    else:
        default_source = source.strip()
        if not default_source:
            raise InventoryError("source label must not be empty")
    if len(default_source) > 64:
        raise InventoryError("source exceeds 64 characters")

    imported_assets, imported_deps = _parse_input(
        input_path, filename, default_source
    )

    existing = load_inventory(root_path)
    final_assets = dict(existing.assets)
    final_edges = list(existing.edges)

    asset_counts = {"added": 0, "skipped": 0, "replaced": 0}
    if imported_assets is not None:
        if replace:
            final_assets = dict(imported_assets)
            asset_counts["replaced"] = len(imported_assets)
        else:
            for asset in imported_assets.values():
                old = final_assets.get(asset.id)
                if old is None:
                    final_assets[asset.id] = asset
                    asset_counts["added"] += 1
                elif old == asset:
                    asset_counts["skipped"] += 1
                else:
                    raise InventoryError(
                        f"{filename}: asset conflict: {asset.id} differs from existing asset"
                    )

    dep_counts = {"added": 0, "skipped": 0, "replaced": 0}
    if imported_deps is not None:
        if replace:
            final_edges = list(imported_deps)
            dep_counts["replaced"] = len(imported_deps)
        else:
            by_key = {
                (edge.from_id, edge.to_id, edge.kind): edge for edge in final_edges
            }
            for edge in imported_deps:
                key = (edge.from_id, edge.to_id, edge.kind)
                old = by_key.get(key)
                if old is None:
                    final_edges.append(edge)
                    by_key[key] = edge
                    dep_counts["added"] += 1
                elif old.reason == edge.reason and old.source == edge.source:
                    dep_counts["skipped"] += 1
                else:
                    raise InventoryError(
                        f"{filename}: dependency conflict: "
                        f"{edge.from_id}->{edge.to_id} ({edge.kind})"
                    )

    inventory = Inventory(
        assets={aid: final_assets[aid] for aid in sorted(final_assets)},
        edges=tuple(
            sorted(final_edges, key=lambda edge: (edge.from_id, edge.to_id, edge.kind))
        ),
    )
    try:
        validate_inventory(inventory)
    except InventoryError as exc:
        raise InventoryError(f"{filename}: {exc}") from None

    if not dry_run:
        feeds_dir = root_path / "feeds"
        write_text_atomic(
            feeds_dir / "assets.csv", serialize_assets_csv(inventory.assets)
        )
        write_text_atomic(
            feeds_dir / "dependencies.csv",
            serialize_dependencies_csv(inventory.edges),
        )

    summary = {
        "mode": "replace" if replace else "merge",
        "dry_run": dry_run,
        "assets": {
            **asset_counts,
            "total": len(inventory.assets),
        },
        "dependencies": {
            **dep_counts,
            "total": len(inventory.edges),
        },
        "wrote": [] if dry_run else ["feeds/assets.csv", "feeds/dependencies.csv"],
    }
    return summary


def _format_summary(summary: dict) -> str:
    assets = summary["assets"]
    deps = summary["dependencies"]
    prefix = "dry-run: " if summary["dry_run"] else "import_inventory: "
    line = (
        f"{prefix}mode={summary['mode']} dry_run={'true' if summary['dry_run'] else 'false'} "
        f"assets(added={assets['added']}, skipped={assets['skipped']}, "
        f"replaced={assets['replaced']}, total={assets['total']}) "
        f"dependencies(added={deps['added']}, skipped={deps['skipped']}, "
        f"replaced={deps['replaced']}, total={deps['total']})"
    )
    if summary["wrote"]:
        line += " wrote=" + ",".join(summary["wrote"])
    return line


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Import inventory into Watchpost canonical feeds CSVs."
    )
    parser.add_argument("--input", required=True, help="JSON or canonical CSV input path")
    parser.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    parser.add_argument(
        "--replace", action="store_true", help="Replace supplied sets instead of merging"
    )
    parser.add_argument(
        "--source",
        default=None,
        help="Source label for records without a source (default: import:<filename>)",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Validate and print counts without writing"
    )
    args = parser.parse_args(argv)
    try:
        summary = run_import(
            args.input,
            args.root,
            replace=args.replace,
            source=args.source,
            dry_run=args.dry_run,
        )
    except InventoryError as exc:
        print(f"import_inventory: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"import_inventory: error: {exc}", file=sys.stderr)
        return 1
    print(_format_summary(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
