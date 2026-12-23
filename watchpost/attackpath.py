"""Modeled attacker movement paths over authorized assets.

This module is the Stage 3 attack-path model. It reads operator-defined
movement edges from ``feeds/access.csv`` and walks simple directed paths over
assets in the inventory. Every result is labelled ``SIMULATED``: an edge and an
ATT&CK technique label are model assumptions, not proof that a step works in
the environment.

``feeds/access.csv`` header (exact order)::

    from,to,technique,reason,source

Asset ids follow the inventory rule ``^[a-z0-9][a-z0-9_.-]{0,63}$``.
``technique`` is an uppercase ATT&CK technique id matching
``^T[0-9]{4}(\\.[0-9]{3})?$``. ``reason`` is at most 240 characters. ``source``
is at most 64 characters and defaults to ``"manual"`` when blank. Edges must
reference known asset ids when the asset set is supplied, must not be self
edges, and ``(from, to, technique)`` must be unique. Blank lines and rows whose
first cell starts with ``#`` are skipped, and the header is the first non-blank,
non-comment row.
"""

from __future__ import annotations

import csv
import heapq
import io
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

ACCESS_HEADER = ("from", "to", "technique", "reason", "source")

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
TECHNIQUE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")

MAX_REASON = 240
MAX_SOURCE = 64
MAX_DEPTH = 12
MAX_LIMIT = 200

ASSUMPTIONS = (
    "Movement follows operator-defined edges in feeds/access.csv.",
    "A technique label is a model tag, not proof that the step works in this environment.",
)


class AttackPathError(ValueError):
    """Raised when access-path data or an attack-path argument is invalid."""


@dataclass(frozen=True)
class AccessEdge:
    from_id: str
    to_id: str
    technique: str
    reason: str = ""
    source: str = "manual"


def _err(filename: str, lineno: int, message: str) -> AttackPathError:
    return AttackPathError(f"{filename}:{lineno}: {message}")


def _iter_csv_records(text: str, filename: str):
    if text.startswith("\ufeff"):
        text = text[1:]
    reader = csv.reader(io.StringIO(text, newline=""))
    while True:
        start_line = reader.line_num + 1
        try:
            row = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:
            raise _err(filename, reader.line_num, f"malformed CSV: {exc}") from None
        if not row:
            continue
        if all(cell.strip() == "" for cell in row):
            continue
        if row[0].lstrip().startswith("#"):
            continue
        yield start_line, row


def _validate_edge_values(
    *,
    from_id,
    to_id,
    technique,
    reason,
    source,
    err,
    asset_ids,
) -> AccessEdge:
    if not isinstance(from_id, str) or not ID_RE.fullmatch(from_id):
        raise err("invalid from asset id")
    if not isinstance(to_id, str) or not ID_RE.fullmatch(to_id):
        raise err("invalid to asset id")
    if from_id == to_id:
        raise err("self edge is not allowed")
    if asset_ids is not None:
        if from_id not in asset_ids:
            raise err(f"unknown asset id: {from_id}")
        if to_id not in asset_ids:
            raise err(f"unknown asset id: {to_id}")
    if not isinstance(technique, str) or not TECHNIQUE_RE.fullmatch(technique):
        raise err("invalid technique id")
    if not isinstance(reason, str) or len(reason) > MAX_REASON:
        raise err(f"reason exceeds {MAX_REASON} characters")
    if not isinstance(source, str) or len(source) > MAX_SOURCE:
        raise err(f"source exceeds {MAX_SOURCE} characters")
    return AccessEdge(
        from_id=from_id,
        to_id=to_id,
        technique=technique,
        reason=reason,
        source=source,
    )


def parse_access_csv(
    text: str, filename: str = "access.csv", asset_ids=None
) -> tuple:
    """Parse modeled access edges from CSV text, raising AttackPathError."""
    if not isinstance(text, str):
        raise _err(filename, 1, "expected CSV text")
    records = _iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return ()
    header_line, header_row = header
    if tuple(cell.strip() for cell in header_row) != ACCESS_HEADER:
        expected = ",".join(ACCESS_HEADER)
        raise _err(filename, header_line, f"invalid access header; expected {expected}")
    known = None if asset_ids is None else set(asset_ids)
    edges = []
    seen: set = set()
    for lineno, row in records:
        err = lambda message, _f=filename, _l=lineno: _err(_f, _l, message)
        if len(row) != len(ACCESS_HEADER):
            raise err(f"expected {len(ACCESS_HEADER)} columns, got {len(row)}")
        from_id, to_id, technique, reason, source = (cell.strip() for cell in row)
        edge = _validate_edge_values(
            from_id=from_id,
            to_id=to_id,
            technique=technique,
            reason=reason,
            source=source or "manual",
            err=err,
            asset_ids=known,
        )
        key = (edge.from_id, edge.to_id, edge.technique)
        if key in seen:
            raise err(
                f"duplicate access edge: {edge.from_id}->{edge.to_id} ({edge.technique})"
            )
        seen.add(key)
        edges.append(edge)
    return tuple(edges)


def _read_text(path: Path, display: str):
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read()
    except FileNotFoundError:
        return None
    except OSError:
        raise AttackPathError(f"{display}: cannot read file") from None
    except UnicodeDecodeError:
        raise AttackPathError(f"{display}: not valid UTF-8") from None


def load_access(root, asset_ids=None) -> tuple:
    """Read ``root/feeds/access.csv``. A missing file yields an empty tuple."""
    display = "feeds/access.csv"
    root_path = Path(root)
    text = _read_text(root_path / display, display)
    if text is None:
        return ()
    return parse_access_csv(text, display, asset_ids=asset_ids)


def _asset_map(inventory) -> Mapping:
    if inventory is None:
        return {}
    if isinstance(inventory, Mapping):
        assets = inventory.get("assets")
    else:
        try:
            assets = getattr(inventory, "assets", None)
        except Exception:
            assets = None
    if not isinstance(assets, Mapping):
        return {}
    return assets


def _criticality_from(asset):
    if isinstance(asset, Mapping):
        raw = asset.get("criticality")
    else:
        try:
            raw = getattr(asset, "criticality", None)
        except Exception:
            raw = None
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    if not 1 <= raw <= 5:
        return None
    return raw


def _valid_assets(assets_map: Mapping) -> dict:
    valid: dict = {}
    for asset_id, asset in assets_map.items():
        if not isinstance(asset_id, str) or not ID_RE.fullmatch(asset_id):
            continue
        criticality = _criticality_from(asset)
        if criticality is None:
            continue
        valid[asset_id] = criticality
    return valid


def _target_criticality(inventory, valid: dict, target: str):
    getter = getattr(inventory, "asset", None)
    if callable(getter):
        try:
            asset = getter(target)
        except Exception:
            asset = None
        if asset is not None:
            criticality = _criticality_from(asset)
            if criticality is not None:
                return criticality
    return valid.get(target)


def _entry_ids(entry_ids, valid: dict) -> list:
    if entry_ids is None or isinstance(entry_ids, (str, bytes, Mapping)):
        return []
    try:
        iterator = iter(entry_ids)
    except TypeError:
        return []
    found: set = set()
    for item in iterator:
        if not isinstance(item, str):
            continue
        asset_id = item.strip()
        if not asset_id or asset_id not in valid:
            continue
        found.add(asset_id)
    return sorted(found)


def _build_adjacency(edges, valid: dict) -> dict:
    adjacency: dict = {}
    if edges is None or isinstance(edges, (str, bytes, Mapping)):
        return adjacency
    try:
        iterator = iter(edges)
    except TypeError:
        return adjacency
    for edge in iterator:
        if not isinstance(edge, AccessEdge):
            continue
        if not isinstance(edge.from_id, str) or not isinstance(edge.to_id, str):
            continue
        if not isinstance(edge.technique, str):
            continue
        if not isinstance(edge.reason, str) or not isinstance(edge.source, str):
            continue
        if not ID_RE.fullmatch(edge.from_id) or not ID_RE.fullmatch(edge.to_id):
            continue
        if not TECHNIQUE_RE.fullmatch(edge.technique):
            continue
        if edge.from_id == edge.to_id:
            continue
        if edge.from_id not in valid or edge.to_id not in valid:
            continue
        adjacency.setdefault(edge.from_id, set()).add((edge.to_id, edge.technique))
    return {key: sorted(value) for key, value in adjacency.items()}


def _validate_limits(max_depth, limit) -> None:
    if (
        isinstance(max_depth, bool)
        or not isinstance(max_depth, int)
        or not 1 <= max_depth <= MAX_DEPTH
    ):
        raise AttackPathError(f"max_depth must be an integer 1..{MAX_DEPTH}")
    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_LIMIT
    ):
        raise AttackPathError(f"limit must be an integer 1..{MAX_LIMIT}")


def attack_paths(edges, inventory, entry_ids, max_depth: int = 6, limit: int = 50) -> list:
    """Enumerate modeled simple attack paths from entries to critical targets.

    Targets are assets with criticality >= 4. Results are deterministic and
    sorted by ``(depth, path tuple, techniques tuple)``. Malformed edges,
    inventory records and entry values are skipped. Invalid ``max_depth`` or
    ``limit`` arguments raise AttackPathError.
    """
    _validate_limits(max_depth, limit)
    assets_map = _asset_map(inventory)
    valid = _valid_assets(assets_map)
    if not valid:
        return []
    adjacency = _build_adjacency(edges, valid)
    entries = _entry_ids(entry_ids, valid)
    if not entries:
        return []
    targets = {asset_id for asset_id, crit in valid.items() if crit >= 4}
    if not targets:
        return []

    rows: list = []
    frontier: list = []
    counter = 0
    for entry in entries:
        heapq.heappush(frontier, (0, (entry,), (), counter))
        counter += 1
    while frontier and len(rows) < limit:
        depth, path, techniques, _ = heapq.heappop(frontier)
        node = path[-1]
        if depth > 0 and node in targets:
            target_criticality = _target_criticality(inventory, valid, node)
            if target_criticality is not None:
                rows.append(
                    {
                        "entry": path[0],
                        "target": node,
                        "path": list(path),
                        "techniques": list(techniques),
                        "depth": depth,
                        "target_criticality": target_criticality,
                        "classification": "SIMULATED",
                        "assumptions": list(ASSUMPTIONS),
                    }
                )
                if len(rows) >= limit:
                    break
        if depth >= max_depth:
            continue
        visited = set(path)
        for next_id, technique in adjacency.get(node, ()):
            if next_id in visited:
                continue
            heapq.heappush(
                frontier,
                (
                    depth + 1,
                    path + (next_id,),
                    techniques + (technique,),
                    counter,
                ),
            )
            counter += 1
    return rows


def entry_ids_from_correlations(correlations) -> list:
    """Return sorted unique asset ids from mapping correlation records."""
    if correlations is None or isinstance(correlations, (str, bytes, Mapping)):
        return []
    try:
        iterator = iter(correlations)
    except TypeError:
        return []
    found: set = set()
    for record in iterator:
        if not isinstance(record, Mapping):
            continue
        asset_id = record.get("asset_id")
        if not isinstance(asset_id, str):
            continue
        asset_id = asset_id.strip()
        if not asset_id:
            continue
        found.add(asset_id)
    return sorted(found)


__all__ = [
    "ACCESS_HEADER",
    "ASSUMPTIONS",
    "AttackPathError",
    "AccessEdge",
    "parse_access_csv",
    "load_access",
    "attack_paths",
    "entry_ids_from_correlations",
]
