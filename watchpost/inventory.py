"""Living Asset Graph inventory model, canonical CSV parsing and graph queries.

Canonical inventory files live in ``feeds/`` as UTF-8 CSV. The header must be
the first non-blank, non-comment row. Blank lines and rows whose first cell
starts with ``#`` are skipped, so comment rows may appear before the header.

``feeds/assets.csv`` legacy header (exact order)::

    id,name,kind,criticality,owner,location,software,indicators,tags,cves,source

The extended header adds three optional multi-valued columns. When they are
present the canonical order is::

    id,name,kind,criticality,owner,location,software,packages,cpes,indicators,tags,cves,asns,source

Headers are parsed by column name, so legacy 11-column files load unchanged
and extended files may list the optional columns. Duplicate columns, unknown
columns and missing core columns are ``InventoryError``.

``feeds/dependencies.csv`` legacy header (still supported)::

    from,to,kind,reason,source

The extended header adds optional PACE failover columns::

    from,to,kind,reason,source,pace_group,pace_tier,switchover_min,endurance_hours

Dependency headers are parsed by column name. Any subset of the four optional
PACE columns may appear in any order. A row with PACE values must carry both
``pace_group`` and ``pace_tier``. Tiers are ``P``, ``A``, ``C`` and ``E``;
``switchover_min`` is a non-negative integer (default 0) and one value per
group; ``endurance_hours`` is a positive number of hours in whole minutes or
blank for unlimited. One group belongs to one consumer ``from`` and one
``kind``. Duplicate tiers, inconsistent groups and groups without ``P`` are
``InventoryError`` with the file and line number.

Multi-valued fields (``software``, ``packages``, ``cpes``, ``indicators``,
``tags``, ``cves``, ``asns`` in assets) use ``|`` as the separator inside a
cell. A comma is CSV syntax, not a list separator. Blank cells in multi-valued
fields produce an empty tuple. IDs must match ``^[a-z0-9][a-z0-9_.-]{0,63}$``.
``criticality`` is an integer 1..5. ``owner`` and ``location`` are at most 120
characters. Each multi-valued field holds at most 32 items of at most 120
characters each. CVE entries match ``CVE-YYYY-NNNN+`` case-insensitively and
are stored uppercase. ``packages`` holds bare package names, at most 120
characters each. ``cpes`` entries start with the CPE 2.2 ``cpe:/`` or the CPE
2.3 ``cpe:2.3:`` prefix (case-insensitive) and are at most 255 characters. ``
asns`` entries are ``AS<number>`` or bare digits 1-10, normalized to the
``AS<number>`` form. ``source`` is at most 64 characters and defaults to
``"manual"`` when blank.

Dependency kinds: ``depends_on``, ``runs_on``, ``hosted_on``, ``connects_via``,
``powered_by``, ``supplied_by``, ``managed_by``. Edges must reference known
asset IDs when the asset set is supplied, must not be self edges, and
``(from, to, kind)`` must be unique. ``reason`` is at most 240 characters.

``load_inventory(root)`` reads ``root/feeds/assets.csv`` and
``root/feeds/dependencies.csv``. Missing files follow these rules: both missing
yields an empty inventory; a missing assets file with a non-empty dependencies
file raises ``InventoryError``; a missing dependencies file with an assets file
yields an inventory with no edges.
"""

from __future__ import annotations

import csv
import io
import re
from collections import deque
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path

ASSET_KINDS = (
    "server",
    "network",
    "service",
    "cloud",
    "endpoint",
    "application",
    "facility",
    "vendor",
    "other",
)
EDGE_KINDS = (
    "depends_on",
    "runs_on",
    "hosted_on",
    "connects_via",
    "powered_by",
    "supplied_by",
    "managed_by",
)
ASSET_HEADER = (
    "id",
    "name",
    "kind",
    "criticality",
    "owner",
    "location",
    "software",
    "indicators",
    "tags",
    "cves",
    "source",
)
ASSET_HEADER_EXTENDED = (
    "id",
    "name",
    "kind",
    "criticality",
    "owner",
    "location",
    "software",
    "packages",
    "cpes",
    "indicators",
    "tags",
    "cves",
    "asns",
    "source",
)
ASSET_OPTIONAL_COLUMNS = ("packages", "cpes", "asns")
_KNOWN_ASSET_COLUMNS = frozenset(ASSET_HEADER + ASSET_OPTIONAL_COLUMNS)
DEPENDENCY_HEADER = ("from", "to", "kind", "reason", "source")
PACE_TIERS = ("P", "A", "C", "E")
DEPENDENCY_OPTIONAL_COLUMNS = (
    "pace_group",
    "pace_tier",
    "switchover_min",
    "endurance_hours",
)
DEPENDENCY_HEADER_EXTENDED = DEPENDENCY_HEADER + DEPENDENCY_OPTIONAL_COLUMNS
_KNOWN_DEPENDENCY_COLUMNS = frozenset(DEPENDENCY_HEADER_EXTENDED)

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$", re.IGNORECASE)
ASN_RE = re.compile(r"^(?:AS)?([0-9]{1,10})$", re.IGNORECASE)
_INT_RE = re.compile(r"^[0-9]+$")
_HOURS_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")

MAX_NAME = 120
MAX_OWNER = 120
MAX_LOCATION = 120
MAX_SOURCE = 64
MAX_REASON = 240
MAX_MULTI_ITEMS = 32
MAX_ITEM_LEN = 120
MAX_CPE_LEN = 255


class InventoryError(ValueError):
    """Raised when inventory data or an inventory file is invalid."""


@dataclass(frozen=True)
class Asset:
    id: str
    name: str
    kind: str
    criticality: int
    owner: str = ""
    location: str = ""
    software: tuple[str, ...] = ()
    packages: tuple[str, ...] = ()
    cpes: tuple[str, ...] = ()
    indicators: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    cves: tuple[str, ...] = ()
    asns: tuple[str, ...] = ()
    source: str = "manual"


@dataclass(frozen=True)
class Dependency:
    from_id: str
    to_id: str
    kind: str = "depends_on"
    reason: str = ""
    source: str = "manual"
    pace_group: str = ""
    pace_tier: str = ""
    switchover_min: int = 0
    endurance_hours: Decimal | None = None


@dataclass(frozen=True)
class PaceTier:
    tier: str
    provider: str
    endurance_hours: Decimal | None = None

    @property
    def endurance_min(self) -> int | None:
        if self.endurance_hours is None:
            return None
        return int(Decimal(str(self.endurance_hours)) * 60)


@dataclass(frozen=True)
class PaceGroup:
    name: str
    consumer: str
    kind: str
    switchover_min: int
    tiers: tuple[PaceTier, ...]


@dataclass(frozen=True)
class Inventory:
    assets: dict[str, Asset]
    edges: tuple[Dependency, ...] = ()

    def asset(self, asset_id: str) -> Asset | None:
        return self.assets.get(asset_id)

    def pace_groups(self) -> tuple[PaceGroup, ...]:
        """Return validated PACE groups sorted by group name."""
        raw: dict[str, dict] = {}
        for edge in self.edges:
            if not getattr(edge, "pace_group", ""):
                continue
            entry = raw.setdefault(
                edge.pace_group,
                {
                    "consumer": edge.from_id,
                    "kind": edge.kind,
                    "switchover_min": edge.switchover_min,
                    "tiers": {},
                },
            )
            entry["tiers"][edge.pace_tier] = PaceTier(
                tier=edge.pace_tier,
                provider=edge.to_id,
                endurance_hours=(
                    None
                    if edge.endurance_hours is None
                    else Decimal(str(edge.endurance_hours))
                ),
            )
        groups = []
        for name in sorted(raw):
            entry = raw[name]
            ordered_tiers = tuple(
                entry["tiers"][tier]
                for tier in PACE_TIERS
                if tier in entry["tiers"]
            )
            groups.append(
                PaceGroup(
                    name=name,
                    consumer=entry["consumer"],
                    kind=entry["kind"],
                    switchover_min=entry["switchover_min"],
                    tiers=ordered_tiers,
                )
            )
        return tuple(groups)

    def has_pace(self) -> bool:
        return any(getattr(edge, "pace_group", "") for edge in self.edges)

    def _forward_adj(self) -> dict:
        raw: dict[str, set] = {}
        for edge in self.edges:
            raw.setdefault(edge.from_id, set()).add(edge.to_id)
        return {key: sorted(value) for key, value in raw.items()}

    def _reverse_adj(self) -> dict:
        raw: dict[str, set] = {}
        for edge in self.edges:
            raw.setdefault(edge.to_id, set()).add(edge.from_id)
        return {key: sorted(value) for key, value in raw.items()}

    def _walk(self, start: str, adj: dict, transitive: bool) -> list:
        if start not in self.assets:
            return []
        if not transitive:
            return [nxt for nxt in adj.get(start, ()) if nxt != start]
        seen = {start}
        frontier = [start]
        order: list = []
        while frontier:
            next_set: set = set()
            for node in frontier:
                for nxt in adj.get(node, ()):
                    if nxt not in seen:
                        next_set.add(nxt)
            frontier = sorted(next_set)
            for node in frontier:
                seen.add(node)
            order.extend(frontier)
        return order

    def dependencies(self, asset_id: str, transitive: bool = False) -> list[str]:
        return self._walk(asset_id, self._forward_adj(), transitive)

    def dependents(self, asset_id: str, transitive: bool = False) -> list[str]:
        return self._walk(asset_id, self._reverse_adj(), transitive)

    def impact(self, asset_id: str) -> list[dict]:
        if asset_id not in self.assets:
            return []
        reverse = self._reverse_adj()
        paths = {asset_id: [asset_id]}
        depths = {asset_id: 0}
        queue = deque([asset_id])
        while queue:
            node = queue.popleft()
            for nxt in reverse.get(node, ()):
                if nxt in paths:
                    continue
                paths[nxt] = paths[node] + [nxt]
                depths[nxt] = depths[node] + 1
                queue.append(nxt)
        result = []
        for aid, path in paths.items():
            if aid == asset_id:
                continue
            dependent = self.assets.get(aid)
            criticality = dependent.criticality if dependent is not None else 0
            result.append(
                {
                    "asset_id": aid,
                    "depth": depths[aid],
                    "path": path,
                    "criticality": criticality,
                }
            )
        result.sort(key=lambda item: (item["depth"], item["asset_id"]))
        return result

    def single_points_of_failure(self) -> list[dict]:
        findings = []
        for asset_id in sorted(self.assets):
            impacted = self.impact(asset_id)
            count = len(impacted)
            max_criticality = max((item["criticality"] for item in impacted), default=0)
            if count >= 2 or max_criticality >= 4:
                if count >= 2 and max_criticality >= 4:
                    reason = (
                        f"failure impacts {count} assets, "
                        f"including criticality {max_criticality}"
                    )
                elif count >= 2:
                    reason = f"failure impacts {count} assets"
                else:
                    reason = f"failure impacts a criticality {max_criticality} asset"
                findings.append(
                    {
                        "asset_id": asset_id,
                        "impacted": count,
                        "max_criticality": max_criticality,
                        "reason": reason,
                    }
                )
        findings.sort(key=lambda item: (-item["impacted"], item["asset_id"]))
        return findings

    def cycles(self) -> list[list[str]]:
        raw: dict[str, set] = {}
        nodes: set = set(self.assets)
        for edge in self.edges:
            raw.setdefault(edge.from_id, set()).add(edge.to_id)
            nodes.add(edge.from_id)
            nodes.add(edge.to_id)
        adj = {key: sorted(value) for key, value in raw.items()}
        found: set = set()
        for start in sorted(nodes):
            path = [start]
            visited = {start}

            def visit(node: str) -> None:
                for nxt in adj.get(node, ()):
                    if nxt == start:
                        found.add(tuple(path))
                    elif nxt > start and nxt not in visited:
                        visited.add(nxt)
                        path.append(nxt)
                        visit(nxt)
                        path.pop()
                        visited.remove(nxt)

            visit(start)
        return [list(cycle) for cycle in sorted(found)]


def _err(filename: str, lineno: int, message: str) -> InventoryError:
    return InventoryError(f"{filename}:{lineno}: {message}")


def _validate_multi(items, field: str, err) -> tuple:
    if len(items) > MAX_MULTI_ITEMS:
        raise err(f"{field} has more than {MAX_MULTI_ITEMS} items")
    cleaned = []
    for item in items:
        if len(item) > MAX_ITEM_LEN:
            raise err(f"{field} item exceeds {MAX_ITEM_LEN} characters")
        cleaned.append(item)
    return tuple(cleaned)


def _validate_cves(items, err) -> tuple:
    checked = _validate_multi(items, "cves", err)
    result = []
    for item in checked:
        upper = item.upper()
        if not CVE_RE.fullmatch(upper):
            raise err(f"invalid CVE id: {item}")
        result.append(upper)
    return tuple(result)


def _validate_cpes(items, err) -> tuple:
    if len(items) > MAX_MULTI_ITEMS:
        raise err(f"cpes has more than {MAX_MULTI_ITEMS} items")
    result = []
    for item in items:
        if len(item) > MAX_CPE_LEN:
            raise err(f"cpes item exceeds {MAX_CPE_LEN} characters")
        low = item.lower()
        if not (low.startswith("cpe:/") or low.startswith("cpe:2.3:")):
            raise err(f"invalid CPE: {item}")
        result.append(item)
    return tuple(result)


def _validate_asns(items, err) -> tuple:
    checked = _validate_multi(items, "asns", err)
    result = []
    for item in checked:
        match = ASN_RE.fullmatch(item)
        if not match:
            raise err(f"invalid ASN: {item}")
        result.append("AS" + match.group(1))
    return tuple(result)


def _parse_criticality(value, err) -> int:
    if isinstance(value, bool):
        raise err("criticality must be an integer 1..5")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and _INT_RE.fullmatch(value):
        number = int(value)
    else:
        raise err("criticality must be an integer 1..5")
    if not 1 <= number <= 5:
        raise err("criticality must be an integer 1..5")
    return number


def _validate_asset_values(
    *,
    ident,
    name,
    kind,
    criticality,
    owner,
    location,
    software,
    indicators,
    tags,
    cves,
    source,
    err,
    packages=(),
    cpes=(),
    asns=(),
) -> Asset:
    if not isinstance(ident, str) or not ID_RE.fullmatch(ident):
        raise err("invalid asset id")
    if not isinstance(name, str) or not name:
        raise err("asset name must not be empty")
    if len(name) > MAX_NAME:
        raise err(f"asset name exceeds {MAX_NAME} characters")
    if kind not in ASSET_KINDS:
        raise err("invalid asset kind")
    crit = _parse_criticality(criticality, err)
    if not isinstance(owner, str) or len(owner) > MAX_OWNER:
        raise err(f"owner exceeds {MAX_OWNER} characters")
    if not isinstance(location, str) or len(location) > MAX_LOCATION:
        raise err(f"location exceeds {MAX_LOCATION} characters")
    if not isinstance(software, (list, tuple)):
        raise err("software must be a list or string")
    if not isinstance(indicators, (list, tuple)):
        raise err("indicators must be a list or string")
    if not isinstance(tags, (list, tuple)):
        raise err("tags must be a list or string")
    if not isinstance(cves, (list, tuple)):
        raise err("cves must be a list or string")
    if not isinstance(packages, (list, tuple)):
        raise err("packages must be a list or string")
    if not isinstance(cpes, (list, tuple)):
        raise err("cpes must be a list or string")
    if not isinstance(asns, (list, tuple)):
        raise err("asns must be a list or string")
    for field_name, items in (
        ("software", software),
        ("indicators", indicators),
        ("tags", tags),
        ("packages", packages),
        ("cpes", cpes),
        ("asns", asns),
    ):
        for item in items:
            if not isinstance(item, str):
                raise err(f"{field_name} items must be strings")
    for item in cves:
        if not isinstance(item, str):
            raise err("cves items must be strings")
    if not isinstance(source, str):
        raise err("source must be a string")
    if len(source) > MAX_SOURCE:
        raise err(f"source exceeds {MAX_SOURCE} characters")
    return Asset(
        id=ident,
        name=name,
        kind=kind,
        criticality=crit,
        owner=owner,
        location=location,
        software=_validate_multi(list(software), "software", err),
        packages=_validate_multi(list(packages), "packages", err),
        cpes=_validate_cpes(list(cpes), err),
        indicators=_validate_multi(list(indicators), "indicators", err),
        tags=_validate_multi(list(tags), "tags", err),
        cves=_validate_cves(list(cves), err),
        asns=_validate_asns(list(asns), err),
        source=source,
    )


def _normalize_switchover(value, err) -> int:
    if value is None or value == "":
        return 0
    if isinstance(value, bool):
        raise err("switchover_min must be a non-negative integer")
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and _INT_RE.fullmatch(value.strip()):
        number = int(value.strip())
    else:
        raise err("switchover_min must be a non-negative integer")
    if number < 0:
        raise err("switchover_min must be a non-negative integer")
    return number


def _normalize_endurance(value, err) -> Decimal | None:
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise err("endurance_hours must be a positive number of hours in whole minutes")
    if isinstance(value, Decimal):
        number = value
    elif isinstance(value, int):
        number = Decimal(value)
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise err("endurance_hours must be a positive number of hours in whole minutes")
        number = Decimal(str(value))
    elif isinstance(value, str):
        text = value.strip()
        if not _HOURS_RE.fullmatch(text):
            raise err("endurance_hours must be a positive number of hours in whole minutes")
        try:
            number = Decimal(text)
        except InvalidOperation:
            raise err("endurance_hours must be a positive number of hours in whole minutes") from None
    else:
        raise err("endurance_hours must be a positive number of hours in whole minutes")
    if not number.is_finite() or number <= 0:
        raise err("endurance_hours must be a positive number of hours in whole minutes")
    if (number * 60) != (number * 60).to_integral_value():
        raise err("endurance_hours must be a positive number of hours in whole minutes")
    return number


def _normalize_pace_values(
    *, pace_group, pace_tier, switchover_min, endurance_hours, err
) -> tuple[str, str, int, Decimal | None]:
    group = pace_group.strip() if isinstance(pace_group, str) else pace_group
    tier = pace_tier.strip() if isinstance(pace_tier, str) else pace_tier
    if group is None:
        group = ""
    if tier is None:
        tier = ""
    if not isinstance(group, str):
        raise err("pace_group must be a string")
    if not isinstance(tier, str):
        raise err("pace_tier must be a string")
    switchover = _normalize_switchover(switchover_min, err)
    endurance = _normalize_endurance(endurance_hours, err)
    if not group and not tier:
        if switchover != 0 or endurance is not None:
            raise err("pace_group and pace_tier are required for a PACE edge")
        return "", "", 0, None
    if not group:
        raise err("pace_group is required for a PACE edge")
    if not ID_RE.fullmatch(group):
        raise err("invalid pace group id")
    if not tier:
        raise err("pace_tier is required for a PACE edge")
    if tier not in PACE_TIERS:
        raise err("invalid pace tier; expected P, A, C or E")
    return group, tier, switchover, endurance


def _validate_pace_groups(rows) -> None:
    groups: dict[str, dict] = {}
    for err, edge in rows:
        if not edge.pace_group:
            continue
        entry = groups.get(edge.pace_group)
        if entry is None:
            groups[edge.pace_group] = {
                "consumer": edge.from_id,
                "kind": edge.kind,
                "switchover_min": edge.switchover_min,
                "tiers": {edge.pace_tier: err},
                "first_err": err,
            }
            continue
        if edge.from_id != entry["consumer"]:
            raise err(
                f"inconsistent pace group {edge.pace_group}: consumer must be {entry['consumer']}"
            )
        if edge.kind != entry["kind"]:
            raise err(
                f"inconsistent pace group {edge.pace_group}: kind must be {entry['kind']}"
            )
        if edge.switchover_min != entry["switchover_min"]:
            raise err(
                f"inconsistent pace group {edge.pace_group}: switchover_min must be {entry['switchover_min']}"
            )
        if edge.pace_tier in entry["tiers"]:
            raise err(
                f"duplicate tier {edge.pace_tier} in pace group {edge.pace_group}"
            )
        entry["tiers"][edge.pace_tier] = err
    for name in sorted(groups):
        entry = groups[name]
        if "P" not in entry["tiers"]:
            raise entry["first_err"](f"pace group {name} is missing primary tier P")


def _validate_dependency_values(
    *,
    from_id,
    to_id,
    kind,
    reason,
    source,
    err,
    asset_ids,
    pace_group="",
    pace_tier="",
    switchover_min=0,
    endurance_hours=None,
) -> Dependency:
    if not isinstance(from_id, str) or not ID_RE.fullmatch(from_id):
        raise err("invalid from asset id")
    if not isinstance(to_id, str) or not ID_RE.fullmatch(to_id):
        raise err("invalid to asset id")
    if from_id == to_id:
        raise err("self dependency is not allowed")
    if kind not in EDGE_KINDS:
        raise err("invalid dependency kind")
    if asset_ids is not None:
        if from_id not in asset_ids:
            raise err(f"unknown asset id: {from_id}")
        if to_id not in asset_ids:
            raise err(f"unknown asset id: {to_id}")
    if not isinstance(reason, str) or len(reason) > MAX_REASON:
        raise err(f"reason exceeds {MAX_REASON} characters")
    if not isinstance(source, str) or len(source) > MAX_SOURCE:
        raise err(f"source exceeds {MAX_SOURCE} characters")
    group, tier, switchover, endurance = _normalize_pace_values(
        pace_group=pace_group,
        pace_tier=pace_tier,
        switchover_min=switchover_min,
        endurance_hours=endurance_hours,
        err=err,
    )
    return Dependency(
        from_id=from_id,
        to_id=to_id,
        kind=kind,
        reason=reason,
        source=source,
        pace_group=group,
        pace_tier=tier,
        switchover_min=switchover,
        endurance_hours=endurance,
    )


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


def _split_pipe(value: str) -> list:
    return [part.strip() for part in value.split("|") if part.strip()]


def _asset_header_positions(header_row, filename: str, lineno: int) -> dict:
    """Map asset column names to positions; validate the header cleanly."""
    names = [cell.strip() for cell in header_row]
    positions: dict[str, int] = {}
    for pos, name in enumerate(names):
        if name in positions:
            raise _err(filename, lineno, f"duplicate assets header column: {name}")
        positions[name] = pos
    missing = [name for name in ASSET_HEADER if name not in positions]
    if missing:
        raise _err(
            filename, lineno, "invalid assets header; missing " + ",".join(missing)
        )
    unknown = [name for name in names if name not in _KNOWN_ASSET_COLUMNS]
    if unknown:
        raise _err(
            filename, lineno, f"invalid assets header; unknown column: {unknown[0]}"
        )
    return positions


def _parse_assets(text: str, filename: str, default_source: str) -> dict:
    records = _iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return {}
    header_line, header_row = header
    positions = _asset_header_positions(header_row, filename, header_line)
    assets: dict[str, Asset] = {}
    for lineno, row in records:
        err = lambda message, _f=filename, _l=lineno: _err(_f, _l, message)
        if len(row) != len(header_row):
            raise err(
                f"expected {len(header_row)} columns, got {len(row)}"
            )
        cells = [cell.strip() for cell in row]

        def col(name: str) -> str:
            pos = positions.get(name)
            return cells[pos] if pos is not None else ""

        ident = col("id")
        if not ID_RE.fullmatch(ident):
            raise err("invalid asset id")
        if ident in assets:
            raise err(f"duplicate asset id: {ident}")
        asset = _validate_asset_values(
            ident=ident,
            name=col("name"),
            kind=col("kind"),
            criticality=col("criticality"),
            owner=col("owner"),
            location=col("location"),
            software=_split_pipe(col("software")),
            indicators=_split_pipe(col("indicators")),
            tags=_split_pipe(col("tags")),
            cves=_split_pipe(col("cves")),
            source=col("source") or default_source,
            err=err,
            packages=_split_pipe(col("packages")),
            cpes=_split_pipe(col("cpes")),
            asns=_split_pipe(col("asns")),
        )
        assets[ident] = asset
    return assets


def parse_assets_csv(text: str, filename: str = "assets.csv") -> dict:
    return _parse_assets(text, filename, "manual")


def _dependency_header_positions(header_row, filename: str, lineno: int) -> dict:
    names = [cell.strip() for cell in header_row]
    positions: dict[str, int] = {}
    for pos, name in enumerate(names):
        if name in positions:
            raise _err(filename, lineno, f"duplicate dependencies header column: {name}")
        positions[name] = pos
    missing = [name for name in DEPENDENCY_HEADER if name not in positions]
    if missing:
        raise _err(
            filename, lineno, "invalid dependencies header; missing " + ",".join(missing)
        )
    unknown = [name for name in names if name not in _KNOWN_DEPENDENCY_COLUMNS]
    if unknown:
        raise _err(
            filename, lineno, f"invalid dependencies header; unknown column: {unknown[0]}"
        )
    return positions


def _parse_dependencies(
    text: str, filename: str, asset_ids, default_source: str
) -> tuple:
    records = _iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return ()
    header_line, header_row = header
    positions = _dependency_header_positions(header_row, filename, header_line)
    known = None if asset_ids is None else set(asset_ids)
    edges = []
    seen: set = set()
    pace_rows = []
    for lineno, row in records:
        err = lambda message, _f=filename, _l=lineno: _err(_f, _l, message)
        if len(row) != len(header_row):
            raise err(
                f"expected {len(header_row)} columns, got {len(row)}"
            )
        cells = [cell.strip() for cell in row]

        def col(name: str) -> str:
            pos = positions.get(name)
            return cells[pos] if pos is not None else ""

        edge = _validate_dependency_values(
            from_id=col("from"),
            to_id=col("to"),
            kind=col("kind"),
            reason=col("reason"),
            source=col("source") or default_source,
            err=err,
            asset_ids=known,
            pace_group=col("pace_group"),
            pace_tier=col("pace_tier"),
            switchover_min=col("switchover_min"),
            endurance_hours=col("endurance_hours"),
        )
        key = (edge.from_id, edge.to_id, edge.kind)
        if key in seen:
            raise err(f"duplicate dependency: {edge.from_id}->{edge.to_id} ({edge.kind})")
        seen.add(key)
        edges.append(edge)
        pace_rows.append((err, edge))
    _validate_pace_groups(pace_rows)
    return tuple(edges)


def parse_dependencies_csv(
    text: str, filename: str = "dependencies.csv", asset_ids=None
) -> tuple:
    return _parse_dependencies(text, filename, asset_ids, "manual")


def validate_inventory(inventory: Inventory) -> Inventory:
    """Validate every asset and dependency in an Inventory. Raises InventoryError."""
    if not isinstance(inventory, Inventory):
        raise InventoryError("expected an Inventory")
    if not isinstance(inventory.assets, dict):
        raise InventoryError("inventory assets must be a dict")
    ids = set()
    for asset_id, asset in inventory.assets.items():
        err = lambda message, _id=asset_id: InventoryError(f"asset {_id}: {message}")
        if not isinstance(asset, Asset):
            raise err("not an Asset")
        if asset_id != asset.id:
            raise err("asset key does not match asset id")
        _validate_asset_values(
            ident=asset.id,
            name=asset.name,
            kind=asset.kind,
            criticality=asset.criticality,
            owner=asset.owner,
            location=asset.location,
            software=list(asset.software) if isinstance(asset.software, (list, tuple)) else asset.software,
            indicators=list(asset.indicators) if isinstance(asset.indicators, (list, tuple)) else asset.indicators,
            tags=list(asset.tags) if isinstance(asset.tags, (list, tuple)) else asset.tags,
            cves=list(asset.cves) if isinstance(asset.cves, (list, tuple)) else asset.cves,
            source=asset.source,
            packages=list(asset.packages) if isinstance(asset.packages, (list, tuple)) else getattr(asset, "packages", ()),
            cpes=list(asset.cpes) if isinstance(asset.cpes, (list, tuple)) else getattr(asset, "cpes", ()),
            asns=list(asset.asns) if isinstance(asset.asns, (list, tuple)) else getattr(asset, "asns", ()),
            err=err,
        )
        ids.add(asset_id)
    if not isinstance(inventory.edges, (list, tuple)):
        raise InventoryError("inventory edges must be a tuple")
    seen: set = set()
    pace_rows = []
    for edge in inventory.edges:
        if not isinstance(edge, Dependency):
            raise InventoryError("inventory edge is not a Dependency")
        err = lambda message, _e=edge: InventoryError(
            f"dependency {_e.from_id}->{_e.to_id} ({_e.kind}): {message}"
        )
        normalized = _validate_dependency_values(
            from_id=edge.from_id,
            to_id=edge.to_id,
            kind=edge.kind,
            reason=edge.reason,
            source=edge.source,
            err=err,
            asset_ids=ids,
            pace_group=getattr(edge, "pace_group", ""),
            pace_tier=getattr(edge, "pace_tier", ""),
            switchover_min=getattr(edge, "switchover_min", 0),
            endurance_hours=getattr(edge, "endurance_hours", None),
        )
        key = (normalized.from_id, normalized.to_id, normalized.kind)
        if key in seen:
            raise err("duplicate dependency")
        seen.add(key)
        pace_rows.append((err, normalized))
    _validate_pace_groups(pace_rows)
    return inventory


def _read_text(path: Path, display: str):
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read()
    except FileNotFoundError:
        return None
    except OSError:
        raise InventoryError(f"{display}: cannot read file") from None
    except UnicodeDecodeError:
        raise InventoryError(f"{display}: not valid UTF-8") from None


def load_inventory(root) -> Inventory:
    root_path = Path(root)
    assets_rel = "feeds/assets.csv"
    deps_rel = "feeds/dependencies.csv"
    assets_text = _read_text(root_path / assets_rel, assets_rel)
    deps_text = _read_text(root_path / deps_rel, deps_rel)
    if assets_text is None:
        if deps_text is None:
            return Inventory({}, ())
        deps = _parse_dependencies(deps_text, deps_rel, None, "manual")
        if deps:
            raise InventoryError(
                f"{assets_rel}: missing assets file for {len(deps)} dependencies in {deps_rel}"
            )
        return Inventory({}, ())
    assets = parse_assets_csv(assets_text, assets_rel)
    if deps_text is None:
        inventory = Inventory(assets, ())
    else:
        deps = parse_dependencies_csv(deps_text, deps_rel, asset_ids=set(assets))
        inventory = Inventory(assets, deps)
    return validate_inventory(inventory)


def serialize_assets_csv(assets) -> str:
    """Serialize an asset mapping or iterable as canonical assets.csv text."""
    values = list(assets.values()) if isinstance(assets, dict) else list(assets)
    values.sort(key=lambda asset: asset.id)
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(ASSET_HEADER_EXTENDED)
    for asset in values:
        writer.writerow(
            [
                asset.id,
                asset.name,
                asset.kind,
                str(asset.criticality),
                asset.owner,
                asset.location,
                "|".join(asset.software),
                "|".join(getattr(asset, "packages", ()) or ()),
                "|".join(getattr(asset, "cpes", ()) or ()),
                "|".join(asset.indicators),
                "|".join(asset.tags),
                "|".join(asset.cves),
                "|".join(getattr(asset, "asns", ()) or ()),
                asset.source,
            ]
        )
    return out.getvalue()


def _format_endurance(value) -> str:
    if value is None or value == "":
        return ""
    if not isinstance(value, Decimal):
        value = Decimal(str(value))
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text


def serialize_dependencies_csv(edges) -> str:
    """Serialize dependencies as canonical dependencies.csv text."""
    values = list(edges)
    values.sort(key=lambda edge: (edge.from_id, edge.to_id, edge.kind))
    extended = any(
        getattr(edge, "pace_group", "")
        or getattr(edge, "pace_tier", "")
        or getattr(edge, "switchover_min", 0)
        or getattr(edge, "endurance_hours", None) is not None
        for edge in values
    )
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    if not extended:
        writer.writerow(DEPENDENCY_HEADER)
        for edge in values:
            writer.writerow([edge.from_id, edge.to_id, edge.kind, edge.reason, edge.source])
        return out.getvalue()
    writer.writerow(DEPENDENCY_HEADER_EXTENDED)
    for edge in values:
        writer.writerow(
            [
                edge.from_id,
                edge.to_id,
                edge.kind,
                edge.reason,
                edge.source,
                getattr(edge, "pace_group", ""),
                getattr(edge, "pace_tier", ""),
                str(getattr(edge, "switchover_min", 0) or 0),
                _format_endurance(getattr(edge, "endurance_hours", None)),
            ]
        )
    return out.getvalue()


__all__ = [
    "ASSET_KINDS",
    "EDGE_KINDS",
    "ASSET_HEADER",
    "ASSET_HEADER_EXTENDED",
    "ASSET_OPTIONAL_COLUMNS",
    "DEPENDENCY_HEADER",
    "DEPENDENCY_HEADER_EXTENDED",
    "DEPENDENCY_OPTIONAL_COLUMNS",
    "PACE_TIERS",
    "InventoryError",
    "Asset",
    "Dependency",
    "PaceGroup",
    "PaceTier",
    "Inventory",
    "parse_assets_csv",
    "parse_dependencies_csv",
    "validate_inventory",
    "load_inventory",
    "serialize_assets_csv",
    "serialize_dependencies_csv",
]
