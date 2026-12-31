"""Offline, self-contained SVG and HTML map renderer for Watchpost boards.

The map uses a fixed viewBox with range rings around a center, public item
markers, located asset markers and monitored location markers. Output is
deterministic, standard library only, with no scripts, external resources or
network access.

Geometry is a local equirectangular projection centered on the map center,
with x scaled by cos(latitude) and a sphere of radius 6371 km. Range rings and
view clipping use spherical haversine distance. Markers outside the view
extent are counted, not drawn. Private items (``priv`` not exactly False) are
never read for display; their title, source and coordinates never enter the
output. Asset and location data is local and sensitive, and wall mode does not
load these pages.
"""

from __future__ import annotations

import html
import math
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import NamedTuple

from .geo import (
    GeoError,
    encode_plus_code,
    haversine_m,
    latlon_to_mgrs,
    latlon_to_utm,
    validate_latlon,
)
from .schema import clean_text

SVG_NAMESPACE = "http://www.w3.org/2000/svg"
VIEWBOX_WIDTH = 960
VIEWBOX_HEIGHT = 680
EARTH_RADIUS_KM = 6371.0
DEFAULT_RADII_KM = (5, 10, 25)
MIN_RADIUS_KM = 1.0
MAX_RADIUS_KM = 500.0
EXTENT_FACTOR = 1.15
NO_ACCURACY_CLAIM = "OBSERVED map // local coordinate arithmetic, no accuracy claim"

MAX_ID_LEN = 200
MAX_TITLE_LEN = 300
MAX_FIELD_LEN = 64

# Fixed layout in viewBox units.
MAP_X = 24.0
MAP_Y = 48.0
MAP_W = 672.0
MAP_H = 524.0
CENTER_X = 360.0
CENTER_Y = 310.0
PLOT_RADIUS_PX = 236.0
LEGEND_X = 708.0
LEGEND_Y = 48.0
LEGEND_W = 228.0
LEGEND_H = 524.0
NORTH_X = 664.0
SCALE_X = 44.0
SCALE_Y = 548.0
FOOTER_X = 24.0
FOOTER_Y = 580.0
FOOTER_W = 912.0
FOOTER_H = 88.0
MAX_LEGEND_RINGS = 8

# Colors from the Watchpost design system.
BG = "#04070d"
PANEL = "#0a111f"
LINE = "#16324a"
CYAN = "#35e7ff"
MAG = "#ff3d81"
AMBER = "#ffb454"
GREEN = "#3ff0a8"
TEXT = "#c8d6e5"
DIM = "#5a7186"
WHITE = "#ffffff"

CAT_COLORS = {
    "news": CYAN,
    "vuln": MAG,
    "scene": AMBER,
    "raw": TEXT,
}
CAT_ORDER = ("news", "vuln", "scene", "raw")


class MapError(ValueError):
    """Raised when a board, option or coordinate cannot be rendered."""


class _Location(NamedTuple):
    id: str
    name: str
    lat: float
    lon: float


class _ItemMarker(NamedTuple):
    ident: str
    title: str
    cat: str
    time_text: str
    lat: float
    lon: float


class _AssetMarker(NamedTuple):
    ident: str
    name: str
    location: str
    lat: float
    lon: float


class _Rendered(NamedTuple):
    svg: str
    summary: dict


def _fmt(value: float) -> str:
    number = float(value)
    if number == 0.0:
        number = 0.0
    return f"{number:.2f}"


def _km(value: float) -> str:
    text = f"{float(value):.3f}".rstrip("0").rstrip(".")
    return text or "0"


def _field(value, max_len: int = MAX_FIELD_LEN) -> str:
    text = clean_text(value, max_len)
    return text or "unknown"


def _display_name(ident: str, name: str) -> str:
    if ident and name:
        return f"{name} ({ident})"
    return name or ident


def _location_label(loc: _Location) -> str:
    return _display_name(loc.id, loc.name)


def _location_key(loc: _Location) -> str:
    return loc.id or loc.name


def _board_list(board: Mapping, key: str) -> list:
    value = board.get(key, [])
    if value is None:
        return []
    if not isinstance(value, list):
        raise MapError(f"board {key} must be a list")
    return value


def _parse_locations(board: Mapping):
    locations: list[_Location] = []
    invalid_keys: set[str] = set()
    for row in _board_list(board, "locations"):
        if not isinstance(row, Mapping):
            continue
        if row.get("priv") is True:
            continue
        ident = clean_text(row.get("id"), MAX_ID_LEN)
        name = clean_text(row.get("name"), MAX_ID_LEN)
        if not ident and not name:
            continue
        try:
            lat, lon = validate_latlon(row.get("lat"), row.get("lon"))
        except GeoError:
            if ident:
                invalid_keys.add(ident)
            if name:
                invalid_keys.add(name)
            continue
        locations.append(_Location(ident, name, lat, lon))
    locations.sort(key=lambda loc: (loc.id, loc.name, loc.lat, loc.lon))
    lookup: dict[str, _Location] = {}
    for loc in locations:
        if loc.id and loc.id not in lookup:
            lookup[loc.id] = loc
    for loc in locations:
        if loc.name and loc.name not in lookup:
            lookup[loc.name] = loc
    return locations, lookup, invalid_keys


def _normalize_radii(radii_km) -> tuple[float, ...]:
    if isinstance(radii_km, (str, bytes, bytearray, Mapping)):
        raise MapError("radii_km must be a sequence of numbers")
    try:
        raw = list(radii_km)
    except TypeError:
        raise MapError("radii_km must be a sequence of numbers") from None
    if not raw:
        raise MapError("radii_km must not be empty")
    values: set[float] = set()
    for value in raw:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise MapError("radii must be numbers")
        number = float(value)
        if not math.isfinite(number):
            raise MapError("radii must be finite")
        if not MIN_RADIUS_KM <= number <= MAX_RADIUS_KM:
            raise MapError(
                f"radii must be between {_km(MIN_RADIUS_KM)} and {_km(MAX_RADIUS_KM)} km"
            )
        values.add(number)
    return tuple(sorted(values))


def _normalize_extent(max_radius_km, radii: tuple[float, ...]) -> float:
    if max_radius_km is None:
        return round(radii[-1] * EXTENT_FACTOR, 6)
    if isinstance(max_radius_km, bool) or not isinstance(max_radius_km, (int, float)):
        raise MapError("max_radius_km must be a number")
    number = float(max_radius_km)
    if not math.isfinite(number):
        raise MapError("max_radius_km must be finite")
    if not 0.0 < number <= MAX_RADIUS_KM:
        raise MapError(
            f"max_radius_km must be greater than 0 and at most {_km(MAX_RADIUS_KM)} km"
        )
    if number < radii[-1]:
        raise MapError("max_radius_km must cover the largest ring radius")
    return number


def _resolve_center(locations, invalid_keys, center, location_id):
    if center is not None and location_id is not None:
        raise MapError("center and location_id are mutually exclusive")
    if location_id is not None:
        if not isinstance(location_id, str) or not location_id:
            raise MapError("location_id must be a non-empty string")
        for loc in locations:
            if loc.id == location_id:
                return loc.lat, loc.lon, _location_key(loc), _location_label(loc)
        matches = [loc for loc in locations if loc.name == location_id]
        if len(matches) == 1:
            loc = matches[0]
            return loc.lat, loc.lon, _location_key(loc), _location_label(loc)
        if len(matches) > 1:
            raise MapError(f"ambiguous location name: {location_id}")
        if location_id in invalid_keys:
            raise MapError(f"location has invalid coordinates: {location_id}")
        raise MapError(f"unknown location: {location_id}")
    if center is not None:
        if not isinstance(center, (tuple, list)) or len(center) != 2:
            raise MapError("center must be a (lat, lon) pair")
        try:
            lat, lon = validate_latlon(center[0], center[1])
        except GeoError as exc:
            raise MapError(str(exc)) from None
        return lat, lon, None, "CUSTOM"
    if not locations:
        raise MapError("board has no locations to center the map")
    loc = locations[0]
    return loc.lat, loc.lon, _location_key(loc), _location_label(loc)


def _item_time_text(item: Mapping) -> str:
    iso_ts = item.get("iso_ts")
    if isinstance(iso_ts, str) and iso_ts.strip():
        return iso_ts.strip()
    ts = item.get("ts")
    if isinstance(ts, (int, float)) and not isinstance(ts, bool) and math.isfinite(ts):
        try:
            moment = datetime.fromtimestamp(float(ts) / 1000.0, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return ""
        return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"
    return ""


def _project(lat, lon, lat0, lon0, px_per_km):
    dlon = ((lon - lon0 + 180.0) % 360.0) - 180.0
    x_km = math.radians(dlon) * math.cos(math.radians(lat0)) * EARTH_RADIUS_KM
    y_km = math.radians(lat - lat0) * EARTH_RADIUS_KM
    return CENTER_X + x_km * px_per_km, CENTER_Y - y_km * px_per_km


def _distance_km(lat0, lon0, lat, lon) -> float:
    return haversine_m(lat0, lon0, lat, lon) / 1000.0


def _nice_scale_km(px_per_km: float) -> float:
    if px_per_km <= 0.0:
        return 1.0
    target = 140.0 / px_per_km
    candidates = sorted(
        {mult * (10.0 ** exp) for exp in range(-2, 5) for mult in (1.0, 2.0, 5.0)}
    )
    chosen = candidates[0]
    for value in candidates:
        if value <= target:
            chosen = value
        else:
            break
    return chosen


def _elem(parent, tag: str, attrs: Mapping | None = None, text: str | None = None):
    node = ET.SubElement(parent, tag, dict(attrs) if attrs else {})
    if text is not None:
        node.text = text
    return node


def _grid_text(lat0: float, lon0: float) -> str:
    try:
        utm = latlon_to_utm(lat0, lon0)
        utm_text = (
            f"UTM {utm.zone}{utm.hemisphere} "
            f"{utm.easting:.0f}E {utm.northing:.0f}N"
        )
    except GeoError:
        utm_text = "UTM n/a (latitude outside -80 to 84)"
    try:
        mgrs_text = "MGRS " + latlon_to_mgrs(lat0, lon0)
    except GeoError:
        mgrs_text = "MGRS n/a (latitude outside -80 to 84)"
    plus_text = "PLUS CODE " + encode_plus_code(lat0, lon0)
    return f"{utm_text}  {mgrs_text}  {plus_text}"


def _add_rings(root, radii, px_per_km):
    group = _elem(root, "g", {"class": "rings"})
    for radius in radii:
        r_px = radius * px_per_km
        circle = _elem(
            group,
            "circle",
            {
                "class": "ring",
                "cx": _fmt(CENTER_X),
                "cy": _fmt(CENTER_Y),
                "r": _fmt(r_px),
                "fill": "none",
                "stroke": CYAN,
                "stroke-opacity": "0.55",
                "stroke-width": "1",
                "stroke-dasharray": "4 4",
            },
        )
        _elem(circle, "title", text=f"Range ring {_km(radius)} km")
        lx = CENTER_X + r_px * 0.70710678 + 4.0
        ly = CENTER_Y - r_px * 0.70710678 - 3.0
        _elem(
            group,
            "text",
            {
                "class": "ring-label",
                "x": _fmt(lx),
                "y": _fmt(ly),
                "fill": TEXT,
                "font-size": "10",
            },
            f"{_km(radius)} km",
        )


def _add_locations(root, locations, lat0, lon0, px_per_km, extent_km, center_key):
    group = _elem(root, "g", {"class": "locations"})
    count = 0
    clipped = 0
    for loc in locations:
        distance = _distance_km(lat0, lon0, loc.lat, loc.lon)
        if distance > extent_km:
            clipped += 1
            continue
        count += 1
        if _location_key(loc) == center_key or distance <= 1e-9:
            continue
        x, y = _project(loc.lat, loc.lon, lat0, lon0, px_per_km)
        marker = _elem(group, "g", {"class": "marker-location"})
        _elem(marker, "title", text=f"Location {_location_label(loc)}")
        _elem(
            marker,
            "circle",
            {
                "cx": _fmt(x),
                "cy": _fmt(y),
                "r": "5",
                "fill": "none",
                "stroke": TEXT,
                "stroke-width": "1.5",
            },
        )
        _elem(
            marker,
            "circle",
            {"cx": _fmt(x), "cy": _fmt(y), "r": "1.5", "fill": TEXT},
        )
    return count, clipped


def _add_assets(root, assets, lat0, lon0, px_per_km, extent_km):
    group = _elem(root, "g", {"class": "assets"})
    count = 0
    clipped = 0
    for asset in assets:
        distance = _distance_km(lat0, lon0, asset.lat, asset.lon)
        if distance > extent_km:
            clipped += 1
            continue
        count += 1
        x, y = _project(asset.lat, asset.lon, lat0, lon0, px_per_km)
        marker = _elem(group, "g", {"class": "marker-asset"})
        _elem(
            marker,
            "title",
            text=f"Asset {_display_name(asset.ident, asset.name)} at {asset.location}",
        )
        points = (
            f"{_fmt(x)},{_fmt(y - 6.0)} {_fmt(x + 6.0)},{_fmt(y)} "
            f"{_fmt(x)},{_fmt(y + 6.0)} {_fmt(x - 6.0)},{_fmt(y)}"
        )
        _elem(
            marker,
            "polygon",
            {
                "points": points,
                "fill": GREEN,
                "stroke": BG,
                "stroke-width": "1",
            },
        )
    return count, clipped


def _add_items(root, items, lat0, lon0, px_per_km, extent_km):
    group = _elem(root, "g", {"class": "items"})
    count = 0
    clipped = 0
    for item in items:
        distance = _distance_km(lat0, lon0, item.lat, item.lon)
        if distance > extent_km:
            clipped += 1
            continue
        count += 1
        x, y = _project(item.lat, item.lon, lat0, lon0, px_per_km)
        marker = _elem(group, "g", {"class": "marker-item", "data-cat": item.cat})
        title = f"{item.cat.upper()} {item.title}"
        if item.ident:
            title += f" ({item.ident})"
        _elem(marker, "title", text=title)
        _elem(
            marker,
            "circle",
            {
                "cx": _fmt(x),
                "cy": _fmt(y),
                "r": "4.5",
                "fill": CAT_COLORS[item.cat],
                "stroke": BG,
                "stroke-width": "1",
            },
        )
    return count, clipped


def _add_center(root, lat0, lon0, center_label):
    group = _elem(root, "g", {"class": "center-marker"})
    _elem(
        group,
        "title",
        text=f"Center {lat0:.6f}, {lon0:.6f} [{center_label}]",
    )
    _elem(
        group,
        "line",
        {
            "x1": _fmt(CENTER_X - 10.0),
            "y1": _fmt(CENTER_Y),
            "x2": _fmt(CENTER_X + 10.0),
            "y2": _fmt(CENTER_Y),
            "stroke": WHITE,
            "stroke-width": "1",
        },
    )
    _elem(
        group,
        "line",
        {
            "x1": _fmt(CENTER_X),
            "y1": _fmt(CENTER_Y - 10.0),
            "x2": _fmt(CENTER_X),
            "y2": _fmt(CENTER_Y + 10.0),
            "stroke": WHITE,
            "stroke-width": "1",
        },
    )
    _elem(
        group,
        "circle",
        {
            "cx": _fmt(CENTER_X),
            "cy": _fmt(CENTER_Y),
            "r": "3",
            "fill": WHITE,
            "stroke": BG,
            "stroke-width": "1",
        },
    )


def _add_north_arrow(root):
    group = _elem(root, "g", {"class": "north-arrow"})
    _elem(group, "title", text="North arrow")
    _elem(
        group,
        "text",
        {
            "x": _fmt(NORTH_X),
            "y": "70",
            "text-anchor": "middle",
            "fill": TEXT,
            "font-size": "11",
        },
        "N",
    )
    _elem(
        group,
        "line",
        {
            "x1": _fmt(NORTH_X),
            "y1": "110",
            "x2": _fmt(NORTH_X),
            "y2": "84",
            "stroke": TEXT,
            "stroke-width": "2",
        },
    )
    points = (
        f"{_fmt(NORTH_X)},76 {_fmt(NORTH_X - 8.0)},92 "
        f"{_fmt(NORTH_X)},88 {_fmt(NORTH_X + 8.0)},92"
    )
    _elem(group, "polygon", {"points": points, "fill": TEXT})


def _add_scale_bar(root, px_per_km):
    nice_km = _nice_scale_km(px_per_km)
    bar_px = nice_km * px_per_km
    group = _elem(root, "g", {"class": "scale-bar"})
    _elem(group, "title", text=f"Scale bar {_km(nice_km)} km")
    _elem(
        group,
        "line",
        {
            "x1": _fmt(SCALE_X),
            "y1": _fmt(SCALE_Y),
            "x2": _fmt(SCALE_X + bar_px),
            "y2": _fmt(SCALE_Y),
            "stroke": TEXT,
            "stroke-width": "2",
        },
    )
    for x in (SCALE_X, SCALE_X + bar_px):
        _elem(
            group,
            "line",
            {
                "x1": _fmt(x),
                "y1": _fmt(SCALE_Y - 5.0),
                "x2": _fmt(x),
                "y2": _fmt(SCALE_Y + 5.0),
                "stroke": TEXT,
                "stroke-width": "2",
            },
        )
    _elem(
        group,
        "text",
        {
            "x": _fmt(SCALE_X),
            "y": "536",
            "fill": TEXT,
            "font-size": "10",
        },
        f"{_km(nice_km)} km",
    )


def _add_legend(root, radii, extent_km):
    group = _elem(root, "g", {"class": "legend"})
    _elem(
        group,
        "rect",
        {
            "x": _fmt(LEGEND_X),
            "y": _fmt(LEGEND_Y),
            "width": _fmt(LEGEND_W),
            "height": _fmt(LEGEND_H),
            "fill": PANEL,
            "stroke": LINE,
            "stroke-width": "1",
        },
    )
    _elem(
        group,
        "text",
        {
            "x": "724",
            "y": "72",
            "fill": CYAN,
            "font-size": "11",
            "letter-spacing": "1",
        },
        "LEGEND",
    )
    sym_x = 734.0
    text_x = 754

    center_y = 96.0
    _elem(
        group,
        "line",
        {
            "x1": _fmt(sym_x - 7.0),
            "y1": _fmt(center_y),
            "x2": _fmt(sym_x + 7.0),
            "y2": _fmt(center_y),
            "stroke": WHITE,
            "stroke-width": "1",
        },
    )
    _elem(
        group,
        "line",
        {
            "x1": _fmt(sym_x),
            "y1": _fmt(center_y - 7.0),
            "x2": _fmt(sym_x),
            "y2": _fmt(center_y + 7.0),
            "stroke": WHITE,
            "stroke-width": "1",
        },
    )
    _elem(
        group,
        "circle",
        {"cx": _fmt(sym_x), "cy": _fmt(center_y), "r": "2.5", "fill": WHITE},
    )
    _elem(
        group,
        "text",
        {"x": str(text_x), "y": "100", "fill": TEXT, "font-size": "11"},
        "CENTER",
    )

    _elem(
        group,
        "circle",
        {
            "cx": _fmt(sym_x),
            "cy": "122",
            "r": "6",
            "fill": "none",
            "stroke": CYAN,
            "stroke-width": "1",
            "stroke-dasharray": "3 3",
        },
    )
    _elem(
        group,
        "text",
        {"x": str(text_x), "y": "126", "fill": TEXT, "font-size": "11"},
        "RANGE RING (KM)",
    )

    _elem(
        group,
        "circle",
        {
            "cx": _fmt(sym_x),
            "cy": "148",
            "r": "5",
            "fill": "none",
            "stroke": TEXT,
            "stroke-width": "1.5",
        },
    )
    _elem(
        group,
        "circle",
        {"cx": _fmt(sym_x), "cy": "148", "r": "1.5", "fill": TEXT},
    )
    _elem(
        group,
        "text",
        {"x": str(text_x), "y": "152", "fill": TEXT, "font-size": "11"},
        "LOCATION",
    )

    asset_y = 174.0
    points = (
        f"{_fmt(sym_x)},{_fmt(asset_y - 6.0)} {_fmt(sym_x + 6.0)},{_fmt(asset_y)} "
        f"{_fmt(sym_x)},{_fmt(asset_y + 6.0)} {_fmt(sym_x - 6.0)},{_fmt(asset_y)}"
    )
    _elem(group, "polygon", {"points": points, "fill": GREEN})
    _elem(
        group,
        "text",
        {"x": str(text_x), "y": "178", "fill": TEXT, "font-size": "11"},
        "ASSET",
    )

    for index, cat in enumerate(CAT_ORDER):
        row_y = 200.0 + index * 26.0
        _elem(
            group,
            "circle",
            {
                "cx": _fmt(sym_x),
                "cy": _fmt(row_y),
                "r": "4.5",
                "fill": CAT_COLORS[cat],
            },
        )
        _elem(
            group,
            "text",
            {
                "x": str(text_x),
                "y": _fmt(row_y + 4.0),
                "fill": TEXT,
                "font-size": "11",
            },
            f"ITEM {cat.upper()}",
        )

    _elem(
        group,
        "text",
        {
            "x": "724",
            "y": "322",
            "fill": DIM,
            "font-size": "10",
            "letter-spacing": "1",
        },
        "RINGS",
    )
    shown = radii[:MAX_LEGEND_RINGS]
    for index, radius in enumerate(shown):
        _elem(
            group,
            "text",
            {
                "x": "724",
                "y": str(342 + index * 16),
                "fill": TEXT,
                "font-size": "10",
            },
            f"{_km(radius)} km",
        )
    if len(radii) > MAX_LEGEND_RINGS:
        extra = len(radii) - MAX_LEGEND_RINGS
        _elem(
            group,
            "text",
            {
                "x": "724",
                "y": str(342 + len(shown) * 16),
                "fill": DIM,
                "font-size": "10",
            },
            f"+{extra} more rings",
        )
    _elem(
        group,
        "text",
        {"x": "724", "y": "490", "fill": TEXT, "font-size": "10"},
        f"EXTENT {_km(extent_km)} km",
    )
    _elem(
        group,
        "text",
        {"x": "724", "y": "536", "fill": DIM, "font-size": "10"},
        "PRIVATE ITEMS EXCLUDED",
    )
    _elem(
        group,
        "text",
        {"x": "724", "y": "552", "fill": DIM, "font-size": "10"},
        "NO ACCURACY CLAIM",
    )


def _add_footer(
    root,
    *,
    lat0,
    lon0,
    center_label,
    generated,
    node,
    build,
    items_shown,
    assets_shown,
    locations_shown,
    clipped_items,
    clipped_assets,
    clipped_locations,
    private_skipped,
):
    group = _elem(root, "g", {"class": "footer"})
    _elem(
        group,
        "rect",
        {
            "x": _fmt(FOOTER_X),
            "y": _fmt(FOOTER_Y),
            "width": _fmt(FOOTER_W),
            "height": _fmt(FOOTER_H),
            "fill": PANEL,
            "stroke": LINE,
            "stroke-width": "1",
        },
    )
    clipped_total = clipped_items + clipped_assets + clipped_locations
    lines = [
        f"CENTER {lat0:.6f}, {lon0:.6f}  [{center_label}]",
        _grid_text(lat0, lon0),
        (
            f"SHOWN ITEMS {items_shown} ASSETS {assets_shown} LOCATIONS {locations_shown}"
            f"  OUTSIDE VIEW {clipped_total}  PRIVATE EXCLUDED {private_skipped}"
        ),
        (
            f"CLIPPED ITEMS {clipped_items} ASSETS {clipped_assets} "
            f"LOCATIONS {clipped_locations}  GENERATED {generated}  "
            f"NODE {node}  BUILD {build}"
        ),
        NO_ACCURACY_CLAIM,
    ]
    for index, line in enumerate(lines):
        _elem(
            group,
            "text",
            {
                "class": "footer-line",
                "x": "36",
                "y": str(598 + index * 14),
                "fill": TEXT,
                "font-size": "11",
            },
            line,
        )


def _render_map(board, center, location_id, radii_km, max_radius_km) -> _Rendered:
    if not isinstance(board, Mapping):
        raise MapError("board must be a JSON object")

    locations, lookup, invalid_keys = _parse_locations(board)
    raw_items = _board_list(board, "items")
    raw_assets = _board_list(board, "assets")
    radii = _normalize_radii(radii_km)
    extent_km = _normalize_extent(max_radius_km, radii)
    lat0, lon0, center_key, center_label = _resolve_center(
        locations, invalid_keys, center, location_id
    )
    px_per_km = PLOT_RADIUS_PX / extent_km

    private_skipped = 0
    items: list[_ItemMarker] = []
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        if item.get("priv") is not False:
            private_skipped += 1
            continue
        coords = item.get("ll")
        if not isinstance(coords, (list, tuple)) or len(coords) != 2:
            continue
        try:
            lat, lon = validate_latlon(coords[0], coords[1])
        except GeoError:
            continue
        cat = clean_text(item.get("cat"))
        if cat not in CAT_COLORS:
            cat = "raw"
        items.append(
            _ItemMarker(
                clean_text(item.get("id"), MAX_ID_LEN),
                clean_text(item.get("title"), MAX_TITLE_LEN),
                cat,
                _item_time_text(item),
                lat,
                lon,
            )
        )
    items.sort(key=lambda row: (row.time_text, row.ident, row.cat, row.title))

    assets: list[_AssetMarker] = []
    for asset in raw_assets:
        if not isinstance(asset, Mapping):
            continue
        if asset.get("priv") is True:
            continue
        location_name = clean_text(asset.get("location"), MAX_ID_LEN)
        loc = lookup.get(location_name) if location_name else None
        if loc is None:
            continue
        assets.append(
            _AssetMarker(
                clean_text(asset.get("id"), MAX_ID_LEN),
                clean_text(asset.get("name"), MAX_ID_LEN),
                location_name,
                loc.lat,
                loc.lon,
            )
        )
    assets.sort(key=lambda row: (row.ident, row.name, row.location))

    generated = _field(board.get("generated_at"))
    node = _field(board.get("node"))
    build = _field(board.get("build"))

    root = ET.Element(
        "svg",
        {
            "xmlns": SVG_NAMESPACE,
            "viewBox": f"0 0 {VIEWBOX_WIDTH} {VIEWBOX_HEIGHT}",
            "width": str(VIEWBOX_WIDTH),
            "height": str(VIEWBOX_HEIGHT),
            "role": "img",
            "aria-label": f"Watchpost offline map centered on {center_label}",
            "font-family": "ui-monospace, Menlo, Consolas, monospace",
        },
    )
    _elem(
        root,
        "title",
        text=f"Watchpost offline map, center {lat0:.6f}, {lon0:.6f}",
    )
    _elem(
        root,
        "desc",
        text="Offline map with range rings and local coordinate arithmetic. Private items are excluded.",
    )
    _elem(
        root,
        "rect",
        {
            "x": "0",
            "y": "0",
            "width": str(VIEWBOX_WIDTH),
            "height": str(VIEWBOX_HEIGHT),
            "fill": BG,
        },
    )
    _elem(
        root,
        "text",
        {
            "x": "24",
            "y": "30",
            "fill": CYAN,
            "font-size": "15",
            "letter-spacing": "1.5",
        },
        "WATCHPOST OFFLINE MAP",
    )
    _elem(
        root,
        "text",
        {
            "x": "936",
            "y": "30",
            "text-anchor": "end",
            "fill": DIM,
            "font-size": "10",
            "letter-spacing": "1",
        },
        "OFFLINE // OBSERVED",
    )
    _elem(
        root,
        "rect",
        {
            "x": _fmt(MAP_X),
            "y": _fmt(MAP_Y),
            "width": _fmt(MAP_W),
            "height": _fmt(MAP_H),
            "fill": PANEL,
            "stroke": LINE,
            "stroke-width": "1",
        },
    )
    _elem(
        root,
        "line",
        {
            "x1": _fmt(MAP_X),
            "y1": _fmt(CENTER_Y),
            "x2": _fmt(MAP_X + MAP_W),
            "y2": _fmt(CENTER_Y),
            "stroke": LINE,
            "stroke-width": "1",
        },
    )
    _elem(
        root,
        "line",
        {
            "x1": _fmt(CENTER_X),
            "y1": _fmt(MAP_Y),
            "x2": _fmt(CENTER_X),
            "y2": _fmt(MAP_Y + MAP_H),
            "stroke": LINE,
            "stroke-width": "1",
        },
    )

    _add_rings(root, radii, px_per_km)
    locations_shown, clipped_locations = _add_locations(
        root, locations, lat0, lon0, px_per_km, extent_km, center_key
    )
    assets_shown, clipped_assets = _add_assets(
        root, assets, lat0, lon0, px_per_km, extent_km
    )
    items_shown, clipped_items = _add_items(
        root, items, lat0, lon0, px_per_km, extent_km
    )
    _add_center(root, lat0, lon0, center_label)
    _add_north_arrow(root)
    _add_scale_bar(root, px_per_km)
    _add_legend(root, radii, extent_km)
    _add_footer(
        root,
        lat0=lat0,
        lon0=lon0,
        center_label=center_label,
        generated=generated,
        node=node,
        build=build,
        items_shown=items_shown,
        assets_shown=assets_shown,
        locations_shown=locations_shown,
        clipped_items=clipped_items,
        clipped_assets=clipped_assets,
        clipped_locations=clipped_locations,
        private_skipped=private_skipped,
    )

    svg = ET.tostring(root, encoding="unicode")
    summary = {
        "center": {"lat": lat0, "lon": lon0},
        "center_label": center_label,
        "radii": list(radii),
        "extent_km": extent_km,
        "items": items_shown,
        "assets": assets_shown,
        "locations": locations_shown,
        "clipped": clipped_items + clipped_assets + clipped_locations,
        "clipped_items": clipped_items,
        "clipped_assets": clipped_assets,
        "clipped_locations": clipped_locations,
        "private_skipped": private_skipped,
    }
    return _Rendered(svg, summary)


def render_map_svg(
    board,
    *,
    center=None,
    location_id=None,
    radii_km=DEFAULT_RADII_KM,
    max_radius_km=None,
) -> str:
    """Render a deterministic standalone SVG map document for a board."""
    rendered = _render_map(board, center, location_id, radii_km, max_radius_km)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + rendered.svg + "\n"


def map_summary(
    board,
    *,
    center=None,
    location_id=None,
    radii_km=DEFAULT_RADII_KM,
    max_radius_km=None,
) -> dict:
    """Return the validated scope and marker counts for a board map."""
    rendered = _render_map(board, center, location_id, radii_km, max_radius_km)
    return dict(rendered.summary)


def _render_html(svg: str, summary: dict) -> str:
    center = summary["center"]
    lat_text = f"{center['lat']:.6f}"
    lon_text = f"{center['lon']:.6f}"
    label = html.escape(str(summary["center_label"]), quote=True)
    radii_text = ", ".join(f"{_km(r)} km" for r in summary["radii"])
    meta = html.escape(
        f"Center {label} at {lat_text}, {lon_text}. Rings {radii_text}.",
        quote=True,
    )
    counts = html.escape(
        (
            f"Shown: {summary['items']} items, {summary['assets']} assets, "
            f"{summary['locations']} locations. Outside view: {summary['clipped']}. "
            f"Private excluded: {summary['private_skipped']}."
        ),
        quote=True,
    )
    legend_items = []
    for cat in CAT_ORDER:
        legend_items.append(
            f"<li>{cat.upper()} items: {cat} marker, color {CAT_COLORS[cat]}</li>"
        )
    legend_html = "\n".join(
        [
            "<li>Center: white crosshair</li>",
            "<li>Range ring: dashed cyan circle, radius labeled in km</li>",
            "<li>Location: hollow circle</li>",
            "<li>Asset: green diamond</li>",
            *legend_items,
        ]
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>Watchpost offline map</title>\n"
        "<style>\n"
        ":root { color-scheme: dark; }\n"
        "* { box-sizing: border-box; }\n"
        "body { margin: 0; padding: 16px; background: #04070d; color: #c8d6e5; "
        'font-family: ui-monospace, Menlo, Consolas, monospace; }\n'
        "main { max-width: 960px; margin: 0 auto; }\n"
        "h1 { font-size: 18px; letter-spacing: .08em; color: #35e7ff; margin: 0 0 4px; }\n"
        "h2 { font-size: 12px; letter-spacing: .08em; color: #5a7186; margin: 14px 0 4px; }\n"
        ".meta { color: #5a7186; font-size: 12px; margin: 0 0 12px; }\n"
        "figure { margin: 0 0 12px; border: 1px solid #16324a; background: #0a111f; }\n"
        "svg { display: block; width: 100%; height: auto; }\n"
        ".notes { font-size: 12px; line-height: 1.5; }\n"
        ".notes ul { margin: 0; padding-left: 18px; }\n"
        ".notes p { margin: 6px 0; }\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        "<main>\n"
        "<h1>Watchpost offline map</h1>\n"
        f'<p class="meta">{meta}</p>\n'
        "<figure>\n"
        f"{svg}\n"
        "</figure>\n"
        '<section class="notes">\n'
        "<h2>LEGEND</h2>\n"
        "<ul>\n"
        f"{legend_html}\n"
        "</ul>\n"
        "<h2>NOTES</h2>\n"
        f"<p>{counts}</p>\n"
        "<p>Private items are excluded before rendering. Map output is local and "
        "sensitive; wall mode never loads it.</p>\n"
        f"<p>{NO_ACCURACY_CLAIM}.</p>\n"
        "</section>\n"
        "</main>\n"
        "</body>\n"
        "</html>\n"
    )


def render_map_html(
    board,
    *,
    center=None,
    location_id=None,
    radii_km=DEFAULT_RADII_KM,
    max_radius_km=None,
) -> str:
    """Render a standalone HTML page with the SVG map inline and no scripts."""
    rendered = _render_map(board, center, location_id, radii_km, max_radius_km)
    return _render_html(rendered.svg, rendered.summary)


__all__ = [
    "MapError",
    "DEFAULT_RADII_KM",
    "MIN_RADIUS_KM",
    "MAX_RADIUS_KM",
    "NO_ACCURACY_CLAIM",
    "render_map_svg",
    "render_map_html",
    "map_summary",
]
