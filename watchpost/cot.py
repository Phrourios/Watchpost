"""Cursor-on-Target (CoT) XML export and local import, standard library only.

Export turns public board items and located assets with coordinates into CoT
2.0 event XML. Private items (``priv`` not exactly False) never export.
Import parses a local CoT XML event or stream into normalized Watchpost raw
collector records with provenance. No network access is used anywhere here.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import NamedTuple

from .geo import GeoError, validate_latlon
from .schema import DOMAINS, SchemaError, clean_text, normalize_ts
from .store import append_jsonl, existing_keys

COT_VERSION = "2.0"
COT_STALE_HOURS = 24
COT_UNKNOWN = "9999999.0"
COT_ITEM_TYPE = "a-u-G"
COT_ASSET_TYPE = "a-f-G"
COT_ITEM_HOW = "m-r"
COT_ASSET_HOW = "h-e"
COT_DOMAIN = "geo"
COT_CATEGORY = "scene"
COT_CONFIDENCE = 0.5
COT_BOARD_API = "watchpost-cot/1"
COT_BOARD_CAVEAT = (
    "Deterministic CoT 2.0 export summary from stored board data. "
    "Private items and private locations are excluded. Coordinates carry "
    "no accuracy claim."
)

MAX_IMPORT_BYTES = 2_000_000
MAX_EVENTS = 10_000
MAX_UID_LEN = 128
MAX_TYPE_LEN = 64
MAX_HOW_LEN = 32
MAX_REMARKS_LEN = 4000
MAX_TITLE_LEN = 300

_TYPE_RE = re.compile(r"^[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*(?:;[^;]*)?$")
_HOW_RE = re.compile(r"^[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)+$")
_XML_DECL_RE = re.compile(r"<\?xml[^>]*\?>", re.IGNORECASE)
_COT_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.000Z"


class CotError(ValueError):
    """Raised when a CoT export or import input is invalid."""


class CotPoint(NamedTuple):
    lat: float
    lon: float
    hae: float
    ce: float
    le: float


class CotEvent(NamedTuple):
    uid: str
    type: str
    how: str
    time: str
    start: str
    stale: str
    point: CotPoint
    callsign: str
    remarks: str


class _Outgoing(NamedTuple):
    uid: str
    type: str
    how: str
    time: str
    stale: str
    lat: float
    lon: float
    callsign: str
    remarks: str


def _clean(value, max_len=None) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    return clean_text(value, max_len)


def _number_text(value: float) -> str:
    if value == 0.0:
        value = 0.0
    return f"{value:.6f}"


def _stale_time(cot_time: str) -> str:
    try:
        moment = datetime.strptime(cot_time, _COT_TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        raise CotError("invalid CoT timestamp") from None
    try:
        return (moment + timedelta(hours=COT_STALE_HOURS)).strftime(_COT_TIME_FORMAT)
    except OverflowError:
        raise CotError("timestamp out of range") from None


def _cot_time_from_normalized(value: str) -> str:
    normalized = normalize_ts(value)
    return normalized[:-1] + ".000Z"


def _item_time(item: Mapping) -> str | None:
    iso_value = item.get("iso_ts")
    if isinstance(iso_value, str) and iso_value.strip():
        try:
            return _cot_time_from_normalized(iso_value)
        except SchemaError:
            pass
    ts_value = item.get("ts")
    if isinstance(ts_value, (int, float)) and not isinstance(ts_value, bool):
        if math.isfinite(ts_value):
            try:
                moment = datetime.fromtimestamp(ts_value / 1000.0, tz=timezone.utc)
                return moment.strftime(_COT_TIME_FORMAT)
            except (OverflowError, OSError, ValueError):
                return None
    return None


def _location_map(board: Mapping) -> dict[str, tuple[float, float]]:
    raw_locations = board.get("locations", [])
    if raw_locations is None:
        raw_locations = []
    if not isinstance(raw_locations, list):
        raise CotError("board locations must be a list")
    result: dict[str, tuple[float, float]] = {}
    for row in raw_locations:
        if not isinstance(row, Mapping):
            continue
        if row.get("priv") is True:
            continue
        try:
            lat, lon = validate_latlon(row.get("lat"), row.get("lon"))
        except GeoError:
            continue
        loc_id = row.get("id")
        if isinstance(loc_id, str) and loc_id.strip():
            result[loc_id] = (lat, lon)
        name = row.get("name")
        if isinstance(name, str) and name.strip() and name not in result:
            result[name] = (lat, lon)
    return result


def _classification_label(item: Mapping) -> str:
    label = item.get("classification")
    if label not in ("OBSERVED", "CORRELATED", "INFERRED", "SIMULATED"):
        return "OBSERVED"
    return label


def _item_record(item: Mapping, domains, categories) -> _Outgoing | None:
    if item.get("priv") is not False:
        return None
    ident = item.get("id")
    if not isinstance(ident, str) or not ident.strip():
        return None
    dom = item.get("dom")
    cat = item.get("cat")
    if domains and dom not in domains:
        return None
    if categories and cat not in categories:
        return None
    ll = item.get("ll")
    if not isinstance(ll, (list, tuple)) or len(ll) != 2:
        return None
    try:
        lat, lon = validate_latlon(ll[0], ll[1])
    except GeoError:
        return None
    time_text = _item_time(item)
    if time_text is None:
        return None
    try:
        stale = _stale_time(time_text)
    except CotError:
        return None
    label = _classification_label(item)
    src = _clean(item.get("src"))
    title = _clean(item.get("title"), MAX_TITLE_LEN)
    remarks = (
        f"{label} event_id={_clean(ident)} source={src} domain={_clean(dom)} "
        f"category={_clean(cat)} title={title}"
    )
    matched = item.get("matched_assets")
    if isinstance(matched, (list, tuple)):
        assets = sorted({_clean(a) for a in matched if isinstance(a, str) and a.strip()})
        if assets:
            remarks += " CORRELATED assets=" + ",".join(assets)
    remarks = _clean(remarks, MAX_REMARKS_LEN)
    return _Outgoing(
        uid=f"watchpost:event:{src}:{ident}",
        type=COT_ITEM_TYPE,
        how=COT_ITEM_HOW,
        time=time_text,
        stale=stale,
        lat=lat,
        lon=lon,
        callsign=_clean(ident),
        remarks=remarks,
    )


def _asset_record(asset: Mapping, locations, generated: str) -> _Outgoing | None:
    if asset.get("priv") is True:
        return None
    ident = asset.get("id")
    if not isinstance(ident, str) or not ident.strip():
        return None
    location = _clean(asset.get("location"))
    coords = locations.get(location)
    if coords is None:
        return None
    lat, lon = coords
    name = _clean(asset.get("name"))
    kind = _clean(asset.get("kind"))
    criticality = asset.get("criticality")
    crit_text = "" if criticality is None else _clean(criticality)
    remarks = (
        f"OBSERVED asset_id={_clean(ident)} name={name} kind={kind} "
        f"criticality={crit_text} location={location}"
    )
    remarks = _clean(remarks, MAX_REMARKS_LEN)
    return _Outgoing(
        uid=f"watchpost:asset:{ident}",
        type=COT_ASSET_TYPE,
        how=COT_ASSET_HOW,
        time=generated,
        stale=_stale_time(generated),
        lat=lat,
        lon=lon,
        callsign=name or _clean(ident),
        remarks=remarks,
    )


def _public_item_row(item: Mapping, record: _Outgoing) -> dict:
    ident = item.get("id")
    return {
        "uid": record.uid,
        "id": ident if isinstance(ident, str) else "",
        "src": _clean(item.get("src")),
        "dom": _clean(item.get("dom")),
        "cat": _clean(item.get("cat")),
        "title": _clean(item.get("title"), MAX_TITLE_LEN),
        "time": record.time,
        "lat": record.lat,
        "lon": record.lon,
        "classification": _classification_label(item),
    }


def _valid_latlon_pair(value) -> bool:
    if not isinstance(value, (list, tuple)) or len(value) != 2:
        return False
    try:
        validate_latlon(value[0], value[1])
    except GeoError:
        return False
    return True


def _item_export_rows(raw_items, domains, categories):
    item_rows = []
    public_rows = []
    private_skipped = 0
    without_coords = 0
    for item in raw_items:
        if not isinstance(item, Mapping):
            continue
        if item.get("priv") is not False:
            private_skipped += 1
            continue
        record = _item_record(item, domains, categories)
        if record is None:
            if not _valid_latlon_pair(item.get("ll")):
                without_coords += 1
            continue
        item_rows.append(record)
        public_rows.append(_public_item_row(item, record))
    paired = sorted(
        zip(item_rows, public_rows),
        key=lambda pair: (pair[0].time, pair[0].uid),
    )
    return (
        [pair[0] for pair in paired],
        [pair[1] for pair in paired],
        private_skipped,
        without_coords,
    )


def _asset_row(record: _Outgoing, asset: Mapping, location: str,
               lat: float, lon: float) -> dict:
    ident = asset.get("id")
    return {
        "uid": record.uid,
        "asset_id": ident if isinstance(ident, str) else "",
        "name": _clean(asset.get("name")),
        "kind": _clean(asset.get("kind")),
        "criticality": asset.get("criticality"),
        "location": location,
        "lat": lat,
        "lon": lon,
    }


def _asset_export_rows(board, raw_assets):
    locations = _location_map(board)
    generated = None
    asset_rows = []
    asset_details = []
    without_location = 0
    for asset in raw_assets:
        if not isinstance(asset, Mapping):
            continue
        if asset.get("priv") is True:
            continue
        location = _clean(asset.get("location"))
        if location not in locations:
            without_location += 1
            continue
        if generated is None:
            raw_generated = board.get("generated_at")
            if not isinstance(raw_generated, str) or not raw_generated.strip():
                raise CotError("board generated_at is missing or invalid")
            try:
                generated = _cot_time_from_normalized(raw_generated)
            except SchemaError:
                raise CotError("board generated_at is missing or invalid") from None
        record = _asset_record(asset, locations, generated)
        if record is not None:
            asset_rows.append(record)
            lat, lon = locations[location]
            asset_details.append(
                _asset_row(record, asset, location, lat, lon)
            )
    paired = sorted(zip(asset_rows, asset_details), key=lambda pair: pair[0].uid)
    return (
        [pair[0] for pair in paired],
        [pair[1] for pair in paired],
        without_location,
    )


def _event_element(record: _Outgoing) -> ET.Element:
    event = ET.Element(
        "event",
        {
            "version": COT_VERSION,
            "uid": record.uid,
            "type": record.type,
            "how": record.how,
            "time": record.time,
            "start": record.time,
            "stale": record.stale,
        },
    )
    ET.SubElement(
        event,
        "point",
        {
            "lat": _number_text(record.lat),
            "lon": _number_text(record.lon),
            "hae": COT_UNKNOWN,
            "ce": COT_UNKNOWN,
            "le": COT_UNKNOWN,
        },
    )
    detail = ET.SubElement(event, "detail")
    ET.SubElement(detail, "contact", {"callsign": record.callsign})
    remarks = ET.SubElement(detail, "remarks")
    remarks.text = record.remarks
    return event


def board_to_cot(
    board,
    *,
    include_items: bool = True,
    include_assets: bool = True,
    domains=None,
    categories=None,
) -> list[str]:
    """Return deterministic CoT XML event strings for a board payload."""
    if not isinstance(board, Mapping):
        raise CotError("board must be a JSON object")
    if domains is not None:
        domains = list(domains)
        for domain in domains:
            if domain not in DOMAINS:
                raise CotError("unknown domain: " + str(domain))
        domains = set(domains)
    if categories is not None:
        categories = list(categories)
        if any(not isinstance(cat, str) or not cat.strip() for cat in categories):
            raise CotError("category filter must not be empty")
        categories = set(categories)

    outgoing: list[_Outgoing] = []
    if include_items:
        raw_items = board.get("items", [])
        if raw_items is None:
            raw_items = []
        if not isinstance(raw_items, list):
            raise CotError("board items must be a list")
        item_rows, _rows, _skipped, _no_coords = _item_export_rows(
            raw_items, domains, categories
        )
        outgoing.extend(item_rows)

    if include_assets:
        raw_assets = board.get("assets", [])
        if raw_assets is None:
            raw_assets = []
        if not isinstance(raw_assets, list):
            raise CotError("board assets must be a list")
        asset_rows, _rows, _no_location = _asset_export_rows(board, raw_assets)
        outgoing.extend(asset_rows)

    return [ET.tostring(_event_element(record), encoding="unicode") for record in outgoing]


def render_cot(events) -> str:
    """Join CoT event strings into a newline-delimited stream."""
    lines = list(events)
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _parse_float(text: str, name: str) -> float:
    try:
        value = float(text)
    except (TypeError, ValueError):
        raise CotError(f"{name} must be a number") from None
    if not math.isfinite(value):
        raise CotError(f"{name} must be finite")
    return value


def _required_attr(element: ET.Element, name: str) -> str:
    value = element.get(name)
    if value is None:
        raise CotError(f"missing required attribute: {name}")
    cleaned = clean_text(value)
    if not cleaned:
        raise CotError(f"empty required attribute: {name}")
    return cleaned


def _parse_cot_element(element: ET.Element) -> CotEvent:
    version = _required_attr(element, "version")
    if version != COT_VERSION:
        raise CotError("version must be 2.0")
    uid = _required_attr(element, "uid")
    if len(uid) > MAX_UID_LEN:
        raise CotError("uid is too long")
    type_code = _required_attr(element, "type")
    if len(type_code) > MAX_TYPE_LEN or not _TYPE_RE.fullmatch(type_code):
        raise CotError("invalid CoT type")
    how = _required_attr(element, "how")
    if len(how) > MAX_HOW_LEN or not _HOW_RE.fullmatch(how):
        raise CotError("invalid CoT how")

    times = {}
    for field in ("time", "start", "stale"):
        raw_time = _required_attr(element, field)
        if not re.match(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T", raw_time):
            raise CotError(f"invalid CoT {field} timestamp")
        try:
            times[field] = normalize_ts(raw_time)
        except SchemaError:
            raise CotError(f"invalid CoT {field} timestamp") from None
    if times["stale"] <= times["start"]:
        raise CotError("stale must be later than start")

    points = [child for child in element if child.tag == "point"]
    if len(points) != 1:
        raise CotError("event must have exactly one point element")
    point_element = points[0]
    for attr in ("lat", "lon", "hae", "ce", "le"):
        if point_element.get(attr) is None:
            raise CotError(f"missing point attribute: {attr}")
    lat = _parse_float(point_element.get("lat"), "point lat")
    lon = _parse_float(point_element.get("lon"), "point lon")
    try:
        lat, lon = validate_latlon(lat, lon)
    except GeoError as exc:
        raise CotError(str(exc)) from None
    hae = _parse_float(point_element.get("hae"), "point hae")
    ce = _parse_float(point_element.get("ce"), "point ce")
    le = _parse_float(point_element.get("le"), "point le")
    if ce < 0.0 or le < 0.0:
        raise CotError("point ce and le must not be negative")

    details = [child for child in element if child.tag == "detail"]
    if len(details) > 1:
        raise CotError("event must have at most one detail element")
    callsign = ""
    remarks = ""
    if details:
        for child in details[0]:
            if child.tag == "contact" and not callsign:
                callsign = clean_text(child.get("callsign"), MAX_TITLE_LEN)
            elif child.tag == "remarks" and not remarks:
                remarks = clean_text("".join(child.itertext()), MAX_REMARKS_LEN)

    return CotEvent(
        uid=uid,
        type=type_code,
        how=how,
        time=times["time"],
        start=times["start"],
        stale=times["stale"],
        point=CotPoint(lat, lon, hae, ce, le),
        callsign=callsign,
        remarks=remarks,
    )


def _parse_document(text: str) -> list[ET.Element]:
    cleaned = _XML_DECL_RE.sub("", text).strip()
    if not cleaned:
        raise CotError("empty CoT input")
    try:
        root = ET.fromstring(cleaned)
    except ET.ParseError:
        wrapped = "<events>" + cleaned + "</events>"
        try:
            root = ET.fromstring(wrapped)
        except ET.ParseError:
            raise CotError("malformed CoT XML") from None
    if root.tag == "event":
        return [root]
    if root.tag != "events":
        raise CotError("XML root must be event or events")
    if root.text and root.text.strip():
        raise CotError("malformed CoT XML")
    elements = []
    for child in root:
        if child.tag != "event":
            raise CotError("events element may only contain event elements")
        if child.tail and child.tail.strip():
            raise CotError("malformed CoT XML")
        elements.append(child)
    return elements


def parse_cot_xml(data, max_bytes: int = MAX_IMPORT_BYTES) -> list[CotEvent]:
    """Parse and validate a CoT XML document or stream into CotEvent tuples."""
    if isinstance(data, bytes):
        raw_bytes = data
    elif isinstance(data, str):
        try:
            raw_bytes = data.encode("utf-8")
        except UnicodeEncodeError:
            raise CotError("CoT input is not valid UTF-8") from None
    else:
        raise CotError("CoT input must be bytes or str")
    if len(raw_bytes) > max_bytes:
        raise CotError(f"CoT input exceeds {max_bytes} bytes")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise CotError("CoT input is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        text = text[1:]
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise CotError("XML DTD or entity declarations refused")
    elements = _parse_document(text)
    if len(elements) > MAX_EVENTS:
        raise CotError(f"too many CoT events (limit {MAX_EVENTS})")
    events = []
    for index, element in enumerate(elements, 1):
        try:
            events.append(_parse_cot_element(element))
        except CotError as exc:
            raise CotError(f"event {index}: {exc}") from None
    return events


def _validate_source(source) -> str:
    if not isinstance(source, str):
        raise CotError("source must be a string")
    text = clean_text(source)
    if not text:
        raise CotError("source must not be empty")
    if len(text) > 64:
        raise CotError("source is too long")
    return text


def _validate_run_id(run_id) -> str:
    if not isinstance(run_id, str):
        raise CotError("run_id must be a string")
    text = clean_text(run_id)
    if not text:
        raise CotError("run_id must not be empty")
    if len(text) > 128:
        raise CotError("run_id is too long")
    return text


def _validate_fetched_at(fetched_at) -> str:
    if not isinstance(fetched_at, str):
        raise CotError("fetched_at must be a string")
    try:
        return normalize_ts(fetched_at)
    except SchemaError:
        raise CotError("invalid fetched_at timestamp") from None


def _event_id(uid: str, time_text: str) -> str:
    material = uid + "\x1f" + time_text
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]
    return "cot-" + digest


def to_raw_record(
    event: CotEvent,
    *,
    source: str = "cot",
    run_id: str,
    fetched_at: str,
) -> dict:
    """Convert one CotEvent into a Watchpost raw collector record."""
    if not isinstance(event, CotEvent):
        raise CotError("event must be a CotEvent")
    source_text = _validate_source(source)
    run_text = _validate_run_id(run_id)
    fetched_text = _validate_fetched_at(fetched_at)
    ident = _event_id(event.uid, event.time)
    title = clean_text(event.callsign or event.uid, MAX_TITLE_LEN)
    body = clean_text(event.remarks, MAX_REMARKS_LEN)
    return {
        "v": 0,
        "kind": "event",
        "collector": "cot",
        "source": source_text,
        "id": ident,
        "run_id": run_text,
        "fetched_at": fetched_text,
        "raw": {
            "id": ident,
            "source": source_text,
            "ts": event.time,
            "domain": COT_DOMAIN,
            "category": COT_CATEGORY,
            "title": title,
            "body": body,
            "tags": ["cot", event.type],
            "entities": [event.uid],
            "ll": [event.point.lat, event.point.lon],
            "confidence": COT_CONFIDENCE,
            "priv": True,
        },
    }


def import_cot(
    root,
    data,
    *,
    source: str = "cot",
    run_id: str,
    fetched_at: str,
    max_bytes: int = MAX_IMPORT_BYTES,
) -> dict:
    """Parse CoT XML and append new raw records to data/raw/cot.jsonl."""
    source_text = _validate_source(source)
    run_text = _validate_run_id(run_id)
    fetched_text = _validate_fetched_at(fetched_at)
    events = parse_cot_xml(data, max_bytes=max_bytes)
    records = [
        to_raw_record(
            event, source=source_text, run_id=run_text, fetched_at=fetched_text
        )
        for event in events
    ]
    path = Path(root) / "data" / "raw" / "cot.jsonl"
    seen = existing_keys(path)
    added = 0
    duplicates = 0
    for record in records:
        key = (record["source"], record["id"])
        if key in seen:
            duplicates += 1
            continue
        append_jsonl(path, record)
        seen.add(key)
        added += 1
    return {
        "events": len(events),
        "records": records,
        "added": added,
        "duplicates": duplicates,
    }


def count_imported_records(root) -> int:
    """Count valid JSON object lines in data/raw/cot.jsonl; missing file is 0."""
    path = Path(root) / "data" / "raw" / "cot.jsonl"
    try:
        with open(path, "rb") as handle:
            lines = handle.read().splitlines()
    except FileNotFoundError:
        return 0
    except OSError:
        return 0
    count = 0
    for raw in lines:
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            count += 1
    return count


def board_cot_payload(board, *, imported_records: int = 0) -> dict:
    """Build the operator-only CoT summary embedded in board.json."""
    if not isinstance(board, Mapping):
        raise CotError("board must be a JSON object")
    raw_items = board.get("items", [])
    if raw_items is None:
        raw_items = []
    if not isinstance(raw_items, list):
        raise CotError("board items must be a list")
    raw_assets = board.get("assets", [])
    if raw_assets is None:
        raw_assets = []
    if not isinstance(raw_assets, list):
        raise CotError("board assets must be a list")
    _item_rows, public_items, private_skipped, without_coords = _item_export_rows(
        raw_items, None, None
    )
    _asset_rows, assets, without_location = _asset_export_rows(board, raw_assets)
    feeds = board.get("feeds", [])
    source_configured = False
    if isinstance(feeds, list):
        source_configured = any(
            isinstance(row, Mapping) and row.get("id") == "cot"
            for row in feeds
        )
    raw_generated = board.get("generated_at")
    generated_at = raw_generated if isinstance(raw_generated, str) else ""
    imported = imported_records
    if isinstance(imported, bool) or not isinstance(imported, int) or imported < 0:
        imported = 0
    return {
        "present": True,
        "api": COT_BOARD_API,
        "generated_at": generated_at,
        "exportable_items": len(public_items),
        "exportable_assets": len(assets),
        "private_items_skipped": private_skipped,
        "items_without_coords": without_coords,
        "assets_without_location": without_location,
        "imported_records": imported,
        "source_configured": source_configured,
        "source_id": "cot",
        "assets": assets,
        "public_items": public_items,
        "caveat": COT_BOARD_CAVEAT,
    }


__all__ = [
    "CotError",
    "CotPoint",
    "CotEvent",
    "COT_VERSION",
    "COT_UNKNOWN",
    "COT_ITEM_TYPE",
    "COT_ASSET_TYPE",
    "COT_ITEM_HOW",
    "COT_ASSET_HOW",
    "COT_STALE_HOURS",
    "COT_BOARD_API",
    "COT_BOARD_CAVEAT",
    "MAX_IMPORT_BYTES",
    "parse_cot_xml",
    "to_raw_record",
    "import_cot",
    "board_to_cot",
    "board_cot_payload",
    "count_imported_records",
    "render_cot",
]
