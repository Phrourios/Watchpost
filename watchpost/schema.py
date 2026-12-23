"""Event schema v0 validation, text cleanup and timestamp normalization."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from datetime import date, datetime, timezone
from email.utils import parsedate_to_datetime

from .scoring import hot_score

DOMAINS = ("cyber", "geo", "net", "sensor")

MAX_ID_LEN = 128
MAX_SOURCE_LEN = 64
MAX_CATEGORY_LEN = 64
MAX_TITLE_LEN = 300
MAX_BODY_LEN = 4000
MAX_TAGS = 32
MAX_TAG_LEN = 64
MAX_ENTITIES = 64
MAX_ENTITY_LEN = 128
MAX_COLLECTOR_LEN = 64
MAX_RUN_ID_LEN = 128
MAX_RAW_REF_LEN = 512

_DATE_ONLY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class SchemaError(ValueError):
    """Raised when an event does not satisfy schema v0."""


def clean_text(value, max_len=None) -> str:
    """Trim text, remove control characters and cap its length."""
    if value is None:
        return ""
    if not isinstance(value, str):
        value = str(value)
    chars = [
        ch
        for ch in value
        if not (ord(ch) < 32 or 127 <= ord(ch) <= 159)
    ]
    text = "".join(chars).strip()
    if max_len is not None:
        if max_len <= 0:
            return ""
        text = text[:max_len]
    return text


def _format_utc(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return (
        f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}"
        f"T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}Z"
    )


def normalize_ts(value, default=None) -> str:
    """Return a UTC 'YYYY-MM-DDTHH:MM:SSZ' string from an ISO/RFC timestamp."""
    if value is None or (isinstance(value, str) and not value.strip()):
        if default is not None:
            return normalize_ts(default)
        raise SchemaError("missing timestamp")
    if isinstance(value, datetime):
        return _format_utc(value)
    if isinstance(value, date):
        return _format_utc(datetime(value.year, value.month, value.day, tzinfo=timezone.utc))
    if not isinstance(value, str):
        raise SchemaError("timestamp must be a string")
    text = value.strip()
    if _DATE_ONLY_RE.match(text):
        try:
            parsed_date = date.fromisoformat(text)
        except ValueError:
            raise SchemaError("invalid timestamp") from None
        return _format_utc(
            datetime(parsed_date.year, parsed_date.month, parsed_date.day, tzinfo=timezone.utc)
        )
    iso = text
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        try:
            parsed = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            raise SchemaError("invalid timestamp") from None
        if parsed is None:
            raise SchemaError("invalid timestamp")
    return _format_utc(parsed)


def _allowed_source_set(allowed_sources):
    if allowed_sources is None:
        return None
    if isinstance(allowed_sources, str):
        return {allowed_sources}
    if hasattr(allowed_sources, "feeds"):
        return {feed.id for feed in allowed_sources.feeds}
    allowed = set()
    for item in allowed_sources:
        if isinstance(item, str):
            allowed.add(item)
        elif hasattr(item, "id"):
            allowed.add(item.id)
        else:
            allowed.add(str(item))
    return allowed


def _clean_string_list(value, field: str, max_items: int, max_len: int) -> list:
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise SchemaError(f"{field} must be an array of strings")
    result = []
    for item in value:
        if not isinstance(item, str):
            raise SchemaError(f"{field} must be an array of strings")
        cleaned = clean_text(item, max_len)
        if not cleaned:
            continue
        result.append(cleaned)
        if len(result) >= max_items:
            break
    return result


def _num_in_range(value, low, high, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SchemaError(f"{field} must be numeric")
    number = float(value)
    if not math.isfinite(number):
        raise SchemaError(f"{field} must be finite")
    if not low <= number <= high:
        raise SchemaError(f"{field} must be between {low} and {high}")
    return number


def _validate_prov(value, ts: str) -> dict:
    if not isinstance(value, Mapping):
        raise SchemaError("prov must be an object")
    collector = value.get("collector")
    if not isinstance(collector, str):
        raise SchemaError("prov.collector is required")
    collector = clean_text(collector, MAX_COLLECTOR_LEN)
    if not collector:
        raise SchemaError("prov.collector is required")

    run_id = value.get("run_id", "")
    if run_id is None:
        run_id = ""
    if not isinstance(run_id, str):
        raise SchemaError("prov.run_id must be a string")
    run_id = clean_text(run_id, MAX_RUN_ID_LEN)

    fetched_raw = value.get("fetched_at")
    if fetched_raw is None or (isinstance(fetched_raw, str) and not fetched_raw.strip()):
        fetched_at = normalize_ts(ts)
    else:
        fetched_at = normalize_ts(fetched_raw)

    raw_ref = value.get("raw_ref", "")
    if raw_ref is None:
        raw_ref = ""
    if not isinstance(raw_ref, str):
        raise SchemaError("prov.raw_ref must be a string")
    raw_ref = clean_text(raw_ref, MAX_RAW_REF_LEN)

    return {
        "collector": collector,
        "run_id": run_id,
        "fetched_at": fetched_at,
        "raw_ref": raw_ref,
    }


def validate_event(obj, allowed_sources=None) -> dict:
    """Validate and normalize a schema v0 event. Returns a fresh dict."""
    if not isinstance(obj, Mapping):
        raise SchemaError("event must be an object")

    if "id" not in obj:
        raise SchemaError("missing required field: id")
    ident = obj.get("id")
    if not isinstance(ident, str):
        raise SchemaError("id must be a string")
    ident = clean_text(ident, MAX_ID_LEN)
    if not ident:
        raise SchemaError("id must not be empty")

    if "source" not in obj:
        raise SchemaError("missing required field: source")
    source = obj.get("source")
    if not isinstance(source, str):
        raise SchemaError("source must be a string")
    source = clean_text(source, MAX_SOURCE_LEN)
    if not source:
        raise SchemaError("source must not be empty")
    allowed = _allowed_source_set(allowed_sources)
    if allowed is not None and source not in allowed:
        raise SchemaError(f"source not allowed: {source}")

    if "ts" not in obj:
        raise SchemaError("missing required field: ts")
    ts = normalize_ts(obj.get("ts"))

    if "domain" not in obj:
        raise SchemaError("missing required field: domain")
    domain = obj.get("domain")
    if not isinstance(domain, str) or domain not in DOMAINS:
        raise SchemaError("domain must be one of cyber, geo, net, sensor")

    if "category" not in obj:
        raise SchemaError("missing required field: category")
    category = obj.get("category")
    if not isinstance(category, str):
        raise SchemaError("category must be a string")
    category = clean_text(category, MAX_CATEGORY_LEN)
    if not category:
        raise SchemaError("category must not be empty")

    if "title" not in obj:
        raise SchemaError("missing required field: title")
    title_raw = obj.get("title")
    if not isinstance(title_raw, str):
        raise SchemaError("title must be a string")
    title = clean_text(title_raw, MAX_TITLE_LEN)
    if not title:
        raise SchemaError("title must not be empty")

    body_raw = obj.get("body", "")
    if body_raw is None:
        body_raw = ""
    if not isinstance(body_raw, str):
        raise SchemaError("body must be a string")
    body = clean_text(body_raw, MAX_BODY_LEN)

    tags = _clean_string_list(obj.get("tags", []), "tags", MAX_TAGS, MAX_TAG_LEN)
    entities = _clean_string_list(
        obj.get("entities", []), "entities", MAX_ENTITIES, MAX_ENTITY_LEN
    )

    ll_raw = obj.get("ll")
    if ll_raw is None:
        ll = None
    else:
        if isinstance(ll_raw, (str, bytes)) or not isinstance(ll_raw, (list, tuple)):
            raise SchemaError("ll must be [lat, lon] or null")
        if len(ll_raw) != 2:
            raise SchemaError("ll must be [lat, lon] or null")
        lat = _num_in_range(ll_raw[0], -90.0, 90.0, "ll latitude")
        lon = _num_in_range(ll_raw[1], -180.0, 180.0, "ll longitude")
        ll = [lat, lon]

    if "confidence" not in obj:
        raise SchemaError("missing required field: confidence")
    confidence = _num_in_range(obj.get("confidence"), 0.0, 1.0, "confidence")

    hot_raw = obj.get("hot")
    if hot_raw is None:
        hot = hot_score(category, title, body, tags)
    else:
        hot = int(round(_num_in_range(hot_raw, 0.0, 100.0, "hot")))

    priv_raw = obj.get("priv", True)
    if priv_raw is None:
        priv = True
    elif isinstance(priv_raw, bool):
        priv = priv_raw
    else:
        raise SchemaError("priv must be a boolean")

    if "prov" not in obj:
        raise SchemaError("missing required field: prov")
    prov = _validate_prov(obj.get("prov"), ts)

    return {
        "id": ident,
        "ts": ts,
        "source": source,
        "domain": domain,
        "category": category,
        "title": title,
        "body": body,
        "tags": tags,
        "entities": entities,
        "ll": ll,
        "hot": hot,
        "confidence": confidence,
        "priv": priv,
        "prov": prov,
    }


__all__ = [
    "SchemaError",
    "DOMAINS",
    "validate_event",
    "clean_text",
    "normalize_ts",
]
