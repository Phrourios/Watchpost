"""Stage 6 federated Watchpost foundation: sanitized bundles and a quarantine inbox.

This module builds privacy-preserving bundles from stored events, validates
bundles strictly, and imports validated records into a separate quarantine
inbox. It never modifies ``data/events.jsonl`` or ``feeds/``.
"""

from __future__ import annotations

import contextlib
import copy
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import threading
from collections.abc import Mapping
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

try:
    import fcntl
except ImportError:  # pragma: no cover - non-Unix platforms
    fcntl = None

from . import store
from .schema import DOMAINS


class FederationError(ValueError):
    """Raised when federation input or a bundle is invalid."""


FORMAT = "watchpost-federation/0.1"
ALLOWED_ENTITY_TYPES = ("cve", "domain", "ip", "hash", "url")
DEFAULT_ENTITY_TYPES = ("cve",)

MAX_RECORDS = 10000
MAX_CATEGORY_LEN = 32
MAX_TITLE_LEN = 200
MAX_TAG_LEN = 32
MAX_TAGS = 32
MAX_URL_LEN = 300
MAX_DOMAIN_LEN = 253
MAX_ENTITY_LEN = 300

PEER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}")
KEY_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,47}")
RECORD_ID_RE = re.compile(r"FED-[0-9a-f]{16}")
TIMESTAMP_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
HASH_RE = re.compile(r"(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})")
DOMAIN_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
DATE_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")

_RECORD_REQUIRED = ("id", "ts", "domain", "category", "hot", "confidence", "entities")
_RECORD_ALLOWED = frozenset(_RECORD_REQUIRED + ("title", "tags", "ll"))
_BUNDLE_REQUIRED = ("format", "peer", "generated_at", "count", "records", "checksum")
_BUNDLE_ALLOWED = frozenset(_BUNDLE_REQUIRED + ("auth",))
_ROW_KEYS = frozenset(("id", "peer", "received_at", "origin_generated_at", "record"))
_PRIVATE_FIELDS = frozenset(
    (
        "source",
        "body",
        "prov",
        "priv",
        "collector",
        "raw_ref",
        "raw_refs",
        "asset_id",
        "asset_ids",
        "run_id",
        "fetched_at",
    )
)


def _has_control(text: str) -> bool:
    return any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in text)


def _clean_text(value, max_len):
    if not isinstance(value, str):
        return ""
    chars = [ch for ch in value if not (ord(ch) < 32 or 127 <= ord(ch) <= 159)]
    text = "".join(chars).strip()
    if max_len is not None:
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


def _parse_iso(value, field: str) -> datetime:
    if not isinstance(value, str):
        raise FederationError(f"{field}: timestamp must be a string")
    text = value.strip()
    if not text:
        raise FederationError(f"{field}: missing timestamp")
    if DATE_RE.fullmatch(text):
        try:
            parsed_date = date.fromisoformat(text)
        except ValueError:
            raise FederationError(f"{field}: invalid timestamp") from None
        return datetime(
            parsed_date.year, parsed_date.month, parsed_date.day, tzinfo=timezone.utc
        )
    iso = text
    if iso.endswith(("Z", "z")):
        iso = iso[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(iso)
    except ValueError:
        raise FederationError(f"{field}: invalid ISO-8601 timestamp") from None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _normalize_ts(value, field: str) -> str:
    return _format_utc(_parse_iso(value, field))


def _require_canonical_ts(value, field: str) -> str:
    if not isinstance(value, str) or not TIMESTAMP_RE.fullmatch(value):
        raise FederationError(f"{field}: must be a UTC timestamp in YYYY-MM-DDTHH:MM:SSZ form")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise FederationError(f"{field}: invalid timestamp") from None
    return value


def _validate_peer(value, field: str = "peer") -> str:
    if not isinstance(value, str) or not PEER_RE.fullmatch(value):
        raise FederationError(
            f"{field}: must be 1 to 48 letters, digits, dots, underscores or hyphens, "
            "starting with a letter or digit"
        )
    return value


def _normalize_key(key) -> bytes:
    if isinstance(key, str):
        try:
            data = key.encode("utf-8")
        except UnicodeEncodeError:
            raise FederationError("key is not valid UTF-8") from None
    elif isinstance(key, (bytes, bytearray)):
        data = bytes(key)
    else:
        raise FederationError("key must be non-empty bytes or a string")
    if not data:
        raise FederationError("key must be non-empty bytes or a string")
    return data


def _validate_number(value, low: float, high: float, field: str):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FederationError(
            f"{field}: must be a number between {low:g} and {high:g}"
        )
    number = float(value)
    if not math.isfinite(number):
        raise FederationError(f"{field}: must be finite")
    if not low <= number <= high:
        raise FederationError(f"{field}: must be between {low:g} and {high:g}")
    return value


def _clean_ll(value):
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        return None
    if len(value) != 2:
        return None
    bounds = (-90.0, 90.0, -180.0, 180.0)
    numbers = []
    for item, low, high in (
        (value[0], bounds[0], bounds[1]),
        (value[1], bounds[2], bounds[3]),
    ):
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            return None
        number = float(item)
        if not math.isfinite(number) or not low <= number <= high:
            return None
        numbers.append(number)
    return numbers


def _normalize_cve(value: str):
    text = value.strip()
    if not CVE_RE.fullmatch(text):
        return None
    return text.upper()


def _normalize_domain(value: str):
    text = value.strip()
    if not text or text.endswith(".") or len(text) > MAX_DOMAIN_LEN:
        return None
    text = text.lower()
    if "." not in text:
        return None
    try:
        ipaddress.ip_address(text)
        return None
    except ValueError:
        pass
    labels = text.split(".")
    if labels[-1].isdigit():
        return None
    for label in labels:
        if len(label) > 63 or not DOMAIN_LABEL_RE.fullmatch(label):
            return None
    return text


def _normalize_ip(value: str):
    text = value.strip()
    if not text or "%" in text:
        return None
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return None
    return str(parsed)


def _normalize_hash(value: str):
    text = value.strip()
    if not HASH_RE.fullmatch(text):
        return None
    return text.lower()


def _normalize_url(value: str):
    text = value.strip()
    if not text or len(text) > MAX_URL_LEN:
        return None
    if any(ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in text):
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https"):
        return None
    if not parts.netloc or "@" in parts.netloc:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        return None
    if not host:
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    if ":" in host:
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return None
    else:
        if host.endswith(".") or len(host) > MAX_DOMAIN_LEN:
            return None
        for label in host.lower().split("."):
            if len(label) > 63 or not DOMAIN_LABEL_RE.fullmatch(label):
                return None
    return text


def _normalize_entity(kind: str, value):
    if not isinstance(value, str):
        return None
    if kind == "cve":
        return _normalize_cve(value)
    if kind == "domain":
        return _normalize_domain(value)
    if kind == "ip":
        return _normalize_ip(value)
    if kind == "hash":
        return _normalize_hash(value)
    if kind == "url":
        return _normalize_url(value)
    return None


def _canonical_entity(value):
    if not isinstance(value, str):
        return None
    for kind in ALLOWED_ENTITY_TYPES:
        normalized = _normalize_entity(kind, value)
        if normalized is not None:
            return normalized
    return None


def _normalize_entity_types(entity_types) -> tuple:
    if isinstance(entity_types, (str, bytes)):
        raise FederationError("entity_types must be a collection of entity type names")
    try:
        items = list(entity_types)
    except TypeError:
        raise FederationError("entity_types must be a collection of entity type names") from None
    selected = set()
    for item in items:
        if not isinstance(item, str):
            raise FederationError("entity_types entries must be strings")
        if item not in ALLOWED_ENTITY_TYPES:
            raise FederationError(f"unknown entity type: {item}")
        selected.add(item)
    return tuple(kind for kind in ALLOWED_ENTITY_TYPES if kind in selected)


def _canonical_bytes(obj) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _checksum(core) -> str:
    return hashlib.sha256(_canonical_bytes(core)).hexdigest()


def _hmac_value(core_bytes: bytes, key_bytes: bytes) -> str:
    return hmac.new(key_bytes, core_bytes, hashlib.sha256).hexdigest()


def _record_id(peer: str, event_id: str) -> str:
    digest = hashlib.sha256((peer + "\x00" + event_id).encode("utf-8")).hexdigest()
    return "FED-" + digest[:16]


def _build_record(
    event,
    peer: str,
    index: int,
    entity_types: tuple,
    include_tags: bool,
    include_titles: bool,
    include_location: bool,
):
    prefix = f"events[{index}]"
    if not isinstance(event, Mapping):
        raise FederationError(f"{prefix}: event must be an object")
    if event.get("priv") is not False:
        return None

    ident = event.get("id")
    if not isinstance(ident, str) or not ident:
        raise FederationError(f"{prefix}.id: must be a non-empty string")

    ts = _normalize_ts(event.get("ts"), f"{prefix}.ts")

    domain = event.get("domain")
    if not isinstance(domain, str) or domain not in DOMAINS:
        raise FederationError(f"{prefix}.domain: must be one of cyber, geo, net, sensor")

    raw_category = event.get("category")
    if not isinstance(raw_category, str):
        raise FederationError(f"{prefix}.category: must be a string")
    category = _clean_text(raw_category, MAX_CATEGORY_LEN)
    if not category:
        raise FederationError(f"{prefix}.category: must not be empty")

    hot = _validate_number(event.get("hot"), 0.0, 100.0, f"{prefix}.hot")
    confidence = _validate_number(
        event.get("confidence"), 0.0, 1.0, f"{prefix}.confidence"
    )

    raw_entities = event.get("entities", [])
    if raw_entities is None:
        raw_entities = []
    if not isinstance(raw_entities, (list, tuple)):
        raise FederationError(f"{prefix}.entities: must be an array")
    entity_set = set()
    for item in raw_entities:
        if not isinstance(item, str):
            continue
        for kind in entity_types:
            normalized = _normalize_entity(kind, item)
            if normalized is not None:
                entity_set.add(normalized)
                break

    record = {
        "id": _record_id(peer, ident),
        "ts": ts,
        "domain": domain,
        "category": category,
        "hot": hot,
        "confidence": confidence,
        "entities": sorted(entity_set),
    }

    if include_titles:
        raw_title = event.get("title")
        if isinstance(raw_title, str):
            title = _clean_text(raw_title, MAX_TITLE_LEN)
            if title:
                record["title"] = title

    if include_tags:
        raw_tags = event.get("tags")
        if isinstance(raw_tags, (list, tuple)):
            tags = set()
            for item in raw_tags:
                if not isinstance(item, str):
                    continue
                tag = _clean_text(item, MAX_TAG_LEN)
                if tag:
                    tags.add(tag)
            selected_tags = sorted(tags)[:MAX_TAGS]
            if selected_tags:
                record["tags"] = selected_tags

    if include_location:
        ll = _clean_ll(event.get("ll"))
        if ll is not None:
            record["ll"] = ll

    return record


def build_bundle(
    events,
    *,
    peer,
    generated_at,
    entity_types=DEFAULT_ENTITY_TYPES,
    include_tags=False,
    include_titles=False,
    include_location=False,
    key=None,
    key_id=None,
) -> dict:
    """Build a sanitized federation bundle from normalized stored events."""
    _validate_peer(peer, "peer")
    generated = _normalize_ts(generated_at, "generated_at")
    if isinstance(events, (str, bytes, Mapping)) or not isinstance(events, (list, tuple)):
        raise FederationError("events must be a list of event objects")
    selected_types = _normalize_entity_types(entity_types)
    key_bytes = _normalize_key(key) if key is not None else None
    if key_id is not None:
        if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
            raise FederationError(
                "key_id: must be 1 to 48 letters, digits, dots, underscores or hyphens, "
                "starting with a letter or digit"
            )
        if key_bytes is None:
            raise FederationError("key_id requires a key")

    records = []
    for index, event in enumerate(events):
        record = _build_record(
            event,
            peer,
            index,
            selected_types,
            bool(include_tags),
            bool(include_titles),
            bool(include_location),
        )
        if record is not None:
            records.append(record)

    if len(records) > MAX_RECORDS:
        raise FederationError(
            f"too many records for one bundle: {len(records)} > {MAX_RECORDS}"
        )
    records.sort(key=lambda item: (item["ts"], item["id"]))
    seen = set()
    for record in records:
        if record["id"] in seen:
            raise FederationError(f"duplicate record id: {record['id']}")
        seen.add(record["id"])

    core = {
        "format": FORMAT,
        "peer": peer,
        "generated_at": generated,
        "records": records,
    }
    core_bytes = _canonical_bytes(core)
    bundle = {
        "format": FORMAT,
        "peer": peer,
        "generated_at": generated,
        "count": len(records),
        "records": records,
        "checksum": hashlib.sha256(core_bytes).hexdigest(),
    }
    if key_bytes is not None:
        auth = {
            "scheme": "hmac-sha256",
            "value": _hmac_value(core_bytes, key_bytes),
        }
        if key_id is not None:
            auth["key_id"] = key_id
        bundle["auth"] = auth
    return bundle


def _validate_record(record, path: str) -> dict:
    if not isinstance(record, Mapping):
        raise FederationError(f"{path}: record must be an object")
    for field in _RECORD_REQUIRED:
        if field not in record:
            raise FederationError(f"{path}: missing required field: {field}")
    for field in record:
        if field not in _RECORD_ALLOWED:
            if field in _PRIVATE_FIELDS:
                raise FederationError(f"{path}: forbidden field: {field}")
            raise FederationError(f"{path}: unexpected field: {field}")

    ident = record["id"]
    if not isinstance(ident, str) or not RECORD_ID_RE.fullmatch(ident):
        raise FederationError(f"{path}.id: must be a federation record id")

    ts = _require_canonical_ts(record["ts"], f"{path}.ts")

    domain = record["domain"]
    if not isinstance(domain, str) or domain not in DOMAINS:
        raise FederationError(f"{path}.domain: must be one of cyber, geo, net, sensor")

    category = record["category"]
    if (
        not isinstance(category, str)
        or not category
        or category != category.strip()
        or len(category) > MAX_CATEGORY_LEN
        or _has_control(category)
    ):
        raise FederationError(
            f"{path}.category: must be a non-empty string of at most {MAX_CATEGORY_LEN} characters"
        )

    hot = _validate_number(record["hot"], 0.0, 100.0, f"{path}.hot")
    confidence = _validate_number(
        record["confidence"], 0.0, 1.0, f"{path}.confidence"
    )

    entities = record["entities"]
    if not isinstance(entities, list):
        raise FederationError(f"{path}.entities: must be an array")
    clean_entities = []
    for index, entity in enumerate(entities):
        if not isinstance(entity, str):
            raise FederationError(f"{path}.entities[{index}]: must be a string")
        if len(entity) > MAX_ENTITY_LEN:
            raise FederationError(f"{path}.entities[{index}]: entity is too long")
        canonical = _canonical_entity(entity)
        if canonical is None or canonical != entity:
            raise FederationError(
                f"{path}.entities[{index}]: invalid or non-normalized entity"
            )
        clean_entities.append(entity)
    if len(set(clean_entities)) != len(clean_entities):
        raise FederationError(f"{path}.entities: duplicate entity")
    if clean_entities != sorted(clean_entities):
        raise FederationError(f"{path}.entities: entities must be sorted")

    clean = {
        "id": ident,
        "ts": ts,
        "domain": domain,
        "category": category,
        "hot": hot,
        "confidence": confidence,
        "entities": clean_entities,
    }

    if "title" in record:
        title = record["title"]
        if (
            not isinstance(title, str)
            or not title
            or title != title.strip()
            or len(title) > MAX_TITLE_LEN
            or _has_control(title)
        ):
            raise FederationError(
                f"{path}.title: must be a stripped string of 1 to {MAX_TITLE_LEN} characters"
            )
        clean["title"] = title

    if "tags" in record:
        tags = record["tags"]
        if not isinstance(tags, list):
            raise FederationError(f"{path}.tags: must be an array")
        if len(tags) > MAX_TAGS:
            raise FederationError(f"{path}.tags: at most {MAX_TAGS} tags are allowed")
        clean_tags = []
        for index, tag in enumerate(tags):
            if (
                not isinstance(tag, str)
                or not tag
                or tag != tag.strip()
                or len(tag) > MAX_TAG_LEN
                or _has_control(tag)
            ):
                raise FederationError(f"{path}.tags[{index}]: invalid tag")
            clean_tags.append(tag)
        if len(set(clean_tags)) != len(clean_tags):
            raise FederationError(f"{path}.tags: duplicate tag")
        if clean_tags != sorted(clean_tags):
            raise FederationError(f"{path}.tags: tags must be sorted")
        clean["tags"] = clean_tags

    if "ll" in record:
        ll = record["ll"]
        if not isinstance(ll, list) or len(ll) != 2:
            raise FederationError(f"{path}.ll: must be a [latitude, longitude] array")
        lat = _validate_number(ll[0], -90.0, 90.0, f"{path}.ll[0]")
        lon = _validate_number(ll[1], -180.0, 180.0, f"{path}.ll[1]")
        clean["ll"] = [lat, lon]

    return clean


def validate_bundle(bundle, key=None) -> dict:
    """Strictly validate a federation bundle and return a normalized copy."""
    key_bytes = _normalize_key(key) if key is not None else None

    if not isinstance(bundle, Mapping):
        raise FederationError("bundle must be an object")
    for field in _BUNDLE_REQUIRED:
        if field not in bundle:
            raise FederationError(f"bundle: missing required field: {field}")
    for field in bundle:
        if field not in _BUNDLE_ALLOWED:
            if field in _PRIVATE_FIELDS:
                raise FederationError(f"bundle: forbidden field: {field}")
            raise FederationError(f"bundle: unexpected field: {field}")

    fmt = bundle["format"]
    if not isinstance(fmt, str) or fmt != FORMAT:
        raise FederationError(f"bundle.format: must be {FORMAT}")

    peer = _validate_peer(bundle["peer"], "bundle.peer")
    generated_at = _require_canonical_ts(
        bundle["generated_at"], "bundle.generated_at"
    )

    records_raw = bundle["records"]
    if not isinstance(records_raw, list):
        raise FederationError("bundle.records: must be an array")
    if len(records_raw) > MAX_RECORDS:
        raise FederationError(
            f"bundle.records: too many records (maximum {MAX_RECORDS})"
        )

    count = bundle["count"]
    if isinstance(count, bool) or not isinstance(count, int):
        raise FederationError("bundle.count: must be an integer")
    if count != len(records_raw):
        raise FederationError(
            "bundle.count: count does not match the number of records"
        )

    records = []
    seen = set()
    order = []
    for index, record in enumerate(records_raw):
        clean = _validate_record(record, f"bundle.records[{index}]")
        if clean["id"] in seen:
            raise FederationError(
                f"bundle.records[{index}].id: duplicate record id: {clean['id']}"
            )
        seen.add(clean["id"])
        records.append(clean)
        order.append((clean["ts"], clean["id"]))
    if order != sorted(order):
        raise FederationError("bundle.records: records must be sorted by (ts, id)")

    core = {
        "format": fmt,
        "peer": peer,
        "generated_at": generated_at,
        "records": records,
    }
    core_bytes = _canonical_bytes(core)

    checksum = bundle["checksum"]
    if not isinstance(checksum, str):
        raise FederationError("bundle.checksum: must be a string")
    expected = hashlib.sha256(core_bytes).hexdigest()
    if not hmac.compare_digest(expected, checksum):
        raise FederationError("bundle.checksum: checksum mismatch")

    has_auth = "auth" in bundle
    auth_value = None
    auth_key_id = None
    if key_bytes is None:
        if has_auth:
            raise FederationError(
                "bundle.auth: auth is present but no key was provided"
            )
    else:
        if not has_auth:
            raise FederationError(
                "bundle.auth: auth is required because a key was provided"
            )
        auth = bundle["auth"]
        if not isinstance(auth, Mapping):
            raise FederationError("bundle.auth: must be an object")
        for field in ("scheme", "value"):
            if field not in auth:
                raise FederationError(f"bundle.auth: missing required field: {field}")
        for field in auth:
            if field not in ("scheme", "value", "key_id"):
                raise FederationError(f"bundle.auth: unexpected field: {field}")
        scheme = auth["scheme"]
        if not isinstance(scheme, str) or scheme != "hmac-sha256":
            raise FederationError("bundle.auth.scheme: must be hmac-sha256")
        auth_value = auth["value"]
        if not isinstance(auth_value, str) or not HEX64_RE.fullmatch(auth_value):
            raise FederationError(
                "bundle.auth.value: must be 64 lowercase hex characters"
            )
        if "key_id" in auth:
            auth_key_id = auth["key_id"]
            if not isinstance(auth_key_id, str) or not KEY_ID_RE.fullmatch(auth_key_id):
                raise FederationError(
                    "bundle.auth.key_id: must be 1 to 48 letters, digits, dots, "
                    "underscores or hyphens, starting with a letter or digit"
                )
        expected_auth = _hmac_value(core_bytes, key_bytes)
        if not hmac.compare_digest(expected_auth, auth_value):
            raise FederationError("bundle.auth.value: HMAC verification failed")

    result = {
        "format": fmt,
        "peer": peer,
        "generated_at": generated_at,
        "count": len(records),
        "records": records,
        "checksum": checksum,
    }
    if has_auth:
        result_auth = {"scheme": "hmac-sha256", "value": auth_value}
        if auth_key_id is not None:
            result_auth["key_id"] = auth_key_id
        result["auth"] = result_auth
    return result


def _inbox_path(root) -> Path:
    try:
        root_path = Path(root)
    except TypeError:
        raise FederationError("root must be a path") from None
    return root_path / "data" / "federation" / "inbox.jsonl"


_INBOX_THREAD_LOCK = threading.Lock()


@contextlib.contextmanager
def _inbox_lock(path: Path):
    """Serialize inbox read-merge-write across threads and processes."""
    with _INBOX_THREAD_LOCK:
        fd = -1
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            flags |= getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(path.parent, flags)
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
        except OSError:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise FederationError("inbox: cannot lock inbox directory") from None
        try:
            yield
        finally:
            if fd != -1:
                if fcntl is not None:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    except OSError:
                        pass
                try:
                    os.close(fd)
                except OSError:
                    pass


def _validate_inbox_row(row):
    if not isinstance(row, Mapping):
        return None
    if set(row.keys()) != _ROW_KEYS:
        return None
    ident = row["id"]
    peer = row["peer"]
    received_at = row["received_at"]
    origin_generated_at = row["origin_generated_at"]
    if not isinstance(ident, str) or not RECORD_ID_RE.fullmatch(ident):
        return None
    if not isinstance(peer, str) or not PEER_RE.fullmatch(peer):
        return None
    try:
        _require_canonical_ts(received_at, "received_at")
        _require_canonical_ts(origin_generated_at, "origin_generated_at")
        record = _validate_record(row["record"], "record")
    except FederationError:
        return None
    if record["id"] != ident:
        return None
    return {
        "id": ident,
        "peer": peer,
        "received_at": received_at,
        "origin_generated_at": origin_generated_at,
        "record": record,
    }


def import_bundle(root, bundle, key=None, received_at=None) -> dict:
    """Validate a bundle and upsert its records into the quarantine inbox."""
    validated = validate_bundle(bundle, key=key)
    if received_at is None:
        received = _format_utc(datetime.now(timezone.utc))
    else:
        received = _normalize_ts(received_at, "received_at")

    path = _inbox_path(root)
    with _inbox_lock(path):
        try:
            existing_rows, _rejected = store.read_jsonl(path)
        except OSError:
            raise FederationError("inbox: cannot read inbox file") from None

        rows = {}
        for raw in existing_rows:
            row = _validate_inbox_row(raw)
            if row is not None:
                rows[row["id"]] = row

        peer = validated["peer"]
        origin = validated["generated_at"]
        added = 0
        updated = 0
        for record in validated["records"]:
            ident = record["id"]
            if ident in rows:
                updated += 1
            else:
                added += 1
            rows[ident] = {
                "id": ident,
                "peer": peer,
                "received_at": received,
                "origin_generated_at": origin,
                "record": copy.deepcopy(record),
            }

        ordered = sorted(rows.values(), key=lambda row: (row["peer"], row["id"]))
        lines = [
            json.dumps(
                row,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
            for row in ordered
        ]
        data = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
        try:
            store.write_text_atomic(path, data)
        except OSError:
            raise FederationError("inbox: cannot write inbox file") from None

    return {
        "count": len(validated["records"]),
        "added": added,
        "updated": updated,
        "inbox_total": len(ordered),
    }


def inbox_report(root, limit=50) -> dict:
    """Summarize valid rows in the quarantine inbox, newest first."""
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
        raise FederationError("limit must be an integer between 1 and 500")

    path = _inbox_path(root)
    try:
        raw_rows, _rejected = store.read_jsonl(path)
    except OSError:
        raise FederationError("inbox: cannot read inbox file") from None

    rows = []
    peers = set()
    for raw in raw_rows:
        row = _validate_inbox_row(raw)
        if row is None:
            continue
        rows.append(row)
        peers.add(row["peer"])

    rows.sort(key=lambda row: (row["received_at"], row["id"]), reverse=True)
    items = []
    for row in rows[:limit]:
        record = row["record"]
        items.append(
            {
                "id": row["id"],
                "peer": row["peer"],
                "received_at": row["received_at"],
                "origin_generated_at": row["origin_generated_at"],
                "ts": record["ts"],
                "domain": record["domain"],
                "category": record["category"],
                "hot": record["hot"],
            }
        )
    return {"count": len(rows), "peers": sorted(peers), "items": items}


__all__ = [
    "FederationError",
    "FORMAT",
    "KEY_ID_RE",
    "ALLOWED_ENTITY_TYPES",
    "DEFAULT_ENTITY_TYPES",
    "build_bundle",
    "validate_bundle",
    "import_bundle",
    "inbox_report",
]
