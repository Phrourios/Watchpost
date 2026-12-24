"""OPSEC exposure monitor: config, snapshot store and deterministic analyzer."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .exposure_net import (
    SELECTED_HEADERS,
    asn_fetch,
    ct_fetch,
    dns_fetch,
    http_fetch,
    ptr_fetch,
    tls_fetch,
)
from .store import read_jsonl, write_text_atomic

__all__ = [
    "ExposureError",
    "SELECTED_HEADERS",
    "analyze_exposure",
    "collect_and_save",
    "collect_observation",
    "config_template",
    "exposure_report",
    "load_exposure_config",
    "normalize_snapshot",
    "snapshot_id",
    "snapshot_path",
    "load_snapshots",
    "load_latest_snapshots",
    "save_snapshot",
    "validate_asn",
    "validate_hostname",
    "validate_ip",
]

CONFIG_KEYS = ("domains", "ips", "asns", "certs", "endpoints", "auto_probe", "thresholds")
CERT_KEYS = ("id", "host", "port")
ENDPOINT_KEYS = ("id", "url")
THRESHOLD_KEYS = ("cert_expiry_days", "ct_max_entries")
DEFAULT_THRESHOLDS = {"cert_expiry_days": 30, "ct_max_entries": 200}
MAX_CONFIG_LIST = 128
MAX_SECTION_LIST = 5000
MAX_STR = 4096
MAX_HEADER_VALUE = 1024
SNAPSHOT_MAX_LINES = 200
SNAPSHOT_LINE_BYTES = 16_000_000

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")
_ASN_RE = re.compile(r"^(?:as)?([0-9]{1,10})$", re.IGNORECASE)
_SNAPSHOT_ID_RE = re.compile(r"^EXP-[0-9a-f]{12}$")


class ExposureError(ValueError):
    """Raised for invalid exposure config or snapshot input."""


def _clip(value: object, limit: int = 64) -> str:
    text = str(value)
    return text if len(text) <= limit else text[:limit] + "..."


# ---------------------------------------------------------------- validators

def validate_hostname(value: object) -> str:
    """Return the normalized lowercase hostname; raise ValueError when invalid.

    Single-label hostnames (for example ``localhost``) are allowed. Punycode
    labels (``xn--...``) are valid ASCII and pass. Scheme, userinfo, path,
    query, fragment and whitespace are rejected.
    """
    if not isinstance(value, str):
        raise ValueError("must be a string")
    text = value.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    if not text or len(text) > 253:
        raise ValueError("hostname must be 1-253 characters")
    for ch in text:
        if ch.isspace() or ch in "@/:?#":
            raise ValueError("hostname must not contain scheme, userinfo, path, query or spaces")
    for label in text.split("."):
        if not _HOSTNAME_LABEL_RE.match(label):
            raise ValueError("hostname labels must be 1-63 chars of a-z, 0-9 and hyphens")
    return text


def validate_domain(value: object) -> str:
    """Return a normalized domain name; reject IP addresses."""
    text = validate_hostname(value)
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    raise ValueError("must be a domain name, not an IP address")


def validate_ip(value: object) -> str:
    """Return the canonical compressed IP string; raise ValueError when invalid."""
    if not isinstance(value, str):
        raise ValueError("must be a string")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError:
        raise ValueError("invalid IP address") from None


def validate_host_or_ip(value: object) -> str:
    """Return a normalized hostname or canonical IP string."""
    if not isinstance(value, str):
        raise ValueError("must be a string")
    text = value.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    return validate_hostname(text)


def validate_asn(value: object) -> str:
    """Return ``AS<digits>`` from ``AS<1-10 digits>`` or bare digits."""
    if not isinstance(value, str):
        raise ValueError("must be a string")
    match = _ASN_RE.match(value.strip())
    if not match:
        raise ValueError("ASN must be AS<1-10 digits> or bare digits")
    return "AS" + match.group(1)


def validate_url(value: object) -> str:
    """Validate an http/https URL without userinfo, whitespace or fragment."""
    if not isinstance(value, str):
        raise ValueError("must be a string")
    text = value.strip()
    if not text or any(ch.isspace() for ch in text):
        raise ValueError("url must not be empty or contain whitespace")
    parts = urlsplit(text)
    if parts.scheme not in ("http", "https"):
        raise ValueError("url scheme must be http or https")
    if parts.fragment:
        raise ValueError("url must not contain a fragment")
    if parts.username is not None or parts.password is not None:
        raise ValueError("url must not contain userinfo")
    if not parts.hostname:
        raise ValueError("url must contain a host")
    return text


def _url_compare_key(url: str) -> tuple[str, str, str]:
    parts = urlsplit(url)
    return (parts.scheme.lower(), (parts.hostname or "").lower(), parts.path or "/")


# ---------------------------------------------------------------- config

def empty_exposure_config() -> dict:
    return {
        "configured": False,
        "domains": [],
        "ips": [],
        "asns": [],
        "certs": [],
        "endpoints": [],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    }


def config_template() -> dict:
    """Starter exposure config for operators (printed by the CLI template).

    Targets use reserved documentation ranges and the reserved .invalid TLD so
    a fresh config never resolves or collects by accident.
    """
    return {
        "domains": ["example.invalid"],
        "ips": ["203.0.113.10"],
        "asns": ["AS64512"],
        "certs": [{"id": "vpn-tls", "host": "vpn.example.invalid", "port": 443}],
        "endpoints": [{"id": "portal", "url": "https://portal.example.invalid/"}],
        "auto_probe": True,
        "thresholds": dict(DEFAULT_THRESHOLDS),
    }


def _string_list(raw: object, field: str, validator) -> list[str]:
    value = [] if raw is None else raw
    if not isinstance(value, list):
        raise ExposureError(f"exposure.json: {field} must be a list")
    if len(value) > MAX_CONFIG_LIST:
        raise ExposureError(f"exposure.json: {field} allows at most {MAX_CONFIG_LIST} items")
    out: list[str] = []
    for index, item in enumerate(value):
        try:
            out.append(validator(item))
        except ValueError as exc:
            raise ExposureError(f"exposure.json: {field}[{index}]: {exc}") from None
    seen: set[str] = set()
    for item in out:
        if item in seen:
            raise ExposureError(f"exposure.json: {field}: duplicate value")
        seen.add(item)
    return out


def _cert_list(raw: object) -> list[dict]:
    value = [] if raw is None else raw
    if not isinstance(value, list):
        raise ExposureError("exposure.json: certs must be a list")
    if len(value) > MAX_CONFIG_LIST:
        raise ExposureError(f"exposure.json: certs allows at most {MAX_CONFIG_LIST} items")
    certs: list[dict] = []
    ids: set[str] = set()
    for index, item in enumerate(value):
        field = f"certs[{index}]"
        if not isinstance(item, dict):
            raise ExposureError(f"exposure.json: {field} must be an object")
        unknown = sorted(set(item) - set(CERT_KEYS))
        if unknown:
            raise ExposureError(
                f"exposure.json: {field}: unknown key(s): {', '.join(_clip(k) for k in unknown)}")
        cid = item.get("id")
        if not isinstance(cid, str) or not _ID_RE.match(cid):
            raise ExposureError(
                f"exposure.json: {field}.id must match ^[a-z0-9][a-z0-9_.:-]{0,127}$")
        if cid in ids:
            raise ExposureError(f"exposure.json: {field}.id: duplicate cert id")
        ids.add(cid)
        try:
            host = validate_host_or_ip(item.get("host"))
        except ValueError as exc:
            raise ExposureError(f"exposure.json: {field}.host: {exc}") from None
        port = item.get("port", 443)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ExposureError(f"exposure.json: {field}.port must be an integer 1..65535")
        certs.append({"id": cid, "host": host, "port": port})
    return certs


def _endpoint_list(raw: object) -> list[dict]:
    value = [] if raw is None else raw
    if not isinstance(value, list):
        raise ExposureError("exposure.json: endpoints must be a list")
    if len(value) > MAX_CONFIG_LIST:
        raise ExposureError(f"exposure.json: endpoints allows at most {MAX_CONFIG_LIST} items")
    endpoints: list[dict] = []
    ids: set[str] = set()
    for index, item in enumerate(value):
        field = f"endpoints[{index}]"
        if not isinstance(item, dict):
            raise ExposureError(f"exposure.json: {field} must be an object")
        unknown = sorted(set(item) - set(ENDPOINT_KEYS))
        if unknown:
            raise ExposureError(
                f"exposure.json: {field}: unknown key(s): {', '.join(_clip(k) for k in unknown)}")
        eid = item.get("id")
        if not isinstance(eid, str) or not _ID_RE.match(eid):
            raise ExposureError(
                f"exposure.json: {field}.id must match ^[a-z0-9][a-z0-9_.:-]{0,127}$")
        if eid in ids:
            raise ExposureError(f"exposure.json: {field}.id: duplicate endpoint id")
        ids.add(eid)
        try:
            url = validate_url(item.get("url"))
        except ValueError as exc:
            raise ExposureError(f"exposure.json: {field}.url: {exc}") from None
        endpoints.append({"id": eid, "url": url})
    return endpoints


def _thresholds(raw: object) -> dict:
    value = {} if raw is None else raw
    if not isinstance(value, dict):
        raise ExposureError("exposure.json: thresholds must be an object")
    unknown = sorted(set(value) - set(THRESHOLD_KEYS))
    if unknown:
        raise ExposureError(
            f"exposure.json: thresholds: unknown key(s): {', '.join(_clip(k) for k in unknown)}")
    bounds = {"cert_expiry_days": (1, 3650), "ct_max_entries": (1, 5000)}
    out: dict[str, int] = {}
    for key in THRESHOLD_KEYS:
        low, high = bounds[key]
        item = value.get(key, DEFAULT_THRESHOLDS[key])
        if isinstance(item, bool) or not isinstance(item, int) or not low <= item <= high:
            raise ExposureError(
                f"exposure.json: thresholds.{key} must be an integer {low}..{high}")
        out[key] = item
    return out


def _resolve_auto_probe(domains: list[str], certs: list[dict],
                        endpoints: list[dict]) -> tuple[list[dict], list[dict]]:
    certs = list(certs)
    endpoints = list(endpoints)
    covered_ports = {(cert["host"], cert["port"]) for cert in certs}
    covered_urls = {_url_compare_key(endpoint["url"]) for endpoint in endpoints}
    for domain in domains:
        if (domain, 443) not in covered_ports:
            certs.append({"id": f"tls:{domain}:443", "host": domain, "port": 443})
        auto_url = f"https://{domain}/"
        if _url_compare_key(auto_url) not in covered_urls:
            endpoints.append({"id": f"http:{domain}", "url": auto_url})
    certs.sort(key=lambda cert: cert["id"])
    endpoints.sort(key=lambda endpoint: endpoint["id"])
    return certs, endpoints


def load_exposure_config(root, path: str | Path | None = None) -> dict:
    """Load ``feeds/exposure.json``; a missing file is an empty config."""
    root = Path(root)
    config_path = Path(path) if path is not None else root / "feeds" / "exposure.json"
    if not config_path.exists():
        return empty_exposure_config()
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ExposureError(f"exposure.json: unreadable config ({_clip(exc, 160)})") from None
    if not isinstance(raw, dict):
        raise ExposureError("exposure.json: config must be a JSON object")
    unknown = sorted(set(raw) - set(CONFIG_KEYS))
    if unknown:
        raise ExposureError(
            f"exposure.json: unknown key(s): {', '.join(_clip(k) for k in unknown)}")

    domains = _string_list(raw.get("domains"), "domains", validate_domain)
    ips = _string_list(raw.get("ips"), "ips", validate_ip)
    asns = _string_list(raw.get("asns"), "asns", validate_asn)
    certs = _cert_list(raw.get("certs"))
    endpoints = _endpoint_list(raw.get("endpoints"))
    thresholds = _thresholds(raw.get("thresholds"))
    auto_probe = raw.get("auto_probe", True)
    if not isinstance(auto_probe, bool):
        raise ExposureError("exposure.json: auto_probe must be a boolean")

    if auto_probe:
        certs, endpoints = _resolve_auto_probe(domains, certs, endpoints)
    else:
        certs = sorted(certs, key=lambda cert: cert["id"])
        endpoints = sorted(endpoints, key=lambda endpoint: endpoint["id"])

    return {
        "configured": True,
        "domains": sorted(domains),
        "ips": sorted(ips),
        "asns": sorted(asns),
        "certs": certs,
        "endpoints": endpoints,
        "auto_probe": auto_probe,
        "thresholds": thresholds,
    }


# ---------------------------------------------------------------- snapshots

def snapshot_id(snapshot: dict) -> str:
    """Content-addressed id: EXP- plus 12 hex of sha256 over canonical JSON."""
    body = {key: value for key, value in snapshot.items() if key != "id"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False)
    return "EXP-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _normalize_ts(value: object, field: str) -> str | None:
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ExposureError(f"{field}: timestamp must be a string or null")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ExposureError(f"{field}: invalid timestamp") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _str_or_empty(value: object, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ExposureError(f"{field}: must be a string")
    return value[:MAX_STR]


def _opt_str(value: object, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ExposureError(f"{field}: must be a string or null")
    return value[:MAX_STR]


def _bool_field(value: object, field: str) -> bool:
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ExposureError(f"{field}: must be a boolean")
    return value


def _int_or_none(value: object, field: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise ExposureError(f"{field}: must be an integer or null")
    return value


def _str_list_field(value: object, field: str, *, sort_unique: bool = False) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ExposureError(f"{field}: must be a list")
    items = value[:MAX_SECTION_LIST]
    out: list[str] = []
    for index, item in enumerate(items):
        if not isinstance(item, str):
            raise ExposureError(f"{field}[{index}]: must be a string")
        out.append(item[:MAX_STR])
    if sort_unique:
        return sorted(set(out))
    return out


def _ip_list(value: object, field: str, version: int) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ExposureError(f"{field}: must be a list")
    out: set[str] = set()
    for index, item in enumerate(value[:MAX_SECTION_LIST]):
        if not isinstance(item, str):
            raise ExposureError(f"{field}[{index}]: must be a string")
        try:
            address = ipaddress.ip_address(item.strip())
        except ValueError:
            raise ExposureError(f"{field}[{index}]: invalid IP address") from None
        if address.version != version:
            raise ExposureError(f"{field}[{index}]: must be IPv{version}")
        out.add(str(address))
    return sorted(out)


def _ptr_map(value: object, field: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ExposureError(f"{field}: must be an object")
    out: dict[str, str] = {}
    for key, item in list(value.items())[:MAX_SECTION_LIST]:
        if not isinstance(key, str):
            raise ExposureError(f"{field}: keys must be strings")
        try:
            name = str(ipaddress.ip_address(key.strip()))
        except ValueError:
            raise ExposureError(f"{field}: invalid IP key") from None
        out[name] = _str_or_empty(item, f"{field}[{key}]")
    return dict(sorted(out.items()))


def _section_key(value: object, path: str) -> str:
    if not isinstance(value, str):
        raise ExposureError(f"{path}: keys must be strings")
    text = value.strip().lower()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        return validate_hostname(text)
    except ValueError as exc:
        raise ExposureError(f"{path}: {exc}") from None


def _norm_dns_section(raw: object) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ExposureError("dns: must be an object")
    out: dict[str, dict] = {}
    for key, entry in raw.items():
        path = f"dns[{_clip(key)}]"
        name = _section_key(key, path)
        if not isinstance(entry, dict):
            raise ExposureError(f"{path}: must be an object")
        out[name] = {
            "a": _ip_list(entry.get("a"), f"{path}.a", 4),
            "aaaa": _ip_list(entry.get("aaaa"), f"{path}.aaaa", 6),
            "ptr": _ptr_map(entry.get("ptr"), f"{path}.ptr"),
            "error": _opt_str(entry.get("error"), f"{path}.error"),
        }
    return out


def _norm_ct_entry(item: object, path: str, seen: set[str]) -> dict | None:
    if not isinstance(item, dict):
        raise ExposureError(f"{path}: must be an object")
    eid = item.get("id")
    if eid is None:
        body = {key: value for key, value in item.items() if key != "id"}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                               ensure_ascii=False, default=str)
        eid = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    else:
        if not isinstance(eid, str) or not eid.strip():
            raise ExposureError(f"{path}.id: must be a non-empty string")
        eid = eid.strip()[:64]
    if eid in seen:
        return None
    seen.add(eid)
    return {
        "id": eid,
        "common_name": _str_or_empty(item.get("common_name"), f"{path}.common_name"),
        "name_value": _str_list_field(item.get("name_value"), f"{path}.name_value",
                                      sort_unique=True),
        "issuer_name": _str_or_empty(item.get("issuer_name"), f"{path}.issuer_name"),
        "not_before": _normalize_ts(item.get("not_before"), f"{path}.not_before"),
        "not_after": _normalize_ts(item.get("not_after"), f"{path}.not_after"),
    }


def _norm_ct_section(raw: object) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ExposureError("ct: must be an object")
    out: dict[str, dict] = {}
    for key, entry in raw.items():
        path = f"ct[{_clip(key)}]"
        name = _section_key(key, path)
        if not isinstance(entry, dict):
            raise ExposureError(f"{path}: must be an object")
        items = [] if entry.get("entries") is None else entry.get("entries")
        if not isinstance(items, list):
            raise ExposureError(f"{path}.entries: must be a list")
        seen: set[str] = set()
        entries: list[dict] = []
        for index, item in enumerate(items[:MAX_SECTION_LIST]):
            normalized = _norm_ct_entry(item, f"{path}.entries[{index}]", seen)
            if normalized is not None:
                entries.append(normalized)
        out[name] = {
            "entries": entries,
            "error": _opt_str(entry.get("error"), f"{path}.error"),
        }
    return out


def _norm_http_section(raw: object) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ExposureError("http: must be an object")
    out: dict[str, dict] = {}
    for key, entry in raw.items():
        if not isinstance(key, str) or not key.strip():
            raise ExposureError("http: keys must be non-empty strings")
        eid = key.strip()[:128]
        path = f"http[{eid}]"
        if not isinstance(entry, dict):
            raise ExposureError(f"{path}: must be an object")
        headers_raw = entry.get("headers")
        headers: dict[str, str] = {}
        if headers_raw is not None:
            if not isinstance(headers_raw, dict):
                raise ExposureError(f"{path}.headers: must be an object")
            for header, value in headers_raw.items():
                if not isinstance(header, str):
                    raise ExposureError(f"{path}.headers: keys must be strings")
                lower = header.strip().lower()
                if lower not in SELECTED_HEADERS or value is None:
                    continue
                if not isinstance(value, str):
                    raise ExposureError(f"{path}.headers[{_clip(header)}]: must be a string")
                headers[lower] = value[:MAX_HEADER_VALUE]
        status = entry.get("status")
        if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
            raise ExposureError(f"{path}.status: must be an integer or null")
        out[eid] = {
            "url": _str_or_empty(entry.get("url"), f"{path}.url"),
            "status": status,
            "headers": dict(sorted(headers.items())),
            "set_cookie_insecure": _bool_field(
                entry.get("set_cookie_insecure"), f"{path}.set_cookie_insecure"),
            "error": _opt_str(entry.get("error"), f"{path}.error"),
        }
    return out


def _norm_tls_section(raw: object) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ExposureError("tls: must be an object")
    out: dict[str, dict] = {}
    for key, entry in raw.items():
        if not isinstance(key, str) or not key.strip():
            raise ExposureError("tls: keys must be non-empty strings")
        cid = key.strip()[:128]
        path = f"tls[{cid}]"
        if not isinstance(entry, dict):
            raise ExposureError(f"{path}: must be an object")
        host = _str_or_empty(entry.get("host"), f"{path}.host")
        if host:
            try:
                host = validate_host_or_ip(host)
            except ValueError:
                host = host[:MAX_STR]
        port = _int_or_none(entry.get("port"), f"{path}.port")
        if port is not None and not 1 <= port <= 65535:
            raise ExposureError(f"{path}.port: must be 1..65535")
        out[cid] = {
            "host": host,
            "port": port,
            "fingerprint": _str_or_empty(entry.get("fingerprint"), f"{path}.fingerprint"),
            "subject": _str_or_empty(entry.get("subject"), f"{path}.subject"),
            "issuer": _str_or_empty(entry.get("issuer"), f"{path}.issuer"),
            "not_before": _normalize_ts(entry.get("not_before"), f"{path}.not_before"),
            "not_after": _normalize_ts(entry.get("not_after"), f"{path}.not_after"),
            "days_remaining": _int_or_none(entry.get("days_remaining"),
                                           f"{path}.days_remaining"),
            "error": _opt_str(entry.get("error"), f"{path}.error"),
        }
    return out


def _norm_asn_section(raw: object) -> dict:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ExposureError("asns: must be an object")
    out: dict[str, dict] = {}
    for key, entry in raw.items():
        if not isinstance(key, str):
            raise ExposureError("asns: keys must be strings")
        try:
            name = validate_asn(key)
        except ValueError:
            name = key.strip()[:64]
        path = f"asns[{_clip(key)}]"
        if not isinstance(entry, dict):
            raise ExposureError(f"{path}: must be an object")
        out[name] = {
            "prefixes": _str_list_field(entry.get("prefixes"), f"{path}.prefixes",
                                        sort_unique=True),
            "error": _opt_str(entry.get("error"), f"{path}.error"),
        }
    return out


def normalize_snapshot(raw: object, filename: str = "snapshot") -> dict:
    """Validate and normalize one snapshot into the canonical stored shape.

    Unknown top-level keys are dropped. Missing sections become empty dicts.
    The id is always recomputed from the normalized content.
    """
    if not isinstance(raw, dict):
        raise ExposureError(f"{filename}: snapshot must be a JSON object")
    observed = _normalize_ts(raw.get("observed_at"), f"{filename}: observed_at")
    if observed is None:
        raise ExposureError(f"{filename}: observed_at is required")
    sections = {
        "dns": _norm_dns_section(raw.get("dns")),
        "ct": _norm_ct_section(raw.get("ct")),
        "http": _norm_http_section(raw.get("http")),
        "tls": _norm_tls_section(raw.get("tls")),
        "asns": _norm_asn_section(raw.get("asns")),
    }
    ident = snapshot_id({"observed_at": observed, **sections})
    return {"id": ident, "observed_at": observed, **sections}


def snapshot_path(root) -> Path:
    return Path(root) / "data" / "exposure" / "snapshots.jsonl"


def load_snapshots(root, limit: int = SNAPSHOT_MAX_LINES) -> list[dict]:
    """Read stored snapshots oldest first, skipping corrupt lines and rows."""
    records, _rejected = read_jsonl(snapshot_path(root), max_line_bytes=SNAPSHOT_LINE_BYTES)
    merged: dict[str, dict] = {}
    for record in records:
        try:
            snapshot = normalize_snapshot(record)
        except (ExposureError, ValueError):
            continue
        merged[snapshot["id"]] = snapshot
    snapshots = sorted(merged.values(), key=lambda snap: (snap["observed_at"], snap["id"]))
    limit = int(limit)
    if limit > 0 and len(snapshots) > limit:
        snapshots = snapshots[-limit:]
    return snapshots


def load_latest_snapshots(root, count: int = 2) -> list[dict]:
    """Return the newest snapshots first, at most ``count`` of them."""
    count = max(1, int(count))
    return list(reversed(load_snapshots(root, limit=count)))


def save_snapshot(root, snapshot: object) -> dict:
    """Normalize, dedupe by id, keep the latest 200 and write the store atomically."""
    normalized = normalize_snapshot(snapshot)
    path = snapshot_path(root)
    merged = {existing["id"]: existing for existing in load_snapshots(root)}
    merged[normalized["id"]] = normalized
    ordered = sorted(merged.values(), key=lambda snap: (snap["observed_at"], snap["id"]))
    ordered = ordered[-SNAPSHOT_MAX_LINES:]
    text = "".join(
        json.dumps(snap, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False, allow_nan=False) + "\n"
        for snap in ordered
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, text)
    return normalized


# ---------------------------------------------------------------- analyzer

EXPOSURE_API = "watchpost-exposure/1"
EXPOSURE_CAVEAT = ("Observed exposure signals from stored snapshots. "
                   "No risk score or accuracy claim.")
_CHANGE_TYPE_ORDER = {"dns_change": 0, "ct_new": 1, "header_change": 2,
                      "asn_change": 3, "cert_status_change": 4}
_FINDING_LEVEL_RANK = {"critical": 0, "warning": 1, "info": 2}
_STATUS_RANK = {"ok": 0, "expiring": 1, "expired": 2, "error": 3}


def _resolve_now(now: object, current: dict | None) -> str:
    if now is None:
        return current.get("observed_at", "") if current else ""
    if isinstance(now, datetime):
        resolved = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        return resolved.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(now, str):
        resolved = _normalize_ts(now, "now")
        if resolved is None:
            raise ExposureError("now: empty timestamp")
        return resolved
    raise ExposureError("now: must be a datetime, an ISO string or null")


def _targets(config: dict) -> dict:
    return {
        "domains": sorted(config.get("domains") or []),
        "ips": sorted(config.get("ips") or []),
        "asns": sorted(config.get("asns") or []),
        "certs": sorted(cert.get("id", "") for cert in config.get("certs") or []),
        "endpoints": sorted(endpoint.get("id", "")
                            for endpoint in config.get("endpoints") or []),
    }


def _analyze_dns(config: dict, current: dict, previous: dict | None):
    section: dict[str, dict] = {}
    changes: list[dict] = []
    cur_rows = current.get("dns") or {}
    prev_rows = (previous or {}).get("dns") or {}
    # Config IPs are collected as PTR-only dns entries, so they diff here too.
    dns_targets = list(config.get("domains") or []) + list(config.get("ips") or [])
    for domain in dns_targets:
        row = cur_rows.get(domain) or {}
        error = row.get("error")
        addresses_a = list(row.get("a") or [])
        addresses_aaaa = list(row.get("aaaa") or [])
        ptr = dict(row.get("ptr") or {})
        change_sets = {"a": {"added": [], "removed": []},
                       "aaaa": {"added": [], "removed": []},
                       "ptr": {"added": [], "removed": []}}
        prev_row = prev_rows.get(domain) or {}
        if previous is not None and error is None and prev_row.get("error") is None:
            prev_a = prev_row.get("a") or []
            prev_aaaa = prev_row.get("aaaa") or []
            prev_ptr = prev_row.get("ptr") or {}
            added_a = sorted(set(addresses_a) - set(prev_a))
            removed_a = sorted(set(prev_a) - set(addresses_a))
            added_aaaa = sorted(set(addresses_aaaa) - set(prev_aaaa))
            removed_aaaa = sorted(set(prev_aaaa) - set(addresses_aaaa))
            added_ptr = sorted(set(ptr) - set(prev_ptr))
            removed_ptr = sorted(set(prev_ptr) - set(ptr))
            change_sets["a"] = {"added": added_a, "removed": removed_a}
            change_sets["aaaa"] = {"added": added_aaaa, "removed": removed_aaaa}
            change_sets["ptr"] = {"added": added_ptr, "removed": removed_ptr}
            for address in added_a:
                changes.append({"type": "dns_change", "level": "info", "target": domain,
                                "detail": f"A record added: {address}"})
            for address in removed_a:
                changes.append({"type": "dns_change", "level": "info", "target": domain,
                                "detail": f"A record removed: {address}"})
            for address in added_aaaa:
                changes.append({"type": "dns_change", "level": "info", "target": domain,
                                "detail": f"AAAA record added: {address}"})
            for address in removed_aaaa:
                changes.append({"type": "dns_change", "level": "info", "target": domain,
                                "detail": f"AAAA record removed: {address}"})
            for address in added_ptr:
                changes.append({"type": "dns_change", "level": "info", "target": domain,
                                "detail": f"PTR record added: {address} -> "
                                          f"{ptr[address] or '(no name)'}"})
            for address in removed_ptr:
                changes.append({"type": "dns_change", "level": "info", "target": domain,
                                "detail": f"PTR record removed: {address} -> "
                                          f"{prev_ptr[address] or '(no name)'}"})
        section[domain] = {"a": addresses_a, "aaaa": addresses_aaaa, "ptr": ptr,
                           "error": error, "changes": change_sets}
    return section, changes


def _analyze_ct(config: dict, current: dict, previous: dict | None,
                ct_max_entries: int):
    section: dict[str, dict] = {}
    changes: list[dict] = []
    cur_rows = current.get("ct") or {}
    prev_rows = (previous or {}).get("ct") or {}
    for domain in config.get("domains") or []:
        row = cur_rows.get(domain) or {}
        error = row.get("error")
        entries = list(row.get("entries") or [])
        prev_row = prev_rows.get(domain) or {}
        baseline = previous is None or error is not None or prev_row.get("error") is not None
        # Newest first, null not_after last, ids ascending as the tie-break.
        ordered = sorted(entries, key=lambda entry: entry.get("id", ""))
        ordered.sort(key=lambda entry: entry.get("not_after") or "", reverse=True)
        kept = ordered[:ct_max_entries]
        prev_ids = set() if baseline else {e.get("id", "")
                                           for e in prev_row.get("entries") or []}
        marked: list[dict] = []
        for entry in kept:
            item = dict(entry)
            item["new"] = (not baseline) and entry.get("id", "") not in prev_ids
            marked.append(item)
        new_count = sum(1 for item in marked if item["new"])
        removed = [] if baseline else sorted(
            prev_ids - {e.get("id", "") for e in entries})
        for item in marked:
            if not item["new"]:
                continue
            names = ", ".join(item.get("name_value") or []) or "(none)"
            changes.append({
                "type": "ct_new",
                "level": "info",
                "target": domain,
                "detail": (f"New CT certificate: "
                           f"{item.get('common_name') or '(none)'} ({names}), "
                           f"not_after {item.get('not_after') or '(unknown)'}"),
            })
        section[domain] = {"entries": marked, "count": len(entries),
                           "new_count": new_count, "removed": removed, "error": error}
    return section, changes


def _header_findings(url: str, row: dict) -> list[dict]:
    headers = row.get("headers") or {}
    try:
        scheme = urlsplit(url or "").scheme.lower()
    except ValueError:
        scheme = ""
    findings: list[dict] = []
    if scheme == "https" and "strict-transport-security" not in headers:
        findings.append({"id": "missing_hsts", "header": "strict-transport-security",
                         "level": "warning", "detail": "HSTS missing on HTTPS endpoint"})
    if "content-security-policy" not in headers:
        findings.append({"id": "missing_csp", "header": "content-security-policy",
                         "level": "warning", "detail":
                         "Content-Security-Policy header missing"})
    if "nosniff" not in headers.get("x-content-type-options", "").lower():
        findings.append({"id": "missing_x_content_type_options",
                         "header": "x-content-type-options", "level": "info",
                         "detail": "X-Content-Type-Options nosniff not set"})
    if "x-frame-options" not in headers:
        findings.append({"id": "missing_x_frame_options", "header": "x-frame-options",
                         "level": "info", "detail": "X-Frame-Options header missing"})
    if "referrer-policy" not in headers:
        findings.append({"id": "missing_referrer_policy", "header": "referrer-policy",
                         "level": "info", "detail": "Referrer-Policy header missing"})
    if headers.get("access-control-allow-origin", "").strip() == "*":
        findings.append({"id": "cors_wildcard",
                         "header": "access-control-allow-origin", "level": "warning",
                         "detail": "Access-Control-Allow-Origin is the wildcard *"})
    server = headers.get("server", "")
    if server.strip():
        findings.append({"id": "exposed_server_banner", "header": "server",
                         "level": "warning", "detail": f"Server banner exposed: {server}"})
    powered = headers.get("x-powered-by", "")
    if powered.strip():
        findings.append({"id": "x_powered_by", "header": "x-powered-by",
                         "level": "info", "detail": f"X-Powered-By header present: {powered}"})
    if row.get("set_cookie_insecure"):
        findings.append({"id": "insecure_cookie", "header": "set-cookie",
                         "level": "warning", "detail":
                         "Set-Cookie observed without the Secure flag"})
    findings.sort(key=lambda finding: finding["id"])
    return findings


def _analyze_http(config: dict, current: dict, previous: dict | None):
    section: dict[str, dict] = {}
    findings: list[dict] = []
    changes: list[dict] = []
    cur_rows = current.get("http") or {}
    prev_rows = (previous or {}).get("http") or {}
    for endpoint in config.get("endpoints") or []:
        endpoint_id = endpoint.get("id", "")
        row = cur_rows.get(endpoint_id) or {}
        error = row.get("error")
        url = row.get("url") or endpoint.get("url", "")
        headers = dict(row.get("headers") or {})
        # A failed fetch has no headers; header findings would be false
        # "missing" claims, so error rows carry no findings.
        endpoint_findings = [] if error else _header_findings(url, row)
        endpoint_changes: list[dict] = []
        prev_row = prev_rows.get(endpoint_id) or {}
        if previous is not None and error is None and prev_row.get("error") is None:
            prev_headers = prev_row.get("headers") or {}
            for header in sorted(set(headers) | set(prev_headers)):
                before = prev_headers.get(header)
                after = headers.get(header)
                if before == after:
                    continue
                if after is None:
                    detail = f"Header {header} removed"
                elif before is None:
                    detail = f"Header {header} added"
                else:
                    detail = f"Header {header} changed"
                endpoint_changes.append({"type": "header_change", "level": "info",
                                         "target": endpoint_id, "detail": detail,
                                         "header": header, "before": before,
                                         "after": after})
        section[endpoint_id] = {
            "url": url, "status": row.get("status"), "headers": headers,
            "set_cookie_insecure": bool(row.get("set_cookie_insecure")),
            "error": error, "findings": endpoint_findings,
            "changes": endpoint_changes,
        }
        findings.extend({"id": finding["id"], "level": finding["level"],
                         "target": endpoint_id, "detail": finding["detail"]}
                        for finding in endpoint_findings)
        changes.extend(endpoint_changes)
    return section, findings, changes


def _cert_status(error: object, days: object, threshold: int) -> str:
    if error:
        return "error"
    if days is None:
        return "error"
    if days < 0:
        return "expired"
    if days <= threshold:
        return "expiring"
    return "ok"


def _analyze_tls(config: dict, current: dict, previous: dict | None,
                 cert_expiry_days: int, now_str: str):
    section: dict[str, dict] = {}
    findings: list[dict] = []
    changes: list[dict] = []
    cur_rows = current.get("tls") or {}
    prev_rows = (previous or {}).get("tls") or {}
    now_dt = None
    if now_str:
        try:
            now_dt = datetime.fromisoformat(now_str)
        except ValueError:
            now_dt = None
    for cert in config.get("certs") or []:
        cert_id = cert.get("id", "")
        row = cur_rows.get(cert_id) or {}
        error = row.get("error")
        not_after = row.get("not_after")
        days = row.get("days_remaining")
        if now_dt is not None and not_after:
            try:
                expiry = datetime.fromisoformat(not_after)
            except ValueError:
                expiry = None
            if expiry is not None:
                days = math.floor((expiry - now_dt).total_seconds() / 86400)
        status = _cert_status(error, days, cert_expiry_days)
        cert_findings: list[dict] = []
        if error or days is None:
            cert_findings.append({"id": "cert_error", "level": "warning",
                                  "detail": error or "Certificate expiry unknown"})
        if status == "expired":
            cert_findings.append({"id": "cert_expired", "level": "critical",
                                  "detail": "Certificate expired"})
        if status == "expiring":
            cert_findings.append({"id": "cert_expiring", "level": "warning",
                                  "detail": f"Certificate expires in {days} days "
                                            f"(threshold {cert_expiry_days})"})
        previous_status = None
        if previous is not None:
            prev_row = prev_rows.get(cert_id)
            if prev_row is not None:
                previous_status = _cert_status(prev_row.get("error"),
                                               prev_row.get("days_remaining"),
                                               cert_expiry_days)
        status_changed = previous_status is not None and previous_status != status
        if status_changed:
            worse = _STATUS_RANK.get(status, 9) > _STATUS_RANK.get(previous_status, 9)
            level = "warning" if status in ("expired", "expiring") or worse else "info"
            changes.append({"type": "cert_status_change", "level": level,
                            "target": cert_id,
                            "detail": f"Certificate status changed from "
                                      f"{previous_status} to {status}"})
        section[cert_id] = {
            "host": row.get("host", ""), "port": row.get("port"),
            "fingerprint": row.get("fingerprint", ""),
            "subject": row.get("subject", ""), "issuer": row.get("issuer", ""),
            "not_before": row.get("not_before"), "not_after": not_after,
            "days_remaining": days, "error": error, "status": status,
            "previous_status": previous_status, "status_changed": status_changed,
            "findings": cert_findings,
        }
        findings.extend({"id": finding["id"], "level": finding["level"],
                         "target": cert_id, "detail": finding["detail"]}
                        for finding in cert_findings)
    return section, findings, changes


def _analyze_asn(config: dict, current: dict, previous: dict | None):
    section: dict[str, dict] = {}
    changes: list[dict] = []
    cur_rows = current.get("asns") or {}
    prev_rows = (previous or {}).get("asns") or {}
    for asn in config.get("asns") or []:
        row = cur_rows.get(asn) or {}
        error = row.get("error")
        prefixes = list(row.get("prefixes") or [])
        change_sets = {"added": [], "removed": []}
        prev_row = prev_rows.get(asn) or {}
        if previous is not None and error is None and prev_row.get("error") is None:
            prev_prefixes = prev_row.get("prefixes") or []
            added = sorted(set(prefixes) - set(prev_prefixes))
            removed = sorted(set(prev_prefixes) - set(prefixes))
            change_sets = {"added": added, "removed": removed}
            for prefix in added:
                changes.append({"type": "asn_change", "level": "info",
                                "target": asn, "detail": f"Announced prefix added: {prefix}"})
            for prefix in removed:
                changes.append({"type": "asn_change", "level": "info",
                                "target": asn, "detail": f"Announced prefix removed: {prefix}"})
        section[asn] = {"prefixes": prefixes, "error": error, "changes": change_sets}
    return section, changes


def _change_sort_key(change: dict):
    return (_CHANGE_TYPE_ORDER.get(change.get("type", ""), 99), change.get("target", ""),
            change.get("detail", ""), change.get("header") or "",
            change.get("before") or "", change.get("after") or "")


def _finding_sort_key(finding: dict):
    return (_FINDING_LEVEL_RANK.get(finding.get("level", ""), 9),
            finding.get("target", ""), finding.get("id", ""))


def _metrics(dns: dict, ct: dict, http: dict, tls: dict, asn: dict,
             changes: list[dict], findings: list[dict]) -> dict:
    """Deterministic summary metrics for the analyzed sections."""
    statuses = [row.get("status") for row in tls.values()]
    errors = sum(
        1
        for section in (dns, ct, http, tls, asn)
        for row in section.values()
        if row.get("error") is not None
    )
    return {
        "ct_entries": sum(row.get("count", 0) for row in ct.values()),
        "new_ct": sum(row.get("new_count", 0) for row in ct.values()),
        "dns_changes": sum(1 for change in changes if change["type"] == "dns_change"),
        "header_changes": sum(1 for change in changes
                              if change["type"] == "header_change"),
        "certs_ok": statuses.count("ok"),
        "certs_expiring": statuses.count("expiring"),
        "certs_expired": statuses.count("expired"),
        "certs_error": statuses.count("error"),
        "asn_changes": sum(1 for change in changes if change["type"] == "asn_change"),
        "changes": len(changes),
        "findings": len(findings),
        "errors": errors,
    }


def analyze_exposure(config: dict | None, current: dict | None,
                     previous: dict | None = None, now=None) -> dict:
    """Build the deterministic exposure report from stored snapshots.

    ``current`` and ``previous`` are normalized snapshots; ``previous`` may be
    None (baseline run). Neither input is mutated.
    """
    config = config or {}
    now_str = _resolve_now(now, current)
    targets = _targets(config)
    if current is None:
        dns = ct = http = tls = asn = {}
        changes: list[dict] = []
        findings: list[dict] = []
    else:
        thresholds = config.get("thresholds") or DEFAULT_THRESHOLDS
        dns, dns_changes = _analyze_dns(config, current, previous)
        ct, ct_changes = _analyze_ct(config, current, previous,
                                     thresholds.get("ct_max_entries",
                                                    DEFAULT_THRESHOLDS["ct_max_entries"]))
        http, http_findings, http_changes = _analyze_http(config, current, previous)
        tls, tls_findings, tls_changes = _analyze_tls(
            config, current, previous,
            thresholds.get("cert_expiry_days", DEFAULT_THRESHOLDS["cert_expiry_days"]),
            now_str)
        asn, asn_changes = _analyze_asn(config, current, previous)
        changes = sorted(dns_changes + ct_changes + http_changes + asn_changes + tls_changes,
                         key=_change_sort_key)
        findings = sorted(http_findings + tls_findings, key=_finding_sort_key)
    configured = bool(config.get("configured")) or any(len(values) for values in
                                                       targets.values())
    metrics = _metrics(dns, ct, http, tls, asn, changes, findings)
    if current is None:
        summary = {"targets": 0, "domains": 0, "ips": 0, "asns": 0,
                   "endpoints": 0, "certs": 0, **metrics}
    else:
        summary = {
            "targets": sum(len(values) for values in targets.values()),
            "domains": len(targets["domains"]),
            "ips": len(targets["ips"]),
            "asns": len(targets["asns"]),
            "endpoints": len(targets["endpoints"]),
            "certs": len(targets["certs"]),
            **metrics,
        }
    return {
        "api": EXPOSURE_API,
        "generated_at": now_str,
        "configured": configured,
        "snapshot_id": current.get("id", "") if current else "",
        "snapshot_at": current.get("observed_at", "") if current else "",
        "targets": targets,
        "dns": dns,
        "ct": ct,
        "http": http,
        "tls": tls,
        "asn": asn,
        "changes": changes,
        "findings": findings,
        "summary": summary,
        "caveat": EXPOSURE_CAVEAT,
    }


def exposure_report(root, now=None) -> dict:
    """Analyze the latest stored snapshot pair for the root's exposure config."""
    config = load_exposure_config(root)
    snapshots = load_latest_snapshots(root, 2)
    current = snapshots[0] if snapshots else None
    previous = snapshots[1] if len(snapshots) > 1 else None
    return analyze_exposure(config, current, previous, now=now)


# ---------------------------------------------------------------- collector

def _net_error_name(exc: BaseException) -> str:
    return type(exc).__name__


def _fetch_section(fetcher):
    """Call one fetcher, converting any raised exception into an error field."""
    try:
        result = fetcher()
    except Exception as exc:  # a bad target never aborts the whole collection
        return {"error": _net_error_name(exc), "value": None}
    if not isinstance(result, dict):
        return {"error": "fetch_failed", "value": None}
    return {"error": result.get("error"), "value": result}


def collect_observation(config: dict | None, observed_at, fetchers: dict | None = None) -> dict:
    """Fetch every configured target and return one normalized snapshot.

    ``fetchers`` may override any of ``dns``, ``ptr``, ``ct``, ``http``, ``tls``
    and ``asn``; defaults come from :mod:`watchpost.exposure_net`. A single
    failing target is recorded as an error field, never raised. Only a bad
    config or bad ``observed_at`` raises :class:`ExposureError`.
    """
    config = config or {}
    fetchers = fetchers or {}
    for field in ("domains", "ips", "asns", "certs", "endpoints"):
        value = config.get(field)
        if value is not None and not isinstance(value, list):
            raise ExposureError(f"collect: {field} must be a list")
    domains = list(config.get("domains") or [])
    ips = list(config.get("ips") or [])
    certs = list(config.get("certs") or [])
    endpoints = list(config.get("endpoints") or [])
    asns = list(config.get("asns") or [])
    for field, value in (("domains", domains), ("ips", ips), ("asns", asns)):
        for index, item in enumerate(value):
            if not isinstance(item, str):
                raise ExposureError(f"collect: {field}[{index}] must be a string")
    for field, value in (("certs", certs), ("endpoints", endpoints)):
        for index, item in enumerate(value):
            if not isinstance(item, dict):
                raise ExposureError(f"collect: {field}[{index}] must be an object")

    dns_fetcher = fetchers.get("dns", dns_fetch)
    ptr_fetcher = fetchers.get("ptr", ptr_fetch)
    ct_fetcher = fetchers.get("ct", ct_fetch)
    http_fetcher = fetchers.get("http", http_fetch)
    tls_fetcher = fetchers.get("tls", tls_fetch)
    asn_fetcher = fetchers.get("asn", asn_fetch)

    # DNS: one entry per configured domain (A/AAAA) plus one per configured IP
    # carrying only its PTR, so the analyzer can diff IP PTR under dns keys.
    dns: dict[str, dict] = {}
    for domain in domains:
        result = _fetch_section(lambda d=domain: dns_fetcher(d))
        value = result["value"] or {}
        dns[domain] = {
            "a": list(value.get("a") or []),
            "aaaa": list(value.get("aaaa") or []),
            "ptr": {},
            "error": result["error"],
        }
    for ip in ips:
        result = _fetch_section(lambda i=ip: {"ptr": ptr_fetcher(i)})
        value = result["value"] or {}
        hostname = value.get("ptr")
        dns[ip] = {
            "a": [],
            "aaaa": [],
            "ptr": {ip: hostname} if isinstance(hostname, str) else {},
            "error": result["error"],
        }

    # Certificate Transparency: one entry list per configured domain.
    ct_max = int((config.get("thresholds") or {}).get(
        "ct_max_entries", DEFAULT_THRESHOLDS["ct_max_entries"]))
    ct: dict[str, dict] = {}
    for domain in domains:
        result = _fetch_section(lambda d=domain: ct_fetcher(d))
        value = result["value"] or {}
        entries = [entry for entry in (value.get("entries") or [])
                   if isinstance(entry, dict)]
        # Same order the analyzer displays: newest not_after first, nulls last.
        entries.sort(key=lambda entry: str(entry.get("id", "")))
        entries.sort(key=lambda entry: entry.get("not_after") or "", reverse=True)
        ct[domain] = {"entries": entries[:ct_max], "error": result["error"]}

    # HTTP: one row per configured endpoint id.
    http: dict[str, dict] = {}
    for endpoint in endpoints:
        endpoint_id = endpoint.get("id", "")
        url = endpoint.get("url", "")
        result = _fetch_section(lambda u=url: http_fetcher(u))
        value = result["value"] or {}
        http[endpoint_id] = {
            "url": value.get("url", url),
            "status": value.get("status"),
            "headers": value.get("headers") or {},
            "set_cookie_insecure": bool(value.get("set_cookie_insecure")),
            "error": result["error"],
        }

    # TLS: one row per configured cert id.
    tls: dict[str, dict] = {}
    for cert in certs:
        cert_id = cert.get("id", "")
        host = cert.get("host", "")
        port = cert.get("port", 443)
        result = _fetch_section(
            lambda h=host, p=port: tls_fetcher(h, p))
        value = result["value"] or {}
        tls[cert_id] = {
            "host": value.get("host", host),
            "port": value.get("port", port),
            "fingerprint": value.get("fingerprint", ""),
            "subject": value.get("subject", ""),
            "issuer": value.get("issuer", ""),
            "not_before": value.get("not_before"),
            "not_after": value.get("not_after"),
            "error": result["error"],
        }

    # ASN prefixes: one row per configured ASN.
    asn_section: dict[str, dict] = {}
    for asn in asns:
        result = _fetch_section(lambda a=asn: asn_fetcher(a))
        value = result["value"] or {}
        asn_section[asn] = {
            "prefixes": list(value.get("prefixes") or []),
            "error": result["error"],
        }

    raw = {
        "observed_at": observed_at,
        "dns": dns,
        "ct": ct,
        "http": http,
        "tls": tls,
        "asns": asn_section,
    }
    return normalize_snapshot(raw, filename="collect")


def collect_and_save(root, now=None, dry_run: bool = False,
                     fetchers: dict | None = None) -> dict:
    """Collect a fresh observation, optionally store it, and analyze it.

    Returns ``{"snapshot": ..., "report": ...}``. The report compares the new
    snapshot against the latest stored snapshot taken before this collection.
    ``dry_run`` skips the store write. A missing config raises
    :class:`ExposureError`.
    """
    config = load_exposure_config(root)
    if not config.get("configured"):
        raise ExposureError("no exposure config: feeds/exposure.json")
    observed = _resolve_now(now, None) or _utc_now_z()
    previous_snapshots = load_latest_snapshots(root, 1)
    previous = previous_snapshots[0] if previous_snapshots else None
    snapshot = collect_observation(config, observed, fetchers=fetchers)
    if not dry_run:
        save_snapshot(root, snapshot)
    report = analyze_exposure(config, snapshot, previous, now=observed)
    return {"snapshot": snapshot, "report": report}


def _utc_now_z() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")