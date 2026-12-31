"""SEF 1.0 record validation, canonical hashing and inventory correlation.

The validator implements the SEF 1.0 record schema and its three cross-field
checks with the Python standard library only. Dataset manifests are rejected:
this module consumes records, not dataset manifests.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from .inventory import load_inventory
from .store import read_jsonl, write_text_atomic

SCHEMA_VERSION = "1.0"
CANONICAL_VERSION = "1.0"

SCHEMA_VERSION_RE = re.compile(r"^1\.[0-9]+$")
MAJOR_MINOR_RE = re.compile(r"^[0-9]+\.[0-9]+$")
RECORD_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
PROJECT_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$")
SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
ENV_HASH_RE = re.compile(r"^(sha256:)?[a-f0-9]{64}$")
EV_ID_RE = re.compile(r"^ev-[0-9A-Za-z._-]{1,32}$")
RULE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,63}$")
MITRE_RE = re.compile(r"^T[0-9]{4}(\.[0-9]{3})?$")
RFC3339_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(\.[0-9]+)?([Zz]|[+-][0-9]{2}:[0-9]{2})$"
)

SUBJECT_TYPES = (
    "file",
    "binary",
    "firmware",
    "skill",
    "mcp-server",
    "plugin",
    "config",
    "device",
    "telemetry",
    "sbom",
    "capture",
    "dataset",
)
PAIR_ROLES = ("before", "after", "reference", "variant")
SEVERITIES = ("info", "low", "medium", "high", "critical")
STATUSES = (
    "confirmed",
    "likely",
    "unverified",
    "requires_review",
    "no_finding",
    "not_applicable",
)
EVIDENCE_TYPES = (
    "artifact",
    "binary_offset",
    "function",
    "symbol",
    "string",
    "rule",
    "event",
    "telemetry",
    "network",
    "certificate",
    "package",
    "config",
    "hash",
    "capture",
    "log",
    "reference",
)

TOP_LEVEL_REQUIRED = (
    "schema_version",
    "record_id",
    "project",
    "analysis",
    "subject",
    "findings",
    "evidence",
    "limitations",
    "reproduction",
)
TOP_LEVEL_ALLOWED = TOP_LEVEL_REQUIRED + ("details",)
ANALYSIS_REQUIRED = ("engine", "engine_version", "timestamp")
ANALYSIS_ALLOWED = ANALYSIS_REQUIRED + ("environment_hash", "config")
ARTIFACT_ALLOWED = ("type", "sha256", "name", "format", "size_bytes", "path")
PAIR_ALLOWED = ("type", "name", "components")
COMPONENT_REQUIRED = ("role", "sha256")
COMPONENT_ALLOWED = COMPONENT_REQUIRED + ("name", "format", "size_bytes")
FINDING_REQUIRED = ("rule_id", "title", "severity", "confidence", "status")
FINDING_ALLOWED = FINDING_REQUIRED + (
    "description",
    "evidence",
    "mitre_attack",
    "details",
)
EVIDENCE_REQUIRED = ("id", "type", "location", "description")
EVIDENCE_ALLOWED = EVIDENCE_REQUIRED + ("sha256", "excerpt")
REPRODUCTION_REQUIRED = ("command",)
REPRODUCTION_ALLOWED = (
    "command",
    "inputs",
    "expected_output",
    "runtime_seconds",
    "notes",
)

CORRELATION_RULES = (
    "details_asset_id",
    "subject_asset_id",
    "subject_indicator",
    "evidence_asset_id",
    "evidence_indicator",
)
MIN_INDICATOR_LEN = 3
MAX_REJECT_REASON = 1000
MAX_STORED_LINE_BYTES = 16 * 1024 * 1024

RECORDS_REL = Path("data") / "sef" / "records.jsonl"
REJECTED_REL = Path("data") / "sef" / "rejected.jsonl"
INBOX_REL = Path("data") / "inbox" / "sef"


class SefError(ValueError):
    """Raised when SEF storage or import cannot proceed."""


def _add(errors: list[str], path: str, message: str) -> None:
    errors.append(f"sef {path}: {message}")


def _join(path: str, key: str) -> str:
    return f"{path}/{key}" if path else key


def _check_object(
    value: Any,
    path: str,
    errors: list[str],
    required: tuple[str, ...],
    allowed: tuple[str, ...],
) -> bool:
    if not isinstance(value, dict):
        _add(errors, path or "<root>", "must be an object")
        return False
    for key in required:
        if key not in value:
            _add(errors, _join(path, key), "missing required field")
    allowed_set = set(allowed)
    for key in sorted(value):
        if key not in allowed_set:
            _add(errors, _join(path, key), "unknown field")
    return True


def _check_string(
    value: Any,
    path: str,
    errors: list[str],
    *,
    min_len: int = 0,
    max_len: int | None = None,
    pattern: re.Pattern[str] | None = None,
    pattern_message: str = "has invalid format",
) -> None:
    if not isinstance(value, str):
        _add(errors, path, "must be a string")
        return
    if len(value) < min_len:
        _add(errors, path, f"must be at least {min_len} characters")
    if max_len is not None and len(value) > max_len:
        _add(errors, path, f"must be at most {max_len} characters")
    if pattern is not None and pattern.fullmatch(value) is None:
        _add(errors, path, pattern_message)


def _check_enum(value: Any, path: str, errors: list[str], allowed: tuple[str, ...]) -> None:
    if not isinstance(value, str):
        _add(errors, path, "must be a string")
        return
    if value not in allowed:
        _add(errors, path, "must be one of " + ", ".join(allowed))


def _check_number(
    value: Any,
    path: str,
    errors: list[str],
    *,
    low: float | None = None,
    high: float | None = None,
) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _add(errors, path, "must be a number")
        return
    if not math.isfinite(value):
        _add(errors, path, "must be a finite number")
        return
    if low is not None and value < low:
        _add(errors, path, f"must be at least {low}")
    if high is not None and value > high:
        _add(errors, path, f"must be at most {high}")


def _check_integer(value: Any, path: str, errors: list[str], *, minimum: int = 0) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _add(errors, path, "must be an integer")
        return
    if isinstance(value, float) and (not math.isfinite(value) or not value.is_integer()):
        _add(errors, path, "must be an integer")
        return
    if value < minimum:
        _add(errors, path, f"must be at least {minimum}")


def _check_array(
    value: Any,
    path: str,
    errors: list[str],
    *,
    min_items: int | None = None,
    max_items: int | None = None,
) -> bool:
    if not isinstance(value, list):
        _add(errors, path, "must be an array")
        return False
    if min_items is not None and len(value) < min_items:
        _add(errors, path, f"must have at least {min_items} items")
    if max_items is not None and len(value) > max_items:
        _add(errors, path, f"must have at most {max_items} items")
    return True


def _is_rfc3339_datetime(value: Any) -> bool:
    if not isinstance(value, str) or RFC3339_RE.fullmatch(value) is None:
        return False
    candidate = value
    if candidate[-1] in "Zz":
        candidate = candidate[:-1] + "+00:00"
    if candidate[10] == "t":
        candidate = candidate[:10] + "T" + candidate[11:]
    try:
        datetime.fromisoformat(candidate)
    except ValueError:
        return False
    return True


def _validate_analysis(value: Any, errors: list[str]) -> None:
    path = "analysis"
    if not _check_object(value, path, errors, ANALYSIS_REQUIRED, ANALYSIS_ALLOWED):
        return
    if "engine" in value:
        _check_string(value["engine"], _join(path, "engine"), errors, min_len=2, max_len=64)
    if "engine_version" in value:
        _check_string(
            value["engine_version"],
            _join(path, "engine_version"),
            errors,
            pattern=SEMVER_RE,
            pattern_message="must be a semantic version",
        )
    if "timestamp" in value:
        raw = value["timestamp"]
        if not isinstance(raw, str):
            _add(errors, _join(path, "timestamp"), "must be a string")
        elif not _is_rfc3339_datetime(raw):
            _add(errors, _join(path, "timestamp"), "must be a valid RFC 3339 date-time")
    if "environment_hash" in value:
        _check_string(
            value["environment_hash"],
            _join(path, "environment_hash"),
            errors,
            pattern=ENV_HASH_RE,
            pattern_message="must be 64 lowercase hex characters with optional sha256: prefix",
        )
    if "config" in value and not isinstance(value["config"], dict):
        _add(errors, _join(path, "config"), "must be an object")


def _validate_component(value: Any, path: str, errors: list[str]) -> None:
    if not _check_object(value, path, errors, COMPONENT_REQUIRED, COMPONENT_ALLOWED):
        return
    if "role" in value:
        _check_enum(value["role"], _join(path, "role"), errors, PAIR_ROLES)
    if "sha256" in value:
        _check_string(
            value["sha256"],
            _join(path, "sha256"),
            errors,
            pattern=SHA256_RE,
            pattern_message="must be 64 lowercase hex characters",
        )
    if "name" in value:
        _check_string(value["name"], _join(path, "name"), errors, min_len=1, max_len=300)
    if "format" in value:
        _check_string(value["format"], _join(path, "format"), errors, min_len=1, max_len=40)
    if "size_bytes" in value:
        _check_integer(value["size_bytes"], _join(path, "size_bytes"), errors, minimum=0)


def _validate_subject(value: Any, errors: list[str]) -> None:
    path = "subject"
    if not isinstance(value, dict):
        _add(errors, path, "must be an object")
        return
    if value.get("type") == "artifact-pair":
        if not _check_object(value, path, errors, ("type", "components"), PAIR_ALLOWED):
            return
        if "name" in value:
            _check_string(value["name"], _join(path, "name"), errors, min_len=1, max_len=300)
        if "components" in value:
            components = value["components"]
            if _check_array(
                components, _join(path, "components"), errors, min_items=2, max_items=8
            ):
                for index, item in enumerate(components):
                    _validate_component(item, f"{path}/components/{index}", errors)
        return

    if not _check_object(value, path, errors, ("type", "sha256"), ARTIFACT_ALLOWED):
        return
    if "type" in value:
        _check_enum(value["type"], _join(path, "type"), errors, SUBJECT_TYPES)
    if "sha256" in value:
        _check_string(
            value["sha256"],
            _join(path, "sha256"),
            errors,
            pattern=SHA256_RE,
            pattern_message="must be 64 lowercase hex characters",
        )
    if "name" in value:
        _check_string(value["name"], _join(path, "name"), errors, min_len=1, max_len=300)
    if "format" in value:
        _check_string(value["format"], _join(path, "format"), errors, min_len=1, max_len=40)
    if "size_bytes" in value:
        _check_integer(value["size_bytes"], _join(path, "size_bytes"), errors, minimum=0)
    if "path" in value:
        _check_string(value["path"], _join(path, "path"), errors, max_len=500)


def _validate_finding(value: Any, path: str, errors: list[str]) -> None:
    if not _check_object(value, path, errors, FINDING_REQUIRED, FINDING_ALLOWED):
        return
    if "rule_id" in value:
        _check_string(
            value["rule_id"],
            _join(path, "rule_id"),
            errors,
            pattern=RULE_ID_RE,
            pattern_message="must match the rule id pattern",
        )
    if "title" in value:
        _check_string(value["title"], _join(path, "title"), errors, min_len=3, max_len=200)
    if "severity" in value:
        _check_enum(value["severity"], _join(path, "severity"), errors, SEVERITIES)
    if "confidence" in value:
        _check_number(
            value["confidence"],
            _join(path, "confidence"),
            errors,
            low=0,
            high=1,
        )
    if "status" in value:
        _check_enum(value["status"], _join(path, "status"), errors, STATUSES)
    if "description" in value:
        _check_string(
            value["description"], _join(path, "description"), errors, max_len=4000
        )
    if "evidence" in value:
        refs = value["evidence"]
        refs_path = _join(path, "evidence")
        if _check_array(refs, refs_path, errors, max_items=64):
            for index, ref in enumerate(refs):
                ref_path = f"{refs_path}/{index}"
                if not isinstance(ref, str):
                    _add(errors, ref_path, "must be a string")
                elif EV_ID_RE.fullmatch(ref) is None:
                    _add(errors, ref_path, "must match the evidence id pattern")
    if "mitre_attack" in value:
        items = value["mitre_attack"]
        mitre_path = _join(path, "mitre_attack")
        if _check_array(items, mitre_path, errors, max_items=16):
            for index, item in enumerate(items):
                item_path = f"{mitre_path}/{index}"
                if not isinstance(item, str):
                    _add(errors, item_path, "must be a string")
                elif MITRE_RE.fullmatch(item) is None:
                    _add(errors, item_path, "must match the MITRE ATT&CK id pattern")
    if "details" in value and not isinstance(value["details"], dict):
        _add(errors, _join(path, "details"), "must be an object")


def _validate_evidence_item(value: Any, path: str, errors: list[str]) -> None:
    if not _check_object(value, path, errors, EVIDENCE_REQUIRED, EVIDENCE_ALLOWED):
        return
    if "id" in value:
        _check_string(
            value["id"],
            _join(path, "id"),
            errors,
            pattern=EV_ID_RE,
            pattern_message="must match the evidence id pattern",
        )
    if "type" in value:
        _check_enum(value["type"], _join(path, "type"), errors, EVIDENCE_TYPES)
    if "location" in value:
        _check_string(value["location"], _join(path, "location"), errors, min_len=1, max_len=500)
    if "description" in value:
        _check_string(
            value["description"], _join(path, "description"), errors, min_len=3, max_len=1000
        )
    if "sha256" in value:
        _check_string(
            value["sha256"],
            _join(path, "sha256"),
            errors,
            pattern=SHA256_RE,
            pattern_message="must be 64 lowercase hex characters",
        )
    if "excerpt" in value:
        _check_string(value["excerpt"], _join(path, "excerpt"), errors, max_len=2000)


def _validate_limitations(value: Any, errors: list[str]) -> None:
    path = "limitations"
    if not _check_array(value, path, errors, min_items=1, max_items=64):
        return
    for index, item in enumerate(value):
        _check_string(item, f"{path}/{index}", errors, min_len=8, max_len=500)


def _validate_reproduction(value: Any, errors: list[str]) -> None:
    path = "reproduction"
    if not _check_object(value, path, errors, REPRODUCTION_REQUIRED, REPRODUCTION_ALLOWED):
        return
    if "command" in value:
        _check_string(value["command"], _join(path, "command"), errors, min_len=3, max_len=1000)
    if "inputs" in value:
        inputs = value["inputs"]
        inputs_path = _join(path, "inputs")
        if _check_array(inputs, inputs_path, errors, max_items=64):
            for index, item in enumerate(inputs):
                _check_string(item, f"{inputs_path}/{index}", errors, min_len=1)
    if "expected_output" in value:
        _check_string(
            value["expected_output"], _join(path, "expected_output"), errors, max_len=2000
        )
    if "runtime_seconds" in value:
        _check_number(
            value["runtime_seconds"], _join(path, "runtime_seconds"), errors, low=0
        )
    if "notes" in value:
        _check_string(value["notes"], _join(path, "notes"), errors, max_len=2000)


def _semantic_errors(document: dict) -> list[str]:
    errors: list[str] = []
    evidence = document.get("evidence")
    seen: set[str] = set()
    if isinstance(evidence, list):
        for item in evidence:
            if not isinstance(item, dict):
                continue
            item_id = item.get("id")
            if isinstance(item_id, str):
                if item_id in seen:
                    errors.append(f"duplicate evidence id: {item_id}")
                seen.add(item_id)

    findings = document.get("findings")
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            rule = finding.get("rule_id", "?")
            status = finding.get("status")
            refs = finding.get("evidence", [])
            if not isinstance(refs, list):
                refs = []
            if status in ("confirmed", "likely") and not refs:
                errors.append(
                    f"finding {rule} is {status} but cites no evidence; "
                    "cite an ev- id or lower the status"
                )
            for ref in refs:
                if isinstance(ref, str) and ref not in seen:
                    errors.append(f"finding {rule} cites unknown evidence id: {ref}")
    return errors


def validate_record(document: Any) -> list[str]:
    """Validate one SEF 1.0 record. Returns errors; an empty list means valid."""
    if not isinstance(document, dict):
        return ["top level must be a JSON object"]
    if "schema_version" not in document:
        if "dataset" in document or "cases" in document:
            return ["dataset manifest is not a SEF record"]
        return ["not a SEF record: missing schema_version"]

    version = document["schema_version"]
    if not isinstance(version, str):
        return ["sef schema_version: must be a string"]
    if SCHEMA_VERSION_RE.fullmatch(version) is None:
        if MAJOR_MINOR_RE.fullmatch(version) is not None and not version.startswith("1."):
            return [f"unsupported major schema_version {version}; this validator supports 1.x"]
        return ["sef schema_version: must match MAJOR.MINOR"]
    if version != SCHEMA_VERSION:
        return [
            f"schema_version {version} needs a sef-{version} schema; "
            f"this validator ships {SCHEMA_VERSION}"
        ]

    errors: list[str] = []
    _check_object(
        document, "", errors, TOP_LEVEL_REQUIRED, TOP_LEVEL_ALLOWED
    )
    if "analysis" in document:
        _validate_analysis(document["analysis"], errors)
    if "subject" in document:
        _validate_subject(document["subject"], errors)
    if "findings" in document:
        findings = document["findings"]
        if _check_array(findings, "findings", errors, min_items=1, max_items=256):
            for index, item in enumerate(findings):
                _validate_finding(item, f"findings/{index}", errors)
    if "evidence" in document:
        evidence = document["evidence"]
        if _check_array(evidence, "evidence", errors, max_items=1024):
            for index, item in enumerate(evidence):
                _validate_evidence_item(item, f"evidence/{index}", errors)
    if "limitations" in document:
        _validate_limitations(document["limitations"], errors)
    if "reproduction" in document:
        _validate_reproduction(document["reproduction"], errors)
    if "details" in document and not isinstance(document["details"], dict):
        _add(errors, "details", "must be an object")

    errors.extend(_semantic_errors(document))
    return errors


def _jcs_number(value: int | float) -> str:
    if isinstance(value, bool):
        raise TypeError("boolean is not a number")
    if isinstance(value, int):
        try:
            number = float(value)
        except OverflowError as exc:
            raise ValueError("integer is outside IEEE 754 double precision") from exc
        if number != value:
            raise ValueError("integer is outside IEEE 754 double precision")
    else:
        number = value
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    if number == 0:
        return "0"
    text = repr(number)
    sign = "-" if text.startswith("-") else ""
    body = text[1:] if sign else text
    if "e" in body:
        mantissa, exponent_text = body.split("e", 1)
        exponent = int(exponent_text)
    else:
        mantissa, exponent = body, 0
    if "." in mantissa:
        whole, fraction = mantissa.split(".", 1)
    else:
        whole, fraction = mantissa, ""
    raw_digits = whole + fraction
    stripped = raw_digits.lstrip("0")
    if not stripped:
        return "0"
    leading_zeros = len(raw_digits) - len(stripped)
    digits = stripped.rstrip("0")
    n = len(whole) + exponent - leading_zeros
    k = len(digits)
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        exponent_value = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "")
        out += "e" + ("+" if exponent_value >= 0 else "-") + str(abs(exponent_value))
    return sign + out


def _jcs_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("lone surrogate in JSON string") from exc
    return json.dumps(value, ensure_ascii=False)


def _jcs_value(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_value(item) for item in value) + "]"
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise TypeError("object keys must be strings")
        for key in value:
            _jcs_string(key)
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return (
            "{"
            + ",".join(_jcs_string(key) + ":" + _jcs_value(value[key]) for key in keys)
            + "}"
        )
    raise TypeError(f"unsupported value type: {type(value).__name__}")


def canonical_bytes(document: Any) -> bytes:
    """Serialize a JSON value with RFC 8785 JSON Canonicalization Scheme as UTF-8."""
    return _jcs_value(document).encode("utf-8")


def record_sha256(document: Any) -> str:
    """Return the lowercase hex SHA-256 of the RFC 8785 canonical record bytes."""
    return hashlib.sha256(canonical_bytes(document)).hexdigest()


def parse_json(text: str) -> Any:
    """Parse JSON text, rejecting non-finite numbers."""
    def reject_constant(value: str) -> None:
        raise ValueError(f"non-finite number: {value}")

    return json.loads(text, parse_constant=reject_constant)


def records_path(root: str | Path) -> Path:
    return Path(root) / RECORDS_REL


def rejected_path(root: str | Path) -> Path:
    return Path(root) / REJECTED_REL


def inbox_dir(root: str | Path) -> Path:
    return Path(root) / INBOX_REL


def _inventory_assets(inventory: Any) -> Mapping:
    if inventory is None:
        return {}
    if isinstance(inventory, Mapping):
        assets = inventory.get("assets")
    else:
        assets = getattr(inventory, "assets", None)
    if not isinstance(assets, Mapping):
        return {}
    return assets


def _asset_value(asset: Any, field: str, default: Any = None) -> Any:
    if isinstance(asset, Mapping):
        return asset.get(field, default)
    return getattr(asset, field, default)


def _prepare_assets(inventory: Any) -> list[tuple[str, tuple[str, ...]]]:
    assets = []
    for asset in _inventory_assets(inventory).values():
        asset_id = _asset_value(asset, "id")
        if not isinstance(asset_id, str) or not asset_id:
            continue
        raw_indicators = _asset_value(asset, "indicators", ())
        if isinstance(raw_indicators, str) or not isinstance(
            raw_indicators, (list, tuple)
        ):
            raw_indicators = ()
        indicators = sorted(
            {
                item.strip()
                for item in raw_indicators
                if isinstance(item, str) and len(item.strip()) >= MIN_INDICATOR_LEN
            }
        )
        assets.append((asset_id, tuple(indicators)))
    assets.sort(key=lambda item: item[0])
    return assets


def _has_token(text: str, token: str, *, ignore_case: bool = False) -> bool:
    if not text or not token:
        return False
    haystack = text.casefold() if ignore_case else text
    needle = token.casefold() if ignore_case else token
    pattern = (
        r"(?<![A-Za-z0-9_.-])"
        + re.escape(needle)
        + r"(?![A-Za-z0-9_.-])"
    )
    return re.search(pattern, haystack) is not None


def _explicit_asset_ids(record: dict) -> set[str]:
    ids: set[str] = set()
    details = record.get("details")
    if isinstance(details, dict):
        value = details.get("asset_id")
        if isinstance(value, str):
            ids.add(value)
    findings = record.get("findings")
    if isinstance(findings, list):
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            finding_details = finding.get("details")
            if isinstance(finding_details, dict):
                value = finding_details.get("asset_id")
                if isinstance(value, str):
                    ids.add(value)
    return ids


def _correlate_with_assets(
    record: dict, assets: list[tuple[str, tuple[str, ...]]]
) -> tuple[list[dict], int]:
    subject = record.get("subject") if isinstance(record.get("subject"), dict) else {}
    subject_name = subject.get("name")
    if not isinstance(subject_name, str):
        subject_name = None
    explicit_ids = _explicit_asset_ids(record)

    evidence_items: list[tuple[str, str]] = []
    evidence = record.get("evidence")
    if isinstance(evidence, list):
        for item in evidence:
            if not isinstance(item, dict):
                continue
            item_id = item.get("id")
            location = item.get("location")
            if isinstance(item_id, str) and isinstance(location, str):
                evidence_items.append((item_id, location))

    correlations: list[dict] = []
    resolved_evidence: set[int] = set()
    subject_norm = subject_name.strip().casefold() if subject_name else None

    for asset_id, indicators in assets:
        matches: dict[str, str] = {}

        if asset_id in explicit_ids:
            matches["details_asset_id"] = f"details.asset_id matches asset {asset_id}"
        if subject_name is not None and subject_name == asset_id:
            matches["subject_asset_id"] = f"subject name matches asset id {asset_id}"
        if subject_norm:
            matched_indicators = [
                indicator
                for indicator in indicators
                if indicator.casefold() == subject_norm
            ]
            if matched_indicators:
                matches["subject_indicator"] = (
                    "subject name matches asset indicator "
                    + ", ".join(sorted(matched_indicators))
                )

        id_evidence: list[str] = []
        indicator_evidence: dict[str, set[str]] = {}
        for index, (item_id, location) in enumerate(evidence_items):
            if _has_token(location, asset_id):
                id_evidence.append(item_id)
                resolved_evidence.add(index)
            for indicator in indicators:
                if _has_token(location, indicator, ignore_case=True):
                    indicator_evidence.setdefault(indicator, set()).add(item_id)
                    resolved_evidence.add(index)
        if id_evidence:
            matches["evidence_asset_id"] = (
                "evidence " + ", ".join(sorted(set(id_evidence)))
                + f" location names asset id {asset_id}"
            )
        if indicator_evidence:
            ids = sorted(
                {item_id for values in indicator_evidence.values() for item_id in values}
            )
            matched = ", ".join(sorted(indicator_evidence))
            matches["evidence_indicator"] = (
                "evidence " + ", ".join(ids) + f" location names indicator {matched}"
            )

        chosen = next((rule for rule in CORRELATION_RULES if rule in matches), None)
        if chosen is None:
            continue
        correlations.append(
            {
                "asset_id": asset_id,
                "rule": chosen,
                "basis": matches[chosen],
                "classification": "CORRELATED",
            }
        )

    unresolved = len(evidence_items) - len(resolved_evidence)
    return correlations, unresolved


def correlate_record(record: dict, inventory: Any) -> tuple[list[dict], int]:
    """Match one SEF record to inventory assets deterministically.

    Returns (correlations, unresolved_evidence_count). Match rules are tried
    in CORRELATION_RULES order for each asset id; at most one row per asset.
    """
    return _correlate_with_assets(record, _prepare_assets(inventory))


def _valid_stored_row(row: Any) -> dict | None:
    if not isinstance(row, dict):
        return None
    sha = row.get("sha256")
    record = row.get("record")
    if not isinstance(sha, str) or not isinstance(record, dict):
        return None
    if validate_record(record):
        return None
    try:
        if record_sha256(record) != sha:
            return None
    except (TypeError, ValueError):
        return None
    source = row.get("source")
    if not isinstance(source, str):
        source = ""
    return {"sha256": sha, "record": record, "source": source}


def _valid_rejected_row(row: Any) -> dict | None:
    if not isinstance(row, dict):
        return None
    file_label = row.get("file")
    reason = row.get("reason")
    if not isinstance(file_label, str) or not file_label:
        return None
    if not isinstance(reason, str) or not reason:
        return None
    return {"file": file_label, "reason": reason}


def load_stored_records(root: str | Path) -> list[dict]:
    """Read valid stored SEF rows, sorted deterministically."""
    try:
        raw_rows, _bad = read_jsonl(
            records_path(root), max_line_bytes=MAX_STORED_LINE_BYTES
        )
    except OSError as exc:
        raise SefError("data/sef/records.jsonl: cannot read file") from None
    rows = []
    for raw in raw_rows:
        row = _valid_stored_row(raw)
        if row is not None:
            rows.append(row)
    rows.sort(key=lambda row: (row["record"]["record_id"], row["sha256"]))
    return rows


def load_rejected_rows(root: str | Path) -> list[dict]:
    """Read valid rejected SEF rows, sorted deterministically."""
    try:
        raw_rows, _bad = read_jsonl(
            rejected_path(root), max_line_bytes=MAX_STORED_LINE_BYTES
        )
    except OSError as exc:
        raise SefError("data/sef/rejected.jsonl: cannot read file") from None
    rows = []
    for raw in raw_rows:
        row = _valid_rejected_row(raw)
        if row is not None:
            rows.append(row)
    rows.sort(key=lambda row: (row["file"], row["reason"]))
    return rows


def row_for_record(record: dict, source: str, inventory: Any) -> dict:
    correlations, _unresolved = correlate_record(record, inventory)
    return {
        "sha256": record_sha256(record),
        "source": source,
        "record": copy.deepcopy(record),
        "correlations": correlations,
    }


def write_records(root: str | Path, rows: list[dict]) -> None:
    ordered = sorted(
        rows, key=lambda row: (row["record"]["record_id"], row["sha256"])
    )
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
        write_text_atomic(records_path(root), data)
    except OSError as exc:
        raise SefError("data/sef/records.jsonl: cannot write file") from None


def write_rejections(root: str | Path, rows: list[dict]) -> None:
    ordered = sorted(rows, key=lambda row: (row["file"], row["reason"]))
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
        write_text_atomic(rejected_path(root), data)
    except OSError as exc:
        raise SefError("data/sef/rejected.jsonl: cannot write file") from None


def empty_report() -> dict:
    return {
        "records": 0,
        "findings": 0,
        "correlations": 0,
        "unresolved_evidence": 0,
        "limitations": 0,
        "rejected": 0,
        "statuses": {},
        "items": [],
    }


def report(root: str | Path = ".", inventory: Any = None) -> dict:
    """Build the deterministic SEF report for the board and import summary."""
    rows = load_stored_records(root)
    rejected = load_rejected_rows(root)
    if inventory is None and rows:
        inventory = load_inventory(root)
    assets = _prepare_assets(inventory)

    findings_total = 0
    correlations_total = 0
    unresolved_total = 0
    limitations_total = 0
    statuses: dict[str, int] = {}
    items = []

    for row in rows:
        record = row["record"]
        correlations, unresolved = _correlate_with_assets(record, assets)
        findings = record["findings"]
        findings_total += len(findings)
        correlations_total += len(correlations)
        unresolved_total += unresolved
        limitations_total += len(record["limitations"])
        for finding in findings:
            status = finding["status"]
            statuses[status] = statuses.get(status, 0) + 1
        subject = record["subject"]
        subject_name = subject.get("name")
        items.append(
            {
                "sha256": row["sha256"],
                "record_id": record["record_id"],
                "project": record["project"],
                "engine": record["analysis"]["engine"],
                "engine_version": record["analysis"]["engine_version"],
                "timestamp": record["analysis"]["timestamp"],
                "subject_type": subject["type"],
                "subject_name": subject_name if isinstance(subject_name, str) else None,
                "findings": copy.deepcopy(findings),
                "limitations": list(record["limitations"]),
                "correlations": correlations,
                "unresolved_evidence": unresolved,
            }
        )

    return {
        "records": len(items),
        "findings": findings_total,
        "correlations": correlations_total,
        "unresolved_evidence": unresolved_total,
        "limitations": limitations_total,
        "rejected": len(rejected),
        "statuses": {key: statuses[key] for key in sorted(statuses)},
        "items": items,
    }


__all__ = [
    "SCHEMA_VERSION",
    "CANONICAL_VERSION",
    "SUBJECT_TYPES",
    "PAIR_ROLES",
    "SEVERITIES",
    "STATUSES",
    "EVIDENCE_TYPES",
    "CORRELATION_RULES",
    "SefError",
    "validate_record",
    "canonical_bytes",
    "record_sha256",
    "parse_json",
    "records_path",
    "rejected_path",
    "inbox_dir",
    "correlate_record",
    "load_stored_records",
    "load_rejected_rows",
    "row_for_record",
    "write_records",
    "write_rejections",
    "empty_report",
    "report",
]
