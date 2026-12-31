"""Shared errors, epistemic labels and boundary validators for Footprint."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import re
from pathlib import Path

from .schema import SchemaError, clean_text, normalize_ts

OBSERVED = "OBSERVED"
CORRELATED = "CORRELATED"
INFERRED = "INFERRED"
SIMULATED = "SIMULATED"
EPISTEMIC_LABELS = (OBSERVED, CORRELATED, INFERRED, SIMULATED)


class FootprintError(ValueError):
    """Raised when Footprint declarations, catalogs or local imports are invalid."""


def line_error(filename: str, lineno: int, message: str) -> FootprintError:
    return FootprintError(f"{filename}:{lineno}: {message}")


def short_id(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest}"


def clean_value(value: object, max_len: int = 120) -> str:
    if not isinstance(value, str):
        return ""
    return clean_text(value, max_len)


def normalize_timestamp(value: object, filename: str, lineno: int,
                        field: str = "ts") -> str:
    if not isinstance(value, str) or not value.strip():
        raise line_error(filename, lineno, f"{field} is required")
    try:
        return normalize_ts(value.strip())
    except SchemaError:
        raise line_error(filename, lineno, f"invalid {field} timestamp") from None


def split_pipe(value: str) -> list[str]:
    return [part.strip() for part in value.split("|") if part.strip()]


_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_COMPARTMENT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_IDENTIFIER_RE = re.compile(r"^[a-z0-9][a-z0-9_.:@/-]{0,119}$")
_ACCOUNT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,31}:[a-z0-9][a-z0-9_.@-]{0,63}$")
_LOCAL_EMAIL_RE = re.compile(r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$")
_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PHONE_CLEAN_RE = re.compile(r"[\s().-]")
_PHONE_RE = re.compile(r"^\+?[0-9]{7,15}$")


def validate_slug(value: str, what: str = "id") -> str:
    text = value.strip()
    if not _SLUG_RE.fullmatch(text):
        raise ValueError(f"invalid {what}; use a-z, 0-9, _, . or -")
    return text


def validate_compartment(value: str) -> str:
    text = value.strip()
    if not _COMPARTMENT_RE.fullmatch(text):
        raise ValueError("invalid compartment id")
    return text


def normalize_domain(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("domain must be a string")
    text = value.strip().lower()
    if text.endswith("."):
        text = text[:-1]
    if not text or len(text) > 253:
        raise ValueError("domain must be 1-253 characters")
    for ch in text:
        if ch.isspace() or ch in "@/:?#":
            raise ValueError(
                "domain must not contain scheme, userinfo, path, query or spaces"
            )
    for label in text.split("."):
        if not _HOST_LABEL_RE.match(label):
            raise ValueError("domain labels must be 1-63 chars of a-z, 0-9 and hyphens")
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return text
    raise ValueError("domain must be a domain name, not an IP address")


def normalize_email(value: str) -> str:
    text = value.strip().lower()
    if len(text) > 254 or text.count("@") != 1:
        raise ValueError("invalid email")
    local, domain = text.split("@")
    if not local or not _LOCAL_EMAIL_RE.fullmatch(local):
        raise ValueError("invalid email local part")
    if "." not in domain:
        raise ValueError("invalid email domain")
    normalize_domain(domain)
    return text


def normalize_phone(value: str) -> str:
    text = _PHONE_CLEAN_RE.sub("", value.strip())
    if not _PHONE_RE.fullmatch(text):
        raise ValueError("invalid phone; use 7-15 digits with an optional leading +")
    return text


def normalize_handle(value: str) -> str:
    text = value.strip().lstrip("@").lower()
    if not _HANDLE_RE.fullmatch(text):
        raise ValueError("invalid handle")
    return text


def normalize_identifier(value: str) -> str:
    text = value.strip().lower()
    if not _IDENTIFIER_RE.fullmatch(text):
        raise ValueError("invalid identifier")
    return text


def normalize_account(value: str) -> str:
    text = value.strip().lower()
    if not _ACCOUNT_RE.fullmatch(text):
        raise ValueError("invalid account; use service:account")
    return text


def normalize_device(value: str) -> str:
    text = value.strip().lower()
    if not _LABEL_RE.fullmatch(text):
        raise ValueError("invalid device id")
    return text


def normalize_location(value: str) -> str:
    text = value.strip().lower()
    if not _LABEL_RE.fullmatch(text):
        raise ValueError("invalid location id")
    return text


def iter_csv_records(text: str, filename: str):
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
            raise line_error(filename, reader.line_num, f"malformed CSV: {exc}") from None
        if not row:
            continue
        if all(cell.strip() == "" for cell in row):
            continue
        if row[0].lstrip().startswith("#"):
            continue
        yield start_line, row


def read_text(path: Path, display: str) -> str | None:
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read()
    except FileNotFoundError:
        return None
    except OSError:
        raise FootprintError(f"{display}: cannot read file") from None
    except UnicodeDecodeError:
        raise FootprintError(f"{display}: not valid UTF-8") from None
