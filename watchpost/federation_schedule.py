"""Signed federation sync schedules for Stage 6.

A schedule lives at ``<root>/config/federation/schedule.json``. It lists
ordered push and pull jobs for the existing transport. The file is signed
with the local peer key from the key ring so edits are refused before any
network request runs. Key bytes and tokens never appear in results or errors.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import hmac
import json
import math
import os
import stat
import tempfile
from collections.abc import Mapping
from pathlib import Path

from . import federation, federation_keys, transport
from .federation import ALLOWED_ENTITY_TYPES, HEX64_RE, KEY_ID_RE, PEER_RE
from .federation_keys import KeyRingError
from .schema import DOMAINS

FORMAT = "watchpost-federation-schedule/0.1"
MAX_JOBS = 256
MAX_SCHEDULE_BYTES = 256 * 1024
MIN_TIMEOUT = transport.MIN_TIMEOUT
MAX_TIMEOUT = transport.MAX_TIMEOUT

_SCHEDULE_FIELDS = ("format", "generated_at", "count", "jobs", "checksum", "auth")
_SCHEDULE_FIELD_SET = frozenset(_SCHEDULE_FIELDS)
_DRAFT_FIELDS = ("format", "generated_at", "jobs")
_DRAFT_FIELD_SET = frozenset(_DRAFT_FIELDS)
_AUTH_FIELDS = ("scheme", "value", "key_id")
_COMMON_JOB_FIELDS = ("id", "action", "peer", "timeout")
_PUSH_JOB_FIELDS = (
    "id",
    "action",
    "peer",
    "timeout",
    "source",
    "since",
    "until",
    "category",
    "domain",
    "all_public",
    "entity_types",
    "include_tags",
    "include_titles",
    "include_location",
)
_SELECTOR_FIELDS = ("source", "since", "until", "category", "domain")


class ScheduleError(ValueError):
    """Raised when a schedule file, draft or signature is invalid."""


class ScheduleRunError(ScheduleError):
    """Raised when a schedule job fails; carries completed job results."""

    def __init__(self, message: str, *, job_id: str, completed: list):
        super().__init__(message)
        self.job_id = job_id
        self.completed = completed


def schedule_path(root) -> Path:
    """Return the signed schedule path under ``config/federation``."""
    try:
        base = Path(root)
    except TypeError:
        raise ScheduleError("root must be a path") from None
    return base / "config" / "federation" / "schedule.json"


def _validate_job_id(value, field: str) -> str:
    if not isinstance(value, str) or not PEER_RE.fullmatch(value):
        raise ScheduleError(
            f"{field}: must be 1 to 48 letters, digits, dots, underscores or hyphens, "
            "starting with a letter or digit"
        )
    return value


def _validate_peer(value, field: str) -> str:
    if not isinstance(value, str) or not PEER_RE.fullmatch(value):
        raise ScheduleError(
            f"{field}: must be 1 to 48 letters, digits, dots, underscores or hyphens, "
            "starting with a letter or digit"
        )
    return value


def _validate_timeout(value, field: str):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ScheduleError(
            f"{field}: must be a number between {MIN_TIMEOUT:g} and "
            f"{MAX_TIMEOUT:g} seconds"
        )
    number = float(value)
    if not math.isfinite(number) or not MIN_TIMEOUT <= number <= MAX_TIMEOUT:
        raise ScheduleError(
            f"{field}: must be between {MIN_TIMEOUT:g} and {MAX_TIMEOUT:g} seconds"
        )
    return value


def _validate_push_job(raw: Mapping, prefix: str) -> dict:
    allowed = set(_PUSH_JOB_FIELDS)
    for field in raw:
        if field not in allowed:
            raise ScheduleError(f"{prefix}: unexpected field: {field}")

    clean = {
        "id": _validate_job_id(raw["id"], f"{prefix}.id"),
        "action": "push",
        "peer": _validate_peer(raw["peer"], f"{prefix}.peer"),
    }
    if "timeout" in raw:
        clean["timeout"] = _validate_timeout(raw["timeout"], f"{prefix}.timeout")

    for name in ("source", "category"):
        if name in raw:
            value = raw[name]
            if not isinstance(value, str) or not value.strip():
                raise ScheduleError(f"{prefix}.{name}: must be a non-empty string")
            clean[name] = value

    for name in ("since", "until"):
        if name in raw:
            value = raw[name]
            try:
                federation._parse_iso(value, f"{prefix}.{name}")
            except federation.FederationError as exc:
                raise ScheduleError(str(exc)) from None
            clean[name] = value

    if "domain" in raw:
        value = raw["domain"]
        if not isinstance(value, str) or value not in DOMAINS:
            raise ScheduleError(
                f"{prefix}.domain: must be one of cyber, geo, net, sensor"
            )
        clean["domain"] = value

    if "all_public" in raw:
        value = raw["all_public"]
        if not isinstance(value, bool):
            raise ScheduleError(f"{prefix}.all_public: must be a boolean")
        clean["all_public"] = value

    if "entity_types" in raw:
        value = raw["entity_types"]
        if not isinstance(value, list) or not value:
            raise ScheduleError(
                f"{prefix}.entity_types: must be a non-empty array"
            )
        seen = set()
        for index, item in enumerate(value):
            if not isinstance(item, str) or item not in ALLOWED_ENTITY_TYPES:
                raise ScheduleError(
                    f"{prefix}.entity_types[{index}]: must be one of "
                    "cve, domain, ip, hash, url"
                )
            if item in seen:
                raise ScheduleError(
                    f"{prefix}.entity_types: duplicate entity type: {item}"
                )
            seen.add(item)
        clean["entity_types"] = list(value)

    for name in ("include_tags", "include_titles", "include_location"):
        if name in raw:
            value = raw[name]
            if not isinstance(value, bool):
                raise ScheduleError(f"{prefix}.{name}: must be a boolean")
            clean[name] = value

    has_selector = clean.get("all_public") is True or any(
        name in clean for name in _SELECTOR_FIELDS
    )
    if not has_selector:
        raise ScheduleError(
            f"{prefix}: push job needs one of source, since, until, category, "
            "domain or all_public true"
        )
    return clean


def _validate_pull_job(raw: Mapping, prefix: str) -> dict:
    allowed = set(_COMMON_JOB_FIELDS)
    for field in raw:
        if field not in allowed:
            raise ScheduleError(f"{prefix}: unexpected field: {field}")
    clean = {
        "id": _validate_job_id(raw["id"], f"{prefix}.id"),
        "action": "pull",
        "peer": _validate_peer(raw["peer"], f"{prefix}.peer"),
    }
    if "timeout" in raw:
        clean["timeout"] = _validate_timeout(raw["timeout"], f"{prefix}.timeout")
    return clean


def _validate_jobs(raw_jobs) -> list:
    if not isinstance(raw_jobs, list):
        raise ScheduleError("schedule.jobs: must be an array")
    if not 1 <= len(raw_jobs) <= MAX_JOBS:
        raise ScheduleError(
            f"schedule.jobs: must contain between 1 and {MAX_JOBS} jobs"
        )
    seen = set()
    clean_jobs = []
    for index, raw in enumerate(raw_jobs):
        prefix = f"schedule.jobs[{index}]"
        if not isinstance(raw, Mapping):
            raise ScheduleError(f"{prefix}: must be an object")
        for field in ("id", "action", "peer"):
            if field not in raw:
                raise ScheduleError(f"{prefix}: missing required field: {field}")
        action = raw["action"]
        if not isinstance(action, str) or action not in ("push", "pull"):
            raise ScheduleError(f"{prefix}.action: must be push or pull")
        if action == "push":
            clean = _validate_push_job(raw, prefix)
        else:
            clean = _validate_pull_job(raw, prefix)
        if clean["id"] in seen:
            raise ScheduleError(
                f"{prefix}.id: duplicate job id: {clean['id']}"
            )
        seen.add(clean["id"])
        clean_jobs.append(clean)
    return clean_jobs


def _validate_core(obj, allowed: set, prefix: str) -> dict:
    if not isinstance(obj, Mapping):
        raise ScheduleError(f"{prefix} must be an object")
    for field in _DRAFT_FIELDS:
        if field not in obj:
            raise ScheduleError(f"{prefix}: missing required field: {field}")
    for field in obj:
        if field not in allowed:
            raise ScheduleError(f"{prefix}: unexpected field: {field}")

    fmt = obj["format"]
    if not isinstance(fmt, str) or fmt != FORMAT:
        raise ScheduleError(f"{prefix}.format: must be {FORMAT}")

    generated_at = obj["generated_at"]
    try:
        federation._require_canonical_ts(
            generated_at, f"{prefix}.generated_at"
        )
    except federation.FederationError as exc:
        raise ScheduleError(str(exc)) from None

    jobs = _validate_jobs(obj["jobs"])
    return {
        "format": FORMAT,
        "generated_at": generated_at,
        "jobs": jobs,
    }


def validate_draft(draft) -> dict:
    """Validate an unsigned schedule draft with exact fields."""
    return _validate_core(draft, _DRAFT_FIELD_SET, "schedule")


def _normalize_key(key) -> bytes:
    try:
        return federation._normalize_key(key)
    except federation.FederationError as exc:
        raise ScheduleError(str(exc)) from None


def build_schedule(draft, *, key, key_id) -> dict:
    """Validate a draft and return a signed schedule with checksum."""
    core = validate_draft(draft)
    key_bytes = _normalize_key(key)
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise ScheduleError(
            "schedule.auth.key_id: must be 1 to 48 letters, digits, dots, "
            "underscores or hyphens, starting with a letter or digit"
        )
    core_bytes = federation._canonical_bytes(core)
    return {
        "format": core["format"],
        "generated_at": core["generated_at"],
        "count": len(core["jobs"]),
        "jobs": copy.deepcopy(core["jobs"]),
        "checksum": hashlib.sha256(core_bytes).hexdigest(),
        "auth": {
            "scheme": "hmac-sha256",
            "value": federation._hmac_value(core_bytes, key_bytes),
            "key_id": key_id,
        },
    }


def validate_schedule(schedule, *, key) -> dict:
    """Strictly validate a signed schedule against one HMAC key."""
    key_bytes = _normalize_key(key)
    core = _validate_core(schedule, _SCHEDULE_FIELD_SET, "schedule")
    if not isinstance(schedule, Mapping):
        raise ScheduleError("schedule must be an object")
    for field in _SCHEDULE_FIELDS:
        if field not in schedule:
            raise ScheduleError(f"schedule: missing required field: {field}")

    count = schedule["count"]
    if isinstance(count, bool) or not isinstance(count, int):
        raise ScheduleError("schedule.count: must be an integer")
    if count != len(core["jobs"]):
        raise ScheduleError(
            "schedule.count: count does not match the number of jobs"
        )

    checksum = schedule["checksum"]
    if not isinstance(checksum, str) or not HEX64_RE.fullmatch(checksum):
        raise ScheduleError("schedule.checksum: must be 64 lowercase hex characters")
    core_bytes = federation._canonical_bytes(core)
    expected = hashlib.sha256(core_bytes).hexdigest()
    if not hmac.compare_digest(expected, checksum):
        raise ScheduleError("schedule.checksum: checksum mismatch")

    auth = schedule["auth"]
    if not isinstance(auth, Mapping):
        raise ScheduleError("schedule.auth: must be an object")
    for field in _AUTH_FIELDS:
        if field not in auth:
            raise ScheduleError(f"schedule.auth: missing required field: {field}")
    for field in auth:
        if field not in _AUTH_FIELDS:
            raise ScheduleError(f"schedule.auth: unexpected field: {field}")
    if auth["scheme"] != "hmac-sha256":
        raise ScheduleError("schedule.auth.scheme: must be hmac-sha256")
    key_id = auth["key_id"]
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise ScheduleError(
            "schedule.auth.key_id: must be 1 to 48 letters, digits, dots, "
            "underscores or hyphens, starting with a letter or digit"
        )
    value = auth["value"]
    if not isinstance(value, str) or not HEX64_RE.fullmatch(value):
        raise ScheduleError("schedule.auth.value: must be 64 lowercase hex characters")
    expected_hmac = federation._hmac_value(core_bytes, key_bytes)
    if not hmac.compare_digest(expected_hmac, value):
        raise ScheduleError("schedule.auth: signature mismatch")

    return {
        "format": core["format"],
        "generated_at": core["generated_at"],
        "count": len(core["jobs"]),
        "jobs": copy.deepcopy(core["jobs"]),
        "checksum": checksum,
        "auth": {
            "scheme": "hmac-sha256",
            "value": value,
            "key_id": key_id,
        },
    }


def validate_schedule_with_ring(root, schedule) -> dict:
    """Validate a schedule with a local peer key from the registry."""
    if not isinstance(schedule, Mapping):
        raise ScheduleError("schedule must be an object")
    auth = schedule.get("auth")
    if not isinstance(auth, Mapping):
        raise ScheduleError("schedule.auth: signed schedule is required")
    key_id = auth.get("key_id")
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise ScheduleError(
            "schedule.auth.key_id: must be 1 to 48 letters, digits, dots, "
            "underscores or hyphens, starting with a letter or digit"
        )
    registry = federation_keys.load_registry(root)
    local_peer = registry.get("local_peer")
    if not isinstance(local_peer, str) or not local_peer:
        raise KeyRingError("schedule: registry local_peer is missing")
    entry = registry["keys"].get(key_id)
    if entry is None:
        raise KeyRingError(f"unknown key id: {key_id}")
    if entry["status"] == "revoked":
        raise KeyRingError(f"key is revoked: {key_id}")
    if entry["peer"] != local_peer:
        raise KeyRingError(
            f"schedule signature key is not a local key: {key_id}"
        )
    key = federation_keys.resolve_key(root, key_id)
    return validate_schedule(schedule, key=key)


def _validate_config_dir(root) -> Path:
    base = federation_keys.config_dir(root)
    try:
        st = os.lstat(base)
    except FileNotFoundError:
        raise ScheduleError("schedule directory: config/federation not found") from None
    except OSError:
        raise ScheduleError("schedule directory: cannot read config/federation") from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ScheduleError("schedule directory: config/federation must be a directory")
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise ScheduleError("schedule directory: config/federation must have mode 0700")
    return base


def _ensure_config_dir(root) -> Path:
    base = federation_keys.config_dir(root)
    if os.path.lexists(base):
        if base.is_symlink():
            raise ScheduleError("schedule directory: config/federation must not be a symbolic link")
        if not base.is_dir():
            raise ScheduleError("schedule directory: config/federation must be a directory")
        try:
            os.chmod(base, 0o700)
        except OSError:
            raise ScheduleError("schedule directory: cannot set mode 0700") from None
        return base
    try:
        base.mkdir(parents=True, mode=0o700)
        os.chmod(base, 0o700)
    except OSError:
        raise ScheduleError("schedule directory: cannot create config/federation") from None
    return base


def _read_schedule_file(root):
    base = _validate_config_dir(root)
    path = base / "schedule.json"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        raise ScheduleError(f"schedule file not found: {path}") from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise ScheduleError("schedule file: must be a regular file") from None
        raise ScheduleError("schedule file: cannot read file") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ScheduleError("schedule file: must be a regular file")
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise ScheduleError("schedule file: must have mode 0600")
        if st.st_size == 0:
            raise ScheduleError("schedule file: is empty")
        if st.st_size > MAX_SCHEDULE_BYTES:
            raise ScheduleError("schedule file: is too large")
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            raw = handle.read(MAX_SCHEDULE_BYTES + 1)
    except ScheduleError:
        raise
    except OSError:
        raise ScheduleError("schedule file: cannot read file") from None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(raw) > MAX_SCHEDULE_BYTES:
        raise ScheduleError("schedule file: is too large")
    if not raw:
        raise ScheduleError("schedule file: is empty")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ScheduleError("schedule file: not valid UTF-8") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise ScheduleError("schedule file: invalid JSON") from None


def load_schedule(root) -> dict:
    """Read the signed schedule file from disk and verify its signature."""
    return validate_schedule_with_ring(root, _read_schedule_file(root))


def _write_atomic(base: Path, path: Path, data: bytes) -> None:
    fd = -1
    tmp_path = None
    try:
        fd, tmp = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(base)
        )
        tmp_path = Path(tmp)
        os.fchmod(fd, 0o600)
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    except OSError:
        raise ScheduleError("schedule file: cannot write file") from None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _read_draft_file(draft_path) -> object:
    try:
        path = Path(draft_path)
    except TypeError:
        raise ScheduleError("schedule draft path is invalid") from None
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        raise ScheduleError(f"schedule draft not found: {path}") from None
    except OSError as exc:
        if exc.errno == errno.EISDIR:
            raise ScheduleError(f"schedule draft is a directory: {path}") from None
        raise ScheduleError(f"cannot read schedule draft: {path}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ScheduleError(f"schedule draft must be a regular file: {path}")
        if st.st_size > MAX_SCHEDULE_BYTES:
            raise ScheduleError(f"schedule draft is too large: {path}")
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            raw = handle.read(MAX_SCHEDULE_BYTES + 1)
    except ScheduleError:
        raise
    except OSError:
        raise ScheduleError(f"cannot read schedule draft: {path}") from None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(raw) > MAX_SCHEDULE_BYTES:
        raise ScheduleError(f"schedule draft is too large: {path}")
    if not raw:
        raise ScheduleError(f"schedule draft is empty: {path}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ScheduleError(f"schedule draft is not valid UTF-8: {path}") from None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise ScheduleError(f"schedule draft is not valid JSON: {path}") from None


def sign_schedule_file(root, draft_path) -> dict:
    """Validate a draft file, sign it with the local key and write schedule.json."""
    draft = _read_draft_file(draft_path)
    validate_draft(draft)
    registry = federation_keys.load_registry(root)
    local_peer = registry.get("local_peer")
    key_id = registry.get("local_key_id")
    if not isinstance(local_peer, str) or not local_peer:
        raise KeyRingError("schedule: registry local_peer is missing")
    if not isinstance(key_id, str) or not key_id:
        raise KeyRingError("schedule: registry local_key_id is missing")
    entry = registry["keys"].get(key_id)
    if entry is None:
        raise KeyRingError(f"schedule: unknown local key id: {key_id}")
    if entry["status"] != "active":
        raise KeyRingError(
            f"schedule: local key is not active: {key_id}"
        )
    if entry["peer"] != local_peer:
        raise KeyRingError(
            f"schedule: local key is not bound to local_peer: {key_id}"
        )
    key = federation_keys.resolve_key(root, key_id)
    signed = build_schedule(draft, key=key, key_id=key_id)
    data = (
        json.dumps(
            signed, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False
        )
        + "\n"
    ).encode("utf-8")
    base = _ensure_config_dir(root)
    path = base / "schedule.json"
    _write_atomic(base, path, data)
    return {
        "path": str(path),
        "count": signed["count"],
        "key_id": key_id,
        "checksum": signed["checksum"],
        "generated_at": signed["generated_at"],
    }


def run_job(root, job: Mapping) -> dict:
    """Run one validated schedule job through the transport module."""
    timeout = job.get("timeout", transport.DEFAULT_TIMEOUT)
    if job["action"] == "push":
        result = transport.export_and_push(
            root,
            job["peer"],
            source=job.get("source"),
            since=job.get("since"),
            until=job.get("until"),
            category=job.get("category"),
            domain=job.get("domain"),
            all_public=job.get("all_public", False),
            entity_type=job.get("entity_types"),
            include_tags=job.get("include_tags", False),
            include_titles=job.get("include_titles", False),
            include_location=job.get("include_location", False),
            timeout=timeout,
        )
    else:
        result = transport.fetch_bundle(root, job["peer"], timeout=timeout)
    return {"id": job["id"], "action": job["action"], **result}


def run_schedule(root, *, dry_run=False, on_result=None) -> dict:
    """Validate the signed schedule and run jobs in order until a failure."""
    validated = load_schedule(root)
    results = []
    for job in validated["jobs"]:
        if dry_run:
            result = {
                "id": job["id"],
                "action": job["action"],
                "peer": job["peer"],
                "dry_run": True,
            }
        else:
            try:
                result = run_job(root, job)
            except (
                transport.TransportError,
                federation.FederationError,
                KeyRingError,
                ScheduleError,
            ) as exc:
                raise ScheduleRunError(
                    f"job {job['id']}: {exc}",
                    job_id=job["id"],
                    completed=results,
                ) from None
            except OSError:
                raise ScheduleRunError(
                    f"job {job['id']}: I/O error",
                    job_id=job["id"],
                    completed=results,
                ) from None
        results.append(result)
        if on_result is not None:
            on_result(result)
    return {
        "key_id": validated["auth"]["key_id"],
        "count": len(results),
        "jobs": results,
    }


__all__ = [
    "FORMAT",
    "MAX_JOBS",
    "MAX_SCHEDULE_BYTES",
    "ScheduleError",
    "ScheduleRunError",
    "schedule_path",
    "validate_draft",
    "build_schedule",
    "validate_schedule",
    "validate_schedule_with_ring",
    "load_schedule",
    "sign_schedule_file",
    "run_job",
    "run_schedule",
]
