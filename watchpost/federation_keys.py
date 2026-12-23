"""Peer key registry and key-id authenticated bundle helpers for Stage 6.

The registry is a local JSON file under ``config/federation/peers.json``.
Key material stays in ``config/federation/keys/<key_id>.key`` files with mode
0600. This module never returns or logs key bytes or peer token contents.
"""

from __future__ import annotations

import copy
import errno
import hashlib
import ipaddress
import json
import os
import secrets
import stat
import tempfile
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .federation import (
    DOMAIN_LABEL_RE,
    KEY_ID_RE,
    PEER_RE,
    FederationError,
    _format_utc,
    _parse_iso,
    _require_canonical_ts,
    validate_bundle,
)

KEY_STATUSES = ("active", "retired", "revoked")
REGISTRY_VERSION = 1
MAX_KEY_BYTES = 4096

_LOOPBACK_HOSTS = frozenset(("127.0.0.1", "localhost", "::1"))
_TOP_FIELDS = ("version", "local_peer", "local_key_id", "keys", "peers")
_TOP_ALLOWED = frozenset(_TOP_FIELDS)
_KEY_FIELDS = ("status", "created_at", "peer")
_PEER_FIELDS = ("inbox_url", "bundle_url", "token_file", "key_ids")


class KeyRingError(ValueError):
    """Raised when the peer key registry, a key file or a token is invalid."""


def _root_path(root) -> Path:
    try:
        return Path(root)
    except TypeError:
        raise KeyRingError("root must be a path") from None


def config_dir(root) -> Path:
    """Return ``<root>/config/federation`` without touching the filesystem."""
    return _root_path(root) / "config" / "federation"


def registry_path(root) -> Path:
    """Return the registry file path ``config/federation/peers.json``."""
    return config_dir(root) / "peers.json"


def keys_dir(root) -> Path:
    """Return the key directory path ``config/federation/keys``."""
    return config_dir(root) / "keys"


def key_path(root, key_id) -> Path:
    """Return the key file path for a validated key id."""
    _validate_key_id(key_id)
    return keys_dir(root) / f"{key_id}.key"


def _empty_registry() -> dict:
    return {
        "version": REGISTRY_VERSION,
        "local_peer": None,
        "local_key_id": None,
        "keys": {},
        "peers": {},
    }


def _validate_key_id(key_id) -> str:
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise KeyRingError(
            "key id: must be 1 to 48 letters, digits, dots, underscores or hyphens, "
            "starting with a letter or digit"
        )
    return key_id


def _validate_peer_name(peer) -> str:
    if not isinstance(peer, str) or not PEER_RE.fullmatch(peer):
        raise KeyRingError(
            "peer: must be 1 to 48 letters, digits, dots, underscores or hyphens, "
            "starting with a letter or digit"
        )
    return peer


def _validate_peer_url(value, field: str) -> str:
    invalid = KeyRingError(f"{field}: invalid URL")
    if not isinstance(value, str) or not value:
        raise invalid
    for ch in value:
        if ch.isspace() or ord(ch) < 32 or 127 <= ord(ch) <= 159 or ch == "\\":
            raise invalid
    try:
        parts = urlsplit(value)
    except ValueError:
        raise invalid from None
    if parts.scheme not in ("http", "https"):
        raise invalid
    if not parts.netloc or "@" in parts.netloc:
        raise invalid
    try:
        username = parts.username
        password = parts.password
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise invalid from None
    if username is not None or password is not None or not host:
        raise invalid
    if port is not None and not 1 <= port <= 65535:
        raise invalid
    host_l = host.lower()
    if ":" in host_l:
        try:
            ipaddress.ip_address(host_l)
        except ValueError:
            raise invalid from None
    else:
        if host_l.endswith(".") or len(host_l) > 253:
            raise invalid
        labels = host_l.split(".")
        for label in labels:
            if len(label) > 63 or not DOMAIN_LABEL_RE.fullmatch(label):
                raise invalid
        if all(label.isdigit() for label in labels):
            try:
                ipaddress.ip_address(host_l)
            except ValueError:
                raise invalid from None
    if parts.scheme == "http" and host_l not in _LOOPBACK_HOSTS:
        raise invalid
    return value


def _validate_token_file(value, field: str) -> str:
    invalid = KeyRingError(
        f"{field}: must be a relative path under config/federation without '..'"
    )
    if not isinstance(value, str) or not value:
        raise invalid
    if any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value):
        raise invalid
    if "\\" in value or value.startswith("/") or Path(value).is_absolute():
        raise invalid
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise invalid
    return value


def _validate_registry(obj) -> dict:
    if not isinstance(obj, Mapping):
        raise KeyRingError("registry: must be a JSON object")
    for field in _TOP_FIELDS:
        if field not in obj:
            raise KeyRingError(f"registry: missing required field: {field}")
    for field in obj:
        if field not in _TOP_ALLOWED:
            raise KeyRingError(f"registry: unexpected field: {field}")

    version = obj["version"]
    if isinstance(version, bool) or not isinstance(version, int) or version != REGISTRY_VERSION:
        raise KeyRingError("registry.version: must be 1")

    local_peer = obj["local_peer"]
    if local_peer is not None:
        if not isinstance(local_peer, str) or not PEER_RE.fullmatch(local_peer):
            raise KeyRingError("registry.local_peer: invalid peer name")

    raw_keys = obj["keys"]
    if not isinstance(raw_keys, Mapping):
        raise KeyRingError("registry.keys: must be an object")
    keys = {}
    for raw_id, raw_entry in raw_keys.items():
        if not isinstance(raw_id, str) or not KEY_ID_RE.fullmatch(raw_id):
            raise KeyRingError("registry.keys: invalid key id")
        kid = raw_id
        if not isinstance(raw_entry, Mapping):
            raise KeyRingError(f"keys.{kid}: must be an object")
        for field in _KEY_FIELDS:
            if field not in raw_entry:
                raise KeyRingError(f"keys.{kid}: missing required field: {field}")
        for field in raw_entry:
            if field not in _KEY_FIELDS:
                raise KeyRingError(f"keys.{kid}: unexpected field: {field}")
        status = raw_entry["status"]
        if not isinstance(status, str) or status not in KEY_STATUSES:
            raise KeyRingError(f"keys.{kid}.status: must be active, retired or revoked")
        created_at = raw_entry["created_at"]
        try:
            _require_canonical_ts(created_at, f"keys.{kid}.created_at")
        except FederationError as exc:
            raise KeyRingError(str(exc)) from None
        kpeer = raw_entry["peer"]
        if kpeer is not None:
            if not isinstance(kpeer, str) or not PEER_RE.fullmatch(kpeer):
                raise KeyRingError(f"keys.{kid}.peer: invalid peer name")
        keys[kid] = {"status": status, "created_at": created_at, "peer": kpeer}
    keys = {kid: keys[kid] for kid in sorted(keys)}

    raw_peers = obj["peers"]
    if not isinstance(raw_peers, Mapping):
        raise KeyRingError("registry.peers: must be an object")
    peers = {}
    for raw_name, raw_entry in raw_peers.items():
        if not isinstance(raw_name, str) or not PEER_RE.fullmatch(raw_name):
            raise KeyRingError("registry.peers: invalid peer name")
        name = raw_name
        if not isinstance(raw_entry, Mapping):
            raise KeyRingError(f"peers.{name}: must be an object")
        for field in _PEER_FIELDS:
            if field not in raw_entry:
                raise KeyRingError(f"peers.{name}: missing required field: {field}")
        for field in raw_entry:
            if field not in _PEER_FIELDS:
                raise KeyRingError(f"peers.{name}: unexpected field: {field}")
        inbox_url = raw_entry["inbox_url"]
        if inbox_url is not None:
            _validate_peer_url(inbox_url, f"peers.{name}.inbox_url")
        bundle_url = raw_entry["bundle_url"]
        if bundle_url is not None:
            _validate_peer_url(bundle_url, f"peers.{name}.bundle_url")
        token_file = raw_entry["token_file"]
        if token_file is not None:
            _validate_token_file(token_file, f"peers.{name}.token_file")
        raw_ids = raw_entry["key_ids"]
        if not isinstance(raw_ids, list):
            raise KeyRingError(f"peers.{name}.key_ids: must be an array")
        seen = set()
        key_ids = []
        for item in raw_ids:
            if not isinstance(item, str) or not KEY_ID_RE.fullmatch(item):
                raise KeyRingError(f"peers.{name}.key_ids: invalid key id")
            if item in seen:
                raise KeyRingError(f"peers.{name}.key_ids: duplicate key id: {item}")
            if item not in keys:
                raise KeyRingError(f"peers.{name}.key_ids: unknown key id: {item}")
            seen.add(item)
            key_ids.append(item)
        peers[name] = {
            "inbox_url": inbox_url,
            "bundle_url": bundle_url,
            "token_file": token_file,
            "key_ids": key_ids,
        }
    peers = {name: peers[name] for name in sorted(peers)}

    local_key_id = obj["local_key_id"]
    if local_key_id is not None:
        if not isinstance(local_key_id, str) or not KEY_ID_RE.fullmatch(local_key_id):
            raise KeyRingError("registry.local_key_id: invalid key id")
        if local_key_id not in keys:
            raise KeyRingError(f"registry.local_key_id: unknown key id: {local_key_id}")
        if keys[local_key_id]["status"] != "active":
            raise KeyRingError(
                f"registry.local_key_id: key is not active: {local_key_id}"
            )

    return {
        "version": REGISTRY_VERSION,
        "local_peer": local_peer,
        "local_key_id": local_key_id,
        "keys": keys,
        "peers": peers,
    }


def _ensure_config_dir(root) -> Path:
    base = config_dir(root)
    try:
        base.mkdir(parents=True, exist_ok=True)
        os.chmod(base, 0o700)
    except OSError:
        raise KeyRingError(f"cannot prepare config directory: {base}") from None
    return base


def _ensure_keys_dir(root) -> Path:
    base = _ensure_config_dir(root)
    target = base / "keys"
    if target.is_symlink():
        raise KeyRingError(f"keys directory must not be a symbolic link: {target}")
    try:
        target.mkdir(exist_ok=True)
        os.chmod(target, 0o700)
    except OSError:
        raise KeyRingError(f"cannot prepare keys directory: {target}") from None
    return target


def _write_atomic(path: Path, data: bytes, *, replace: bool, what: str) -> None:
    parent = path.parent
    fd = -1
    tmp_path = None
    try:
        fd, tmp = tempfile.mkstemp(
            prefix=f".{path.name}.", suffix=".tmp", dir=str(parent)
        )
        tmp_path = Path(tmp)
        os.fchmod(fd, 0o600)
        handle = os.fdopen(fd, "wb")
        fd = -1
        with handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if replace:
            os.replace(tmp_path, path)
            tmp_path = None
        else:
            try:
                os.link(tmp_path, path)
            except FileExistsError:
                raise KeyRingError(f"{what}: file already exists") from None
            except OSError:
                raise KeyRingError(f"{what}: cannot write file") from None
    except KeyRingError:
        raise
    except OSError:
        raise KeyRingError(f"{what}: cannot write file") from None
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


def load_registry(root) -> dict:
    """Load and validate the peer key registry; a missing file is empty."""
    path = registry_path(root)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        return _empty_registry()
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise KeyRingError("registry: must be a regular file") from None
        raise KeyRingError("registry: cannot read registry file") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeyRingError("registry: must be a regular file")
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise KeyRingError("registry: must have mode 0600")
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            raw = handle.read()
    except KeyRingError:
        raise
    except OSError:
        raise KeyRingError("registry: cannot read registry file") from None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise KeyRingError("registry: not valid UTF-8") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        raise KeyRingError("registry: invalid JSON") from None
    return _validate_registry(data)


def save_registry(root, registry) -> None:
    """Validate and atomically write the registry with mode 0600."""
    normalized = _validate_registry(registry)
    try:
        data = (
            json.dumps(
                normalized, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False
            )
            + "\n"
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise KeyRingError("registry: cannot serialize registry") from None
    base = _ensure_config_dir(root)
    _write_atomic(base / "peers.json", data, replace=True, what="registry file")


def key_fingerprint(key_bytes) -> str:
    """Return ``sha256:`` plus the first 16 lowercase hex characters."""
    if not isinstance(key_bytes, (bytes, bytearray)) or not key_bytes:
        raise KeyRingError("key bytes must be non-empty bytes")
    digest = hashlib.sha256(bytes(key_bytes)).hexdigest()
    return "sha256:" + digest[:16]


def _created_at(now) -> str:
    if now is None:
        return _format_utc(datetime.now(timezone.utc))
    if isinstance(now, datetime):
        try:
            return _format_utc(now)
        except (ValueError, OverflowError):
            raise KeyRingError("now: invalid timestamp") from None
    if isinstance(now, str):
        try:
            parsed = _parse_iso(now, "now")
        except FederationError as exc:
            raise KeyRingError(str(exc)) from None
        return _format_utc(parsed)
    raise KeyRingError("now: must be a datetime or UTC timestamp string")


def _apply_new_key(reg: dict, key_id: str, created_at: str, peer, local: bool) -> str | None:
    key_peer = peer
    if local:
        local_peer = reg["local_peer"]
        if key_peer is not None:
            if local_peer is None:
                reg["local_peer"] = key_peer
            elif local_peer != key_peer:
                raise KeyRingError("local key peer does not match local_peer")
        elif local_peer is not None:
            key_peer = local_peer
    reg["keys"][key_id] = {
        "status": "active",
        "created_at": created_at,
        "peer": key_peer,
    }
    if peer is not None:
        if peer not in reg["peers"]:
            reg["peers"][peer] = {
                "inbox_url": None,
                "bundle_url": None,
                "token_file": None,
                "key_ids": [],
            }
        ids = reg["peers"][peer]["key_ids"]
        if key_id not in ids:
            reg["peers"][peer]["key_ids"] = sorted(ids + [key_id])
    if local:
        reg["local_key_id"] = key_id
    return key_peer


def _write_key_file(root, key_id: str, data: bytes) -> Path:
    kd = _ensure_keys_dir(root)
    dest = kd / f"{key_id}.key"
    if os.path.lexists(dest):
        raise KeyRingError(f"key file already exists: {key_id}")
    _write_atomic(dest, data, replace=False, what=f"key file {key_id} ({dest})")
    return dest


def _key_summary(root, key_id: str, entry: dict, data: bytes) -> dict:
    return {
        "id": key_id,
        "status": entry["status"],
        "created_at": entry["created_at"],
        "peer": entry["peer"],
        "fingerprint": key_fingerprint(data),
        "file": str(key_path(root, key_id)),
    }


def generate_key(
    root, key_id, *, peer=None, local=False, now=None
) -> dict:
    """Generate and register a new local shared key; never returns key bytes."""
    _validate_key_id(key_id)
    if peer is not None:
        _validate_peer_name(peer)
    created_at = _created_at(now)
    reg = load_registry(root)
    if key_id in reg["keys"]:
        raise KeyRingError(f"key already exists: {key_id}")
    dest = key_path(root, key_id)
    if os.path.lexists(dest):
        raise KeyRingError(f"key file already exists: {key_id}")
    new_reg = copy.deepcopy(reg)
    _apply_new_key(new_reg, key_id, created_at, peer, bool(local))
    data = secrets.token_hex(32).encode("ascii")
    _write_key_file(root, key_id, data)
    try:
        save_registry(root, new_reg)
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return _key_summary(root, key_id, new_reg["keys"][key_id], data)


def _read_source_key(source_path) -> bytes:
    try:
        src = Path(source_path)
    except TypeError:
        raise KeyRingError("source key file path is invalid") from None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = -1
    try:
        fd = os.open(os.fspath(src), flags)
    except FileNotFoundError:
        raise KeyRingError(f"source key file not found: {src}") from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise KeyRingError(f"source key file must be a regular file: {src}") from None
        raise KeyRingError(f"cannot read source key file: {src}") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeyRingError(f"source key file must be a regular file: {src}")
        if st.st_size == 0:
            raise KeyRingError(f"source key file is empty: {src}")
        if st.st_size > MAX_KEY_BYTES:
            raise KeyRingError(
                f"source key file is too large (maximum {MAX_KEY_BYTES} bytes): {src}"
            )
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            data = handle.read(MAX_KEY_BYTES + 1)
        if not data:
            raise KeyRingError(f"source key file is empty: {src}")
        if len(data) > MAX_KEY_BYTES:
            raise KeyRingError(
                f"source key file is too large (maximum {MAX_KEY_BYTES} bytes): {src}"
            )
        return data
    except KeyRingError:
        raise
    except OSError:
        raise KeyRingError(f"cannot read source key file: {src}") from None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass


def import_key(
    root, key_id, source_path, *, peer=None, local=False, now=None
) -> dict:
    """Copy an existing shared key file into the keyring unchanged."""
    _validate_key_id(key_id)
    if peer is not None:
        _validate_peer_name(peer)
    created_at = _created_at(now)
    reg = load_registry(root)
    if key_id in reg["keys"]:
        raise KeyRingError(f"key already exists: {key_id}")
    dest = key_path(root, key_id)
    if os.path.lexists(dest):
        raise KeyRingError(f"key file already exists: {key_id}")
    data = _read_source_key(source_path)
    new_reg = copy.deepcopy(reg)
    _apply_new_key(new_reg, key_id, created_at, peer, bool(local))
    _write_key_file(root, key_id, data)
    try:
        save_registry(root, new_reg)
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return _key_summary(root, key_id, new_reg["keys"][key_id], data)


def rotate_key(root, new_key_id, *, now=None) -> dict:
    """Create a new local key and retire the previous local key."""
    _validate_key_id(new_key_id)
    created_at = _created_at(now)
    reg = load_registry(root)
    old_id = reg["local_key_id"]
    if old_id is None:
        raise KeyRingError("no local key configured")
    if new_key_id == old_id or new_key_id in reg["keys"]:
        raise KeyRingError(f"key already exists: {new_key_id}")
    dest = key_path(root, new_key_id)
    if os.path.lexists(dest):
        raise KeyRingError(f"key file already exists: {new_key_id}")
    new_reg = copy.deepcopy(reg)
    new_reg["keys"][old_id]["status"] = "retired"
    key_peer = new_reg["local_peer"]
    new_reg["keys"][new_key_id] = {
        "status": "active",
        "created_at": created_at,
        "peer": key_peer,
    }
    new_reg["local_key_id"] = new_key_id
    data = secrets.token_hex(32).encode("ascii")
    _write_key_file(root, new_key_id, data)
    try:
        save_registry(root, new_reg)
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return _key_summary(root, new_key_id, new_reg["keys"][new_key_id], data)


def revoke_key(root, key_id) -> dict:
    """Mark a non-local key as revoked; revoked keys fail all resolution."""
    _validate_key_id(key_id)
    reg = load_registry(root)
    if key_id == reg["local_key_id"]:
        raise KeyRingError(f"cannot revoke local key: {key_id}")
    entry = reg["keys"].get(key_id)
    if entry is None:
        raise KeyRingError(f"unknown key id: {key_id}")
    try:
        fingerprint = key_fingerprint(_read_key_bytes(root, key_id))
    except KeyRingError:
        fingerprint = None
    new_reg = copy.deepcopy(reg)
    new_reg["keys"][key_id]["status"] = "revoked"
    save_registry(root, new_reg)
    return {
        "id": key_id,
        "status": "revoked",
        "created_at": entry["created_at"],
        "peer": entry["peer"],
        "fingerprint": fingerprint,
    }


def _read_secret_file(path: Path, what: str, *, max_bytes: int | None) -> bytes:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = -1
    try:
        fd = os.open(os.fspath(path), flags)
    except FileNotFoundError:
        raise KeyRingError(f"{what}: file not found") from None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR):
            raise KeyRingError(f"{what}: must be a regular file") from None
        raise KeyRingError(f"{what}: cannot read file") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise KeyRingError(f"{what}: must be a regular file")
        if stat.S_IMODE(st.st_mode) != 0o600:
            raise KeyRingError(f"{what}: must have mode 0600")
        if st.st_size == 0:
            raise KeyRingError(f"{what}: file is empty")
        if max_bytes is not None and st.st_size > max_bytes:
            raise KeyRingError(f"{what}: file is too large")
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            data = handle.read() if max_bytes is None else handle.read(max_bytes + 1)
        if not data:
            raise KeyRingError(f"{what}: file is empty")
        if max_bytes is not None and len(data) > max_bytes:
            raise KeyRingError(f"{what}: file is too large")
        return data
    except KeyRingError:
        raise
    except OSError:
        raise KeyRingError(f"{what}: cannot read file") from None
    finally:
        if fd != -1:
            try:
                os.close(fd)
            except OSError:
                pass


def _read_key_bytes(root, key_id: str) -> bytes:
    path = key_path(root, key_id)
    try:
        base_resolved = config_dir(root).resolve(strict=True)
        parent_resolved = path.parent.resolve(strict=True)
    except OSError:
        pass
    else:
        if not parent_resolved.is_relative_to(base_resolved):
            raise KeyRingError(
                f"key {key_id}: keys directory escapes federation config"
            )
    return _read_secret_file(
        path, f"key {key_id} ({path})", max_bytes=MAX_KEY_BYTES
    )


def resolve_key(root, key_id) -> bytes:
    """Return key bytes for an active or retired registered key."""
    _validate_key_id(key_id)
    reg = load_registry(root)
    entry = reg["keys"].get(key_id)
    if entry is None:
        raise KeyRingError(f"unknown key id: {key_id}")
    if entry["status"] == "revoked":
        raise KeyRingError(f"key is revoked: {key_id}")
    return _read_key_bytes(root, key_id)


def _token_bytes(root, peer: str, entry: dict) -> bytes:
    token_file = entry["token_file"]
    if token_file is None:
        raise KeyRingError(f"peer token not configured: {peer}")
    base = config_dir(root)
    try:
        base_resolved = base.resolve(strict=True)
    except OSError:
        raise KeyRingError(f"token file not found for peer {peer}: {token_file}") from None
    candidate = base / token_file
    try:
        resolved = candidate.resolve(strict=True)
    except FileNotFoundError:
        raise KeyRingError(f"token file not found for peer {peer}: {token_file}") from None
    except OSError:
        raise KeyRingError(
            f"token file cannot be resolved for peer {peer}: {token_file}"
        ) from None
    if not resolved.is_relative_to(base_resolved):
        raise KeyRingError(
            f"token file escapes federation config for peer {peer}: {token_file}"
        )
    return _read_secret_file(
        resolved, f"token file {token_file} (peer {peer})", max_bytes=None
    )


def resolve_token(root, peer) -> bytes:
    """Return the bearer token bytes configured for a peer."""
    _validate_peer_name(peer)
    reg = load_registry(root)
    entry = reg["peers"].get(peer)
    if entry is None:
        raise KeyRingError(f"unknown peer: {peer}")
    return _token_bytes(root, peer, entry)


def inbound_peer_tokens(root) -> dict:
    """Return ``{peer: token_bytes}`` for peers with a token file set."""
    reg = load_registry(root)
    tokens = {}
    for name in sorted(reg["peers"]):
        entry = reg["peers"][name]
        if entry["token_file"] is not None:
            tokens[name] = _token_bytes(root, name, entry)
    return tokens


def peer_config(root, peer) -> dict:
    """Return a copy of the normalized registry entry for one peer."""
    _validate_peer_name(peer)
    reg = load_registry(root)
    entry = reg["peers"].get(peer)
    if entry is None:
        raise KeyRingError(f"unknown peer: {peer}")
    return copy.deepcopy(entry)


def validate_bundle_with_ring(root, bundle, *, expected_peer=None) -> dict:
    """Validate a key-id signed bundle against the local peer keyring."""
    if not isinstance(bundle, Mapping):
        raise FederationError("bundle must be an object")
    auth = bundle.get("auth")
    if not isinstance(auth, Mapping):
        raise FederationError("bundle.auth: signed bundle with auth.key_id is required")
    key_id = auth.get("key_id")
    if not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
        raise FederationError(
            "bundle.auth.key_id: must be 1 to 48 letters, digits, dots, "
            "underscores or hyphens, starting with a letter or digit"
        )
    reg = load_registry(root)
    entry = reg["keys"].get(key_id)
    if entry is None:
        raise KeyRingError(f"unknown key id: {key_id}")
    if entry["status"] == "revoked":
        raise KeyRingError(f"key is revoked: {key_id}")
    if expected_peer is not None:
        if not isinstance(expected_peer, str) or not PEER_RE.fullmatch(expected_peer):
            raise KeyRingError("expected_peer: invalid peer name")
        peer_entry = reg["peers"].get(expected_peer)
        if peer_entry is None:
            raise KeyRingError(f"unknown peer: {expected_peer}")
        bundle_peer = bundle.get("peer")
        if not isinstance(bundle_peer, str) or not PEER_RE.fullmatch(bundle_peer):
            raise FederationError("bundle.peer: must be a peer name")
        if bundle_peer != expected_peer:
            raise KeyRingError(
                f"bundle peer does not match expected peer: {expected_peer}"
            )
        allowed_ids = peer_entry["key_ids"]
        if allowed_ids and key_id not in allowed_ids:
            raise KeyRingError(
                f"key id is not listed for peer {expected_peer}: {key_id}"
            )
    key = _read_key_bytes(root, key_id)
    validated = validate_bundle(bundle, key=key)
    auth_out = validated.get("auth")
    if not isinstance(auth_out, dict) or auth_out.get("key_id") != key_id:
        raise KeyRingError(f"validated bundle auth key id mismatch: {key_id}")
    return validated


def status_report(root) -> dict:
    """Return a redacted keyring and peer status report."""
    reg = load_registry(root)
    keys = []
    for key_id in sorted(reg["keys"]):
        entry = reg["keys"][key_id]
        try:
            data = _read_key_bytes(root, key_id)
            fingerprint = key_fingerprint(data)
            has_file = True
        except KeyRingError:
            fingerprint = None
            has_file = False
        keys.append(
            {
                "id": key_id,
                "status": entry["status"],
                "created_at": entry["created_at"],
                "peer": entry["peer"],
                "fingerprint": fingerprint,
                "has_file": has_file,
            }
        )
    peers = []
    for name in sorted(reg["peers"]):
        entry = reg["peers"][name]
        peers.append(
            {
                "name": name,
                "inbox_url": entry["inbox_url"],
                "bundle_url": entry["bundle_url"],
                "token_configured": entry["token_file"] is not None,
                "key_ids": sorted(entry["key_ids"]),
            }
        )
    return {
        "local_peer": reg["local_peer"],
        "local_key_id": reg["local_key_id"],
        "keys": keys,
        "peers": peers,
    }


__all__ = [
    "KeyRingError",
    "KEY_STATUSES",
    "MAX_KEY_BYTES",
    "REGISTRY_VERSION",
    "config_dir",
    "registry_path",
    "keys_dir",
    "key_path",
    "load_registry",
    "save_registry",
    "key_fingerprint",
    "generate_key",
    "import_key",
    "rotate_key",
    "revoke_key",
    "resolve_key",
    "resolve_token",
    "inbound_peer_tokens",
    "peer_config",
    "validate_bundle_with_ring",
    "status_report",
]
