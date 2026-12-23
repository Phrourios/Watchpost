"""Stage 6 network transport for federation bundles.

Push and pull sanitized, HMAC-signed federation bundles over loopback or
TLS-protected links. Requests carry a peer bearer token, redirects are refused,
responses are size capped and content-type checked, and errors never include
token or authorization values.
"""

from __future__ import annotations

import http.client
import json
import math
import socket
import ssl
import urllib.error
import urllib.request
from collections.abc import Mapping
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from . import federation, federation_keys, store
from .federation import DEFAULT_ENTITY_TYPES, FederationError
from .federation_keys import KeyRingError
from .schema import DOMAINS

__all__ = [
    "TransportError",
    "MAX_BUNDLE_BYTES",
    "MAX_RESPONSE_BYTES",
    "DEFAULT_TIMEOUT",
    "push_bundle",
    "fetch_bundle",
    "export_and_push",
    "status_summary",
    "resolve_bundle_key",
]

MAX_BUNDLE_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES = 128 * 1024
DEFAULT_TIMEOUT = 10.0
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 60.0


class TransportError(ValueError):
    """Raised when transport configuration, a request or a response fails."""


def _is_loopback_host(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        import ipaddress

        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _validate_url(value, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise TransportError(f"{field}: invalid URL")
    if any(
        ch.isspace() or ch == "\\" or ord(ch) < 32 or 127 <= ord(ch) <= 159
        for ch in value
    ):
        raise TransportError(f"{field}: invalid URL")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise TransportError(f"{field}: invalid URL") from None
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise TransportError(f"{field}: URL must use http or https with a host")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise TransportError(f"{field}: URL must not include user information")
    try:
        host = parts.hostname
        port = parts.port
    except ValueError:
        raise TransportError(f"{field}: invalid URL") from None
    if not host:
        raise TransportError(f"{field}: URL must include a host")
    if port is not None and not 1 <= port <= 65535:
        raise TransportError(f"{field}: invalid port")
    if parts.scheme == "http" and not _is_loopback_host(host):
        raise TransportError(
            f"{field}: plain http is allowed only on loopback; use https for remote peers"
        )
    return value


def _validate_timeout(timeout) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise TransportError(
            f"timeout must be a number between {MIN_TIMEOUT:g} and {MAX_TIMEOUT:g} seconds"
        )
    value = float(timeout)
    if not math.isfinite(value) or not MIN_TIMEOUT <= value <= MAX_TIMEOUT:
        raise TransportError(
            f"timeout must be between {MIN_TIMEOUT:g} and {MAX_TIMEOUT:g} seconds"
        )
    return value


def _clean_reason(reason) -> str:
    if reason is None:
        return ""
    text = "".join(
        ch for ch in str(reason) if 32 <= ord(ch) < 127
    )
    return text[:160]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise TransportError(f"redirect refused: HTTP {code}")


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
    )


def _token_text(token) -> str:
    if isinstance(token, str):
        data = token.encode("utf-8", errors="strict")
    elif isinstance(token, (bytes, bytearray)):
        data = bytes(token)
    else:
        raise TransportError("peer token must be bytes")
    if not data:
        raise TransportError("peer token is empty")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise TransportError("peer token is not valid UTF-8") from None
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in text):
        raise TransportError("peer token contains invalid characters")
    return text


def _peer_cfg(root, peer) -> Mapping:
    try:
        cfg = federation_keys.peer_config(root, peer)
    except KeyRingError as exc:
        raise TransportError(str(exc) or "peer configuration error") from None
    except OSError:
        raise TransportError("peer configuration is unreadable") from None
    if not isinstance(cfg, Mapping):
        raise TransportError("peer configuration is invalid")
    return cfg


def _resolve_token(root, peer) -> bytes:
    try:
        token = federation_keys.resolve_token(root, peer)
    except KeyRingError as exc:
        raise TransportError(str(exc) or "peer token unavailable") from None
    except OSError:
        raise TransportError("peer token is unreadable") from None
    if not isinstance(token, (bytes, bytearray, str)):
        raise TransportError("peer token is invalid")
    return token


def _bundle_bytes(bundle) -> bytes:
    if not isinstance(bundle, Mapping):
        raise TransportError("bundle must be an object")
    try:
        return json.dumps(
            bundle,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise TransportError("bundle is not valid JSON") from None


def _read_json_response(resp, max_bytes: int, label: str):
    ctype = resp.headers.get("Content-Type", "")
    media = ctype.split(";", 1)[0].strip().lower()
    if media != "application/json":
        raise TransportError(f"{label} response must have Content-Type application/json")
    declared_raw = resp.headers.get("Content-Length")
    if declared_raw is not None:
        try:
            declared = int(declared_raw.strip())
        except ValueError:
            declared = None
        if declared is not None and declared > max_bytes:
            raise TransportError(f"{label} response exceeds maximum size")
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise TransportError(f"{label} response exceeds maximum size")
    if not data:
        raise TransportError(f"{label} response is empty")
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise TransportError(f"{label} response is not valid JSON") from None


def _request(url, *, method, data, token, timeout, max_bytes, label):
    headers = {"Accept": "application/json", "User-Agent": "watchpost-federation"}
    if token is not None:
        headers["Authorization"] = "Bearer " + _token_text(token)
    if data is not None:
        headers["Content-Type"] = "application/json"
    try:
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
    except ValueError:
        raise TransportError("invalid request URL") from None
    try:
        with _opener().open(request, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 0))
            if status < 200 or status > 299:
                raise TransportError(f"request failed: HTTP {status}")
            parsed = _read_json_response(resp, max_bytes, label)
    except TransportError:
        raise
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        try:
            exc.close()
        except Exception:
            pass
        raise TransportError(f"request failed: HTTP {code}") from None
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, (TimeoutError, socket.timeout)):
            raise TransportError("request timed out") from None
        if isinstance(reason, ssl.SSLError):
            raise TransportError("TLS error") from None
        detail = _clean_reason(reason)
        if detail:
            raise TransportError(f"request failed: {detail}") from None
        raise TransportError("request failed") from None
    except (TimeoutError, socket.timeout):
        raise TransportError("request timed out") from None
    except ssl.SSLError:
        raise TransportError("TLS error") from None
    except http.client.HTTPException:
        raise TransportError("request failed: invalid HTTP response") from None
    except (OSError, ValueError):
        raise TransportError("request failed") from None
    return status, parsed


def push_bundle(root, peer, bundle, *, timeout=DEFAULT_TIMEOUT, now=None) -> dict:
    """POST one signed bundle to a configured peer inbox."""
    timeout_value = _validate_timeout(timeout)
    payload = _bundle_bytes(bundle)
    if len(payload) > MAX_BUNDLE_BYTES:
        raise TransportError("bundle exceeds maximum size")
    cfg = _peer_cfg(root, peer)
    url = _validate_url(cfg.get("inbox_url"), "peer inbox_url")
    token = _resolve_token(root, peer)
    status, parsed = _request(
        url,
        method="POST",
        data=payload,
        token=token,
        timeout=timeout_value,
        max_bytes=MAX_RESPONSE_BYTES,
        label="peer",
    )
    if not isinstance(parsed, dict):
        raise TransportError("peer response must be a JSON object")
    return {"status": status, "response": parsed}


def resolve_bundle_key(root, validated, peer=None, original=None) -> bytes:
    """Resolve the registry key that authenticated a validated bundle."""
    key_id = None
    auth = validated.get("auth") if isinstance(validated, Mapping) else None
    if isinstance(auth, Mapping):
        key_id = auth.get("key_id")
    if key_id is None and isinstance(original, Mapping):
        raw_auth = original.get("auth")
        if isinstance(raw_auth, Mapping):
            key_id = raw_auth.get("key_id")
    if key_id is None and peer is not None:
        try:
            cfg = federation_keys.peer_config(root, peer)
        except KeyRingError as exc:
            raise TransportError(str(exc) or "peer configuration error") from None
        except OSError:
            raise TransportError("peer configuration is unreadable") from None
        key_ids = cfg.get("key_ids") if isinstance(cfg, Mapping) else None
        if isinstance(key_ids, (list, tuple)) and len(key_ids) == 1:
            key_id = key_ids[0]
    if not isinstance(key_id, str) or not key_id:
        raise TransportError("bundle auth key id is missing")
    try:
        key = federation_keys.resolve_key(root, key_id)
    except KeyRingError as exc:
        raise TransportError(str(exc) or "bundle key unavailable") from None
    except OSError:
        raise TransportError("bundle key is unreadable") from None
    if not isinstance(key, (bytes, bytearray)) or not key:
        raise TransportError("bundle key is invalid")
    return bytes(key)


def fetch_bundle(root, peer, *, timeout=DEFAULT_TIMEOUT, now=None) -> dict:
    """GET a peer bundle, verify it with the key ring and import to quarantine."""
    timeout_value = _validate_timeout(timeout)
    cfg = _peer_cfg(root, peer)
    url = _validate_url(cfg.get("bundle_url"), "peer bundle_url")
    token = None
    if cfg.get("token_file"):
        token = _resolve_token(root, peer)
    _status, bundle = _request(
        url,
        method="GET",
        data=None,
        token=token,
        timeout=timeout_value,
        max_bytes=MAX_BUNDLE_BYTES,
        label="peer",
    )
    if not isinstance(bundle, dict):
        raise TransportError("bundle response must be a JSON object")
    try:
        validated = federation_keys.validate_bundle_with_ring(
            root, bundle, expected_peer=peer
        )
    except (KeyRingError, FederationError) as exc:
        raise TransportError(str(exc) or "bundle validation failed") from None
    if not isinstance(validated, Mapping):
        raise TransportError("bundle validation failed")
    if validated.get("peer") != peer:
        raise TransportError("bundle peer does not match the requested peer")
    auth = validated.get("auth")
    if not isinstance(auth, Mapping):
        raise TransportError("bundle is not authenticated")
    key = resolve_bundle_key(root, validated, peer=peer, original=bundle)
    try:
        result = federation.import_bundle(root, validated, key=key, received_at=now)
    except (FederationError, KeyRingError) as exc:
        raise TransportError(str(exc) or "bundle import failed") from None
    except OSError:
        raise TransportError("bundle import failed") from None
    if not isinstance(result, Mapping):
        raise TransportError("bundle import failed")
    return {
        "peer": validated["peer"],
        "count": result["count"],
        "added": result["added"],
        "updated": result["updated"],
        "inbox_total": result["inbox_total"],
        "authenticated": True,
    }


def _load_events(root) -> list:
    path = Path(root) / "data" / "events.jsonl"
    if not path.exists():
        raise TransportError("data/events.jsonl: file not found")
    try:
        events, _rejected = store.read_jsonl(path)
    except OSError:
        raise TransportError("data/events.jsonl: cannot read events file") from None
    return events


def _select_events(events, *, source, category, domain, since_dt, until_dt) -> list:
    selected = []
    for event in events:
        if source is not None and event.get("source") != source:
            continue
        if category is not None and event.get("category") != category:
            continue
        if domain is not None and event.get("domain") != domain:
            continue
        if since_dt is not None or until_dt is not None:
            try:
                ts_dt = federation._parse_iso(event.get("ts"), "ts")
            except FederationError:
                continue
            if since_dt is not None and ts_dt < since_dt:
                continue
            if until_dt is not None and ts_dt > until_dt:
                continue
        selected.append(event)
    return selected


def _require_active_key(registry: Mapping, key_id: str) -> None:
    keys = registry.get("keys")
    if not isinstance(keys, Mapping):
        return
    if key_id not in keys:
        raise TransportError(f"local key id is not in the registry: {key_id}")
    entry = keys[key_id]
    if isinstance(entry, Mapping):
        status = entry.get("status")
        if isinstance(status, str) and status.strip().lower() != "active":
            raise TransportError(f"local key id is not active: {key_id}")
        if entry.get("active") is False:
            raise TransportError(f"local key id is not active: {key_id}")
        if entry.get("revoked") is True:
            raise TransportError(f"local key id is not active: {key_id}")


def _utc_now() -> str:
    now = datetime.now(timezone.utc)
    return (
        f"{now.year:04d}-{now.month:02d}-{now.day:02d}"
        f"T{now.hour:02d}:{now.minute:02d}:{now.second:02d}Z"
    )


def export_and_push(
    root,
    peer,
    *,
    source=None,
    since=None,
    until=None,
    category=None,
    domain=None,
    all_public=False,
    entity_type=None,
    include_tags=False,
    include_titles=False,
    include_location=False,
    timeout=DEFAULT_TIMEOUT,
    generated_at=None,
) -> dict:
    """Build a signed bundle from stored events and push it to a peer."""
    timeout_value = _validate_timeout(timeout)
    if not (
        all_public
        or source is not None
        or since is not None
        or until is not None
        or category is not None
        or domain is not None
    ):
        raise TransportError(
            "specify at least one selector (--source, --since, --until, --category, "
            "--domain) or --all-public"
        )
    if source is not None and (not isinstance(source, str) or not source.strip()):
        raise TransportError("--source must not be empty")
    if category is not None and (not isinstance(category, str) or not category.strip()):
        raise TransportError("--category must not be empty")
    if domain is not None and domain not in DOMAINS:
        raise TransportError("--domain must be one of cyber, geo, net, sensor")
    try:
        since_dt = federation._parse_iso(since, "--since") if since is not None else None
        until_dt = federation._parse_iso(until, "--until") if until is not None else None
    except FederationError as exc:
        raise TransportError(str(exc)) from None

    events = _load_events(root)
    selected = _select_events(
        events,
        source=source,
        category=category,
        domain=domain,
        since_dt=since_dt,
        until_dt=until_dt,
    )

    try:
        registry = federation_keys.load_registry(root)
    except KeyRingError as exc:
        raise TransportError(str(exc) or "registry error") from None
    except OSError:
        raise TransportError("registry is unreadable") from None
    if not isinstance(registry, Mapping):
        raise TransportError("registry is invalid")
    local_peer = registry.get("local_peer")
    local_key_id = registry.get("local_key_id")
    if not isinstance(local_peer, str) or not local_peer:
        raise TransportError("registry local_peer is missing")
    if not isinstance(local_key_id, str) or not local_key_id:
        raise TransportError("registry local_key_id is missing")
    _require_active_key(registry, local_key_id)
    try:
        key = federation_keys.resolve_key(root, local_key_id)
    except KeyRingError as exc:
        raise TransportError(str(exc) or "local key unavailable") from None
    except OSError:
        raise TransportError("local key is unreadable") from None

    if generated_at is None:
        generated = _utc_now()
    elif isinstance(generated_at, datetime):
        generated = federation._format_utc(generated_at)
    else:
        generated = generated_at

    if entity_type is None:
        entity_types = DEFAULT_ENTITY_TYPES
    elif isinstance(entity_type, str):
        entity_types = (entity_type,)
    else:
        try:
            entity_types = tuple(entity_type)
        except TypeError:
            raise TransportError(
                "entity_type must be a collection of entity type names"
            ) from None

    try:
        bundle = federation.build_bundle(
            selected,
            peer=local_peer,
            generated_at=generated,
            entity_types=entity_types,
            include_tags=bool(include_tags),
            include_titles=bool(include_titles),
            include_location=bool(include_location),
            key=key,
            key_id=local_key_id,
        )
    except FederationError as exc:
        raise TransportError(str(exc)) from None

    pushed = push_bundle(root, peer, bundle, timeout=timeout_value, now=generated)
    return {
        "peer": peer,
        "count": bundle["count"],
        "status": pushed["status"],
        "response": pushed["response"],
        "key_id": local_key_id,
    }


def status_summary(root) -> dict:
    """Return registry status plus a local key active check, without secrets."""
    try:
        report = federation_keys.status_report(root)
    except KeyRingError as exc:
        raise TransportError(str(exc) or "registry error") from None
    except OSError:
        raise TransportError("registry is unreadable") from None
    if not isinstance(report, Mapping):
        raise TransportError("status report is invalid")
    summary = dict(report)

    local_peer = summary.get("local_peer")
    local_key_id = summary.get("local_key_id")
    try:
        registry = federation_keys.load_registry(root)
    except (KeyRingError, OSError):
        registry = None
    if isinstance(registry, Mapping):
        if not isinstance(local_peer, str):
            local_peer = registry.get("local_peer")
        if not isinstance(local_key_id, str):
            local_key_id = registry.get("local_key_id")

    local_key_active = False
    if isinstance(registry, Mapping) and isinstance(local_key_id, str) and local_key_id:
        try:
            _require_active_key(registry, local_key_id)
            federation_keys.resolve_key(root, local_key_id)
            local_key_active = True
        except (TransportError, KeyRingError, OSError):
            local_key_active = False
    summary["local_key_active"] = local_key_active
    if "local_key_id" not in summary and isinstance(local_key_id, str):
        summary["local_key_id"] = local_key_id
    if "local_peer" not in summary and isinstance(local_peer, str):
        summary["local_peer"] = local_peer
    return summary
