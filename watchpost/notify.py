"""Push notifications: webhook routes, alert collection, state and delivery.

The board stays pull-only; this module turns selected board results into push
alerts for three triggers:

- ``new_kev_match``: a KEV hit with at least one matched asset. Private
  events (``priv`` true) never leave the box.
- ``asset_criticality_changed``: an inventory asset changed criticality
  against the state baseline. The first run seeds the baseline silently.
- ``feed_silent``: a feed row is at or past the silence threshold or was
  never pulled. One alert per silence episode; recovery clears the state so
  a later silence alerts again.

Routes live in ``feeds/notify.json`` or are auto-detected from standard
environment variables. Env fields hold variable NAMES, never secret values.
Delivery is an HTTPS POST through an injectable transport so tests stay
offline. URLs and tokens are secrets: they are never logged, returned in
results or written to state. Errors are sanitized to exception class names
and HTTP status codes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .store import write_text_atomic

__all__ = [
    "NotifyError",
    "TRIGGERS",
    "ROUTE_KINDS",
    "DEFAULT_LOOKBACK_HOURS",
    "DEFAULT_SILENT_MINUTES",
    "load_routes",
    "route_status",
    "load_state",
    "prune_state",
    "collect_alerts",
    "format_message",
    "deliver_alert",
    "run_notify",
]

TRIGGERS = ("new_kev_match", "asset_criticality_changed", "feed_silent")
_TRIGGER_ORDER = {name: index for index, name in enumerate(TRIGGERS)}
ROUTE_KINDS = ("ntfy", "matrix", "discord", "slack")
DEFAULT_LOOKBACK_HOURS = 168
DEFAULT_SILENT_MINUTES = 360
STATE_VERSION = 1
STATE_PRUNE_DAYS = 90
REQUEST_TIMEOUT = 15
MAX_MESSAGE_CHARS = 4000
MAX_DISCORD_CHARS = 2000
MAX_SLACK_CHARS = 4000
MAX_TOP_IMPACTED = 5

ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
ROUTE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")

# Standard environment variable names used for auto-detection and as the
# defaults for Matrix routes.
ENV_NTFY_URL = "WATCHPOST_NTFY_URL"
ENV_NTFY_TOKEN = "WATCHPOST_NTFY_TOKEN"
ENV_DISCORD_WEBHOOK = "WATCHPOST_DISCORD_WEBHOOK"
ENV_SLACK_WEBHOOK = "WATCHPOST_SLACK_WEBHOOK"
ENV_MATRIX_HOMESERVER = "WATCHPOST_MATRIX_HOMESERVER"
ENV_MATRIX_ROOM = "WATCHPOST_MATRIX_ROOM"
ENV_MATRIX_TOKEN = "WATCHPOST_MATRIX_TOKEN"

_CONFIG_TOP_KEYS = {"routes", "lookback_hours", "silent_minutes"}
_ROUTE_KEYS = {
    "id",
    "kind",
    "url_env",
    "token_env",
    "homeserver_env",
    "room_env",
    "events",
    "enabled",
}


class NotifyError(ValueError):
    """Configuration, board or state problem with a sanitized message."""


def _parse_ts(value):
    """Parse an ISO timestamp to an aware UTC datetime, or None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        return None
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _parse_now(now):
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        moment = now
    else:
        moment = _parse_ts(str(now))
        if moment is None:
            raise NotifyError(f"invalid --now timestamp: {now}")
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _check_env_name(name, where: str) -> str:
    if not isinstance(name, str) or not ENV_NAME_RE.fullmatch(name):
        raise NotifyError(f"notify config: {where} is not a safe env var name")
    return name


def _check_int_setting(value, where: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise NotifyError(f"notify config: {where} must be an integer")
    if not low <= value <= high:
        raise NotifyError(f"notify config: {where} must be {low}..{high}")
    return value


def _normalize_route(raw, where: str) -> dict:
    if not isinstance(raw, dict):
        raise NotifyError(f"notify config: {where} is not an object")
    unknown = sorted(set(raw) - _ROUTE_KEYS)
    if unknown:
        raise NotifyError(f"notify config: {where} has unknown key: {unknown[0]}")
    ident = raw.get("id")
    if not isinstance(ident, str) or not ROUTE_ID_RE.fullmatch(ident):
        raise NotifyError(f"notify config: {where} id must be a lowercase slug")
    kind = raw.get("kind")
    if kind not in ROUTE_KINDS:
        raise NotifyError(f"notify config: {where} kind must be one of {','.join(ROUTE_KINDS)}")
    route = {
        "id": ident,
        "kind": kind,
        "url_env": None,
        "token_env": None,
        "homeserver_env": None,
        "room_env": None,
        "events": list(TRIGGERS),
        "enabled": True,
    }
    if "url_env" in raw and raw["url_env"] is not None:
        route["url_env"] = _check_env_name(raw["url_env"], f"{where} url_env")
    if "token_env" in raw and raw["token_env"] is not None:
        route["token_env"] = _check_env_name(raw["token_env"], f"{where} token_env")
    if "homeserver_env" in raw and raw["homeserver_env"] is not None:
        route["homeserver_env"] = _check_env_name(raw["homeserver_env"], f"{where} homeserver_env")
    if "room_env" in raw and raw["room_env"] is not None:
        route["room_env"] = _check_env_name(raw["room_env"], f"{where} room_env")
    if kind == "matrix":
        route["homeserver_env"] = route["homeserver_env"] or ENV_MATRIX_HOMESERVER
        route["room_env"] = route["room_env"] or ENV_MATRIX_ROOM
        route["token_env"] = route["token_env"] or ENV_MATRIX_TOKEN
    elif kind in ("ntfy", "discord", "slack") and not route["url_env"]:
        raise NotifyError(f"notify config: {where} kind {kind} needs url_env")
    events = raw.get("events")
    if events is not None:
        if not isinstance(events, (list, tuple)):
            raise NotifyError(f"notify config: {where} events must be a list")
        cleaned = []
        for item in events:
            if item not in TRIGGERS:
                raise NotifyError(f"notify config: {where} has unknown event: {item}")
            if item not in cleaned:
                cleaned.append(item)
        route["events"] = cleaned
    enabled = raw.get("enabled")
    if enabled is not None:
        if not isinstance(enabled, bool):
            raise NotifyError(f"notify config: {where} enabled must be a boolean")
        route["enabled"] = enabled
    return route


def _autodetect_routes(env) -> list[dict]:
    """Build routes from standard env var names. No config file required."""
    routes = []
    if (env.get(ENV_NTFY_URL) or "").strip():
        routes.append({
            "id": "env-ntfy",
            "kind": "ntfy",
            "url_env": ENV_NTFY_URL,
            "token_env": ENV_NTFY_TOKEN,
            "homeserver_env": None,
            "room_env": None,
            "events": list(TRIGGERS),
            "enabled": True,
        })
    if any((env.get(name) or "").strip() for name in
           (ENV_MATRIX_HOMESERVER, ENV_MATRIX_ROOM, ENV_MATRIX_TOKEN)):
        routes.append({
            "id": "env-matrix",
            "kind": "matrix",
            "url_env": None,
            "token_env": ENV_MATRIX_TOKEN,
            "homeserver_env": ENV_MATRIX_HOMESERVER,
            "room_env": ENV_MATRIX_ROOM,
            "events": list(TRIGGERS),
            "enabled": True,
        })
    if (env.get(ENV_DISCORD_WEBHOOK) or "").strip():
        routes.append({
            "id": "env-discord",
            "kind": "discord",
            "url_env": ENV_DISCORD_WEBHOOK,
            "token_env": None,
            "homeserver_env": None,
            "room_env": None,
            "events": list(TRIGGERS),
            "enabled": True,
        })
    if (env.get(ENV_SLACK_WEBHOOK) or "").strip():
        routes.append({
            "id": "env-slack",
            "kind": "slack",
            "url_env": ENV_SLACK_WEBHOOK,
            "token_env": None,
            "homeserver_env": None,
            "room_env": None,
            "events": list(TRIGGERS),
            "enabled": True,
        })
    return routes


def load_routes(config_path, env) -> tuple[dict, list[dict], str | None]:
    """Return ``(settings, routes, config_path_used)``.

    ``config_path`` None or a missing file auto-detects routes from the
    standard environment variables. A present file is validated strictly.
    """
    settings = {
        "lookback_hours": DEFAULT_LOOKBACK_HOURS,
        "silent_minutes": DEFAULT_SILENT_MINUTES,
    }
    if config_path is None:
        return settings, _autodetect_routes(env), None
    path = Path(config_path)
    if not path.is_file():
        return settings, _autodetect_routes(env), None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise NotifyError(f"cannot read notify config: {type(exc).__name__}") from None
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        raise NotifyError(f"notify config is not valid JSON: {path}") from None
    if not isinstance(obj, dict):
        raise NotifyError("notify config must be a JSON object")
    unknown = sorted(set(obj) - _CONFIG_TOP_KEYS)
    if unknown:
        raise NotifyError(f"notify config: unknown key: {unknown[0]}")
    if "lookback_hours" in obj:
        settings["lookback_hours"] = _check_int_setting(
            obj["lookback_hours"], "lookback_hours", 1, 8760)
    if "silent_minutes" in obj:
        settings["silent_minutes"] = _check_int_setting(
            obj["silent_minutes"], "silent_minutes", 1, 43200)
    raw_routes = obj.get("routes")
    if not isinstance(raw_routes, list):
        raise NotifyError("notify config: routes must be a list")
    routes = []
    seen = set()
    for index, raw in enumerate(raw_routes):
        route = _normalize_route(raw, f"routes[{index}]")
        if route["id"] in seen:
            raise NotifyError(f"notify config: duplicate route id: {route['id']}")
        seen.add(route["id"])
        routes.append(route)
    return settings, routes, str(path)


def _required_env(route: dict) -> list[str]:
    if route["kind"] == "matrix":
        return [route["homeserver_env"], route["room_env"], route["token_env"]]
    return [route["url_env"]]


def route_status(route: dict, env) -> dict:
    """Public route view: id, kind, enabled, active, events, missing names."""
    missing = [name for name in _required_env(route) if not (env.get(name) or "").strip()]
    return {
        "id": route["id"],
        "kind": route["kind"],
        "enabled": route["enabled"],
        "active": bool(route["enabled"] and not missing),
        "events": list(route["events"]),
        "missing": missing,
    }


def _default_state() -> dict:
    return {
        "version": STATE_VERSION,
        "sent": {},
        "asset_baseline": {},
        "silent_active": [],
        "asset_names": {},
    }


def load_state(path) -> dict:
    """Read notification state tolerantly: missing or corrupt reads as empty."""
    state = _default_state()
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return state
    except OSError:
        return state
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        return state
    if not isinstance(obj, dict):
        return state
    raw_sent = obj.get("sent")
    if isinstance(raw_sent, dict):
        for alert_id, per_route in raw_sent.items():
            if not isinstance(alert_id, str) or not isinstance(per_route, dict):
                continue
            cleaned = {}
            for route_id, ts in per_route.items():
                if isinstance(route_id, str) and _parse_ts(ts) is not None:
                    cleaned[route_id] = ts
            if cleaned:
                state["sent"][alert_id] = cleaned
    raw_baseline = obj.get("asset_baseline")
    if isinstance(raw_baseline, dict):
        for asset_id, criticality in raw_baseline.items():
            if (isinstance(asset_id, str) and isinstance(criticality, int)
                    and not isinstance(criticality, bool) and 1 <= criticality <= 5):
                state["asset_baseline"][asset_id] = criticality
    raw_active = obj.get("silent_active")
    if isinstance(raw_active, list):
        state["silent_active"] = sorted({item for item in raw_active if isinstance(item, str)})
    raw_names = obj.get("asset_names")
    if isinstance(raw_names, dict):
        state["asset_names"] = {
            key: value for key, value in raw_names.items()
            if isinstance(key, str) and isinstance(value, str)
        }
    return state


def prune_state(state: dict, now: datetime) -> dict:
    """Drop sent entries older than STATE_PRUNE_DAYS; return a new state."""
    cutoff = now - timedelta(days=STATE_PRUNE_DAYS)
    pruned = dict(state)
    sent = {}
    for alert_id, per_route in state["sent"].items():
        kept = {}
        for route_id, ts in per_route.items():
            moment = _parse_ts(ts)
            if moment is not None and moment >= cutoff:
                kept[route_id] = ts
        if kept:
            sent[alert_id] = kept
    pruned["sent"] = sent
    return pruned


def _str(value, default="") -> str:
    return value if isinstance(value, str) else default


def _int(value, default=0) -> int:
    if isinstance(value, bool):
        return default
    return value if isinstance(value, int) else default


def _kev_alert(hit: dict, priv_by_id: dict, cutoff: datetime, now: datetime,
               names: dict) -> dict | None:
    hit_id = _str(hit.get("id"))
    if not hit_id or not hit.get("is_kev"):
        return None
    if priv_by_id.get(hit_id, True):
        return None
    moment = _parse_ts(hit.get("ts"))
    if moment is None or not (cutoff <= moment <= now):
        return None
    matches = []
    for row in hit.get("matches") or []:
        if not isinstance(row, dict):
            continue
        asset_id = _str(row.get("asset_id"))
        if not asset_id:
            continue
        matches.append({
            "asset_id": asset_id,
            "name": _str(row.get("name")) or names.get(asset_id, asset_id),
            "criticality": _int(row.get("criticality")),
            "rule": _str(row.get("rule")),
            "confidence": row.get("confidence")
            if isinstance(row.get("confidence"), (int, float)) else 0.0,
        })
    if not matches:
        return None
    matches.sort(key=lambda row: (-row["confidence"], row["asset_id"]))
    asset_ids = sorted({row["asset_id"] for row in matches})
    digest = hashlib.sha256(",".join(asset_ids).encode("utf-8")).hexdigest()[:16]
    blast = hit.get("blast_radius") if isinstance(hit.get("blast_radius"), dict) else {}
    impacted = []
    for row in blast.get("impacted") or []:
        if not isinstance(row, dict):
            continue
        asset_id = _str(row.get("asset_id"))
        if not asset_id:
            continue
        impacted.append({
            "asset_id": asset_id,
            "name": names.get(asset_id, asset_id),
            "criticality": _int(row.get("criticality")),
            "depth": _int(row.get("depth")),
        })
    impacted.sort(key=lambda row: (-row["criticality"], row["depth"], row["asset_id"]))
    return {
        "id": f"new_kev_match:{hit_id}:{digest}",
        "trigger": "new_kev_match",
        "title": "Watchpost KEV match",
        "priority": 5 if any(row["criticality"] >= 4 for row in matches) else 4,
        "meta": {
            "event_id": hit_id,
            "title": _str(hit.get("title")),
            "ts": _str(hit.get("ts")),
            "matches": matches,
            "affected_count": _int(blast.get("affected_count"), len(matches)),
            "critical_affected": _int(blast.get("critical_affected")),
            "max_depth": _int(blast.get("max_depth")),
            "top_impacted": impacted[:MAX_TOP_IMPACTED],
        },
    }


def _criticality_alerts(board: dict, state: dict, names: dict) -> tuple[list[dict], dict]:
    baseline = state["asset_baseline"]
    alerts = []
    plan_baseline = {}
    changes = []
    for asset in board.get("assets") or []:
        if not isinstance(asset, dict):
            continue
        asset_id = _str(asset.get("id"))
        if not asset_id:
            continue
        name = _str(asset.get("name"))
        criticality = _int(asset.get("criticality"))
        names[asset_id] = name
        if asset_id not in baseline:
            plan_baseline[asset_id] = criticality  # added: silent seed
        elif baseline[asset_id] != criticality:
            old = baseline[asset_id]
            alert_id = f"asset_criticality_changed:{asset_id}:{old}->{criticality}"
            changes.append({
                "asset_id": asset_id,
                "alert_id": alert_id,
                "old": old,
                "new": criticality,
            })
            alerts.append({
                "id": alert_id,
                "trigger": "asset_criticality_changed",
                "title": "Watchpost criticality change",
                "priority": 5 if criticality >= 4 else 4,
                "meta": {"asset_id": asset_id, "name": name, "old": old, "new": criticality},
            })
        else:
            plan_baseline[asset_id] = criticality
    removed = sorted(set(baseline) - set(names))
    return alerts, {"baseline": plan_baseline, "changes": changes, "removed": removed}


def _feed_alerts(board: dict, state: dict, settings: dict) -> tuple[list[dict], dict]:
    threshold = settings["silent_minutes"]
    active = set(state["silent_active"])
    alerts = []
    plan = {"silent_add": [], "silent_clear": []}
    for feed in board.get("feeds") or []:
        if not isinstance(feed, dict):
            continue
        feed_id = _str(feed.get("id"))
        if not feed_id:
            continue
        age = feed.get("ageMin")
        age = age if isinstance(age, int) and not isinstance(age, bool) else None
        silent = age is None or age >= threshold
        if silent and feed_id not in active:
            plan["silent_add"].append(feed_id)
            alerts.append({
                "id": f"feed_silent:{feed_id}",
                "trigger": "feed_silent",
                "title": "Watchpost feed silent",
                "priority": 4,
                "meta": {
                    "feed_id": feed_id,
                    "feed_name": _str(feed.get("name")) or feed_id,
                    "age_min": age,
                    "threshold": threshold,
                },
            })
        elif not silent and feed_id in active:
            plan["silent_clear"].append(feed_id)
    return alerts, plan


def collect_alerts(board: dict, state: dict, now: datetime,
                   settings: dict) -> tuple[list[dict], dict]:
    """Return ``(alerts, plan)`` for one board and state snapshot.

    ``plan`` describes the state updates a caller must apply after delivery:
    baseline seeding and changes, silent feed activation and clearing. It
    never mutates ``state``.
    """
    if not isinstance(board, dict):
        raise NotifyError("board payload must be a JSON object")
    names = {}
    for asset in board.get("assets") or []:
        if isinstance(asset, dict):
            asset_id = _str(asset.get("id"))
            if asset_id:
                names[asset_id] = _str(asset.get("name"))
    priv_by_id = {}
    for item in board.get("items") or []:
        if isinstance(item, dict):
            item_id = _str(item.get("id"))
            if item_id:
                priv_by_id[item_id] = bool(item.get("priv", True))
    cutoff = now - timedelta(hours=settings["lookback_hours"])
    alerts = []
    for hit in board.get("hits") or []:
        if not isinstance(hit, dict):
            continue
        alert = _kev_alert(hit, priv_by_id, cutoff, now, names)
        if alert is not None:
            alerts.append(alert)
    crit_alerts, crit_plan = _criticality_alerts(board, state, names)
    alerts.extend(crit_alerts)
    feed_alerts, feed_plan = _feed_alerts(board, state, settings)
    alerts.extend(feed_alerts)
    alerts.sort(key=lambda alert: (_TRIGGER_ORDER[alert["trigger"]], alert["id"]))
    plan = {
        "names": names,
        "crit_baseline": crit_plan["baseline"],
        "crit_changes": crit_plan["changes"],
        "crit_removed": crit_plan["removed"],
        "silent_add": sorted(feed_plan["silent_add"]),
        "silent_clear": sorted(feed_plan["silent_clear"]),
    }
    return alerts, plan


def _clip(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 3].rstrip() + "..."


def format_message(alert: dict) -> str:
    """Plain short text for one alert: no HTML, no private data."""
    meta = alert.get("meta") if isinstance(alert.get("meta"), dict) else {}
    trigger = alert.get("trigger", "")
    lines = []
    if trigger == "new_kev_match":
        lines.append(f"KEV match: {_str(meta.get('title')) or _str(meta.get('event_id'))}")
        lines.append(f"Event: {_str(meta.get('event_id'))}  Time: {_str(meta.get('ts'))}")
        matches = meta.get("matches") or []
        lines.append(f"Matched assets ({len(matches)}):")
        for row in matches:
            lines.append(
                f"- {_str(row.get('name')) or _str(row.get('asset_id'))} "
                f"({_str(row.get('asset_id'))}) criticality {_int(row.get('criticality'))}, "
                f"rule {_str(row.get('rule'))}, confidence {row.get('confidence', 0)}"
            )
        affected = _int(meta.get("affected_count"))
        critical = _int(meta.get("critical_affected"))
        depth = _int(meta.get("max_depth"))
        line = f"Blast radius: {affected} assets affected, {critical} critical, max depth {depth}"
        lines.append(line)
        top = meta.get("top_impacted") or []
        if top:
            parts = [f"{_str(row.get('name')) or _str(row.get('asset_id'))} "
                     f"(criticality {_int(row.get('criticality'))})" for row in top]
            lines.append("Top impacted: " + ", ".join(parts))
    elif trigger == "asset_criticality_changed":
        name = _str(meta.get("name")) or _str(meta.get("asset_id"))
        asset_id = _str(meta.get("asset_id"))
        lines.append(f"Asset criticality changed: {name} ({asset_id})")
        lines.append(f"Criticality: {_int(meta.get('old'))} -> {_int(meta.get('new'))}")
    elif trigger == "feed_silent":
        lines.append(f"Feed silent: {_str(meta.get('feed_name'))} ({_str(meta.get('feed_id'))})")
        age = meta.get("age_min")
        if age is None:
            lines.append("Last pull: never")
        else:
            lines.append(f"Last pull: {_int(age)} minutes ago")
        lines.append(f"Threshold: {_int(meta.get('threshold'))} minutes")
    else:
        lines.append("Watchpost alert")
    return _clip("\n".join(line for line in lines if line), MAX_MESSAGE_CHARS)


def _ascii_title(title: str) -> str:
    safe = title.encode("ascii", "ignore").decode("ascii").strip()
    return safe[:200] or "Watchpost alert"


def _escape_slack(text: str) -> str:
    """Escape Slack control characters so feed text cannot mention anyone.

    ``&`` is replaced first so the ``&`` introduced by ``&lt;``/``&gt;`` is not
    double-escaped. This neutralizes ``<!channel>``, ``<!here>`` and ``<@..>``
    syntax coming from untrusted titles.
    """
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _build_request(route: dict, alert: dict, env: dict) -> tuple[str, str, dict, bytes]:
    """Build (method, url, headers, body) for one route and alert."""
    text = format_message(alert)
    kind = route["kind"]
    if kind == "ntfy":
        url = (env.get(route["url_env"]) or "").strip()
        headers = {
            "Title": _ascii_title(alert.get("title", "Watchpost alert")),
            "Priority": str(alert.get("priority", 4)),
            "Content-Type": "text/plain; charset=utf-8",
        }
        token = (env.get(route.get("token_env") or "") or "").strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return "POST", url, headers, text.encode("utf-8")
    if kind == "discord":
        url = (env.get(route["url_env"]) or "").strip()
        # allowed_mentions parse [] keeps @everyone/@here and role/user mentions
        # in untrusted feed titles from pinging anyone; the text is kept as-is.
        body = json.dumps({"content": _clip(text, MAX_DISCORD_CHARS),
                           "allowed_mentions": {"parse": []}},
                          ensure_ascii=False).encode("utf-8")
        return "POST", url, {"Content-Type": "application/json"}, body
    if kind == "slack":
        url = (env.get(route["url_env"]) or "").strip()
        # Escape first, then clip, so the sent text never exceeds the Slack
        # limit and control characters cannot form <!channel>/<!here> mentions.
        body = json.dumps({"text": _clip(_escape_slack(text), MAX_SLACK_CHARS)},
                          ensure_ascii=False).encode("utf-8")
        return "POST", url, {"Content-Type": "application/json"}, body
    if kind == "matrix":
        homeserver = (env.get(route["homeserver_env"]) or "").strip().rstrip("/")
        room = (env.get(route["room_env"]) or "").strip()
        token = (env.get(route["token_env"]) or "").strip()
        txn = "wp" + hashlib.sha256(_str(alert.get("id")).encode("utf-8")).hexdigest()[:20]
        url = (f"{homeserver}/_matrix/client/v3/rooms/{urllib.parse.quote(room, safe='')}"
               f"/send/m.room.message/{txn}")
        body = json.dumps({"msgtype": "m.text", "body": text}, ensure_ascii=False).encode("utf-8")
        return "POST", url, {"Authorization": f"Bearer {token}",
                             "Content-Type": "application/json"}, body
    raise NotifyError(f"unknown route kind: {kind}")


def _http_transport(method: str, url: str, headers: dict, data: bytes, timeout: int):
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.status, response.read(4096)


def deliver_alert(route: dict, alert: dict, transport, env: dict,
                  timeout: int = REQUEST_TIMEOUT) -> dict:
    """Deliver one alert through one route; never expose URLs or tokens."""
    base = {"route_id": route["id"], "kind": route["kind"], "alert_id": alert.get("id", "")}
    missing = [name for name in _required_env(route) if not (env.get(name) or "").strip()]
    if missing:
        return {**base, "ok": False, "status": None,
                "error": "missing_env:" + ",".join(missing)}
    try:
        method, url, headers, body = _build_request(route, alert, env)
    except NotifyError as exc:
        return {**base, "ok": False, "status": None, "error": str(exc)}
    try:
        status, _body = transport(method, url, headers, body, timeout)
    except urllib.error.HTTPError as exc:
        code = exc.code if isinstance(exc.code, int) else 0
        return {**base, "ok": False, "status": code, "error": f"HTTPError:{code}"}
    except Exception as exc:  # sanitize: class name only, never the message
        return {**base, "ok": False, "status": None, "error": type(exc).__name__}
    ok = isinstance(status, int) and 200 <= status < 300
    return {
        **base,
        "ok": ok,
        "status": status if isinstance(status, int) else None,
        "error": None if ok else f"HTTPError:{status}",
    }


def _load_board(root: Path) -> dict:
    board_path = root / "data" / "board.json"
    try:
        text = board_path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise NotifyError(f"board file not found: {board_path}") from None
    except OSError as exc:
        raise NotifyError(f"cannot read board file: {type(exc).__name__}") from None
    try:
        board = json.loads(text)
    except json.JSONDecodeError:
        raise NotifyError(f"board file is not valid JSON: {board_path}") from None
    if not isinstance(board, dict):
        raise NotifyError("board payload is not a JSON object")
    return board


def _disk_state_matches(path: Path, new_state: dict) -> bool:
    """True when the file on disk already parses to new_state."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return False
    try:
        return json.loads(text) == new_state
    except json.JSONDecodeError:
        return False


def run_notify(root=".", now=None, dry_run=False, env=None, transport=None,
               config_path=None) -> dict:
    """Collect alerts, deliver them and advance state. Returns the result dict.

    Dry runs never deliver and never write state. With no active routes a
    normal run reports the alerts and exits with status ``error`` without
    touching state.
    """
    env = dict(os.environ) if env is None else dict(env)
    moment = _parse_now(now)
    root = Path(root)
    board = _load_board(root)
    if config_path is None:
        config_path = root / "feeds" / "notify.json"
    settings, routes, used_config = load_routes(config_path, env)
    state_path = root / "data" / "notifications" / "state.json"
    state = prune_state(load_state(state_path), moment)
    alerts, plan = collect_alerts(board, state, moment, settings)
    statuses = [route_status(route, env) for route in routes]
    result = {
        "schema": "watchpost-notify/1",
        "now": _iso(moment),
        "config_path": used_config,
        "dry_run": bool(dry_run),
        "routes": statuses,
        "alerts": alerts,
        "deliveries": [],
        "skipped": [],
        "failures": [],
        "state_path": str(state_path),
        "state_changed": False,
        "status": "ok",
    }
    if dry_run:
        return result
    active = [route for route, status in zip(routes, statuses) if status["active"]]
    if not active:
        result["status"] = "error"
        result["error"] = "no active routes; nothing sent, state untouched"
        return result
    transport = transport or _http_transport
    new_sent = {alert_id: dict(per_route) for alert_id, per_route in state["sent"].items()}
    for alert in alerts:
        for route in active:
            if alert["trigger"] not in route["events"]:
                continue
            if new_sent.get(alert["id"], {}).get(route["id"]):
                result["skipped"].append({
                    "route_id": route["id"], "alert_id": alert["id"],
                    "reason": "already_sent",
                })
                continue
            outcome = deliver_alert(route, alert, transport, env)
            if outcome["ok"]:
                new_sent.setdefault(alert["id"], {})[route["id"]] = _iso(moment)
                result["deliveries"].append({
                    "route_id": outcome["route_id"], "alert_id": outcome["alert_id"],
                    "status": outcome["status"],
                })
            else:
                result["failures"].append(outcome)
    # Active route ids subscribed to each trigger. A state change advances
    # only when every subscribed route holds the alert in new_sent (already
    # sent or delivered this run), so a failed route is retried next run while
    # a succeeded route is skipped. With no subscribed route the change
    # advances silently so it does not repeat forever.
    subscribed = {
        trigger: {route["id"] for route in active if trigger in route["events"]}
        for trigger in TRIGGERS
    }
    # Advance baseline: unchanged and added assets always; a changed asset
    # advances only when its alert reached every subscribed route.
    current_ids = set(plan["names"])
    new_baseline = {
        asset_id: criticality
        for asset_id, criticality in state["asset_baseline"].items()
        if asset_id in current_ids
    }
    new_baseline.update(plan["crit_baseline"])
    crit_routes = subscribed["asset_criticality_changed"]
    for change in plan["crit_changes"]:
        sent_routes = set(new_sent.get(change["alert_id"], {}))
        if not crit_routes or crit_routes <= sent_routes:
            new_baseline[change["asset_id"]] = change["new"]
    # Feed silence: activate only when every subscribed route holds the alert
    # (or no route subscribes); clear on recovery. A subscribed route that
    # failed leaves the feed inactive so next run retries just that route.
    new_active = list(state["silent_active"])
    for feed_id in plan["silent_clear"]:
        if feed_id in new_active:
            new_active.remove(feed_id)
        new_sent.pop(f"feed_silent:{feed_id}", None)
    silent_routes = subscribed["feed_silent"]
    for feed_id in plan["silent_add"]:
        if feed_id in new_active:
            continue
        sent_routes = set(new_sent.get(f"feed_silent:{feed_id}", {}))
        if not silent_routes or silent_routes <= sent_routes:
            new_active.append(feed_id)
    new_active.sort()
    new_state = {
        "version": STATE_VERSION,
        "sent": new_sent,
        "asset_baseline": new_baseline,
        "silent_active": new_active,
        "asset_names": dict(plan["names"]),
    }
    result["state_changed"] = (
        new_state != state or not _disk_state_matches(state_path, new_state)
    )
    if result["state_changed"]:
        text = json.dumps(new_state, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        write_text_atomic(state_path, text)
    return result
