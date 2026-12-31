"""Deterministic PIR and Indicators & Warnings evaluation for Watchpost.

The operator declares standing Priority Intelligence Requirements (PIRs),
Specific Information Requirements (SIRs) and indicators in ``feeds/pirs.json``.
Each indicator is a deterministic rule over stored Watchpost data in
``data/board.json`` and the health lines under ``data/health/``. Every
indicator reports YES, NO or UNKNOWN, and every answer carries Admiralty
grades, evidence references and collection gaps. UNKNOWN is a real answer:
stale, offline or missing collection never becomes NO.

This module makes no accuracy or probability claim.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from .admiralty import AdmiraltyError, GradeTable, UNGRADED, load_admiralty
from .config import ConfigError, parse_checks, parse_feeds
from .schema import SchemaError, clean_text, normalize_ts
from .store import read_jsonl

PIR_API = "watchpost-pir/1"
PIR_CAVEAT = (
    "Deterministic rule evaluation of stored Watchpost data. "
    "No accuracy or probability claim."
)

STATUS_YES = "YES"
STATUS_NO = "NO"
STATUS_UNKNOWN = "UNKNOWN"

EVENT_DOMAINS = ("cyber", "geo", "net", "sensor")
DOMAINS = EVENT_DOMAINS + ("exposure", "verify", "feed_health")
EVENT_CATEGORIES = ("news", "vuln", "scene", "raw")
FINDING_LEVELS = ("info", "warning", "critical")
EXPOSURE_CHANGE_TYPES = (
    "dns_change", "ct_new", "header_change", "asn_change", "cert_status_change",
)
VERIFY_TLS_STATUSES = ("ok", "expiring", "expired", "error", "none", "unknown")
RESERVED_SOURCES = ("exposure", "verify")

MAX_PIRS = 64
MAX_SIRS_PER_PIR = 32
MAX_INDICATORS_PER_SIR = 64
MAX_REQUIRES = 64
MAX_LIST_ITEMS = 64
MAX_EVIDENCE = 50
MAX_TITLE_LEN = 200
MAX_QUESTION_LEN = 400
MAX_ID_LEN = 64

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SOURCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")


class PirError(ValueError):
    """Raised when PIR configuration or evaluation input is invalid."""


@dataclass(frozen=True)
class KindSpec:
    domains: tuple
    params: tuple
    needs_requires: bool


KIND_SPECS = {
    "event_match": KindSpec(
        EVENT_DOMAINS,
        ("domains", "categories", "sources", "tags", "entities", "assets",
         "has_assets", "min_hot", "min_count", "window_min"),
        True,
    ),
    "service_down": KindSpec(("net",), ("services",), True),
    "feed_silent": KindSpec(("feed_health",), ("feeds",), False),
    "exposure_change": KindSpec(("exposure",), ("types", "levels"), True),
    "exposure_finding": KindSpec(("exposure",), ("ids", "levels", "targets"), True),
    "verify_finding": KindSpec(("verify",), ("levels", "targets"), True),
    "verify_tls_status": KindSpec(("verify",), ("statuses", "targets"), True),
    "verify_reachability": KindSpec(("verify",), ("targets",), True),
}


@dataclass(frozen=True)
class Indicator:
    id: str
    domain: str
    title: str
    kind: str
    requires: tuple
    options: dict


@dataclass(frozen=True)
class Sir:
    id: str
    title: str
    question: str
    indicators: tuple


@dataclass(frozen=True)
class Pir:
    id: str
    priority: int
    title: str
    question: str
    sirs: tuple


@dataclass(frozen=True)
class SilenceConfig:
    stale_factor: int
    exposure_stale_min: int
    verify_stale_min: int


@dataclass(frozen=True)
class PirConfig:
    version: int
    name: str
    window_min: int
    elevation_window_min: int
    silence: SilenceConfig
    pirs: tuple

    def indicators(self):
        for pir in self.pirs:
            for sir in pir.sirs:
                for indicator in sir.indicators:
                    yield indicator


# ---------------------------------------------------------------- validation

def _err(filename: str, where: str, message: str) -> PirError:
    if where:
        return PirError(f"{filename}: {where}: {message}")
    return PirError(f"{filename}: {message}")


def _at(where: str, key: str) -> str:
    return key if not where else f"{where}.{key}"


def _expect_object(value, where, filename, allowed, required=()) -> dict:
    if not isinstance(value, dict):
        raise _err(filename, where, "must be an object")
    unknown = sorted(set(value) - set(allowed))
    if unknown:
        raise _err(filename, where, f"unknown key(s): {', '.join(unknown)}")
    for key in required:
        if key not in value:
            raise _err(filename, _at(where, key), "missing required key")
    return value


def _to_int(value, where, filename, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _err(filename, where, f"must be an integer {low}..{high}")
    if not low <= value <= high:
        raise _err(filename, where, f"must be an integer {low}..{high}")
    return value


def _to_bool(value, where, filename) -> bool:
    if not isinstance(value, bool):
        raise _err(filename, where, "must be a boolean")
    return value


def _to_text(value, where, filename, max_len: int, required: bool = True) -> str:
    if not isinstance(value, str):
        raise _err(filename, where, "must be a string")
    text = clean_text(value, max_len + 1)
    if required and not text:
        raise _err(filename, where, "must not be empty")
    if len(text) > max_len:
        raise _err(filename, where, f"must be at most {max_len} characters")
    return text


def _to_str_list(value, where, filename, allowed=None, max_items: int = MAX_LIST_ITEMS) -> tuple:
    if not isinstance(value, list):
        raise _err(filename, where, "must be an array of strings")
    if not value:
        raise _err(filename, where, "must not be empty")
    if len(value) > max_items:
        raise _err(filename, where, f"at most {max_items} items")
    out = []
    seen = set()
    for index, item in enumerate(value):
        item_where = f"{where}[{index}]"
        if not isinstance(item, str):
            raise _err(filename, item_where, "must be a string")
        text = clean_text(item, 128)
        if not text:
            raise _err(filename, item_where, "must not be empty")
        if allowed is not None and text not in allowed:
            raise _err(
                filename, item_where,
                f"must be one of {', '.join(allowed)}",
            )
        if text in seen:
            raise _err(filename, item_where, f"duplicate value: {text}")
        seen.add(text)
        out.append(text)
    return tuple(out)


def _to_requires(value, where, filename) -> tuple:
    if not isinstance(value, list):
        raise _err(filename, where, "must be an array of source ids")
    if len(value) > MAX_REQUIRES:
        raise _err(filename, where, f"at most {MAX_REQUIRES} source ids")
    out = []
    seen = set()
    for index, item in enumerate(value):
        item_where = f"{where}[{index}]"
        if not isinstance(item, str):
            raise _err(filename, item_where, "must be a string")
        text = item.strip()
        if not _SOURCE_RE.fullmatch(text):
            raise _err(filename, item_where, "invalid source id")
        if text in seen:
            raise _err(filename, item_where, f"duplicate source id: {text}")
        seen.add(text)
        out.append(text)
    return tuple(out)


def _claim_id(value, where, filename, seen: set) -> str:
    if not isinstance(value, str):
        raise _err(filename, where, "must be a string")
    text = value.strip()
    if not _ID_RE.fullmatch(text):
        raise _err(filename, where, "invalid id")
    if text in seen:
        raise _err(filename, where, f"duplicate id: {text}")
    seen.add(text)
    return text


def _opts_event_match(obj, where, filename) -> dict:
    out: dict = {}
    if "domains" in obj:
        out["domains"] = _to_str_list(
            obj["domains"], _at(where, "domains"), filename, allowed=EVENT_DOMAINS)
    if "categories" in obj:
        out["categories"] = _to_str_list(
            obj["categories"], _at(where, "categories"), filename,
            allowed=EVENT_CATEGORIES)
    for key in ("sources", "tags", "entities", "assets"):
        if key in obj:
            out[key] = _to_str_list(obj[key], _at(where, key), filename)
    if "has_assets" in obj:
        out["has_assets"] = _to_bool(obj["has_assets"], _at(where, "has_assets"), filename)
    if "min_hot" in obj:
        out["min_hot"] = _to_int(obj["min_hot"], _at(where, "min_hot"), filename, 0, 100)
    if "min_count" in obj:
        out["min_count"] = _to_int(
            obj["min_count"], _at(where, "min_count"), filename, 1, 1000)
    if "window_min" in obj:
        out["window_min"] = _to_int(
            obj["window_min"], _at(where, "window_min"), filename, 1, 43200)
    return out


def _opts_service_down(obj, where, filename) -> dict:
    out: dict = {}
    if "services" in obj:
        out["services"] = _to_str_list(
            obj["services"], _at(where, "services"), filename)
    return out


def _opts_feed_silent(obj, where, filename) -> dict:
    out: dict = {}
    if "feeds" in obj:
        out["feeds"] = _to_str_list(obj["feeds"], _at(where, "feeds"), filename)
    return out


def _opts_exposure_change(obj, where, filename) -> dict:
    out: dict = {}
    if "types" in obj:
        out["types"] = _to_str_list(
            obj["types"], _at(where, "types"), filename,
            allowed=EXPOSURE_CHANGE_TYPES)
    if "levels" in obj:
        out["levels"] = _to_str_list(
            obj["levels"], _at(where, "levels"), filename,
            allowed=FINDING_LEVELS)
    return out


def _opts_exposure_finding(obj, where, filename) -> dict:
    out: dict = {}
    if "ids" in obj:
        out["ids"] = _to_str_list(obj["ids"], _at(where, "ids"), filename)
    if "levels" in obj:
        out["levels"] = _to_str_list(
            obj["levels"], _at(where, "levels"), filename,
            allowed=FINDING_LEVELS)
    if "targets" in obj:
        out["targets"] = _to_str_list(obj["targets"], _at(where, "targets"), filename)
    return out


def _opts_verify_finding(obj, where, filename) -> dict:
    out: dict = {}
    if "levels" in obj:
        out["levels"] = _to_str_list(
            obj["levels"], _at(where, "levels"), filename,
            allowed=FINDING_LEVELS)
    if "targets" in obj:
        out["targets"] = _to_str_list(obj["targets"], _at(where, "targets"), filename)
    return out


def _opts_verify_tls_status(obj, where, filename) -> dict:
    out: dict = {}
    if "statuses" in obj:
        out["statuses"] = _to_str_list(
            obj["statuses"], _at(where, "statuses"), filename,
            allowed=VERIFY_TLS_STATUSES)
    if "targets" in obj:
        out["targets"] = _to_str_list(obj["targets"], _at(where, "targets"), filename)
    return out


def _opts_verify_reachability(obj, where, filename) -> dict:
    out: dict = {}
    if "targets" in obj:
        out["targets"] = _to_str_list(obj["targets"], _at(where, "targets"), filename)
    return out


_OPTION_PARSERS = {
    "event_match": _opts_event_match,
    "service_down": _opts_service_down,
    "feed_silent": _opts_feed_silent,
    "exposure_change": _opts_exposure_change,
    "exposure_finding": _opts_exposure_finding,
    "verify_finding": _opts_verify_finding,
    "verify_tls_status": _opts_verify_tls_status,
    "verify_reachability": _opts_verify_reachability,
}


def _parse_indicator(raw, where: str, filename: str, seen: set) -> Indicator:
    if not isinstance(raw, dict):
        raise _err(filename, where, "must be an object")
    for key in ("id", "domain", "title", "kind"):
        if key not in raw:
            raise _err(filename, _at(where, key), "missing required key")
    ident = _claim_id(raw["id"], _at(where, "id"), filename, seen)
    kind = raw["kind"]
    if not isinstance(kind, str) or kind not in KIND_SPECS:
        raise _err(filename, _at(where, "kind"), "unknown indicator kind")
    spec = KIND_SPECS[kind]
    allowed = {"id", "domain", "title", "kind", "requires"} | set(spec.params)
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise _err(
            filename, where,
            f"unknown key(s) for kind {kind}: {', '.join(unknown)}",
        )
    domain = raw["domain"]
    if not isinstance(domain, str) or domain not in DOMAINS:
        raise _err(filename, _at(where, "domain"), f"must be one of {', '.join(DOMAINS)}")
    if domain not in spec.domains:
        raise _err(
            filename, _at(where, "domain"),
            f"domain {domain} is not valid for kind {kind}",
        )
    title = _to_text(raw["title"], _at(where, "title"), filename, MAX_TITLE_LEN)
    requires = _to_requires(raw.get("requires", []), _at(where, "requires"), filename)
    if spec.needs_requires and not requires:
        raise _err(filename, _at(where, "requires"), "must list at least one source id")
    options = _OPTION_PARSERS[kind](raw, where, filename)
    return Indicator(ident, domain, title, kind, requires, options)


def _parse_sir(raw, where: str, filename: str, seen: set) -> Sir:
    _expect_object(raw, where, filename, ("id", "title", "question", "indicators"))
    for key in ("id", "title", "question", "indicators"):
        if key not in raw:
            raise _err(filename, _at(where, key), "missing required key")
    ident = _claim_id(raw["id"], _at(where, "id"), filename, seen)
    title = _to_text(raw["title"], _at(where, "title"), filename, MAX_TITLE_LEN)
    question = _to_text(
        raw["question"], _at(where, "question"), filename, MAX_QUESTION_LEN)
    indicators_raw = raw["indicators"]
    if not isinstance(indicators_raw, list) or not indicators_raw:
        raise _err(filename, _at(where, "indicators"), "must be a non-empty array")
    if len(indicators_raw) > MAX_INDICATORS_PER_SIR:
        raise _err(
            filename, _at(where, "indicators"),
            f"at most {MAX_INDICATORS_PER_SIR} indicators",
        )
    indicators = tuple(
        _parse_indicator(
            item, f"{_at(where, 'indicators')}[{index}]", filename, seen)
        for index, item in enumerate(indicators_raw)
    )
    return Sir(ident, title, question, indicators)


def _parse_pir(raw, where: str, filename: str, seen: set) -> Pir:
    _expect_object(raw, where, filename, ("id", "priority", "title", "question", "sirs"))
    for key in ("id", "priority", "title", "question", "sirs"):
        if key not in raw:
            raise _err(filename, _at(where, key), "missing required key")
    ident = _claim_id(raw["id"], _at(where, "id"), filename, seen)
    priority = _to_int(raw["priority"], _at(where, "priority"), filename, 1, 5)
    title = _to_text(raw["title"], _at(where, "title"), filename, MAX_TITLE_LEN)
    question = _to_text(
        raw["question"], _at(where, "question"), filename, MAX_QUESTION_LEN)
    sirs_raw = raw["sirs"]
    if not isinstance(sirs_raw, list) or not sirs_raw:
        raise _err(filename, _at(where, "sirs"), "must be a non-empty array")
    if len(sirs_raw) > MAX_SIRS_PER_PIR:
        raise _err(
            filename, _at(where, "sirs"), f"at most {MAX_SIRS_PER_PIR} SIRs")
    sirs = tuple(
        _parse_sir(item, f"{_at(where, 'sirs')}[{index}]", filename, seen)
        for index, item in enumerate(sirs_raw)
    )
    return Pir(ident, priority, title, question, sirs)


def parse_pir_config(text: str, filename: str = "feeds/pirs.json") -> PirConfig:
    """Validate feeds/pirs.json text and return the typed configuration."""
    try:
        raw = json.loads(text)
    except ValueError:
        raise PirError(f"{filename}: invalid JSON") from None
    _expect_object(
        raw, "", filename,
        ("version", "name", "window_min", "elevation", "silence", "pirs"),
        ("version", "pirs"),
    )
    if isinstance(raw["version"], bool) or raw["version"] != 1:
        raise _err(filename, "version", "must be 1")
    name = "Watchpost standing PIRs"
    if "name" in raw:
        name = _to_text(raw["name"], "name", filename, 120)
    window_min = 1440
    if "window_min" in raw:
        window_min = _to_int(raw["window_min"], "window_min", filename, 1, 43200)
    elevation_window = 60
    if "elevation" in raw:
        elevation = _expect_object(raw["elevation"], "elevation", filename, ("window_min",))
        if "window_min" in elevation:
            elevation_window = _to_int(
                elevation["window_min"], "elevation.window_min", filename, 1, 43200)
    stale_factor = 2
    exposure_stale_min = 1440
    verify_stale_min = 360
    if "silence" in raw:
        silence = _expect_object(
            raw["silence"], "silence", filename,
            ("stale_factor", "exposure_stale_min", "verify_stale_min"),
        )
        if "stale_factor" in silence:
            stale_factor = _to_int(
                silence["stale_factor"], "silence.stale_factor", filename, 1, 100)
        if "exposure_stale_min" in silence:
            exposure_stale_min = _to_int(
                silence["exposure_stale_min"], "silence.exposure_stale_min",
                filename, 1, 43200)
        if "verify_stale_min" in silence:
            verify_stale_min = _to_int(
                silence["verify_stale_min"], "silence.verify_stale_min",
                filename, 1, 43200)
    pirs_raw = raw["pirs"]
    if not isinstance(pirs_raw, list) or not pirs_raw:
        raise _err(filename, "pirs", "must be a non-empty array")
    if len(pirs_raw) > MAX_PIRS:
        raise _err(filename, "pirs", f"at most {MAX_PIRS} PIRs")
    seen: set = set()
    pirs = tuple(
        _parse_pir(item, f"pirs[{index}]", filename, seen)
        for index, item in enumerate(pirs_raw)
    )
    return PirConfig(
        version=1,
        name=name,
        window_min=window_min,
        elevation_window_min=elevation_window,
        silence=SilenceConfig(stale_factor, exposure_stale_min, verify_stale_min),
        pirs=pirs,
    )


def _read_text(root: Path, rel: str, required: bool, missing_message: str) -> str | None:
    path = root / rel
    try:
        return path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        if required:
            raise PirError(missing_message) from None
        return None
    except UnicodeDecodeError:
        raise PirError(f"{rel}: not valid UTF-8") from None
    except OSError:
        raise PirError(f"{rel}: cannot read file") from None


def load_pir_config(root) -> PirConfig:
    """Load and validate ``<root>/feeds/pirs.json``."""
    text = _read_text(
        Path(root), "feeds/pirs.json", True, "feeds/pirs.json: missing config file")
    return parse_pir_config(text)


def _load_grades(root: Path) -> GradeTable:
    try:
        return load_admiralty(root)
    except AdmiraltyError as exc:
        raise PirError(str(exc)) from None


def _load_checks(root: Path) -> dict:
    text = _read_text(root, "feeds/checks.txt", False, "")
    if text is None:
        return {}
    try:
        checks = parse_checks(text, "feeds/checks.txt")
    except ConfigError as exc:
        raise PirError(str(exc)) from None
    return {check.id: check for check in checks}


def _load_feeds_config(root: Path) -> dict:
    text = _read_text(root, "feeds/feeds.txt", False, "")
    if text is None:
        return {}
    try:
        feeds = parse_feeds(text, "feeds/feeds.txt")
    except ConfigError as exc:
        raise PirError(str(exc)) from None
    return {feed.id: feed for feed in feeds}


# ---------------------------------------------------------------- context

def _clock(value) -> datetime:
    return value.astimezone(timezone.utc).replace(microsecond=0)


def resolve_now(value) -> datetime:
    """Parse a now override the same way board.py does."""
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return _clock(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise PirError("now: empty timestamp")
        try:
            iso = normalize_ts(text)
        except SchemaError:
            raise PirError("now: invalid timestamp") from None
        return datetime.fromisoformat(iso.replace("Z", "+00:00"))
    raise PirError("now: must be an ISO timestamp string or datetime")


def _iso(dt: datetime) -> str:
    return _clock(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        iso = normalize_ts(value)
    except SchemaError:
        return None
    return datetime.fromisoformat(iso.replace("Z", "+00:00"))


def _age_min(now: datetime, then: datetime) -> int:
    return max(0, int(round((now - then).total_seconds() / 60)))


@dataclass(frozen=True)
class HealthRec:
    collector: str
    source: str
    fetched_at: str
    fetched_dt: datetime
    ok: bool
    result: str
    interval_min: object
    check: object


@dataclass
class EvalContext:
    root: Path
    now: datetime
    now_iso: str
    config: PirConfig
    grades: GradeTable
    board: dict
    board_generated_at: datetime
    items: list
    feeds: dict
    services: list
    exposure: dict
    verify: dict
    health: dict
    health_ok: dict
    checks: dict
    feeds_config: dict
    feed_name_to_id: dict
    feed_collectors: dict
    status_cache: dict = field(default_factory=dict)


def _validate_board(board, source: str = "data/board.json") -> tuple:
    if not isinstance(board, dict):
        raise PirError(f"{source}: must be a JSON object")
    for key in ("items", "feeds", "services"):
        if not isinstance(board.get(key), list):
            raise PirError(f"{source}: {key} must be a list")
    for key in ("exposure", "verify"):
        if not isinstance(board.get(key), dict):
            raise PirError(f"{source}: {key} must be an object")
    generated = _parse_ts(board.get("generated_at"))
    if generated is None:
        raise PirError(f"{source}: generated_at must be a timestamp")
    return board, generated


def _load_board(root: Path) -> tuple:
    path = root / "data" / "board.json"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise PirError(
            "data/board.json: missing; run python3 board.py --root . first") from None
    except UnicodeDecodeError:
        raise PirError("data/board.json: not valid UTF-8") from None
    except OSError:
        raise PirError("data/board.json: cannot read") from None
    try:
        board = json.loads(text)
    except ValueError:
        raise PirError("data/board.json: invalid JSON") from None
    return _validate_board(board)


def _load_health(root: Path) -> tuple:
    latest: dict = {}
    latest_ok: dict = {}
    hdir = root / "data" / "health"
    if not hdir.is_dir():
        return latest, latest_ok
    for path in sorted(hdir.glob("*.jsonl")):
        records, _rejected = read_jsonl(path)
        for rec in records:
            if not isinstance(rec, dict) or rec.get("kind") != "health":
                continue
            source = rec.get("source")
            if not isinstance(source, str) or not source.strip():
                continue
            fetched_dt = _parse_ts(rec.get("fetched_at"))
            if fetched_dt is None:
                continue
            source = source.strip()
            collector_raw = rec.get("collector")
            collector = collector_raw.strip() if isinstance(collector_raw, str) else ""
            result = rec.get("result") if isinstance(rec.get("result"), str) else ""
            interval = rec.get("interval_min")
            if isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0:
                interval = None
            check = rec.get("check") if isinstance(rec.get("check"), dict) else None
            item = HealthRec(
                collector=collector,
                source=source,
                fetched_at=_iso(fetched_dt),
                fetched_dt=fetched_dt,
                ok=rec.get("ok") is True,
                result=result,
                interval_min=interval,
                check=check,
            )
            key = (item.fetched_dt, collector)
            existing = latest.get(source)
            if existing is None or key >= (existing.fetched_dt, existing.collector):
                latest[source] = item
            if item.ok:
                existing_ok = latest_ok.get(source)
                if existing_ok is None or key >= (existing_ok.fetched_dt, existing_ok.collector):
                    latest_ok[source] = item
    return latest, latest_ok


def _load_context(root, now, board=None) -> EvalContext:
    root_path = Path(root)
    now_dt = resolve_now(now)
    config = load_pir_config(root_path)
    grades = _load_grades(root_path)
    if board is None:
        board, generated = _load_board(root_path)
    else:
        board, generated = _validate_board(board, "board")
    health, health_ok = _load_health(root_path)
    checks = _load_checks(root_path)
    feeds_config = _load_feeds_config(root_path)
    feeds: dict = {}
    for row in board["feeds"]:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            feeds[row["id"]] = row
    feed_name_to_id: dict = {}
    for feed_id, row in feeds.items():
        name = row.get("name")
        if isinstance(name, str) and name and name not in feed_name_to_id:
            feed_name_to_id[name] = feed_id
    feed_collectors: dict = {}
    for feed_id, feed in feeds_config.items():
        feed_collectors[feed_id] = "kev" if feed.kind == "kev" else "rss"
    for source, rec in health.items():
        if rec.collector and source in feeds:
            feed_collectors[source] = rec.collector
    return EvalContext(
        root=root_path,
        now=now_dt,
        now_iso=_iso(now_dt),
        config=config,
        grades=grades,
        board=board,
        board_generated_at=generated,
        items=board["items"],
        feeds=feeds,
        services=board["services"],
        exposure=board["exposure"],
        verify=board["verify"],
        health=health,
        health_ok=health_ok,
        checks=checks,
        feeds_config=feeds_config,
        feed_name_to_id=feed_name_to_id,
        feed_collectors=feed_collectors,
    )


# ---------------------------------------------------------------- source status

def _status(source, collector, state, last_seen, age, threshold, detail) -> dict:
    return {
        "source": source,
        "collector": collector,
        "state": state,
        "last_seen": last_seen,
        "age_min": age,
        "threshold_min": threshold,
        "detail": detail,
    }


def _compute_source_status(ctx: EvalContext, source_id: str) -> dict:
    now = ctx.now
    factor = ctx.config.silence.stale_factor
    if source_id == "exposure":
        report = ctx.exposure
        if not report.get("configured"):
            return _status(source_id, "exposure", "unconfigured", None, None, None,
                           "exposure collector is not configured")
        threshold = ctx.config.silence.exposure_stale_min
        dt = _parse_ts(report.get("snapshot_at"))
        if dt is None:
            return _status(source_id, "exposure", "offline", None, None, threshold,
                           "exposure has no stored snapshot")
        age = _age_min(now, dt)
        state = "stale" if age > threshold else "ok"
        detail = f"exposure snapshot is {age} min old (threshold {threshold} min)"
        return _status(source_id, "exposure", state, _iso(dt), age, threshold, detail)
    if source_id == "verify":
        report = ctx.verify
        if not report.get("configured"):
            return _status(source_id, "verify", "unconfigured", None, None, None,
                           "verify collector is not configured")
        threshold = ctx.config.silence.verify_stale_min
        dt = _parse_ts(report.get("run_at"))
        if dt is None:
            return _status(source_id, "verify", "offline", None, None, threshold,
                           "verify has no stored run")
        age = _age_min(now, dt)
        state = "stale" if age > threshold else "ok"
        detail = f"verify run is {age} min old (threshold {threshold} min)"
        return _status(source_id, "verify", state, _iso(dt), age, threshold, detail)
    feed_row = ctx.feeds.get(source_id)
    if feed_row is not None:
        rec = ctx.health.get(source_id)
        collector = (
            rec.collector if rec is not None and rec.collector
            else ctx.feed_collectors.get(source_id, "")
        )
        interval = feed_row.get("interval")
        if isinstance(interval, bool) or not isinstance(interval, int) or interval <= 0:
            interval = rec.interval_min if rec is not None and rec.interval_min else 15
        threshold = interval * factor
        if rec is not None:
            latest_failed = (not rec.ok) or rec.result in ("error", "down")
            dt = rec.fetched_dt
            last_seen = rec.fetched_at
        else:
            latest_failed = feed_row.get("health") == "err"
            dt = None
            age_row = feed_row.get("ageMin")
            if (
                isinstance(age_row, int)
                and not isinstance(age_row, bool)
                and age_row >= 0
            ):
                dt = ctx.board_generated_at - timedelta(minutes=age_row)
            last_seen = _iso(dt) if dt is not None else None
        if latest_failed:
            ok_rec = ctx.health_ok.get(source_id)
            ok_dt = ok_rec.fetched_dt if ok_rec is not None else None
            ok_seen = ok_rec.fetched_at if ok_rec is not None else None
            ok_age = _age_min(now, ok_dt) if ok_dt is not None else None
            return _status(
                source_id, collector, "offline", ok_seen, ok_age, threshold,
                f"feed {source_id} latest pull failed")
        age = _age_min(now, dt) if dt is not None else None
        if age is None:
            return _status(source_id, collector, "offline", None, None, threshold,
                           f"feed {source_id} has no health timestamp")
        if age > threshold:
            return _status(
                source_id, collector, "stale", last_seen, age, threshold,
                f"feed {source_id} is {age} min old (threshold {threshold} min)")
        return _status(
            source_id, collector, "ok", last_seen, age, threshold,
            f"feed {source_id} is fresh")
    rec = ctx.health.get(source_id)
    check_cfg = ctx.checks.get(source_id)
    if check_cfg is not None or (
        rec is not None and (rec.collector == "checks" or rec.check is not None)
    ):
        collector = rec.collector if rec is not None and rec.collector else "checks"
        if check_cfg is not None:
            interval = check_cfg.interval_min
        elif rec is not None and rec.interval_min:
            interval = rec.interval_min
        else:
            interval = 5
        threshold = interval * factor
        if rec is None:
            return _status(
                source_id, collector, "offline", None, None, threshold,
                f"check {source_id} has no health record")
        age = _age_min(now, rec.fetched_dt)
        if age > threshold:
            return _status(
                source_id, collector, "stale", rec.fetched_at, age, threshold,
                f"check {source_id} is {age} min old (threshold {threshold} min)")
        return _status(
            source_id, collector, "ok", rec.fetched_at, age, threshold,
            f"check {source_id} is fresh")
    return _status(
        source_id, "", "missing", None, None, None,
        f"source is not configured or not present: {source_id}")


def _source_status(ctx: EvalContext, source_id: str) -> dict:
    cached = ctx.status_cache.get(source_id)
    if cached is not None:
        return cached
    status = _compute_source_status(ctx, source_id)
    ctx.status_cache[source_id] = status
    return status


def _collector_for(ctx: EvalContext, source: str) -> str:
    rec = ctx.health.get(source)
    if rec is not None and rec.collector:
        return rec.collector
    if source in ctx.feed_collectors and ctx.feed_collectors[source]:
        return ctx.feed_collectors[source]
    if source in RESERVED_SOURCES:
        return source
    if source in ctx.checks:
        return "checks"
    return ""


def _check_id_for_name(ctx: EvalContext, name: str) -> str:
    if name in ctx.checks:
        return name
    for check in ctx.checks.values():
        if check.name == name:
            return check.id
    return name


# ---------------------------------------------------------------- evidence

def _make_evidence(
    ctx: EvalContext, type_: str, id_: str, source: str, collector: str,
    ts, detail: str, **extra,
) -> dict:
    ref = {
        "type": type_,
        "id": str(id_),
        "source": source,
        "collector": collector,
        "grade": ctx.grades.lookup(collector, source).to_dict(),
        "ts": ts if isinstance(ts, str) else None,
        "detail": detail,
    }
    for key, value in extra.items():
        ref[key] = value
    return ref


def _grade_rank(grade: dict):
    reliability = grade.get("reliability", "F")
    credibility = grade.get("credibility", "6")
    rel_index = (
        "ABCDEF".index(reliability) if reliability in "ABCDEF" else 5
    )
    try:
        cred = int(credibility)
    except (TypeError, ValueError):
        cred = 6
    return (rel_index, cred, 0 if grade.get("graded") else 1)


def _best_grade(grades: list) -> dict:
    usable = [grade for grade in grades if isinstance(grade, dict)]
    if not usable:
        return UNGRADED.to_dict()
    return min(usable, key=_grade_rank)


def _dedupe_gaps(gaps: list) -> list:
    merged: dict = {}
    for gap in gaps:
        if not isinstance(gap, dict):
            continue
        key = (
            gap.get("source", ""), gap.get("collector", ""),
            gap.get("state", ""), gap.get("reason", ""), gap.get("detail", ""),
        )
        if key not in merged:
            merged[key] = dict(gap)
    return [merged[key] for key in sorted(merged)]


def _gap_from_status(status: dict) -> dict:
    return {
        "source": status["source"],
        "collector": status["collector"],
        "state": status["state"],
        "reason": status["state"],
        "last_seen": status["last_seen"],
        "age_min": status["age_min"],
        "threshold_min": status["threshold_min"],
        "detail": status["detail"],
    }


def _no_data_gap(source: str, collector: str, detail: str) -> dict:
    return {
        "source": source,
        "collector": collector,
        "state": "missing",
        "reason": "no_data",
        "last_seen": None,
        "age_min": None,
        "threshold_min": None,
        "detail": detail,
    }


def _item_source(ctx: EvalContext, item: dict) -> str:
    explicit = item.get("source")
    if isinstance(explicit, str) and explicit:
        return explicit
    src = item.get("src")
    if isinstance(src, str) and src:
        if src in ctx.feed_name_to_id:
            return ctx.feed_name_to_id[src]
        if src in ctx.feeds:
            return src
    return ""


def _item_ts(item: dict):
    raw = item.get("iso_ts")
    dt = _parse_ts(raw)
    if dt is not None:
        return dt, _iso(dt)
    epoch = item.get("ts")
    if isinstance(epoch, (int, float)) and not isinstance(epoch, bool):
        dt = datetime.fromtimestamp(epoch / 1000.0, tz=timezone.utc).replace(
            microsecond=0)
        return dt, _iso(dt)
    return None, None


def _prov_collector(item: dict) -> str:
    prov = item.get("prov")
    if isinstance(prov, dict):
        collector = prov.get("collector")
        if isinstance(collector, str):
            return collector
    return ""


# ---------------------------------------------------------------- evaluators

def _eval_event_match(ctx: EvalContext, indicator: Indicator) -> dict:
    opts = indicator.options
    window = opts.get("window_min", ctx.config.window_min)
    cutoff = ctx.now - timedelta(minutes=window)
    domains = set(opts.get("domains", ()))
    categories = set(opts.get("categories", ()))
    sources = set(opts.get("sources", ()))
    tags = {str(tag).casefold() for tag in opts.get("tags", ())}
    entities = {str(entity).casefold() for entity in opts.get("entities", ())}
    assets = set(opts.get("assets", ()))
    has_assets = bool(opts.get("has_assets", False))
    min_hot = opts.get("min_hot")
    min_count = opts.get("min_count", 1)
    matches = []
    for item in ctx.items:
        if not isinstance(item, dict):
            continue
        dt, iso_ts = _item_ts(item)
        if dt is None or dt < cutoff or dt > ctx.now:
            continue
        if domains and item.get("dom") not in domains:
            continue
        if categories and item.get("cat") not in categories:
            continue
        source = _item_source(ctx, item)
        if sources and source not in sources:
            continue
        if tags:
            item_tags = {
                str(tag).casefold() for tag in (item.get("tags") or [])
                if isinstance(tag, str)
            }
            if not (item_tags & tags):
                continue
        if entities:
            item_entities = {
                str(entity).casefold() for entity in (item.get("entities") or [])
                if isinstance(entity, str)
            }
            if not (item_entities & entities):
                continue
        matched_assets = sorted(
            asset for asset in (item.get("matched_assets") or [])
            if isinstance(asset, str)
        )
        if assets and not (set(matched_assets) & assets):
            continue
        if has_assets and not matched_assets:
            continue
        if min_hot is not None:
            hot = item.get("hot")
            if isinstance(hot, bool) or not isinstance(hot, (int, float)):
                continue
            if hot < min_hot:
                continue
        matches.append((dt, str(item.get("id", "")), item, source, iso_ts, matched_assets))
    matches.sort(key=lambda row: (row[0], row[1]))
    count = len(matches)
    evidence = []
    if count >= min_count:
        for _dt, event_id, item, source, iso_ts, matched_assets in matches[:MAX_EVIDENCE]:
            collector = _collector_for(ctx, source) or _prov_collector(item)
            detail = f"{item.get('cat', '')}: {item.get('title', '')}".strip(": ")
            evidence.append(_make_evidence(
                ctx, "event", event_id, source, collector, iso_ts, detail,
                assets=matched_assets,
            ))
    if count == 0:
        detail_no = f"no matching events in the last {window} min"
    else:
        detail_no = f"{count} matching event(s) in the last {window} min; threshold {min_count}"
    return {
        "trip": count >= min_count,
        "evidence": evidence,
        "detail_yes": f"{count} matching event(s) in the last {window} min",
        "detail_no": detail_no,
        "observed": count,
    }


def _eval_service_down(ctx: EvalContext, indicator: Indicator) -> dict:
    names = set(indicator.options.get("services", ()))
    rows = [row for row in ctx.services if isinstance(row, dict)]
    if names:
        matched_rows = [row for row in rows if row.get("name") in names]
    else:
        matched_rows = rows
    if not matched_rows:
        return {
            "trip": False,
            "evidence": [],
            "detail_yes": "",
            "detail_no": "no matching service rows",
            "gaps": [_no_data_gap("checks", "checks", "no matching service rows in board")],
        }
    down = sorted(
        (row for row in matched_rows if row.get("state") == "DOWN"),
        key=lambda row: str(row.get("name", "")),
    )
    unknown = sorted(
        (row for row in matched_rows if row.get("state") == "UNKNOWN"),
        key=lambda row: str(row.get("name", "")),
    )
    evidence = []
    for row in down:
        name = str(row.get("name", ""))
        source = _check_id_for_name(ctx, name)
        rec = ctx.health.get(source)
        collector = rec.collector if rec is not None and rec.collector else "checks"
        ts = rec.fetched_at if rec is not None else None
        detail = f"service {name} state DOWN (probe {row.get('probe', '')})"
        evidence.append(_make_evidence(
            ctx, "service", name, source, collector, ts, detail,
            probe=row.get("probe", ""),
        ))
    gaps = []
    if unknown:
        names_text = ", ".join(str(row.get("name", "")) for row in unknown)
        gaps.append(_no_data_gap(
            "checks", "checks", f"service state UNKNOWN for: {names_text}"))
    trip = bool(down)
    detail_yes = (
        f"{len(down)} service check(s) DOWN: "
        + ", ".join(str(row.get("name", "")) for row in down)
    ) if trip else ""
    return {
        "trip": trip,
        "evidence": evidence,
        "detail_yes": detail_yes,
        "detail_no": "no matching service check is DOWN",
        "gaps": gaps,
    }


def _eval_feed_silent(ctx: EvalContext, indicator: Indicator) -> dict:
    if "feeds" in indicator.options:
        feed_ids = list(indicator.options["feeds"])
    else:
        feed_ids = sorted(ctx.feeds)
    if not feed_ids:
        return {
            "trip": False,
            "evidence": [],
            "detail_yes": "",
            "detail_no": "no feeds configured",
            "gaps": [_no_data_gap("", "", "no feed health rows in board")],
        }
    gaps = []
    silent = []
    for feed_id in sorted(set(feed_ids)):
        if feed_id not in ctx.feeds:
            gaps.append(_no_data_gap(
                feed_id, "", f"feed is not present in board feeds: {feed_id}"))
            gaps[-1]["reason"] = "missing"
            continue
        status = _source_status(ctx, feed_id)
        if status["state"] in ("stale", "offline"):
            silent.append((feed_id, status))
    evidence = []
    for feed_id, status in silent:
        detail = (
            f"feed {status['state']} (age "
            f"{status['age_min'] if status['age_min'] is not None else 'unknown'} min, "
            f"threshold {status['threshold_min']} min)"
        )
        evidence.append(_make_evidence(
            ctx, "feed", feed_id, feed_id, status["collector"],
            status["last_seen"], detail,
            state=status["state"],
            age_min=status["age_min"],
            threshold_min=status["threshold_min"],
        ))
    trip = bool(silent)
    detail_yes = (
        f"{len(silent)} feed(s) silent: "
        + ", ".join(f"{feed_id} ({status['state']})" for feed_id, status in silent)
    ) if trip else ""
    return {
        "trip": trip,
        "evidence": evidence,
        "detail_yes": detail_yes,
        "detail_no": "all selected feeds are fresh",
        "gaps": gaps,
    }


def _exposure_evidence_parts(ctx: EvalContext) -> tuple:
    report = ctx.exposure
    snapshot_id = report.get("snapshot_id")
    if not isinstance(snapshot_id, str):
        snapshot_id = ""
    snapshot_at = report.get("snapshot_at")
    if not isinstance(snapshot_at, str):
        snapshot_at = None
    return snapshot_id, snapshot_at


def _eval_exposure_change(ctx: EvalContext, indicator: Indicator) -> dict:
    opts = indicator.options
    types = set(opts.get("types", ()))
    levels = set(opts.get("levels", ()))
    snapshot_id, snapshot_at = _exposure_evidence_parts(ctx)
    raw_changes = ctx.exposure.get("changes")
    if not isinstance(raw_changes, list):
        return {
            "trip": False,
            "evidence": [],
            "detail_yes": "",
            "detail_no": "no exposure change rows",
            "gaps": [_no_data_gap(
                "exposure", "exposure", "exposure report has no change rows")],
        }
    changes = [row for row in raw_changes if isinstance(row, dict)]
    matched = [
        row for row in changes
        if (not types or row.get("type") in types)
        and (not levels or row.get("level") in levels)
    ]
    matched.sort(key=lambda row: (
        str(row.get("type", "")), str(row.get("target", "")),
        str(row.get("detail", "")),
    ))
    evidence = []
    for row in matched:
        detail = (
            f"{row.get('type', 'change')} on {row.get('target', '')}: "
            f"{row.get('detail', '')}"
        )
        evidence.append(_make_evidence(
            ctx, "exposure", snapshot_id, "exposure", "exposure", snapshot_at,
            detail,
            target=row.get("target", ""),
            change_type=row.get("type", ""),
            level=row.get("level", ""),
        ))
    trip = bool(matched)
    detail_yes = f"{len(matched)} exposure change(s) matched" if trip else ""
    return {
        "trip": trip,
        "evidence": evidence,
        "detail_yes": detail_yes,
        "detail_no": "no matching exposure changes",
    }


def _exposure_known_targets(ctx: EvalContext) -> set:
    report = ctx.exposure
    known = set()
    targets = report.get("targets")
    if isinstance(targets, dict):
        for key in ("domains", "ips", "asns", "certs", "endpoints"):
            values = targets.get(key)
            if isinstance(values, list):
                known.update(str(value) for value in values)
    for key in ("http", "tls"):
        section = report.get(key)
        if isinstance(section, dict):
            known.update(str(name) for name in section)
    return known


def _eval_exposure_finding(ctx: EvalContext, indicator: Indicator) -> dict:
    opts = indicator.options
    ids = set(opts.get("ids", ()))
    levels = set(opts.get("levels", ()))
    targets = set(opts.get("targets", ()))
    snapshot_id, snapshot_at = _exposure_evidence_parts(ctx)
    raw_findings = ctx.exposure.get("findings")
    if not isinstance(raw_findings, list):
        return {
            "trip": False,
            "evidence": [],
            "detail_yes": "",
            "detail_no": "no exposure finding rows",
            "gaps": [_no_data_gap(
                "exposure", "exposure", "exposure report has no finding rows")],
        }
    findings = [row for row in raw_findings if isinstance(row, dict)]
    matched = [
        row for row in findings
        if (not ids or row.get("id") in ids)
        and (not levels or row.get("level") in levels)
        and (not targets or row.get("target") in targets)
    ]
    matched.sort(key=lambda row: (
        str(row.get("level", "")), str(row.get("target", "")),
        str(row.get("id", "")), str(row.get("detail", "")),
    ))
    evidence = []
    for row in matched:
        detail = f"{row.get('id', '')} {row.get('target', '')}: {row.get('detail', '')}"
        evidence.append(_make_evidence(
            ctx, "exposure", snapshot_id, "exposure", "exposure", snapshot_at,
            detail,
            target=row.get("target", ""),
            finding=row.get("id", ""),
            level=row.get("level", ""),
        ))
    trip = bool(matched)
    gaps = []
    if targets and not (targets & _exposure_known_targets(ctx)):
        gaps.append(_no_data_gap(
            "exposure", "exposure", "no matching exposure targets in snapshot"))
    detail_yes = f"{len(matched)} exposure finding(s) matched" if trip else ""
    return {
        "trip": trip,
        "evidence": evidence,
        "detail_yes": detail_yes,
        "detail_no": "no matching exposure findings",
        "gaps": gaps,
    }


def _verify_parts(ctx: EvalContext) -> tuple:
    report = ctx.verify
    run_id = report.get("run_id")
    if not isinstance(run_id, str):
        run_id = ""
    run_at = report.get("run_at")
    if not isinstance(run_at, str):
        run_at = None
    results = [
        row for row in (report.get("results") or [])
        if isinstance(row, dict)
    ]
    return run_id, run_at, results


def _verify_targets_known(results: list) -> set:
    return {
        str(row.get("target_id")) for row in results
        if isinstance(row.get("target_id"), str)
    }


def _eval_verify_finding(ctx: EvalContext, indicator: Indicator) -> dict:
    opts = indicator.options
    levels = set(opts.get("levels", ()))
    targets = set(opts.get("targets", ()))
    run_id, run_at, results = _verify_parts(ctx)
    raw_findings = ctx.verify.get("findings")
    if not isinstance(raw_findings, list):
        return {
            "trip": False,
            "evidence": [],
            "detail_yes": "",
            "detail_no": "no verify finding rows",
            "gaps": [_no_data_gap(
                "verify", "verify", "verify report has no finding rows")],
        }
    findings = [row for row in raw_findings if isinstance(row, dict)]
    matched = [
        row for row in findings
        if (not levels or row.get("level") in levels)
        and (not targets or row.get("target") in targets)
    ]
    matched.sort(key=lambda row: (
        str(row.get("level", "")), str(row.get("target", "")),
        str(row.get("detail", "")),
    ))
    evidence = []
    for row in matched:
        detail = f"{row.get('level', '')} {row.get('target', '')}: {row.get('detail', '')}"
        evidence.append(_make_evidence(
            ctx, "verify", run_id, "verify", "verify", run_at, detail,
            target=row.get("target", ""),
            level=row.get("level", ""),
        ))
    gaps = []
    if not results:
        gaps.append(_no_data_gap(
            "verify", "verify", "verify report has no target results"))
    elif targets and not (targets & _verify_targets_known(results)):
        gaps.append(_no_data_gap(
            "verify", "verify", "no matching verify targets in run"))
    trip = bool(matched)
    detail_yes = f"{len(matched)} verify finding(s) matched" if trip else ""
    return {
        "trip": trip,
        "evidence": evidence,
        "detail_yes": detail_yes,
        "detail_no": "no matching verify findings",
        "gaps": gaps,
    }


def _is_unreachable(result: dict) -> bool:
    ports = [row for row in (result.get("ports") or []) if isinstance(row, dict)]
    if any(row.get("state") == "open" for row in ports):
        return False
    for row in result.get("http") or []:
        if not isinstance(row, dict):
            continue
        code = row.get("status")
        if not row.get("error") and isinstance(code, int) and not isinstance(code, bool) and code < 500:
            return False
    tls = result.get("tls") if isinstance(result.get("tls"), dict) else {}
    if tls.get("status") in ("ok", "expiring", "expired"):
        return False
    return bool(ports) or bool(result.get("http")) or tls.get("port") is not None


def _eval_verify_tls_status(ctx: EvalContext, indicator: Indicator) -> dict:
    opts = indicator.options
    statuses = set(opts.get("statuses", ("expired",)))
    targets = set(opts.get("targets", ()))
    run_id, run_at, results = _verify_parts(ctx)
    selected = [
        row for row in results
        if not targets or row.get("target_id") in targets
    ]
    matched = []
    for result in selected:
        tls = result.get("tls") if isinstance(result.get("tls"), dict) else {}
        status = tls.get("status")
        if status in statuses:
            matched.append((result, tls, status))
    matched.sort(key=lambda row: (
        str(row[0].get("target_id", "")), str(row[2]),
    ))
    evidence = []
    for result, tls, status in matched:
        target_id = str(result.get("target_id", ""))
        host = str(result.get("host", ""))
        detail = f"target {target_id} ({host}) tls status {status}"
        evidence.append(_make_evidence(
            ctx, "verify", run_id, "verify", "verify", run_at, detail,
            target=target_id,
            status=status,
            port=tls.get("port"),
        ))
    gaps = []
    if not results:
        gaps.append(_no_data_gap(
            "verify", "verify", "verify report has no target results"))
    elif targets and not (targets & _verify_targets_known(results)):
        gaps.append(_no_data_gap(
            "verify", "verify", "no matching verify targets in run"))
    trip = bool(matched)
    detail_yes = f"{len(matched)} target certificate(s) matched" if trip else ""
    return {
        "trip": trip,
        "evidence": evidence,
        "detail_yes": detail_yes,
        "detail_no": "no verify target certificate matched",
        "gaps": gaps,
    }


def _eval_verify_reachability(ctx: EvalContext, indicator: Indicator) -> dict:
    targets = set(indicator.options.get("targets", ()))
    run_id, run_at, results = _verify_parts(ctx)
    selected = [
        row for row in results
        if not targets or row.get("target_id") in targets
    ]
    unreachable = [row for row in selected if _is_unreachable(row)]
    unreachable.sort(key=lambda row: str(row.get("target_id", "")))
    evidence = []
    for result in unreachable:
        target_id = str(result.get("target_id", ""))
        host = str(result.get("host", ""))
        detail = f"target {target_id} ({host}) unreachable: all declared probes failed"
        evidence.append(_make_evidence(
            ctx, "verify", run_id, "verify", "verify", run_at, detail,
            target=target_id,
        ))
    gaps = []
    if not results:
        gaps.append(_no_data_gap(
            "verify", "verify", "verify report has no target results"))
    elif targets and not (targets & _verify_targets_known(results)):
        gaps.append(_no_data_gap(
            "verify", "verify", "no matching verify targets in run"))
    trip = bool(unreachable)
    detail_yes = (
        f"{len(unreachable)} target(s) unreachable: "
        + ", ".join(str(row.get("target_id", "")) for row in unreachable)
    ) if trip else ""
    return {
        "trip": trip,
        "evidence": evidence,
        "detail_yes": detail_yes,
        "detail_no": "no declared target is unreachable",
        "gaps": gaps,
    }


_EVALUATORS = {
    "event_match": _eval_event_match,
    "service_down": _eval_service_down,
    "feed_silent": _eval_feed_silent,
    "exposure_change": _eval_exposure_change,
    "exposure_finding": _eval_exposure_finding,
    "verify_finding": _eval_verify_finding,
    "verify_tls_status": _eval_verify_tls_status,
    "verify_reachability": _eval_verify_reachability,
}


# ---------------------------------------------------------------- evaluation

def _default_indicator_grade(ctx: EvalContext, indicator: Indicator) -> dict:
    if indicator.requires:
        source = indicator.requires[0]
        status = _source_status(ctx, source)
        return ctx.grades.lookup(status["collector"], source).to_dict()
    if indicator.kind == "feed_silent":
        feed_ids = list(indicator.options.get("feeds", ())) or sorted(ctx.feeds)
        if feed_ids:
            source = sorted(feed_ids)[0]
            status = _source_status(ctx, source)
            return ctx.grades.lookup(status["collector"], source).to_dict()
    return UNGRADED.to_dict()


def _evidence_at(ctx: EvalContext, evidence: list) -> str | None:
    times = []
    for ref in evidence:
        dt = _parse_ts(ref.get("ts"))
        if dt is not None:
            times.append(dt)
    if not times:
        return ctx.now_iso if evidence else None
    return _iso(max(times))


def _evaluate_indicator(ctx: EvalContext, indicator: Indicator) -> dict:
    outcome = _EVALUATORS[indicator.kind](ctx, indicator)
    required_gaps = []
    for source in indicator.requires:
        status = _source_status(ctx, source)
        if status["state"] != "ok":
            required_gaps.append(_gap_from_status(status))
    blocked = {(gap["source"], gap["collector"]) for gap in required_gaps}
    extra_gaps = [
        gap for gap in (outcome.get("gaps") or [])
        if (gap.get("source", ""), gap.get("collector", "")) not in blocked
    ]
    gaps = _dedupe_gaps(required_gaps + extra_gaps)
    trip = bool(outcome.get("trip"))
    evidence = list(outcome.get("evidence") or [])
    if trip:
        status_code = STATUS_YES
        detail = outcome.get("detail_yes") or "matched"
    elif gaps:
        status_code = STATUS_UNKNOWN
        detail = "cannot confirm; collection gap: " + ", ".join(
            f"{gap['source'] or 'unknown'} {gap['reason']}" for gap in gaps
        )
    else:
        status_code = STATUS_NO
        detail = outcome.get("detail_no") or "no match"
    if evidence:
        grade = _best_grade([ref.get("grade") for ref in evidence])
    else:
        grade = _default_indicator_grade(ctx, indicator)
    return {
        "id": indicator.id,
        "title": indicator.title,
        "kind": indicator.kind,
        "domain": indicator.domain,
        "status": status_code,
        "classification": "INFERRED",
        "grade": grade,
        "detail": detail,
        "requires": list(indicator.requires),
        "evidence": evidence,
        "evidence_at": _evidence_at(ctx, evidence),
        "collection_gaps": gaps,
    }


def _combine_status(statuses: list) -> str:
    if any(status == STATUS_YES for status in statuses):
        return STATUS_YES
    if any(status == STATUS_UNKNOWN for status in statuses):
        return STATUS_UNKNOWN
    return STATUS_NO


def _evaluate_pir(ctx: EvalContext, pir: Pir) -> dict:
    sir_results = []
    all_results = []
    for sir in pir.sirs:
        ind_results = [_evaluate_indicator(ctx, indicator) for indicator in sir.indicators]
        all_results.extend(ind_results)
        sir_results.append({
            "id": sir.id,
            "title": sir.title,
            "question": sir.question,
            "status": _combine_status([result["status"] for result in ind_results]),
            "classification": "INFERRED",
            "grade": _best_grade([result["grade"] for result in ind_results]),
            "indicators": ind_results,
        })
    status = _combine_status([result["status"] for result in all_results])
    supporting = [result["id"] for result in all_results if result["status"] == STATUS_YES]
    evidence = []
    for result in all_results:
        if result["status"] == STATUS_YES:
            evidence.extend(result["evidence"])
    gaps = _dedupe_gaps([
        gap for result in all_results for gap in result["collection_gaps"]
    ])
    if evidence:
        grade = _best_grade([ref.get("grade") for ref in evidence])
    else:
        grade = _best_grade([result["grade"] for result in all_results])
    if status == STATUS_YES:
        line = (
            f"YES: {len(supporting)} of {len(all_results)} indicators tripped "
            f"({', '.join(supporting)}); {len(evidence)} evidence reference(s)"
        )
        if gaps:
            line += f"; {len(gaps)} collection gap(s)"
    elif status == STATUS_UNKNOWN:
        gap_sources = sorted({gap["source"] or gap["reason"] for gap in gaps})
        line = (
            "UNKNOWN: no indicator tripped; collection gaps: "
            + ", ".join(gap_sources)
        )
    else:
        line = f"NO: all {len(all_results)} indicators clear on fresh sources"
    return {
        "id": pir.id,
        "priority": pir.priority,
        "title": pir.title,
        "question": pir.question,
        "status": status,
        "classification": "INFERRED",
        "checked_at": ctx.now_iso,
        "grade": grade,
        "evidence_line": line,
        "supporting": supporting,
        "evidence": evidence,
        "collection_gaps": gaps,
        "elevated": False,
        "elevation_ids": [],
        "sirs": sir_results,
    }


def _elevations(ctx: EvalContext, pir_results: list) -> list:
    tripped = []
    for pir_result in pir_results:
        for sir in pir_result["sirs"]:
            for indicator in sir["indicators"]:
                if indicator["status"] != STATUS_YES:
                    continue
                when = _parse_ts(indicator.get("evidence_at")) or ctx.now
                tripped.append((pir_result["id"], indicator, when))
    window_seconds = ctx.config.elevation_window_min * 60
    count = len(tripped)
    adjacency = [[] for _ in range(count)]
    for i in range(count):
        for j in range(i + 1, count):
            left = tripped[i][1]
            right = tripped[j][1]
            if left["domain"] == right["domain"]:
                continue
            delta = abs((tripped[i][2] - tripped[j][2]).total_seconds())
            if delta <= window_seconds:
                adjacency[i].append(j)
                adjacency[j].append(i)
    visited = [False] * count
    elevations = []
    for start in range(count):
        if visited[start]:
            continue
        stack = [start]
        visited[start] = True
        component = []
        while stack:
            index = stack.pop()
            component.append(index)
            for nxt in adjacency[index]:
                if not visited[nxt]:
                    visited[nxt] = True
                    stack.append(nxt)
        domains = sorted({tripped[index][1]["domain"] for index in component})
        if len(domains) < 2:
            continue
        ordered = sorted(
            component,
            key=lambda index: (tripped[index][2], tripped[index][1]["id"]),
        )
        basis = []
        for index in ordered:
            pir_id, indicator, when = tripped[index]
            basis.append({
                "indicator_id": indicator["id"],
                "pir_id": pir_id,
                "domain": indicator["domain"],
                "evidence_at": _iso(when),
                "grade": indicator["grade"],
                "evidence": indicator["evidence"],
            })
        ids = sorted(row["indicator_id"] for row in basis)
        digest = hashlib.sha256(("ELV|" + "|".join(ids)).encode("utf-8")).hexdigest()[:12]
        times = [tripped[index][2] for index in component]
        elevations.append({
            "id": f"ELV-{digest}",
            "classification": "CORRELATED",
            "window_min": ctx.config.elevation_window_min,
            "domains": domains,
            "indicator_ids": ids,
            "pir_ids": sorted({row["pir_id"] for row in basis}),
            "first_at": _iso(min(times)),
            "last_at": _iso(max(times)),
            "basis": basis,
            "detail": (
                f"{len(basis)} tripped indicator(s) from {len(domains)} domain(s) "
                f"within {ctx.config.elevation_window_min} min"
            ),
        })
    elevations.sort(key=lambda row: (row["first_at"], row["id"]))
    return elevations


# ---------------------------------------------------------------- silence

def _silence_alerts(ctx: EvalContext) -> list:
    alerts = []
    seen: set = set()

    def add(source_type: str, source_id: str, domain: str, status: dict) -> None:
        if status["state"] not in ("stale", "offline"):
            return
        key = (source_type, source_id)
        if key in seen:
            return
        seen.add(key)
        alerts.append({
            "kind": "SENSOR_SILENT",
            "status": STATUS_UNKNOWN,
            "classification": "INFERRED",
            "source_type": source_type,
            "source": source_id,
            "collector": status["collector"],
            "domain": domain,
            "state": status["state"],
            "last_seen": status["last_seen"],
            "age_min": status["age_min"],
            "threshold_min": status["threshold_min"],
            "detail": status["detail"],
            "grade": ctx.grades.lookup(status["collector"], source_id).to_dict(),
        })

    for feed_id in sorted(ctx.feeds):
        add("feed", feed_id, "feed_health", _source_status(ctx, feed_id))
    check_ids = set(ctx.checks) | {
        source for source, rec in ctx.health.items()
        if rec.collector == "checks" or rec.check is not None
    }
    for check_id in sorted(check_ids):
        add("check", check_id, "net", _source_status(ctx, check_id))
    for row in sorted(ctx.services, key=lambda row: str(row.get("name", ""))):
        if not isinstance(row, dict) or row.get("state") != "UNKNOWN":
            continue
        name = row.get("name")
        if not isinstance(name, str) or not name:
            continue
        source = _check_id_for_name(ctx, name)
        status = _source_status(ctx, source)
        if status["state"] == "ok":
            status = _status(
                source, "checks", "offline", status["last_seen"],
                status["age_min"], status["threshold_min"],
                f"check {source} has no current state",
            )
        add("check", source, "net", status)
    if ctx.exposure.get("configured"):
        add("exposure", "exposure", "exposure", _source_status(ctx, "exposure"))
    if ctx.verify.get("configured"):
        add("verify", "verify", "verify", _source_status(ctx, "verify"))
    alerts.sort(key=lambda alert: (
        alert["source_type"], alert["source"], alert["collector"]))
    return alerts


# ---------------------------------------------------------------- disagreements

def _norm_url(value) -> str:
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text:
        return ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return ""
    if not parts.scheme or not parts.hostname:
        return ""
    scheme = parts.scheme.lower()
    host = parts.hostname.lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is not None:
        host = f"{host}:{port}"
    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/") or "/"
    query = f"?{parts.query}" if parts.query else ""
    return f"{scheme}://{host}{path}{query}"


def _claim(
    ctx: EvalContext, aspect: str, subject: str, value: str, observed: str,
    source: str, collector: str, ts, evidence: dict,
) -> dict:
    return {
        "aspect": aspect,
        "subject": subject,
        "value": value,
        "observed": observed,
        "source": source,
        "collector": collector,
        "ts": ts if isinstance(ts, str) else None,
        "grade": ctx.grades.lookup(collector, source).to_dict(),
        "evidence": evidence,
    }


def _http_claim_value(status, error):
    good = (
        not error
        and isinstance(status, int)
        and not isinstance(status, bool)
        and status < 500
    )
    value = "up" if good else "down"
    if isinstance(status, int) and not isinstance(status, bool):
        observed = f"HTTP {status}"
    else:
        observed = "HTTP no status"
    if error:
        observed += f" error {error}"
    return value, observed


def _collect_claims(ctx: EvalContext) -> list:
    claims = []
    verify_ok = _source_status(ctx, "verify")["state"] == "ok"
    if verify_ok:
        report = ctx.verify
        run_id = report.get("run_id") if isinstance(report.get("run_id"), str) else ""
        run_at = report.get("run_at") if isinstance(report.get("run_at"), str) else None
        for result in report.get("results") or []:
            if not isinstance(result, dict):
                continue
            target_id = result.get("target_id") if isinstance(result.get("target_id"), str) else ""
            host = result.get("host") if isinstance(result.get("host"), str) else ""
            if not host:
                continue
            for port_row in result.get("ports") or []:
                if not isinstance(port_row, dict):
                    continue
                port = port_row.get("port")
                state = port_row.get("state")
                if isinstance(port, bool) or not isinstance(port, int):
                    continue
                if state not in ("open", "closed", "error"):
                    continue
                subject = f"{host.lower()}:{port}"
                value = "up" if state == "open" else "down"
                observed = f"port {port} {state}"
                claims.append(_claim(
                    ctx, "reachability", subject, value, observed,
                    "verify", "verify", run_at,
                    {"type": "verify", "id": run_id, "target": target_id,
                     "detail": observed},
                ))
            for http_row in result.get("http") or []:
                if not isinstance(http_row, dict):
                    continue
                subject = _norm_url(http_row.get("url"))
                if not subject:
                    continue
                value, observed = _http_claim_value(
                    http_row.get("status"), http_row.get("error"))
                claims.append(_claim(
                    ctx, "reachability", subject, value, observed,
                    "verify", "verify", run_at,
                    {"type": "verify", "id": run_id, "target": target_id,
                     "url": subject, "detail": observed},
                ))
            tls = result.get("tls") if isinstance(result.get("tls"), dict) else None
            if tls:
                status = tls.get("status")
                port = tls.get("port")
                if (
                    isinstance(port, int)
                    and not isinstance(port, bool)
                    and status in ("ok", "expiring", "expired", "error")
                ):
                    subject = f"{host.lower()}:{port}"
                    value = "valid" if status in ("ok", "expiring") else "invalid"
                    claims.append(_claim(
                        ctx, "tls_status", subject, value, f"tls {status}",
                        "verify", "verify", run_at,
                        {"type": "verify", "id": run_id, "target": target_id,
                         "detail": f"tls {status}"},
                    ))
    exposure_ok = _source_status(ctx, "exposure")["state"] == "ok"
    if exposure_ok:
        report = ctx.exposure
        snapshot_id = report.get("snapshot_id") if isinstance(report.get("snapshot_id"), str) else ""
        snapshot_at = report.get("snapshot_at") if isinstance(report.get("snapshot_at"), str) else None
        http_map = report.get("http") if isinstance(report.get("http"), dict) else {}
        for endpoint_id in sorted(http_map):
            row = http_map[endpoint_id]
            if not isinstance(row, dict):
                continue
            subject = _norm_url(row.get("url"))
            if not subject:
                continue
            value, observed = _http_claim_value(row.get("status"), row.get("error"))
            claims.append(_claim(
                ctx, "reachability", subject, value, observed,
                "exposure", "exposure", snapshot_at,
                {"type": "exposure", "id": snapshot_id, "target": endpoint_id,
                 "url": subject, "detail": observed},
            ))
        tls_map = report.get("tls") if isinstance(report.get("tls"), dict) else {}
        for cert_id in sorted(tls_map):
            row = tls_map[cert_id]
            if not isinstance(row, dict):
                continue
            host = row.get("host")
            port = row.get("port")
            status = row.get("status")
            if not isinstance(host, str) or not host:
                continue
            if isinstance(port, bool) or not isinstance(port, int):
                continue
            if status not in ("ok", "expiring", "expired", "error"):
                continue
            subject = f"{host.lower()}:{port}"
            value = "valid" if status in ("ok", "expiring") else "invalid"
            claims.append(_claim(
                ctx, "tls_status", subject, value, f"tls status {status}",
                "exposure", "exposure", snapshot_at,
                {"type": "exposure", "id": snapshot_id, "target": cert_id,
                 "detail": f"tls status {status}"},
            ))
    for check_id in sorted(ctx.checks):
        if _source_status(ctx, check_id)["state"] != "ok":
            continue
        rec = ctx.health.get(check_id)
        if rec is None or not isinstance(rec.check, dict):
            continue
        state = rec.check.get("state")
        if state not in ("UP", "DOWN"):
            continue
        check_cfg = ctx.checks[check_id]
        if check_cfg.probe == "TCP":
            subject = check_cfg.target.strip().lower()
        else:
            subject = _norm_url(check_cfg.target)
        if not subject:
            continue
        value = "up" if state == "UP" else "down"
        observed = f"check state {state}"
        claims.append(_claim(
            ctx, "reachability", subject, value, observed,
            check_id, "checks", rec.fetched_at,
            {"type": "health", "id": check_id, "target": check_cfg.target,
             "detail": observed},
        ))
    return claims


def _disagreements(ctx: EvalContext) -> list:
    groups: dict = {}
    for claim in _collect_claims(ctx):
        groups.setdefault((claim["aspect"], claim["subject"]), []).append(claim)
    cards = []
    for (aspect, subject), rows in sorted(groups.items()):
        sources = {(row["source"], row["collector"]) for row in rows}
        values = {row["value"] for row in rows}
        if len(sources) < 2 or len(values) < 2:
            continue
        ordered = sorted(rows, key=lambda row: (
            row["source"], row["collector"], row["ts"] or "",
            row["observed"], row["value"],
        ))
        seen = set()
        sides = []
        for row in ordered:
            key = (
                row["source"], row["collector"], row["value"], row["observed"],
                row["ts"] or "", json.dumps(row["evidence"], sort_keys=True),
            )
            if key in seen:
                continue
            seen.add(key)
            sides.append({
                "source": row["source"],
                "collector": row["collector"],
                "claim": row["value"],
                "observed": row["observed"],
                "ts": row["ts"],
                "grade": row["grade"],
                "evidence": row["evidence"],
            })
        if len({(side["source"], side["collector"]) for side in sides}) < 2:
            continue
        summary = f"{subject} {aspect} conflict: " + "; ".join(
            f"{side['source']} reports {side['claim']}" for side in sides
        )
        token = "DIS|" + aspect + "|" + subject + "|" + "|".join(
            sorted(f"{side['source']}:{side['collector']}:{side['claim']}" for side in sides)
        )
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
        cards.append({
            "id": f"DIS-{digest}",
            "type": "DISAGREEMENT",
            "classification": "CORRELATED",
            "subject": subject,
            "aspect": aspect,
            "summary": summary,
            "sides": sides,
            "note": (
                "Conflicting claims are shown with both sides and evidence. "
                "No average or resolution is computed."
            ),
        })
    cards.sort(key=lambda card: (card["aspect"], card["subject"], card["id"]))
    return cards


# ---------------------------------------------------------------- report

def _validate_summary(root: Path) -> dict:
    config = load_pir_config(root)
    grades = _load_grades(root)
    sirs = sum(len(pir.sirs) for pir in config.pirs)
    indicators = sum(len(sir.indicators) for pir in config.pirs for sir in pir.sirs)
    return {
        "ok": True,
        "pirs": len(config.pirs),
        "sirs": sirs,
        "indicators": indicators,
        "grade_rows": len(grades),
    }


def validate_pir_config(root) -> dict:
    """Validate feeds/pirs.json and feeds/admiralty.csv without reading board.json."""
    return _validate_summary(Path(root))


def empty_pir_report(generated_at: str) -> dict:
    """Return the clean board payload used when feeds/pirs.json is absent."""
    return {
        "present": False,
        "api": PIR_API,
        "checked_at": generated_at,
        "board_generated_at": generated_at,
        "summary": {
            "pirs": 0,
            "yes": 0,
            "no": 0,
            "unknown": 0,
            "indicators": 0,
            "indicators_yes": 0,
            "indicators_no": 0,
            "indicators_unknown": 0,
            "elevations": 0,
            "alerts": 0,
            "disagreements": 0,
        },
        "pirs": [],
        "elevations": [],
        "alerts": [],
        "disagreements": [],
        "caveat": PIR_CAVEAT,
    }


def pir_report(root, now=None, board=None) -> dict:
    """Evaluate every PIR from the root's config, board and health files."""
    ctx = _load_context(root, now, board=board)
    pir_results = [_evaluate_pir(ctx, pir) for pir in ctx.config.pirs]
    pir_results.sort(key=lambda row: (row["priority"], row["id"]))
    elevations = _elevations(ctx, pir_results)
    by_id = {row["id"]: row for row in pir_results}
    for elevation in elevations:
        for basis_row in elevation["basis"]:
            pir_result = by_id.get(basis_row["pir_id"])
            if pir_result is None:
                continue
            if elevation["id"] not in pir_result["elevation_ids"]:
                pir_result["elevation_ids"].append(elevation["id"])
            pir_result["elevated"] = True
    for pir_result in pir_results:
        pir_result["elevation_ids"].sort()
    alerts = _silence_alerts(ctx)
    disagreements = _disagreements(ctx)
    indicators = [
        indicator
        for pir_result in pir_results
        for sir in pir_result["sirs"]
        for indicator in sir["indicators"]
    ]
    summary = {
        "pirs": len(pir_results),
        "yes": sum(1 for row in pir_results if row["status"] == STATUS_YES),
        "no": sum(1 for row in pir_results if row["status"] == STATUS_NO),
        "unknown": sum(1 for row in pir_results if row["status"] == STATUS_UNKNOWN),
        "indicators": len(indicators),
        "indicators_yes": sum(1 for row in indicators if row["status"] == STATUS_YES),
        "indicators_no": sum(1 for row in indicators if row["status"] == STATUS_NO),
        "indicators_unknown": sum(
            1 for row in indicators if row["status"] == STATUS_UNKNOWN),
        "elevations": len(elevations),
        "alerts": len(alerts),
        "disagreements": len(disagreements),
    }
    return {
        "api": PIR_API,
        "checked_at": ctx.now_iso,
        "board_generated_at": _iso(ctx.board_generated_at),
        "summary": summary,
        "pirs": pir_results,
        "elevations": elevations,
        "alerts": alerts,
        "disagreements": disagreements,
        "caveat": PIR_CAVEAT,
    }


__all__ = [
    "PirError",
    "PIR_API",
    "PIR_CAVEAT",
    "DOMAINS",
    "EVENT_DOMAINS",
    "KIND_SPECS",
    "PirConfig",
    "Pir",
    "Sir",
    "Indicator",
    "parse_pir_config",
    "load_pir_config",
    "validate_pir_config",
    "empty_pir_report",
    "pir_report",
    "resolve_now",
]
