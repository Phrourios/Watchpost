"""Config parsing and validation for Watchpost feeds, checks, actors and locations."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_INT_RE = re.compile(r"^[0-9]+$")


class ConfigError(ValueError):
    """Raised when a Watchpost config file is missing or invalid."""


@dataclass(frozen=True)
class Feed:
    id: str
    name: str
    kind: str
    url: str
    interval_min: int


@dataclass(frozen=True)
class Check:
    id: str
    name: str
    probe: str
    target: str
    interval_min: int


@dataclass(frozen=True)
class Actor:
    handle: str
    role: str
    cves: tuple
    tags: tuple


@dataclass(frozen=True)
class Location:
    id: str
    name: str
    lat: float
    lon: float


@dataclass(frozen=True)
class Config:
    feeds: tuple
    checks: tuple
    actors: tuple
    locations: tuple


def _err(filename: str, lineno: int, message: str) -> ConfigError:
    return ConfigError(f"{filename}:{lineno}: {message}")


def _valid_id(value: str) -> bool:
    return bool(ID_RE.fullmatch(value))


def _parse_interval(value: str, filename: str, lineno: int) -> int:
    if not _INT_RE.fullmatch(value):
        raise _err(filename, lineno, "interval_min must be an integer 1..1440")
    number = int(value)
    if not 1 <= number <= 1440:
        raise _err(filename, lineno, "interval_min must be 1..1440")
    return number


def _validate_url(value: str, what: str, filename: str, lineno: int) -> None:
    # Never include the value in an error message: a bad URL may carry credentials.
    if not value or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise _err(filename, lineno, f"invalid {what}: empty or contains whitespace")
    try:
        parts = urlsplit(value)
    except ValueError:
        raise _err(filename, lineno, f"invalid {what}") from None
    if parts.scheme not in ("http", "https"):
        raise _err(filename, lineno, f"{what} scheme must be http or https")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise _err(filename, lineno, f"{what} must not contain embedded credentials")
    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise _err(filename, lineno, f"invalid {what} host or port") from None
    if not parts.netloc or not hostname:
        raise _err(filename, lineno, f"{what} must include a host")
    if port is not None and not 1 <= port <= 65535:
        raise _err(filename, lineno, f"{what} port must be 1..65535")


def _validate_tcp_target(value: str, filename: str, lineno: int) -> None:
    if not value or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise _err(filename, lineno, "invalid TCP target: empty or contains whitespace")
    if "://" in value or "@" in value:
        raise _err(filename, lineno, "invalid TCP target: host:port required")
    if any(ch in value for ch in "/?#"):
        raise _err(filename, lineno, "invalid TCP target: host:port required")
    if ":" not in value:
        raise _err(filename, lineno, "invalid TCP target: host:port required")
    host, _, port_text = value.rpartition(":")
    if not host or host in (".", ".."):
        raise _err(filename, lineno, "invalid TCP target: host required")
    if host.startswith("[") != host.endswith("]"):
        raise _err(filename, lineno, "invalid TCP target: bad bracketed host")
    if not _INT_RE.fullmatch(port_text):
        raise _err(filename, lineno, "invalid TCP target: port must be an integer")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise _err(filename, lineno, "TCP target port must be 1..65535")


def _check_fields(line: str, count: int, filename: str, lineno: int) -> list:
    fields = [part.strip() for part in line.split("\t")]
    if len(fields) != count:
        raise _err(filename, lineno, f"expected {count} tab-separated fields, got {len(fields)}")
    return fields


def _iter_lines(text: str):
    if text.startswith("\ufeff"):
        text = text[1:]
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        yield lineno, line


def parse_feeds(text: str, filename: str = "feeds.txt") -> tuple:
    feeds = []
    seen = set()
    for lineno, line in _iter_lines(text):
        feed_id, name, kind, url, interval_text = _check_fields(line, 5, filename, lineno)
        if not _valid_id(feed_id):
            raise _err(filename, lineno, "invalid feed id")
        if feed_id in seen:
            raise _err(filename, lineno, f"duplicate feed id: {feed_id}")
        if not name:
            raise _err(filename, lineno, "feed name must not be empty")
        if kind not in ("rss", "kev"):
            raise _err(filename, lineno, "feed kind must be rss or kev")
        _validate_url(url, "feed url", filename, lineno)
        interval_min = _parse_interval(interval_text, filename, lineno)
        seen.add(feed_id)
        feeds.append(Feed(feed_id, name, kind, url, interval_min))
    return tuple(feeds)


def parse_checks(text: str, filename: str = "checks.txt") -> tuple:
    checks = []
    seen = set()
    for lineno, line in _iter_lines(text):
        check_id, name, probe, target, interval_text = _check_fields(line, 5, filename, lineno)
        if not _valid_id(check_id):
            raise _err(filename, lineno, "invalid check id")
        if check_id in seen:
            raise _err(filename, lineno, f"duplicate check id: {check_id}")
        if not name:
            raise _err(filename, lineno, "check name must not be empty")
        if probe not in ("HTTP", "HTTPS", "TCP"):
            raise _err(filename, lineno, "check probe must be HTTP, HTTPS or TCP")
        if probe == "TCP":
            _validate_tcp_target(target, filename, lineno)
        else:
            _validate_url(target, "check target", filename, lineno)
        interval_min = _parse_interval(interval_text, filename, lineno)
        seen.add(check_id)
        checks.append(Check(check_id, name, probe, target, interval_min))
    return tuple(checks)


def _split_csv(value: str) -> tuple:
    return tuple(part.strip() for part in value.split(",") if part.strip())


def parse_actors(text: str, filename: str = "actors.tsv") -> tuple:
    actors = []
    seen = set()
    for lineno, line in _iter_lines(text):
        handle, role, cves, tags = _check_fields(line, 4, filename, lineno)
        if not handle:
            raise _err(filename, lineno, "actor handle must not be empty")
        key = handle.lower()
        if key in seen:
            raise _err(filename, lineno, f"duplicate actor handle: {handle}")
        seen.add(key)
        actors.append(Actor(handle, role, _split_csv(cves), _split_csv(tags)))
    return tuple(actors)


def parse_locations(text: str, filename: str = "locations.tsv") -> tuple:
    locations = []
    seen = set()
    for lineno, line in _iter_lines(text):
        loc_id, name, lat_text, lon_text = _check_fields(line, 4, filename, lineno)
        if not _valid_id(loc_id):
            raise _err(filename, lineno, "invalid location id")
        if loc_id in seen:
            raise _err(filename, lineno, f"duplicate location id: {loc_id}")
        if not name:
            raise _err(filename, lineno, "location name must not be empty")
        try:
            lat = float(lat_text)
            lon = float(lon_text)
        except ValueError:
            raise _err(filename, lineno, "latitude and longitude must be numbers") from None
        if not math.isfinite(lat) or not -90.0 <= lat <= 90.0:
            raise _err(filename, lineno, "latitude must be a finite number in -90..90")
        if not math.isfinite(lon) or not -180.0 <= lon <= 180.0:
            raise _err(filename, lineno, "longitude must be a finite number in -180..180")
        seen.add(loc_id)
        locations.append(Location(loc_id, name, lat, lon))
    return tuple(locations)


def _read_required(root: Path, rel: str) -> str:
    path = root / rel
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read()
    except FileNotFoundError:
        raise ConfigError(f"{rel}: missing required config file") from None
    except OSError:
        raise ConfigError(f"{rel}: cannot read config file") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{rel}: not valid UTF-8") from None


def _read_optional(root: Path, rel: str) -> str:
    path = root / rel
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            return handle.read()
    except FileNotFoundError:
        return ""
    except OSError:
        raise ConfigError(f"{rel}: cannot read config file") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{rel}: not valid UTF-8") from None


def load_config(root) -> Config:
    root_path = Path(root)
    feeds = parse_feeds(_read_required(root_path, "feeds/feeds.txt"), "feeds/feeds.txt")
    checks = parse_checks(_read_required(root_path, "feeds/checks.txt"), "feeds/checks.txt")
    actors = parse_actors(_read_required(root_path, "feeds/actors.tsv"), "feeds/actors.tsv")
    locations_text = _read_optional(root_path, "feeds/locations.tsv")
    if locations_text:
        locations = parse_locations(locations_text, "feeds/locations.tsv")
    else:
        locations = ()
    return Config(feeds=feeds, checks=checks, actors=actors, locations=locations)


__all__ = [
    "ConfigError",
    "Feed",
    "Check",
    "Actor",
    "Location",
    "Config",
    "load_config",
    "parse_feeds",
    "parse_checks",
    "parse_actors",
    "parse_locations",
]
