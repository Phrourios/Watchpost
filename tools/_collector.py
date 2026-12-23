"""Shared helpers for Watchpost collectors: fetch limits, health lines, raw dedup."""
from __future__ import annotations

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.store import append_jsonl, read_jsonl  # noqa: E402

MAX_BYTES = 2_000_000
MAX_REDIRECTS = 5
USER_AGENT = "watchpost-collector/0.1"


class CollectorError(Exception):
    pass


class _RedirectLimit(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlsplit(newurl)
        if parsed.scheme not in ("http", "https"):
            raise CollectorError("redirect to unsupported scheme refused")
        if parsed.username or parsed.password:
            raise CollectorError("redirect with credentials refused")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + os.urandom(4).hex()


def fetch_url(url: str, timeout: float = 10, max_bytes: int = MAX_BYTES) -> tuple[bytes, str]:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise CollectorError("unsupported URL scheme")
    if parsed.username or parsed.password:
        raise CollectorError("URL must not contain credentials")
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPHandler(),
        _RedirectLimit(),
    )
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with opener.open(req, timeout=timeout) as resp:
            ctype = resp.headers.get("Content-Type", "")
            data = resp.read(max_bytes + 1)
    except CollectorError:
        raise
    except Exception as exc:  # network errors stay short and secret-free
        raise CollectorError(f"fetch failed: {type(exc).__name__}") from None
    if len(data) > max_bytes:
        raise CollectorError("response exceeds byte cap")
    return data, ctype


def decode_body(data: bytes, ctype: str = "") -> str:
    charset = "utf-8"
    for part in ctype.split(";"):
        part = part.strip()
        if part.lower().startswith("charset="):
            charset = part.split("=", 1)[1].strip().strip('"') or "utf-8"
    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def raw_path(root: str | os.PathLike, collector: str) -> Path:
    return Path(root) / "data" / "raw" / f"{collector}.jsonl"


def health_path(root: str | os.PathLike, collector: str) -> Path:
    return Path(root) / "data" / "health" / f"{collector}.jsonl"


def existing_raw_keys(root: str | os.PathLike, collector: str) -> set[tuple[str, str]]:
    path = raw_path(root, collector)
    keys: set[tuple[str, str]] = set()
    if not path.exists():
        return keys
    records, _bad = read_jsonl(path)
    for rec in records:
        if isinstance(rec, dict):
            src = rec.get("source")
            rid = rec.get("id")
            if isinstance(src, str) and isinstance(rid, str):
                keys.add((src, rid))
    return keys


def append_raw(root: str | os.PathLike, collector: str, record: dict) -> bool:
    keys = existing_raw_keys(root, collector)
    key = (str(record.get("source")), str(record.get("id")))
    if key in keys:
        return False
    append_jsonl(raw_path(root, collector), record)
    return True


def append_health(root: str | os.PathLike, collector: str, line: dict) -> None:
    append_jsonl(health_path(root, collector), line)


def make_health(collector: str, source: str, run_id: str, fetched_at: str, ok: bool,
                result: str, duration_ms: int, interval_min: int, check: dict | None = None) -> dict:
    return {
        "v": 0,
        "kind": "health",
        "collector": collector,
        "source": source,
        "run_id": run_id,
        "fetched_at": fetched_at,
        "ok": bool(ok),
        "result": result,
        "duration_ms": int(duration_ms),
        "interval_min": int(interval_min),
        "check": check,
    }


def duration_ms(start: float) -> int:
    return int(round((time.monotonic() - start) * 1000))


def result_for_duration(ms: int) -> str:
    return "slow" if ms > 5000 else "ok"


def parse_json_body(data: bytes, ctype: str = "") -> object:
    try:
        return json.loads(decode_body(data, ctype))
    except json.JSONDecodeError:
        raise CollectorError("response is not valid JSON") from None
