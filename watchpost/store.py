"""JSONL event store: safe reads, atomic writes, merge/upsert and build counter."""

from __future__ import annotations

import copy
import json
import os
import tempfile
from collections.abc import Mapping


def read_jsonl(path, max_line_bytes=1000000):
    """Read a JSONL file, returning (records, rejected).

    Blank lines are ignored. A final line without a newline is treated as a
    partial write and ignored. Oversized, non-UTF-8, malformed or non-object
    lines are rejected with their physical line number.
    """
    records = []
    rejected = []
    try:
        limit = int(max_line_bytes)
    except (TypeError, ValueError):
        limit = 1000000
    if limit < 0:
        limit = 0

    try:
        handle = open(path, "rb")
    except FileNotFoundError:
        return records, rejected

    with handle:
        line_no = 0
        while True:
            chunk = handle.readline(limit + 2)
            if not chunk:
                break
            line_no += 1
            if chunk.endswith(b"\n"):
                content = chunk[:-1]
                if content.endswith(b"\r"):
                    content = content[:-1]
                if len(content) > limit:
                    rejected.append({"line": line_no, "reason": "line too long"})
                    continue
                if not content.strip():
                    continue
                try:
                    text = content.decode("utf-8")
                except UnicodeDecodeError:
                    rejected.append({"line": line_no, "reason": "invalid utf-8"})
                    continue
                if not text.strip():
                    continue
                try:
                    obj = json.loads(text)
                except json.JSONDecodeError:
                    rejected.append({"line": line_no, "reason": "malformed json"})
                    continue
                if not isinstance(obj, dict):
                    rejected.append({"line": line_no, "reason": "not a JSON object"})
                    continue
                records.append(obj)
                continue

            # No newline yet: either an oversized line or a partial final line.
            if len(chunk) >= limit + 2:
                while True:
                    more = handle.readline(65536)
                    if not more or more.endswith(b"\n"):
                        break
                rejected.append({"line": line_no, "reason": "line too long"})
                continue
            # Partial last line without a newline: ignore it.
            break

    return records, rejected


def _ensure_parent(path) -> None:
    parent = os.path.dirname(os.fspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)


def append_jsonl(path, record) -> None:
    """Append one JSON object as a line to path."""
    if not isinstance(record, Mapping):
        raise TypeError("record must be a dict")
    line = (
        json.dumps(
            dict(record),
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")
    _ensure_parent(path)
    needs_newline = False
    try:
        with open(path, "rb") as existing:
            existing.seek(0, os.SEEK_END)
            if existing.tell() > 0:
                existing.seek(-1, os.SEEK_END)
                needs_newline = existing.read(1) != b"\n"
    except FileNotFoundError:
        pass
    with open(path, "ab") as handle:
        if needs_newline:
            handle.write(b"\n")
        handle.write(line)
        handle.flush()


def _atomic_write_bytes(path, data: bytes) -> None:
    target = os.fspath(path)
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    base = os.path.basename(target) or "out"
    fd, tmp_path = tempfile.mkstemp(prefix=f".{base}.", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def write_text_atomic(path, text) -> None:
    """Write UTF-8 text atomically via a temp file in the same directory."""
    if isinstance(text, str):
        data = text.encode("utf-8")
    elif isinstance(text, (bytes, bytearray)):
        data = bytes(text)
    else:
        raise TypeError("text must be str or bytes")
    _atomic_write_bytes(path, data)


def write_json_atomic(path, obj) -> None:
    """Serialize obj as JSON and write it atomically."""
    text = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n"
    write_text_atomic(path, text)


def _event_parts(event):
    if not isinstance(event, Mapping):
        return None
    source = event.get("source")
    ident = event.get("id")
    ts = event.get("ts")
    if not isinstance(source, str) or not source:
        return None
    if not isinstance(ident, str) or not ident:
        return None
    if not isinstance(ts, str) or not ts:
        return None
    return source, ident, ts


def upsert_events(path, events) -> list:
    """Merge events into the store by (source, id), newest ts wins."""
    merged = {}
    existing, _ = read_jsonl(path)
    for event in existing:
        parts = _event_parts(event)
        if parts is None:
            continue
        source, ident, ts = parts
        key = (source, ident)
        old = merged.get(key)
        if old is None or ts >= old[1]:
            merged[key] = (copy.deepcopy(event), ts)

    for event in events:
        parts = _event_parts(event)
        if parts is None:
            raise ValueError("event must have string source, id and ts")
        source, ident, ts = parts
        key = (source, ident)
        old = merged.get(key)
        if old is None or ts >= old[1]:
            merged[key] = (copy.deepcopy(event), ts)

    ordered = sorted(
        (pair[0] for pair in merged.values()),
        key=lambda ev: (ev["ts"], ev["source"], ev["id"]),
    )
    lines = [
        json.dumps(
            ev,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        for ev in ordered
    ]
    data = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
    _atomic_write_bytes(path, data)
    return ordered


def read_build(path) -> int:
    """Read the build counter. Missing or invalid files read as 0."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
    except (FileNotFoundError, OSError):
        return 0
    if not text.strip():
        return 0
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return 0
    if isinstance(value, dict):
        value = value.get("build")
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return value


def write_build(path, number) -> None:
    """Write the build counter atomically."""
    if isinstance(number, bool) or not isinstance(number, int) or number < 0:
        raise ValueError("build number must be a non-negative integer")
    write_json_atomic(path, {"build": number})


def existing_keys(path) -> set:
    """Return the set of (source, id) pairs present in a raw JSONL file."""
    keys = set()
    records, _ = read_jsonl(path)
    for record in records:
        source = record.get("source")
        ident = record.get("id")
        if isinstance(source, str) and isinstance(ident, str) and source and ident:
            keys.add((source, ident))
    return keys


__all__ = [
    "read_jsonl",
    "append_jsonl",
    "upsert_events",
    "write_json_atomic",
    "write_text_atomic",
    "read_build",
    "write_build",
    "existing_keys",
]
