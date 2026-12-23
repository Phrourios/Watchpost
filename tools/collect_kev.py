#!/usr/bin/env python3
"""Keyless CISA KEV JSON collector. Appends raw events and health lines."""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.config import ConfigError, parse_feeds  # noqa: E402

from tools._collector import (  # noqa: E402
    CollectorError,
    append_health,
    append_raw,
    decode_body,
    duration_ms,
    fetch_url,
    make_health,
    new_run_id,
    parse_json_body,
    result_for_duration,
    utc_now,
)

FIELDS = (
    "cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
    "shortDescription", "requiredAction", "dueDate", "knownRansomwareCampaignUse", "notes",
)


def parse_kev(document: object) -> list[dict]:
    if not isinstance(document, dict):
        raise CollectorError("KEV feed is not a JSON object")
    entries = document.get("vulnerabilities")
    if not isinstance(entries, list):
        raise CollectorError("KEV feed has no vulnerabilities list")
    items = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cve = str(entry.get("cveID") or "").strip()
        if not cve:
            continue
        raw = {k: entry.get(k) for k in FIELDS if entry.get(k) is not None}
        raw["cveID"] = cve
        items.append({"id": cve, "raw": raw})
    return items


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect the CISA KEV JSON feed.")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--config", default="feeds/feeds.txt")
    parser.add_argument("--timeout", type=float, default=10)
    args = parser.parse_args(argv)
    root = Path(args.root)
    cfg_path = Path(args.config)
    if not cfg_path.is_absolute():
        cfg_path = root / cfg_path
    try:
        feeds = parse_feeds(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ConfigError) as exc:
        print(f"collect_kev: error: {exc}", file=sys.stderr)
        return 2
    rc = 0
    for feed in feeds:
        if feed.kind != "kev":
            continue
        started = time.monotonic()
        run_id = new_run_id()
        fetched_at = utc_now()
        try:
            data, ctype = fetch_url(feed.url, timeout=args.timeout)
            document = parse_json_body(data, ctype)
            items = parse_kev(document)
            added = 0
            for item in items:
                record = {
                    "v": 0,
                    "kind": "event",
                    "collector": "kev",
                    "source": feed.id,
                    "id": item["id"],
                    "run_id": run_id,
                    "fetched_at": fetched_at,
                    "raw": item["raw"],
                }
                if append_raw(root, "kev", record):
                    added += 1
            ms = duration_ms(started)
            append_health(root, "kev", make_health(
                "kev", feed.id, run_id, fetched_at, True, result_for_duration(ms),
                ms, feed.interval_min))
            print(f"{feed.id}: items={len(items)} new={added}")
        except Exception as exc:
            ms = duration_ms(started)
            append_health(root, "kev", make_health(
                "kev", feed.id, run_id, fetched_at, False, "error", ms, feed.interval_min))
            print(f"{feed.id}: error: {exc}", file=sys.stderr)
            rc = 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
