#!/usr/bin/env python3
"""Keyless RSS and Atom collector. Appends raw events and health lines."""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
import time
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.config import ConfigError, parse_feeds  # noqa: E402
from watchpost.normalize import html_to_text, rss_id  # noqa: E402

from tools._collector import (  # noqa: E402
    CollectorError,
    append_health,
    append_raw,
    decode_body,
    duration_ms,
    fetch_url,
    make_health,
    new_run_id,
    result_for_duration,
    utc_now,
)

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _child_text(elem, *names: str) -> str:
    for child in elem:
        if _local(child.tag) in names:
            text = "".join(child.itertext()).strip()
            if text:
                return text
    return ""


def _atom_link(elem) -> str:
    fallback = ""
    for child in elem:
        if _local(child.tag) != "link":
            continue
        href = (child.get("href") or "").strip()
        if not href:
            continue
        rel = (child.get("rel") or "alternate").lower()
        if rel == "alternate":
            return href
        if not fallback:
            fallback = href
    return fallback


def parse_feed(xml_text: str, source: str, fetched_at: str) -> list[dict]:
    lowered = xml_text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise CollectorError("XML DTD or entity declarations refused")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        raise CollectorError("feed is not valid XML") from None

    items = []
    root_name = _local(root.tag).lower()
    if root_name == "rss":
        channel = None
        for child in root:
            if _local(child.tag).lower() == "channel":
                channel = child
                break
        if channel is None:
            raise CollectorError("RSS feed has no channel")
        feed_title = _child_text(channel, "title")
        feed_link = _child_text(channel, "link")
        entries = [c for c in channel if _local(c.tag).lower() == "item"]
        kind = "rss"
    elif root_name == "feed":
        feed_title = _child_text(root, "title")
        feed_link = _atom_link(root)
        entries = [c for c in root if _local(c.tag).lower() == "entry"]
        kind = "atom"
    else:
        raise CollectorError("document is not RSS or Atom")

    for entry in entries:
        if kind == "rss":
            title = _child_text(entry, "title")
            link = _child_text(entry, "link")
            guid = _child_text(entry, "guid")
            summary_raw = _child_text(entry, "description", "encoded", "summary")
            published = _child_text(entry, "pubDate", "published", "updated", "date")
            categories = [
                "".join(c.itertext()).strip()
                for c in entry
                if _local(c.tag).lower() == "category" and "".join(c.itertext()).strip()
            ]
        else:
            title = _child_text(entry, "title")
            link = _atom_link(entry)
            guid = _child_text(entry, "id")
            summary_raw = _child_text(entry, "summary", "content")
            published = _child_text(entry, "published", "updated")
            categories = [
                (c.get("term") or c.get("label") or "").strip()
                for c in entry
                if _local(c.tag).lower() == "category" and (c.get("term") or c.get("label") or "").strip()
            ]
        title = " ".join(title.split())
        summary = " ".join(html_to_text(summary_raw).split())
        published_norm = published
        if published:
            try:
                dt = parsedate_to_datetime(published)
                if dt is not None:
                    published_norm = dt.isoformat()
            except (TypeError, ValueError):
                if published.strip().endswith("Z"):
                    published_norm = published.strip()[:-1] + "+00:00"
        if not title and not summary:
            continue
        raw_id = guid or link or (title + "|" + (published_norm or ""))
        if ID_RE.match(raw_id):
            rid = raw_id
        else:
            rid = rss_id(source, guid=guid or None, link=link or None, title=title or None,
                         published=published_norm or None, fetched_at=fetched_at)
        raw = {
            "title": title[:500],
            "link": link[:1000],
            "summary": summary[:8000],
            "published": published_norm[:100],
            "categories": categories[:20],
            "feed": {"title": feed_title[:300], "link": feed_link[:500]},
        }
        items.append({"id": rid, "raw": raw})
    return items


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect configured RSS and Atom feeds.")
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
        print(f"collect_rss: error: {exc}", file=sys.stderr)
        return 2
    rc = 0
    for feed in feeds:
        if feed.kind != "rss":
            continue
        started = time.monotonic()
        run_id = new_run_id()
        fetched_at = utc_now()
        try:
            data, ctype = fetch_url(feed.url, timeout=args.timeout)
            items = parse_feed(decode_body(data, ctype), feed.id, fetched_at)
            added = 0
            for item in items:
                record = {
                    "v": 0,
                    "kind": "event",
                    "collector": "rss",
                    "source": feed.id,
                    "id": item["id"],
                    "run_id": run_id,
                    "fetched_at": fetched_at,
                    "raw": item["raw"],
                }
                if append_raw(root, "rss", record):
                    added += 1
            ms = duration_ms(started)
            append_health(root, "rss", make_health(
                "rss", feed.id, run_id, fetched_at, True, result_for_duration(ms),
                ms, feed.interval_min))
            print(f"{feed.id}: items={len(items)} new={added}")
        except Exception as exc:
            ms = duration_ms(started)
            append_health(root, "rss", make_health(
                "rss", feed.id, run_id, fetched_at, False, "error", ms, feed.interval_min))
            print(f"{feed.id}: error: {exc}", file=sys.stderr)
            rc = 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
