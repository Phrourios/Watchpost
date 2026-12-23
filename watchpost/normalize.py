"""Convert raw collector records into validated schema v0 events."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from html.parser import HTMLParser

from .schema import SchemaError, clean_text, normalize_ts, validate_event

_BLOCK_TAGS = {
    "address",
    "article",
    "aside",
    "blockquote",
    "br",
    "dd",
    "div",
    "dl",
    "dt",
    "figcaption",
    "figure",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "li",
    "main",
    "nav",
    "ol",
    "p",
    "pre",
    "section",
    "table",
    "td",
    "th",
    "tr",
    "ul",
}
_SKIP_TAGS = {"script", "style"}


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            self._skip += 1
        elif self._skip == 0 and tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_startendtag(self, tag, attrs):
        tag = tag.lower()
        if self._skip == 0 and tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_endtag(self, tag):
        tag = tag.lower()
        if tag in _SKIP_TAGS:
            if self._skip > 0:
                self._skip -= 1
        elif self._skip == 0 and tag in _BLOCK_TAGS:
            self.parts.append(" ")

    def handle_data(self, data):
        if self._skip == 0:
            self.parts.append(data)


def html_to_text(fragment: str) -> str:
    """Convert an HTML fragment to plain text, dropping script/style content."""
    if fragment is None:
        return ""
    if not isinstance(fragment, str):
        fragment = str(fragment)
    parser = _TextExtractor()
    try:
        parser.feed(fragment)
        parser.close()
    except Exception:
        # HTMLParser is lenient, but never let hostile markup abort normalization.
        pass
    text = " ".join("".join(parser.parts).split())
    return clean_text(text, None)


def _first_value(raw: Mapping, keys):
    for key in keys:
        value = raw.get(key)
        if value is not None and value != "":
            return value
    return None


def _scalar_text(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        for key in ("#text", "text", "value", "content", "term", "label", "name"):
            if isinstance(value.get(key), str):
                return value[key]
        return ""
    if isinstance(value, (list, tuple)):
        return " ".join(_scalar_text(item) for item in value if item is not None)
    return str(value)


def rss_id(
    source,
    guid=None,
    link=None,
    title=None,
    published=None,
    fetched_at=None,
) -> str:
    """Return a stable, source-scoped RSS event id."""
    source_text = "" if source is None else str(source)
    if guid is not None and str(guid).strip():
        material = "guid:" + str(guid).strip()
    elif link is not None and str(link).strip():
        material = "link:" + str(link).strip()
    else:
        published_text = published if published not in (None, "") else fetched_at
        material = (
            "title:"
            + ("" if title is None else str(title).strip())
            + "\x1f"
            + ("" if published_text is None else str(published_text).strip())
        )
    digest = hashlib.sha256(
        (source_text + "\x1f" + material).encode("utf-8")
    ).hexdigest()[:16]
    prefix = re.sub(r"[^a-z0-9_-]+", "-", source_text.lower()).strip("-_")[:12]
    if not prefix or not prefix[0].isalnum():
        prefix = "rss"
    return f"{prefix}-{digest}"


def _raw_ref(collector, source, ident, record) -> str:
    ref = record.get("raw_ref")
    if isinstance(ref, str) and ref.strip():
        return ref.strip()
    return f"{collector}:{source}:{ident}"


def _base_prov(collector, source, ident, record, fetched_at=None) -> dict:
    prov = {
        "collector": collector,
        "run_id": record.get("run_id") if isinstance(record.get("run_id"), str) else "",
        "raw_ref": _raw_ref(collector, source, ident, record),
    }
    if fetched_at:
        prov["fetched_at"] = fetched_at
    return prov


def _normalize_already_normalized(raw: Mapping, record, collector: str) -> dict:
    merged = dict(raw)
    if not merged.get("id") and record.get("id") is not None:
        merged["id"] = record.get("id")
    if not merged.get("source") and record.get("source") is not None:
        merged["source"] = record.get("source")
    if not merged.get("ts") and record.get("fetched_at") is not None:
        merged["ts"] = record.get("fetched_at")
    if not merged.get("prov"):
        source = merged.get("source") or record.get("source") or ""
        ident = merged.get("id") or record.get("id") or ""
        fetched = record.get("fetched_at")
        if fetched:
            try:
                fetched = normalize_ts(fetched, default=merged.get("ts"))
            except SchemaError:
                fetched = None
        merged["prov"] = _base_prov(
            collector, str(source), str(ident), record, fetched_at=fetched
        )
    return validate_event(merged)


def _normalize_rss(record: Mapping, source: str, raw: Mapping) -> dict:
    collector = "rss"
    published_raw = _first_value(
        raw,
        (
            "published",
            "published_at",
            "publishedAt",
            "pubDate",
            "pub_date",
            "updated",
            "date",
        ),
    )
    fetched_raw = record.get("fetched_at")
    if fetched_raw in (None, ""):
        fetched_raw = raw.get("fetched_at")

    if published_raw is not None:
        ts = normalize_ts(published_raw, default=fetched_raw)
    else:
        ts = normalize_ts(fetched_raw)
    if fetched_raw not in (None, ""):
        fetched_at = normalize_ts(fetched_raw, default=ts)
    else:
        fetched_at = ts

    title = clean_text(_scalar_text(_first_value(raw, ("title", "name"))), 300)
    if not title:
        title = "(untitled)"

    ident = record.get("id")
    if not isinstance(ident, str) or not ident.strip():
        ident = rss_id(
            source,
            guid=_first_value(raw, ("guid", "id")),
            link=_first_value(raw, ("link", "url")),
            title=title,
            published=published_raw if published_raw is not None else fetched_raw,
            fetched_at=fetched_raw,
        )

    summary = _first_value(
        raw, ("summary", "description", "content", "summary_text", "content_html")
    )
    body = html_to_text(_scalar_text(summary)) if summary is not None else ""

    categories_raw = raw.get("categories")
    if categories_raw is None:
        categories_raw = raw.get("category")
    if categories_raw is None:
        categories = []
    elif isinstance(categories_raw, (list, tuple)):
        categories = [
            _scalar_text(item) for item in categories_raw if item is not None
        ]
    else:
        categories = [_scalar_text(categories_raw)]

    entities_raw = raw.get("entities")
    if isinstance(entities_raw, (list, tuple)):
        entities = [item for item in entities_raw if isinstance(item, str)]
    else:
        entities = []

    if raw.get("ll") is not None:
        ll = raw.get("ll")
    elif raw.get("lat") is not None and raw.get("lon") is not None:
        ll = [raw.get("lat"), raw.get("lon")]
    else:
        ll = None

    candidate = {
        "id": ident,
        "ts": ts,
        "source": source,
        "domain": "cyber",
        "category": "news",
        "title": title,
        "body": body,
        "tags": categories,
        "entities": entities,
        "ll": ll,
        "confidence": 0.6,
        "priv": False,
        "prov": _base_prov(collector, source, str(ident), record, fetched_at=fetched_at),
    }
    if raw.get("hot") is not None:
        candidate["hot"] = raw.get("hot")
    return validate_event(candidate)


def _normalize_kev(record: Mapping, source: str, raw: Mapping) -> dict:
    collector = "kev"
    cve_value = _first_value(raw, ("cveID", "cve_id", "cve"))
    if cve_value is None:
        raise SchemaError("KEV raw entry requires cveID")
    cve = clean_text(_scalar_text(cve_value), 128)
    if not cve:
        raise SchemaError("KEV raw entry requires cveID")

    fetched_raw = record.get("fetched_at")
    if fetched_raw in (None, ""):
        fetched_raw = raw.get("fetched_at")
    date_added = _first_value(raw, ("dateAdded", "date_added"))
    if date_added is not None:
        ts = normalize_ts(date_added, default=fetched_raw)
    else:
        ts = normalize_ts(fetched_raw)
    if fetched_raw not in (None, ""):
        fetched_at = normalize_ts(fetched_raw, default=ts)
    else:
        fetched_at = ts

    vuln_name = clean_text(
        _scalar_text(_first_value(raw, ("vulnerabilityName", "vulnerability_name"))), 300
    )
    title = vuln_name or cve

    short = clean_text(
        _scalar_text(_first_value(raw, ("shortDescription", "short_description"))), 4000
    )
    action = clean_text(
        _scalar_text(
            _first_value(raw, ("requiredAction", "required_action"))
        ),
        4000,
    )
    body = " ".join(part for part in (short, action) if part)

    vendor = clean_text(
        _scalar_text(_first_value(raw, ("vendorProject", "vendor_project", "vendor"))), 64
    )
    product = clean_text(_scalar_text(raw.get("product")), 64)
    tags = [tag for tag in (vendor, product, "KEV") if tag]

    entities = [cve]
    entities_raw = raw.get("entities")
    if isinstance(entities_raw, (list, tuple)):
        entities.extend(item for item in entities_raw if isinstance(item, str))

    if raw.get("ll") is not None:
        ll = raw.get("ll")
    elif raw.get("lat") is not None and raw.get("lon") is not None:
        ll = [raw.get("lat"), raw.get("lon")]
    else:
        ll = None

    candidate = {
        "id": cve,
        "ts": ts,
        "source": source,
        "domain": "cyber",
        "category": "vuln",
        "title": title,
        "body": body,
        "tags": tags,
        "entities": entities,
        "ll": ll,
        "confidence": 0.9,
        "priv": False,
        "prov": _base_prov(collector, source, cve, record, fetched_at=fetched_at),
    }
    if raw.get("hot") is not None:
        candidate["hot"] = raw.get("hot")
    return validate_event(candidate)


def normalize_record(record: dict) -> dict:
    """Normalize a raw collector envelope or an already-normalized event."""
    if not isinstance(record, Mapping):
        raise SchemaError("record must be an object")
    if record.get("v") not in (0, None, "0"):
        raise SchemaError("unsupported event version")
    if record.get("kind") == "health":
        raise SchemaError("health line is not an event")

    if isinstance(record.get("raw"), Mapping):
        raw = record.get("raw")
        collector_raw = record.get("collector")
        if not isinstance(collector_raw, str) or not collector_raw.strip():
            raise SchemaError("raw event requires collector")
        collector = collector_raw.strip().lower()
        if "domain" in raw and "category" in raw:
            return _normalize_already_normalized(raw, record, collector)
        source_raw = record.get("source")
        if source_raw is None:
            source_raw = raw.get("source")
        if not isinstance(source_raw, str) or not source_raw.strip():
            raise SchemaError("raw event requires source")
        source = clean_text(source_raw, 64)
        if collector == "rss":
            return _normalize_rss(record, source, raw)
        if collector == "kev":
            return _normalize_kev(record, source, raw)
        raise SchemaError(f"unknown collector: {collector}")

    if "domain" in record and "category" in record:
        return validate_event(record)
    if "raw" in record and ("collector" in record or record.get("kind") == "event"):
        raise SchemaError("raw event requires a raw object")
    raise SchemaError("record is neither a raw envelope nor a normalized event")


__all__ = ["normalize_record", "html_to_text", "rss_id"]
