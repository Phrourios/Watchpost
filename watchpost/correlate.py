"""Deterministic correlation of normalized events against monitored assets."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from functools import lru_cache

_CVE_VALID_RE = re.compile(r"CVE-\d{4}-\d{4,}")
_CVE_SEARCH_RE = re.compile(r"(?<!\w)CVE-\d{4}-\d{4,}(?!\w)", re.IGNORECASE)

_GENERIC_TAGS = frozenset(
    {
        "vulnerability",
        "remote code execution",
        "code execution",
        "privilege escalation",
        "security",
    }
)

_MAX_EVIDENCE = 300


@lru_cache(maxsize=4096)
def _term_pattern(term_lower: str):
    return re.compile(r"(?<!\w)" + re.escape(term_lower) + r"(?!\w)")


def _contains_term(term_lower: str, text_lower: str) -> bool:
    if not term_lower or not text_lower:
        return False
    return _term_pattern(term_lower).search(text_lower) is not None


def _contains_term_in(term_lower: str, texts_lower) -> bool:
    return any(_contains_term(term_lower, text) for text in texts_lower)


def _clean_field(value, max_len=None) -> str:
    if not isinstance(value, str):
        return ""
    chars = []
    for ch in value:
        code = ord(ch)
        if code < 32 or 127 <= code <= 159:
            continue
        chars.append(ch)
    text = "".join(chars).strip()
    if max_len is not None:
        text = text[:max_len]
    return text


def _plain_evidence(text: str) -> str:
    chars = []
    for ch in str(text):
        code = ord(ch)
        if code < 32 or 127 <= code <= 159:
            chars.append(" ")
        else:
            chars.append(ch)
    cleaned = " ".join("".join(chars).split())
    return cleaned[:_MAX_EVIDENCE]


def _string_list(value):
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        return []
    result = []
    for item in value:
        if isinstance(item, str):
            text = item.strip()
            if text:
                result.append(text)
    return result


def _asset_get(asset, field, default=None):
    if isinstance(asset, Mapping):
        return asset.get(field, default)
    try:
        return getattr(asset, field, default)
    except Exception:
        return default


def _inventory_assets(inventory):
    if inventory is None:
        return None
    if isinstance(inventory, Mapping):
        assets = inventory.get("assets")
    else:
        try:
            assets = getattr(inventory, "assets", None)
        except Exception:
            return None
    if not isinstance(assets, Mapping):
        return None
    return assets


def _iter_events(events):
    if events is None or isinstance(events, (str, bytes, Mapping)):
        return []
    try:
        return list(events)
    except TypeError:
        return []


def _hot_value(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    try:
        number = float(value)
    except (OverflowError, ValueError):
        return 0
    if not math.isfinite(number):
        return 0
    if number < 0:
        number = 0.0
    elif number > 100:
        number = 100.0
    if isinstance(value, int):
        return int(number)
    return number


def _copy_prov(event):
    raw = event.get("prov")
    if isinstance(raw, Mapping):
        return dict(raw)
    return {}


def _prepare_asset(asset):
    raw_id = _asset_get(asset, "id", None)
    if not isinstance(raw_id, str):
        return None
    asset_id = raw_id.strip()
    if not asset_id:
        return None
    name = _clean_field(_asset_get(asset, "name", ""))
    software = _string_list(_asset_get(asset, "software", None))
    tags = _string_list(_asset_get(asset, "tags", None))
    indicators = _string_list(_asset_get(asset, "indicators", None))
    cves = _string_list(_asset_get(asset, "cves", None))
    return {
        "id": asset_id,
        "name": name,
        "software": software,
        "tags": tags,
        "indicators": indicators,
        "cves": cves,
        "kev_fields": [name] + software + tags,
    }


def _prepare_event(event):
    if not isinstance(event, Mapping):
        return None
    raw_id = event.get("id")
    if not isinstance(raw_id, str):
        return None
    event_id = _clean_field(raw_id)
    if not event_id:
        return None
    raw_title = event.get("title")
    if not isinstance(raw_title, str):
        return None
    title = _clean_field(raw_title, 300)
    if not title:
        return None
    body = _clean_field(event.get("body"), 4000)
    tags = _string_list(event.get("tags"))
    entities = _string_list(event.get("entities"))
    return {
        "id": event_id,
        "title": title,
        "ts": _clean_field(event.get("ts")),
        "hot": _hot_value(event.get("hot")),
        "category": _clean_field(event.get("category")),
        "source": _clean_field(event.get("source")),
        "domain": _clean_field(event.get("domain")),
        "tags": tags,
        "texts": [title, body] + tags + entities,
    }


def _rule_cve(asset_cves, event_texts):
    wanted = set()
    for raw in asset_cves:
        cve = raw.strip().upper()
        if _CVE_VALID_RE.fullmatch(cve):
            wanted.add(cve)
    if not wanted:
        return None
    found = set()
    for text in event_texts:
        for match in _CVE_SEARCH_RE.finditer(text):
            found.add(match.group(0).upper())
    matched = sorted(wanted & found)
    if not matched:
        return None
    if len(matched) == 1:
        evidence = f"Matched asset CVE {matched[0]}"
    else:
        evidence = "Matched asset CVEs " + ", ".join(matched)
    return 0.95, _plain_evidence(evidence)


def _rule_indicator(asset_indicators, event_texts_lower):
    matched = []
    seen = set()
    for raw in asset_indicators:
        indicator = raw.strip()
        if len(indicator) < 3:
            continue
        low = indicator.lower()
        if low in seen:
            continue
        if _contains_term_in(low, event_texts_lower):
            seen.add(low)
            matched.append(indicator)
    if not matched:
        return None
    quoted = ", ".join(f'"{_plain_evidence(item)}"' for item in matched)
    return 0.80, _plain_evidence(f"Matched indicator {quoted}")


def _rule_kev(category, domain, event_tags, asset_fields):
    if category.lower() != "vuln" or domain.lower() != "cyber":
        return None
    has_kev = any(tag.strip().lower() == "kev" for tag in event_tags)
    if not has_kev:
        return None
    asset_lower = [field.lower() for field in asset_fields if field]
    matched = []
    seen = set()
    for raw in event_tags:
        tag = raw.strip()
        if len(tag) < 4:
            continue
        low = tag.lower()
        if low == "kev" or low in _GENERIC_TAGS:
            continue
        if low in seen:
            continue
        if _contains_term_in(low, asset_lower):
            seen.add(low)
            matched.append(tag)
    if not matched:
        return None
    confidence = 0.80 if len(matched) >= 2 else 0.65
    quoted = ", ".join(f'"{_plain_evidence(tag)}"' for tag in matched)
    return confidence, _plain_evidence(f"KEV event tags matched: {quoted}")


def correlate(inventory, events) -> list[dict]:
    """Match events against inventory assets and return best-rule correlations."""
    assets_map = _inventory_assets(inventory)
    if assets_map is None:
        return []
    assets = []
    for asset in assets_map.values():
        prepared = _prepare_asset(asset)
        if prepared is not None:
            assets.append(prepared)
    if not assets:
        return []

    records = []
    for raw_event in _iter_events(events):
        event = _prepare_event(raw_event)
        if event is None:
            continue
        event_lower = [text.lower() for text in event["texts"] if text]
        for asset in assets:
            candidates = []
            cve = _rule_cve(asset["cves"], event["texts"])
            if cve is not None:
                candidates.append((cve[0], 0, "cve_explicit", cve[1]))
            indicator = _rule_indicator(asset["indicators"], event_lower)
            if indicator is not None:
                candidates.append((indicator[0], 1, "indicator_match", indicator[1]))
            kev = _rule_kev(
                event["category"],
                event["domain"],
                event["tags"],
                asset["kev_fields"],
            )
            if kev is not None:
                candidates.append((kev[0], 2, "kev_vendor_product", kev[1]))
            if not candidates:
                continue
            confidence, _priority, rule, evidence = max(
                candidates, key=lambda item: (item[0], -item[1])
            )
            records.append(
                {
                    "asset_id": asset["id"],
                    "event_id": event["id"],
                    "rule": rule,
                    "classification": "CORRELATED",
                    "confidence": float(round(confidence, 2)),
                    "evidence": evidence,
                    "title": event["title"],
                    "ts": event["ts"],
                    "hot": event["hot"],
                    "category": event["category"],
                    "source": event["source"],
                    "prov": _copy_prov(raw_event),
                }
            )

    records.sort(key=lambda rec: (rec["asset_id"], -rec["confidence"], rec["event_id"]))
    return records


def _group(correlations, field):
    groups = {}
    if correlations is None or isinstance(correlations, (str, bytes, Mapping)):
        return groups
    try:
        iterator = iter(correlations)
    except TypeError:
        return groups
    for record in iterator:
        if not isinstance(record, Mapping):
            continue
        key = record.get(field)
        if not isinstance(key, str):
            continue
        groups.setdefault(key, []).append(record)
    return groups


def by_asset(correlations) -> dict[str, list[dict]]:
    """Group correlations by asset id, preserving input order."""
    return _group(correlations, "asset_id")


def by_event(correlations) -> dict[str, list[dict]]:
    """Group correlations by event id, preserving input order."""
    return _group(correlations, "event_id")


__all__ = ["correlate", "by_asset", "by_event"]
