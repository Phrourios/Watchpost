"""Context-aware intel matching: the hits payload for the board.

A hit is an event with at least one correlation against the asset inventory,
enriched with matched asset rows and the blast radius taken from the
consequence assessment for that event. The blast radius reuses the assessment
and never double-counts matched assets: impacted rows exclude them.

Pure functions only: deterministic, offline, no I/O. Malformed input rows are
skipped defensively so a partial payload still renders.
"""
from __future__ import annotations

from collections.abc import Mapping

__all__ = ["build_hits"]


def _is_kev(event: Mapping) -> bool:
    """True when the event is a KEV hit: source kev, or vuln with a KEV tag."""
    source = event.get("source")
    if isinstance(source, str) and source.strip().lower() == "kev":
        return True
    category = event.get("category")
    if not isinstance(category, str) or category.strip().lower() != "vuln":
        return False
    tags = event.get("tags")
    if not isinstance(tags, (list, tuple)):
        return False
    return any(isinstance(tag, str) and tag.strip().lower() == "kev" for tag in tags)


def _inventory_asset(inventory, asset_id: str):
    getter = getattr(inventory, "asset", None)
    if not callable(getter):
        return None
    try:
        return getter(asset_id)
    except Exception:
        return None


def _asset_field(asset, name: str, default=""):
    if asset is None:
        return default
    try:
        value = getattr(asset, name, default)
    except Exception:
        return default
    return default if value is None else value


def _impact_count(inventory, asset_id: str) -> int:
    getter = getattr(inventory, "impact", None)
    if not callable(getter):
        return 0
    try:
        rows = getter(asset_id)
    except Exception:
        return 0
    return len(rows) if isinstance(rows, (list, tuple)) else 0


def _criticality(inventory, asset_id: str) -> int:
    asset = _inventory_asset(inventory, asset_id)
    value = _asset_field(asset, "criticality", 0)
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _str_list(value) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    return [item for item in value if isinstance(item, str)]


def _headline(hit: dict) -> str:
    """Plain sentence summary of one hit; no punctuation beyond commas."""
    count = hit["matched_count"]
    prefix = "KEV event" if hit["is_kev"] else "Event"
    line = f"{prefix} matches {count} asset" + ("" if count == 1 else "s")
    affected = hit["blast_radius"]["affected_count"]
    critical = hit["blast_radius"]["critical_affected"]
    if affected > count:
        line += f"; blast radius reaches {affected} assets"
        if critical:
            line += f" ({critical} critical)"
    return line


def build_hits(events, correlations, assessments, inventory=None) -> tuple[list[dict], dict]:
    """Return ``(hits, hit_summary)`` for every event with a correlation.

    ``hits`` is sorted for display: KEV first, then critical_affected desc,
    affected_count desc, hot desc, event id asc. ``hit_summary`` carries the
    board counts and the top event id and title.
    """
    events_by_id: dict[str, Mapping] = {}
    if isinstance(events, (list, tuple)):
        for event in events:
            if not isinstance(event, Mapping):
                continue
            event_id = event.get("id")
            if isinstance(event_id, str) and event_id:
                events_by_id.setdefault(event_id, event)

    corr_by_event: dict[str, list[Mapping]] = {}
    if isinstance(correlations, (list, tuple)):
        for record in correlations:
            if not isinstance(record, Mapping):
                continue
            event_id = record.get("event_id")
            asset_id = record.get("asset_id")
            if not isinstance(event_id, str) or not event_id:
                continue
            if not isinstance(asset_id, str) or not asset_id:
                continue
            corr_by_event.setdefault(event_id, []).append(record)

    assess_by_event: dict[str, Mapping] = {}
    if isinstance(assessments, (list, tuple)):
        for row in assessments:
            if not isinstance(row, Mapping):
                continue
            event_id = row.get("event_id")
            if isinstance(event_id, str) and event_id:
                assess_by_event.setdefault(event_id, row)

    hits: list[dict] = []
    for event_id in sorted(corr_by_event):
        event = events_by_id.get(event_id, {})
        # One correlation per asset and event pair; keep the best if a caller
        # supplies more than one rule for the same pair.
        best: dict[str, Mapping] = {}
        for record in corr_by_event[event_id]:
            asset_id = record["asset_id"]
            current = best.get(asset_id)
            if current is None or float(record.get("confidence", 0) or 0) > float(
                current.get("confidence", 0) or 0
            ):
                best[asset_id] = record

        matches = []
        for asset_id, record in best.items():
            asset = _inventory_asset(inventory, asset_id) if inventory is not None else None
            confidence = record.get("confidence", 0)
            confidence = float(confidence) if isinstance(confidence, (int, float)) else 0.0
            criticality = _asset_field(asset, "criticality", 0)
            matches.append({
                "asset_id": asset_id,
                "name": str(_asset_field(asset, "name", "")),
                "kind": str(_asset_field(asset, "kind", "")),
                "criticality": criticality
                if isinstance(criticality, int) and not isinstance(criticality, bool)
                else 0,
                "owner": str(_asset_field(asset, "owner", "")),
                "location": str(_asset_field(asset, "location", "")),
                "tags": _str_list(_asset_field(asset, "tags", ())),
                "rule": str(record.get("rule", "") or ""),
                "confidence": round(confidence, 2),
                "evidence": str(record.get("evidence", "") or ""),
                "impact_count": _impact_count(inventory, asset_id)
                if inventory is not None
                else 0,
            })
        matches.sort(key=lambda row: (-row["confidence"], row["asset_id"]))

        assessment = assess_by_event.get(event_id)
        if assessment is not None:
            impacted = []
            for row in assessment.get("impacted") or []:
                if not isinstance(row, Mapping):
                    continue
                target = row.get("asset_id")
                if not isinstance(target, str) or not target:
                    continue
                depth = row.get("depth")
                criticality = row.get("criticality")
                impacted.append({
                    "asset_id": target,
                    "depth": depth if isinstance(depth, int) and depth > 0 else 0,
                    "criticality": criticality
                    if isinstance(criticality, int) and not isinstance(criticality, bool)
                    else 0,
                    "path": _str_list(row.get("path")) or [target],
                    "via": _str_list(row.get("via")),
                })
            affected_count = assessment.get("affected_count")
            critical_affected = assessment.get("critical_affected")
            max_depth = assessment.get("max_depth")
            blast = {
                "affected_count": affected_count
                if isinstance(affected_count, int) and affected_count >= 0
                else len(matches),
                "critical_affected": critical_affected
                if isinstance(critical_affected, int) and critical_affected >= 0
                else 0,
                "max_depth": max_depth
                if isinstance(max_depth, int) and max_depth >= 0
                else 0,
                "impacted": impacted,
                "spofs": [item for item in _str_list(assessment.get("spofs")) if item],
            }
        else:
            # No assessment (for example every matched asset is unknown): the
            # blast radius is the matched set itself, never double-counted.
            blast = {
                "affected_count": len(matches),
                "critical_affected": sum(
                    1 for row in matches if row["criticality"] >= 4
                ),
                "max_depth": 0,
                "impacted": [],
                "spofs": [],
            }

        hot = event.get("hot")
        hit = {
            "id": event_id,
            "title": str(event.get("title", "") or ""),
            "ts": str(event.get("ts", "") or ""),
            "category": str(event.get("category", "") or ""),
            "source": str(event.get("source", "") or ""),
            "hot": hot if isinstance(hot, (int, float)) and not isinstance(hot, bool) else 0,
            "tags": _str_list(event.get("tags")),
            "entities": _str_list(event.get("entities")),
            "matched_count": len(matches),
            "is_kev": _is_kev(event),
            "matches": matches,
            "blast_radius": blast,
            "headline": "",
        }
        hit["headline"] = _headline(hit)
        hits.append(hit)

    hits.sort(key=lambda hit: (
        0 if hit["is_kev"] else 1,
        -hit["blast_radius"]["critical_affected"],
        -hit["blast_radius"]["affected_count"],
        -hit["hot"],
        hit["id"],
    ))

    matched_ids: set[str] = set()
    affected_ids: set[str] = set()
    for hit in hits:
        for row in hit["matches"]:
            matched_ids.add(row["asset_id"])
            affected_ids.add(row["asset_id"])
        for row in hit["blast_radius"]["impacted"]:
            affected_ids.add(row["asset_id"])
    critical_assets = sum(
        1 for asset_id in sorted(affected_ids) if _criticality(inventory, asset_id) >= 4
    )
    summary = {
        "total": len(hits),
        "kev": sum(1 for hit in hits if hit["is_kev"]),
        "matched_assets": len(matched_ids),
        "critical_assets": critical_assets,
        "affected_assets": len(affected_ids),
        "top_event_id": hits[0]["id"] if hits else "",
        "top_title": hits[0]["title"] if hits else "",
    }
    return hits, summary