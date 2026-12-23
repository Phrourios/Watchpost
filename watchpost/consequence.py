"""Deterministic dependency-impact assessments for correlated intelligence.

This is the foundation of the Consequence Engine. It walks the dependency graph
in reverse from every matched asset and labels the result SIMULATED because the
impact depends on the model's stated assumptions. It never invents facts,
probabilities or time estimates.
"""
from __future__ import annotations

from collections.abc import Mapping

ASSUMPTIONS = (
    "Dependency edges in feeds/dependencies.csv are accurate.",
    "Failure of a dependency affects every asset that depends on it directly or transitively.",
    "Impact depth is graph distance in the model, not a time estimate or probability.",
)


def _asset_ids(correlations: list) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for corr in correlations:
        if not isinstance(corr, Mapping):
            continue
        event_id = corr.get("event_id")
        asset_id = corr.get("asset_id")
        if not isinstance(event_id, str) or not event_id:
            continue
        if not isinstance(asset_id, str) or not asset_id:
            continue
        grouped.setdefault(event_id, []).append(dict(corr))
    return grouped


def _merge_path(existing: dict, candidate: dict) -> None:
    if candidate["depth"] < existing["depth"]:
        existing["depth"] = candidate["depth"]
        existing["path"] = candidate["path"]
    elif candidate["depth"] == existing["depth"] and candidate["path"] < existing["path"]:
        existing["path"] = candidate["path"]


def assess(inventory, events: list, correlations: list) -> list[dict]:
    """Return one SIMULATED impact assessment per event that matches at least one asset.

    ``inventory`` must provide ``impact(asset_id)`` returning dicts with
    ``asset_id``, ``depth``, ``path`` and ``criticality``, and
    ``single_points_of_failure()`` returning dicts with ``asset_id``.
    """
    if not isinstance(events, list):
        events = []
    if not isinstance(correlations, list):
        correlations = []

    events_by_id: dict[str, dict] = {}
    for event in events:
        if isinstance(event, Mapping) and isinstance(event.get("id"), str):
            events_by_id[event["id"]] = dict(event)

    grouped = _asset_ids(correlations)
    spof_ids = set()
    try:
        for row in inventory.single_points_of_failure():
            if isinstance(row, Mapping) and isinstance(row.get("asset_id"), str):
                spof_ids.add(row["asset_id"])
    except Exception:
        spof_ids = set()

    assessments: list[dict] = []
    for event_id in sorted(grouped):
        records = grouped[event_id]
        asset_ids = sorted({r["asset_id"] for r in records})
        matched = []
        impacted: dict[str, dict] = {}
        for asset_id in asset_ids:
            asset = inventory.asset(asset_id) if hasattr(inventory, "asset") else None
            if asset is None:
                # Unknown asset: keep the correlation evidence but do not model it.
                continue
            matched.append(asset_id)
            try:
                rows = inventory.impact(asset_id)
            except Exception:
                rows = []
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                target = row.get("asset_id")
                depth = row.get("depth")
                path = row.get("path")
                if not isinstance(target, str) or not target or target in asset_ids:
                    continue
                if not isinstance(depth, int) or depth < 1:
                    continue
                if not isinstance(path, (list, tuple)) or not all(isinstance(p, str) for p in path):
                    path = [asset_id, target]
                candidate = {
                    "asset_id": target,
                    "depth": depth,
                    "path": list(path),
                    "criticality": int(row.get("criticality", 0) or 0),
                    "via": [asset_id],
                }
                existing = impacted.get(target)
                if existing is None:
                    impacted[target] = candidate
                else:
                    _merge_path(existing, candidate)
                    if asset_id not in existing["via"]:
                        existing["via"].append(asset_id)
        if not matched:
            continue
        impacted_rows = sorted(
            impacted.values(),
            key=lambda r: (r["depth"], -r["criticality"], r["asset_id"]),
        )
        affected = set(matched) | {r["asset_id"] for r in impacted_rows}
        event = events_by_id.get(event_id, {})
        evidence = [
            {
                "asset_id": r["asset_id"],
                "rule": r.get("rule", ""),
                "confidence": r.get("confidence", 0),
                "evidence": r.get("evidence", ""),
            }
            for r in sorted(records, key=lambda r: (r["asset_id"], -int(round(float(r.get("confidence", 0) or 0) * 100)), r.get("rule", "")))
        ]
        confidence_value = max(
            (float(r.get("confidence", 0) or 0) for r in records if isinstance(r.get("confidence", 0), (int, float))),
            default=0.0,
        )
        title = event.get("title")
        ts = event.get("ts")
        hot = event.get("hot", 0)
        category = event.get("category", "")
        source = event.get("source", "")
        assessments.append({
            "event_id": event_id,
            "title": title if isinstance(title, str) else "",
            "ts": ts if isinstance(ts, str) else "",
            "category": category if isinstance(category, str) else "",
            "source": source if isinstance(source, str) else "",
            "hot": hot if isinstance(hot, (int, float)) and not isinstance(hot, bool) else 0,
            "classification": "SIMULATED",
            "confidence": round(confidence_value, 2),
            "matched_assets": matched,
            "impacted": impacted_rows,
            "affected_count": len(affected),
            "max_depth": max((r["depth"] for r in impacted_rows), default=0),
            "critical_affected": sum(
                1
                for r in impacted_rows
                if r["criticality"] >= 4
            ),
            "spofs": sorted(affected & spof_ids),
            "evidence": evidence,
            "assumptions": list(ASSUMPTIONS),
        })

    assessments.sort(key=lambda r: (-r["affected_count"], -r["max_depth"], r["event_id"]))
    return assessments


def summary(assessments: list[dict]) -> dict:
    """Return compact counts for the board payload."""
    if not isinstance(assessments, list):
        assessments = []
    affected: set[str] = set()
    matched: set[str] = set()
    spofs: set[str] = set()
    max_depth = 0
    for row in assessments:
        if not isinstance(row, Mapping):
            continue
        for asset_id in row.get("matched_assets", []) or []:
            if isinstance(asset_id, str):
                matched.add(asset_id)
                affected.add(asset_id)
        for impact in row.get("impacted", []) or []:
            if isinstance(impact, Mapping) and isinstance(impact.get("asset_id"), str):
                affected.add(impact["asset_id"])
        for asset_id in row.get("spofs", []) or []:
            if isinstance(asset_id, str):
                spofs.add(asset_id)
        depth = row.get("max_depth", 0)
        if isinstance(depth, int) and depth > max_depth:
            max_depth = depth
    return {
        "events": len(assessments),
        "matched_assets": len(matched),
        "assets_affected": len(affected),
        "max_depth": max_depth,
        "spofs": sorted(spofs),
    }


__all__ = ["ASSUMPTIONS", "assess", "summary"]
