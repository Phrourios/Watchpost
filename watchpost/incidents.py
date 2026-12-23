"""Deterministic compound-incident grouping for Watchpost consequence assessments.

A compound incident joins assessments that are close in time and share at least
one matched or impacted asset. Overlap is an INFERRED signal, not proof of a
common cause.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import datetime, timezone

ASSUMPTIONS = (
    "Events within the window whose matched assets or impacted assets overlap are grouped as one compound incident.",
    "Overlap is a correlation signal, not proof of a common cause.",
    "Impact comes from the deterministic dependency model; it is not a probability or duration.",
)


def _parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _int(value) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0
    return int(value)


def _assessment_info(index: int, assessment: Mapping) -> dict | None:
    event_id = assessment.get("event_id")
    if not isinstance(event_id, str) or not event_id:
        return None
    ts = _parse_ts(assessment.get("ts"))
    if ts is None:
        return None
    matched = assessment.get("matched_assets")
    matched_ids = sorted({a for a in matched if isinstance(a, str) and a}) if isinstance(matched, list) else []
    impacted_rows = assessment.get("impacted")
    impacted_ids: set[str] = set()
    criticality: dict[str, int] = {}
    if isinstance(impacted_rows, list):
        for row in impacted_rows:
            if not isinstance(row, Mapping):
                continue
            asset_id = row.get("asset_id")
            if not isinstance(asset_id, str) or not asset_id:
                continue
            impacted_ids.add(asset_id)
            crit = _int(row.get("criticality"))
            if crit > criticality.get(asset_id, 0):
                criticality[asset_id] = crit
    affected = set(matched_ids) | impacted_ids
    if not affected:
        return None
    return {
        "index": index,
        "event_id": event_id,
        "ts": ts,
        "ts_text": assessment.get("ts"),
        "title": assessment.get("title") if isinstance(assessment.get("title"), str) else "",
        "hot": assessment.get("hot") if isinstance(assessment.get("hot"), (int, float)) and not isinstance(assessment.get("hot"), bool) else 0,
        "category": assessment.get("category") if isinstance(assessment.get("category"), str) else "",
        "source": assessment.get("source") if isinstance(assessment.get("source"), str) else "",
        "matched_assets": matched_ids,
        "impacted_assets": sorted(impacted_ids),
        "affected": affected,
        "criticality": criticality,
        "max_depth": max(0, _int(assessment.get("max_depth"))),
        "spofs": sorted({
            a for a in assessment.get("spofs", [])
            if isinstance(a, str) and a
        }) if isinstance(assessment.get("spofs"), list) else [],
        "classification": assessment.get("classification") if isinstance(assessment.get("classification"), str) else "SIMULATED",
    }


def compound_incidents(assessments: list, window_hours: float = 24) -> list[dict]:
    """Group assessments into compound incidents.

    Two assessments connect when their timestamps are within ``window_hours``
    and their matched or impacted asset sets intersect. Connected components
    with at least two assessments become incidents.
    """
    if isinstance(window_hours, bool) or not isinstance(window_hours, (int, float)):
        raise ValueError("window_hours must be a positive number")
    if window_hours <= 0 or window_hours > 24 * 30:
        raise ValueError("window_hours must be greater than 0 and at most 720")
    if not isinstance(assessments, list):
        return []

    infos = []
    for index, row in enumerate(assessments):
        if isinstance(row, Mapping):
            info = _assessment_info(index, row)
            if info is not None:
                infos.append(info)
    infos.sort(key=lambda row: (row["ts"], row["event_id"], row["index"]))

    parent = list(range(len(infos)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    seconds = float(window_hours) * 3600.0
    basis: list[tuple[int, int, list[str]]] = []
    for i in range(len(infos)):
        for j in range(i + 1, len(infos)):
            delta = abs((infos[j]["ts"] - infos[i]["ts"]).total_seconds())
            if delta > seconds:
                continue
            shared = sorted(infos[i]["affected"] & infos[j]["affected"])
            if not shared:
                continue
            union(i, j)
            a, b = sorted((infos[i]["event_id"], infos[j]["event_id"]))
            basis.append((i, j, shared))

    components: dict[int, list[int]] = {}
    for i in range(len(infos)):
        components.setdefault(find(i), []).append(i)

    incidents: list[dict] = []
    for members in components.values():
        if len(members) < 2:
            continue
        rows = [infos[i] for i in members]
        rows.sort(key=lambda row: (row["ts"], row["event_id"], row["index"]))
        event_ids = sorted({row["event_id"] for row in rows})
        digest = hashlib.sha256(",".join(event_ids).encode("utf-8")).hexdigest()[:8].upper()
        affected: set[str] = set()
        impacted: set[str] = set()
        criticality: dict[str, int] = {}
        spofs: set[str] = set()
        max_depth = 0
        asset_counts: dict[str, int] = {}
        for row in rows:
            affected |= row["affected"]
            impacted |= set(row["impacted_assets"])
            spofs |= set(row["spofs"])
            max_depth = max(max_depth, row["max_depth"])
            for asset_id, crit in row["criticality"].items():
                if crit > criticality.get(asset_id, 0):
                    criticality[asset_id] = crit
            for asset_id in row["affected"]:
                asset_counts[asset_id] = asset_counts.get(asset_id, 0) + 1
        shared = sorted(asset for asset, count in asset_counts.items() if count >= 2)
        member_indexes = set(members)
        pairs = []
        for i, j, shared_pair in basis:
            if i in member_indexes and j in member_indexes:
                a, b = sorted((infos[i]["event_id"], infos[j]["event_id"]))
                pairs.append({"a": a, "b": b, "shared_assets": shared_pair})
        pairs.sort(key=lambda pair: (pair["a"], pair["b"]))
        events = [
            {
                "event_id": row["event_id"],
                "title": row["title"],
                "ts": row["ts_text"],
                "hot": row["hot"],
                "category": row["category"],
                "source": row["source"],
                "matched_assets": row["matched_assets"],
                "impacted_assets": row["impacted_assets"],
            }
            for row in rows
        ]
        critical_impacted = sum(1 for asset_id in impacted if criticality.get(asset_id, 0) >= 4)
        incidents.append({
            "id": f"INC-{digest}",
            "classification": "INFERRED",
            "event_ids": event_ids,
            "events": events,
            "basis": pairs,
            "shared_assets": shared,
            "affected_assets": sorted(affected),
            "impacted_assets": sorted(impacted),
            "critical_impacted": critical_impacted,
            "max_depth": max_depth,
            "spofs": sorted(spofs),
            "window_hours": window_hours,
            "assumptions": list(ASSUMPTIONS),
        })

    incidents.sort(key=lambda row: (-len(row["event_ids"]), -row["critical_impacted"], row["id"]))
    return incidents


def summary(incidents: list[dict]) -> dict:
    """Return compact counts for the board payload."""
    if not isinstance(incidents, list):
        incidents = []
    affected: set[str] = set()
    events = 0
    max_depth = 0
    for row in incidents:
        if not isinstance(row, Mapping):
            continue
        ids = row.get("event_ids")
        if isinstance(ids, list):
            events += len({e for e in ids if isinstance(e, str)})
        assets = row.get("affected_assets")
        if isinstance(assets, list):
            affected |= {a for a in assets if isinstance(a, str)}
        depth = row.get("max_depth")
        if isinstance(depth, int) and depth > max_depth:
            max_depth = depth
    return {
        "count": len([row for row in incidents if isinstance(row, Mapping)]),
        "events": events,
        "affected_assets": len(affected),
        "max_depth": max_depth,
    }


__all__ = ["ASSUMPTIONS", "compound_incidents", "summary"]
