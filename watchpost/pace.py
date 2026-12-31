"""Deterministic PACE failover timeline over the dependency graph.

PACE groups come from optional columns in ``feeds/dependencies.csv``. A group
belongs to one consumer asset and lists tier providers in failover order
``P``, ``A``, ``C``, ``E``. Primary ``P`` is active at minute 0. When the
active tier's provider is down or its finite ``endurance_hours`` runs out, the
next healthy tier takes over after ``switchover_min`` of downtime. Every
number is SIMULATED model arithmetic, not a probability.
"""

from __future__ import annotations

from collections import deque
from decimal import Decimal

PACE_CLASSIFICATION = "SIMULATED"
PACE_LABEL = "SIMULATED PACE failover model arithmetic, not probability."

PACE_ASSUMPTIONS = (
    "PACE failover is SIMULATED model arithmetic, not probability.",
    "Primary tier P is active at minute 0; tiers fail over in order P, A, C, E.",
    "A tier ends when its provider is down or its finite endurance_hours runs out from activation.",
    "A switchover completes at the later of failure + switchover_min and the next minute a later tier provider is healthy.",
    "A tier provider that recovers before a switchover completes restores the same tier with a fresh endurance clock; later tiers do not fail back to earlier tiers.",
    "If every remaining tier fails or exhausts with no known recovery, the consumer fails and stays down for the horizon.",
    "PACE timelines use bounded deterministic iteration, so dependency cycles are safe and repeatable.",
)

MAX_ITERATIONS = 32
MAX_SEGMENTS = 64

Interval = tuple[int, "int | None"]


def _normalize_one(interval) -> Interval | None:
    start, end = interval
    if isinstance(start, bool) or not isinstance(start, int) or start < 0:
        raise ValueError("interval start must be a non-negative integer")
    if end is not None:
        if isinstance(end, bool) or not isinstance(end, int):
            raise ValueError("interval end must be an integer or null")
        if end <= start:
            return None
    return (start, end)


def normalize_intervals(intervals) -> list[Interval]:
    """Merge overlapping or touching half-open downtime intervals."""
    cleaned = []
    for interval in intervals or ():
        item = _normalize_one(interval)
        if item is not None:
            cleaned.append(item)
    if not cleaned:
        return []
    cleaned.sort(key=lambda item: (item[0], item[1] is None, item[1] or 0))
    merged: list[Interval] = []
    for start, end in cleaned:
        if not merged:
            merged.append((start, end))
            continue
        prev_start, prev_end = merged[-1]
        if prev_end is None:
            continue
        if start <= prev_end:
            if end is None or end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def is_down(intervals, minute: int) -> bool:
    for start, end in intervals:
        if start <= minute and (end is None or minute < end):
            return True
    return False


def _next_healthy_time(intervals, minute: int):
    current = minute
    while is_down(intervals, current):
        covering_end = None
        for start, end in intervals:
            if start <= current and (end is None or current < end):
                covering_end = end
                break
        if covering_end is None:
            return None
        current = max(current, covering_end)
    return current


def _next_down_start(intervals, minute: int):
    for start, _end in intervals:
        if start > minute:
            return start
    return None


def _tier_json(tier) -> dict:
    endurance_min = tier.endurance_min
    if tier.endurance_hours is None:
        endurance_hours = None
    else:
        value = Decimal(tier.endurance_hours)
        if value == value.to_integral_value():
            endurance_hours = int(value)
        else:
            endurance_hours = float(value)
    return {
        "tier": tier.tier,
        "provider": tier.provider,
        "endurance_hours": endurance_hours,
        "endurance_min": endurance_min,
    }


def _interval_json(intervals) -> list[dict]:
    return [
        {"start_min": start, "end_min": end}
        for start, end in normalize_intervals(intervals)
    ]


def _downtime_minutes(intervals, horizon: int) -> int:
    total = 0
    for start, end in normalize_intervals(intervals):
        left = max(0, start)
        right = horizon if end is None else min(end, horizon)
        if right > left:
            total += right - left
    return total


def _simulate_group(group, provider_down: dict, horizon: int) -> tuple[dict, list[Interval]]:
    tiers = list(group.tiers)
    if not tiers:
        return (
            {
                "group": group.name,
                "consumer": group.consumer,
                "kind": group.kind,
                "switchover_min": group.switchover_min,
                "tiers": [],
                "timeline": [],
                "consumer_down": [],
                "failure_min": None,
                "switchover_gaps": [],
                "total_switchover_gap_min": 0,
                "downtime_min": 0,
            },
            [],
        )

    segments: list[dict] = []
    down_raw: list[Interval] = []
    gaps: list[dict] = []
    failure_min = None
    active_index = 0
    activation = 0

    while len(segments) < MAX_SEGMENTS:
        tier = tiers[active_index]
        pdown = provider_down.get(tier.provider, [])
        endurance_min = tier.endurance_min
        exhaust_at = (
            activation + endurance_min if endurance_min is not None else None
        )
        if not is_down(pdown, activation):
            outage_at = _next_down_start(pdown, activation)
            if outage_at is None:
                end_time = exhaust_at
                end_reason = (
                    "endurance_exhausted" if exhaust_at is not None else None
                )
            elif exhaust_at is not None and exhaust_at < outage_at:
                end_time = exhaust_at
                end_reason = "endurance_exhausted"
            else:
                end_time = outage_at
                end_reason = "provider_failed"
        else:
            end_time = activation
            end_reason = "provider_failed"

        if end_time is None or end_time > horizon:
            segments.append(
                {
                    "tier": tier.tier,
                    "provider": tier.provider,
                    "activated_min": activation,
                    "ended_min": horizon,
                    "end_reason": "horizon",
                    "exhausted_at_min": None,
                }
            )
            break

        segments.append(
            {
                "tier": tier.tier,
                "provider": tier.provider,
                "activated_min": activation,
                "ended_min": end_time,
                "end_reason": end_reason,
                "exhausted_at_min": (
                    end_time if end_reason == "endurance_exhausted" else None
                ),
            }
        )

        same_restore = None
        if end_reason == "provider_failed":
            same_restore = _next_healthy_time(pdown, end_time)
            if same_restore is not None and same_restore <= end_time:
                same_restore = None

        target_min = end_time + group.switchover_min
        best_time = None
        best_index = None
        for index in range(active_index + 1, len(tiers)):
            provider = tiers[index].provider
            candidate = _next_healthy_time(provider_down.get(provider, []), target_min)
            if candidate is None:
                continue
            if (
                best_time is None
                or candidate < best_time
                or (candidate == best_time and index < best_index)
            ):
                best_time = candidate
                best_index = index

        if same_restore is not None and (
            best_time is None or same_restore <= best_time
        ):
            down_raw.append((end_time, same_restore))
            if same_restore > horizon:
                break
            activation = same_restore
            continue
        if best_time is not None and best_index is not None:
            down_raw.append((end_time, best_time))
            gaps.append(
                {
                    "from_tier": tier.tier,
                    "to_tier": tiers[best_index].tier,
                    "start_min": end_time,
                    "end_min": best_time,
                    "gap_min": best_time - end_time,
                }
            )
            if best_time > horizon:
                break
            active_index = best_index
            activation = best_time
            continue

        down_raw.append((end_time, None))
        failure_min = end_time
        break

    consumer_down = normalize_intervals(down_raw)
    total_gap = 0
    for gap in gaps:
        left = max(0, gap["start_min"])
        right = min(gap["end_min"], horizon)
        if right > left:
            total_gap += right - left
    report = {
        "group": group.name,
        "consumer": group.consumer,
        "kind": group.kind,
        "switchover_min": group.switchover_min,
        "tiers": [_tier_json(tier) for tier in tiers],
        "timeline": [
            row for row in segments if row["activated_min"] <= horizon
        ],
        "consumer_down": _interval_json(consumer_down),
        "failure_min": failure_min,
        "switchover_gaps": gaps,
        "total_switchover_gap_min": total_gap,
        "downtime_min": _downtime_minutes(consumer_down, horizon),
    }
    return report, consumer_down


def _protected_group_report(group) -> dict:
    return {
        "group": group.name,
        "consumer": group.consumer,
        "kind": group.kind,
        "switchover_min": group.switchover_min,
        "tiers": [_tier_json(tier) for tier in group.tiers],
        "timeline": [],
        "consumer_down": [],
        "failure_min": None,
        "switchover_gaps": [],
        "total_switchover_gap_min": 0,
        "downtime_min": 0,
    }


def _plain_edges(inventory) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    deps: dict[str, set[str]] = {}
    dependents: dict[str, set[str]] = {}
    for edge in inventory.edges:
        if getattr(edge, "pace_group", ""):
            continue
        if edge.from_id not in inventory.assets or edge.to_id not in inventory.assets:
            continue
        deps.setdefault(edge.from_id, set()).add(edge.to_id)
        dependents.setdefault(edge.to_id, set()).add(edge.from_id)
    return (
        {key: sorted(value) for key, value in deps.items()},
        {key: sorted(value) for key, value in dependents.items()},
    )


def _plain_closure(
    seeds: dict[str, list[Interval]],
    deps: dict[str, list[str]],
    dependents: dict[str, list[str]],
    protected: set[str],
    asset_ids,
) -> dict[str, list[Interval]]:
    down = {asset_id: [] for asset_id in asset_ids}
    base = {}
    for asset_id in asset_ids:
        if asset_id in protected:
            base[asset_id] = []
        else:
            base[asset_id] = normalize_intervals(seeds.get(asset_id, []))
        down[asset_id] = list(base[asset_id])
    queue = deque(sorted(asset_ids))
    queued = set(asset_ids)
    while queue:
        asset_id = queue.popleft()
        queued.discard(asset_id)
        if asset_id in protected:
            merged = []
        else:
            combined = list(base[asset_id])
            for provider in deps.get(asset_id, ()):
                combined.extend(down.get(provider, ()))
            merged = normalize_intervals(combined)
        if merged == down[asset_id]:
            continue
        down[asset_id] = merged
        for dependent in dependents.get(asset_id, ()):
            if dependent not in queued:
                queued.add(dependent)
                queue.append(dependent)
    return down


def availability(
    inventory,
    direct_down: dict[str, list[Interval]],
    protected=(),
    horizon_min: int = 720,
) -> tuple[dict[str, list[Interval]], dict | None]:
    """Return modeled downtime intervals per asset and an optional PACE block."""
    if not isinstance(horizon_min, int) or isinstance(horizon_min, bool) or horizon_min < 0:
        raise ValueError("horizon_min must be a non-negative integer")
    groups = inventory.pace_groups()
    protected_set = {item for item in protected if item in inventory.assets}
    deps, dependents = _plain_edges(inventory)
    asset_ids = sorted(inventory.assets)
    direct = {
        asset_id: normalize_intervals(direct_down.get(asset_id, ()))
        for asset_id in asset_ids
    }
    seeds = {
        asset_id: (
            [] if asset_id in protected_set else list(direct.get(asset_id, ()))
        )
        for asset_id in asset_ids
    }
    down = _plain_closure(seeds, deps, dependents, protected_set, asset_ids)
    if not groups:
        return down, None

    reports: dict[str, dict] = {}
    group_intervals: dict[str, list[Interval]] = {}
    for _iteration in range(MAX_ITERATIONS):
        reports = {}
        group_intervals = {}
        for group in groups:
            if group.consumer in protected_set:
                report, intervals = _protected_group_report(group), []
            else:
                report, intervals = _simulate_group(group, down, horizon_min)
            reports[group.name] = report
            if group.consumer in inventory.assets and group.consumer not in protected_set:
                group_intervals[group.consumer] = normalize_intervals(
                    group_intervals.get(group.consumer, []) + intervals
                )
        next_seeds = {}
        for asset_id in asset_ids:
            if asset_id in protected_set:
                next_seeds[asset_id] = []
            else:
                next_seeds[asset_id] = normalize_intervals(
                    direct.get(asset_id, [])
                    + group_intervals.get(asset_id, [])
                )
        next_down = _plain_closure(
            next_seeds, deps, dependents, protected_set, asset_ids
        )
        if next_down == down:
            down = next_down
            break
        down = next_down

    final_reports = {}
    for group in groups:
        if group.consumer in protected_set:
            report = _protected_group_report(group)
        else:
            report, _intervals = _simulate_group(group, down, horizon_min)
        final_reports[group.name] = report
    group_list = [final_reports[group.name] for group in groups]
    affected_consumers = sorted(
        {
            report["consumer"]
            for report in group_list
            if report["consumer_down"]
        }
    )
    failed_consumers = sorted(
        {
            report["consumer"]
            for report in group_list
            if report["failure_min"] is not None
        }
    )
    pace_block = {
        "classification": PACE_CLASSIFICATION,
        "label": PACE_LABEL,
        "horizon_min": horizon_min,
        "groups": group_list,
        "affected_consumers": affected_consumers,
        "failed_consumers": failed_consumers,
        "assumptions": list(PACE_ASSUMPTIONS),
    }
    return down, pace_block


__all__ = [
    "PACE_ASSUMPTIONS",
    "PACE_CLASSIFICATION",
    "PACE_LABEL",
    "availability",
    "is_down",
    "normalize_intervals",
]
