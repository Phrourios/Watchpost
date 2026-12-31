"""Aggregate raw collector output into the normalized store and UI payloads."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .attackpath import attack_paths as build_attack_paths
from .attackpath import entry_ids_from_correlations, load_access
from .backtest import run_backtest
from .consequence import assess as assess_consequences
from .consequence import summary as consequence_summary
from .config import Config, load_config
from .correlate import correlate
from .cot import board_cot_payload, count_imported_records
from .enrich import enrich_report
from .engagement import load_engagements, score_engagements
from .exposure import exposure_report
from .federation import inbox_report as federation_inbox_report
from .federation_keys import status_report as federation_status_report
from .footprint import (
    FOOTPRINT_API,
    FOOTPRINT_CAVEAT,
    LENSES,
    NODE_KINDS,
    build_graph as build_footprint_graph,
    build_report as build_footprint_report,
    evaluate_lenses,
    shareable_summary as footprint_shareable_summary,
)
from .hits import build_hits
from .incidents import compound_incidents
from .incidents import summary as incident_summary
from .inventory import load_inventory
from .memory import load_predictions
from .memory import report as memory_report
from .memory import snapshot_board as snapshot_memory
from .normalize import normalize_record
from .pir import empty_pir_report, pir_report
from .providers import providers_report
from .recovery import DEFAULT_CREWS, load_costs, load_recovery, recovery_plan, validate_crews
from .schema import SchemaError, validate_event
from .sef import report as sef_report
from .spread import DEFAULT_BUDGET as SPREAD_BUDGET
from .spread import DEFAULT_HOURS as SPREAD_HOURS
from .spread import rank_interventions, spread_over_time
from .verify import verify_report
from .whatif import evaluate_scenario, load_scenarios
from .store import (
    read_build,
    read_jsonl,
    upsert_events,
    write_build,
    write_json_atomic,
    write_text_atomic,
)

CATS = ("news", "vuln", "scene", "raw")
DOMAINS = ("cyber", "geo", "net", "sensor")
HEALTH_CODE = {"ok": "1", "slow": "2", "error": "3", "down": "3"}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_now(value: str | None) -> datetime:
    if not value:
        return datetime.now(timezone.utc).replace(microsecond=0)
    text = value.strip()
    if len(text) == 10:
        text += "T00:00:00+00:00"
    elif text.endswith("Z"):
        text = text[:-1] + "+00:00"
    return _utc(datetime.fromisoformat(text)).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return _utc(dt).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_ms(value: str) -> int:
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    return int(_utc(datetime.fromisoformat(text)).timestamp() * 1000)


def _day(value: str) -> str:
    return value[:10]


def _load_health(root: Path) -> list[dict]:
    records: list[dict] = []
    hdir = root / "data" / "health"
    if not hdir.is_dir():
        return records
    for path in sorted(hdir.glob("*.jsonl")):
        good, _rejected = read_jsonl(path)
        for rec in good:
            if not isinstance(rec, dict) or rec.get("kind") != "health":
                continue
            records.append(rec)
    return records


def _parse_dt(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return _utc(datetime.fromisoformat(text))
    except ValueError:
        return None


def _feed_health(config: Config, health: list[dict], events: list[dict], now: datetime) -> list[dict]:
    by_source: dict[str, list[dict]] = {}
    for h in health:
        src = h.get("source")
        if isinstance(src, str):
            by_source.setdefault(src, []).append(h)

    out = []
    cutoff = now - timedelta(hours=24)
    for feed in config.feeds:
        rows = by_source.get(feed.id, [])
        rows = sorted(rows, key=lambda r: str(r.get("fetched_at", "")))
        latest = rows[-1] if rows else None
        latest_dt = _parse_dt(latest.get("fetched_at")) if latest else None
        age_min = None
        if latest_dt is not None:
            age_min = max(0, int(round((now - latest_dt).total_seconds() / 60)))
        fresh = age_min is not None and age_min <= feed.interval_min * 2
        if latest is None or not latest.get("ok") or latest.get("result") in ("error", "down"):
            health_state = "err"
        elif not fresh or latest.get("result") == "slow":
            health_state = "warn"
        else:
            health_state = "ok"
        codes = []
        up_codes = []
        for r in rows[-24:]:
            code = HEALTH_CODE.get(str(r.get("result")), "3")
            codes.append(code)
            up_codes.append("1" if code in ("1", "2") else "3")
        src_events = [e for e in events if e.get("source") == feed.id]
        new24 = 0
        for e in src_events:
            ts = _parse_dt(e.get("ts"))
            if ts is not None and cutoff <= ts <= now:
                new24 += 1
        latest_title = ""
        if src_events:
            latest_title = str(sorted(src_events, key=lambda e: (str(e.get("ts")), str(e.get("id"))))[-1].get("title", ""))
        out.append({
            "id": feed.id,
            "name": feed.name,
            "cls": "VULN" if feed.kind == "kev" else "MEDIA",
            "interval": feed.interval_min,
            "ageMin": age_min,
            "new24": new24,
            "health": health_state,
            "latest": latest_title,
            "pulls": "".join(codes),
            "up": "".join(up_codes),
        })
    return out


def _probe_label(check) -> str:
    if check.probe == "TCP":
        host, _, port = check.target.rpartition(":")
        return f"TCP:{port}" if port else "TCP"
    m = re.match(r"^[a-zA-Z]+://([^/]+)", check.target)
    hostport = m.group(1) if m else check.target
    port = None
    if hostport.startswith("["):
        m2 = re.match(r"^\[[^\]]+\]:(\d+)$", hostport)
        if m2:
            port = m2.group(1)
    elif ":" in hostport:
        port = hostport.rsplit(":", 1)[1]
    if not port:
        port = "443" if check.probe == "HTTPS" else "80"
    return f"{check.probe}:{port}"


def _services(config: Config, health: list[dict]) -> list[dict]:
    by_source: dict[str, list[dict]] = {}
    for h in health:
        src = h.get("source")
        if isinstance(src, str) and isinstance(h.get("check"), dict):
            by_source.setdefault(src, []).append(h)
    out = []
    for check in config.checks:
        rows = sorted(by_source.get(check.id, []), key=lambda r: str(r.get("fetched_at", "")))
        latest = rows[-1] if rows else None
        state = "UNKNOWN"
        ms = None
        if latest is not None:
            chk = latest.get("check") or {}
            state = chk.get("state") if chk.get("state") in ("UP", "DOWN") else "UNKNOWN"
            raw_ms = chk.get("ms")
            ms = raw_ms if isinstance(raw_ms, (int, float)) and state == "UP" else None
        lat = []
        for r in rows[-10:]:
            chk = r.get("check") or {}
            if chk.get("state") == "UP" and isinstance(chk.get("ms"), (int, float)):
                lat.append(int(round(chk["ms"])))
            else:
                lat.append(None)
        out.append({
            "name": check.name,
            "probe": _probe_label(check),
            "ms": None if ms is None else int(round(ms)),
            "state": state,
            "lat": lat,
        })
    return out


def _actor_matches(actor, event: dict) -> bool:
    handle = actor.handle.lower()
    text = " ".join([
        str(event.get("title", "")),
        str(event.get("body", "")),
        " ".join(str(t) for t in event.get("tags", [])),
        " ".join(str(t) for t in event.get("entities", [])),
    ]).lower()
    if handle and handle in text:
        return True
    for cve in actor.cves:
        if cve and cve.lower() in text:
            return True
    return False


def _actor_for_event(config: Config, event: dict) -> str | None:
    for actor in config.actors:
        if _actor_matches(actor, event):
            return actor.handle
    return None


def _actors(config: Config, events: list[dict], now: datetime) -> list[dict]:
    out = []
    day_counts: dict[str, list[int]] = {}
    for actor in config.actors:
        matched = [e for e in events if _actor_matches(actor, e)]
        c24 = 0
        p24 = 0
        cats: dict[str, int] = {}
        cves: list[str] = []
        srcs: set[str] = set()
        cats_days = []
        start = now - timedelta(days=9)
        for offset in range(10):
            d = (start + timedelta(days=offset)).date().isoformat()
            cats_days.append(sum(1 for e in matched if _day(str(e.get("ts", ""))) == d))
        for e in matched:
            ts = _parse_dt(e.get("ts"))
            if ts is not None:
                if now - timedelta(hours=24) <= ts <= now:
                    c24 += 1
                elif now - timedelta(hours=48) <= ts < now - timedelta(hours=24):
                    p24 += 1
            cat = str(e.get("category", ""))
            if cat:
                cats[cat] = cats.get(cat, 0) + 1
            for ent in e.get("entities", []):
                if isinstance(ent, str) and CVE_RE.search(ent) and ent.upper() not in cves:
                    cves.append(ent.upper())
            if isinstance(e.get("source"), str):
                srcs.add(e["source"])
        if p24 > 0:
            delta = int(round((c24 - p24) * 100 / p24))
        elif c24 > 0:
            delta = 100
        else:
            delta = 0
        total_cats = sum(cats.values())
        parts = []
        if total_cats:
            for cat, count in sorted(cats.items(), key=lambda kv: (-kv[1], kv[0]))[:3]:
                parts.append(f"{cat.upper()} {int(round(count * 100 / total_cats))}%")
        links_cves = []
        for cve in list(actor.cves) + cves:
            up = str(cve).upper()
            if up and up not in links_cves:
                links_cves.append(up)
        out.append({
            "name": actor.handle,
            "desc": actor.role,
            "items24": c24,
            "delta": delta,
            "cats": " / ".join(parts),
            "spark": cats_days,
            "links": {
                "cves": links_cves,
                "tags": list(actor.tags),
                "srcs": sorted(srcs),
            },
        })
    return out


def _hist(events: list[dict], now: datetime) -> dict[str, list[int]]:
    hist: dict[str, list[int]] = {c: [0] * 14 for c in CATS}
    today = now.date()
    start = today - timedelta(days=13)
    for e in events:
        cat = e.get("category")
        if cat not in hist:
            continue
        try:
            day = datetime.fromisoformat(str(e.get("ts", "")).replace("Z", "+00:00")).date()
        except ValueError:
            continue
        idx = (day - start).days
        if 0 <= idx < 14:
            hist[cat][idx] += 1
    return hist


def _items(config: Config, events: list[dict], matched_by_event: dict[str, list[str]] | None = None) -> list[dict]:
    names = {f.id: f.name for f in config.feeds}
    matched_by_event = matched_by_event or {}
    out = []
    for e in events:
        src = names.get(e.get("source"), str(e.get("source", "")))
        actor = _actor_for_event(config, e)
        ts = epoch_ms(str(e["ts"]))
        out.append({
            "id": e["id"],
            "src": src,
            "cat": e["category"],
            "dom": e["domain"],
            "title": e["title"],
            "body": e["body"],
            "ts": ts,
            "iso_ts": e["ts"],
            "hot": e["hot"],
            "confidence": e["confidence"],
            "classification": "OBSERVED",
            "tags": list(e["tags"]),
            "entities": list(e["entities"]),
            "actor": actor,
            "ll": list(e["ll"]) if e.get("ll") else None,
            "priv": bool(e.get("priv", True)),
            "prov": dict(e.get("prov", {})),
            "matched_assets": list(matched_by_event.get(e["id"], [])),
        })
    return out


def wall_payload(board: dict, events: list[dict], now: datetime) -> dict:
    """Build the kiosk payload from an allowlist of public fields only."""
    public = [e for e in events if not e.get("priv")]
    names = {f["id"]: f["name"] for f in board["feeds"]}
    items = []
    for e in public:
        items.append({
            "src": names.get(e["source"], str(e.get("source", ""))),
            "cat": e["category"],
            "dom": e["domain"],
            "title": e["title"],
            "ts": epoch_ms(str(e["ts"])),
            "hot": e["hot"],
            "ll": list(e["ll"]) if e.get("ll") else None,
        })
    feeds = [
        {
            "name": f["name"],
            "interval": f["interval"],
            "ageMin": f["ageMin"],
            "health": f["health"],
            "pulls": f["pulls"],
        }
        for f in board["feeds"]
    ]
    summary = {"up": 0, "down": 0, "unknown": 0, "total": len(board["services"])}
    for s in board["services"]:
        state = s.get("state")
        if state == "UP":
            summary["up"] += 1
        elif state == "DOWN":
            summary["down"] += 1
        else:
            summary["unknown"] += 1
    return {
        "schema": 0,
        "wall": True,
        "generated_at": board["generated_at"],
        "node": board["node"],
        "build": board["build"],
        "items": items,
        "feeds": feeds,
        "service_summary": summary,
        "hist": _hist(public, now),
    }


def _assets_payload(inventory, correlations: list[dict]) -> tuple[list[dict], list[dict], dict]:
    by_asset: dict[str, list[dict]] = {}
    for corr in correlations:
        asset_id = corr.get("asset_id")
        if isinstance(asset_id, str):
            by_asset.setdefault(asset_id, []).append(corr)
    assets = []
    by_kind: dict[str, int] = {}
    critical = 0
    correlated_assets = 0
    for asset_id in sorted(inventory.assets):
        asset = inventory.assets[asset_id]
        deps = sorted(
            ({"id": edge.to_id, "kind": edge.kind, "reason": edge.reason}
             for edge in inventory.edges if edge.from_id == asset_id),
            key=lambda row: (row["id"], row["kind"], row["reason"]),
        )
        dependents = sorted({edge.from_id for edge in inventory.edges if edge.to_id == asset_id})
        corr_rows = sorted(
            by_asset.get(asset_id, []),
            key=lambda row: (-float(row.get("hot", 0) or 0), str(row.get("event_id", ""))),
        )
        if asset.criticality >= 4:
            critical += 1
        if corr_rows:
            correlated_assets += 1
        by_kind[asset.kind] = by_kind.get(asset.kind, 0) + 1
        assets.append({
            "id": asset.id,
            "name": asset.name,
            "kind": asset.kind,
            "criticality": asset.criticality,
            "owner": asset.owner,
            "location": asset.location,
            "software": list(asset.software),
            "packages": list(getattr(asset, "packages", ()) or ()),
            "cpes": list(getattr(asset, "cpes", ()) or ()),
            "asns": list(getattr(asset, "asns", ()) or ()),
            "indicators": list(asset.indicators),
            "tags": list(asset.tags),
            "cves": list(asset.cves),
            "source": asset.source,
            "dependencies": deps,
            "dependents": dependents,
            "impact": list(inventory.impact(asset_id)),
            "correlations": corr_rows,
        })
    edges = [
        {"from": edge.from_id, "to": edge.to_id, "kind": edge.kind,
         "reason": edge.reason, "source": edge.source}
        for edge in inventory.edges
    ]
    spofs = inventory.single_points_of_failure()
    summary = {
        "total": len(assets),
        "critical": critical,
        "correlated_assets": correlated_assets,
        "correlations": len(correlations),
        "by_kind": dict(sorted(by_kind.items())),
        "spofs": sorted(row["asset_id"] for row in spofs),
    }
    return assets, edges, summary


def _preserve_prediction_recorded_at(root: Path, prior: dict[str, dict]) -> None:
    """Keep the earliest recorded_at for unchanged prediction identity."""
    if not prior:
        return
    current = load_predictions(root)
    changed = False
    basis_keys = (
        "kind",
        "subject_id",
        "predicted_affected",
        "predicted_critical",
        "assumptions",
        "confidence",
    )
    for row in current:
        old = prior.get(row["id"])
        if old is None:
            continue
        if any(old.get(key) != row.get(key) for key in basis_keys):
            continue
        old_dt = _parse_dt(old.get("recorded_at"))
        new_dt = _parse_dt(row.get("recorded_at"))
        if old_dt is None or new_dt is None:
            continue
        if old_dt < new_dt:
            row["recorded_at"] = old["recorded_at"]
            changed = True
    if not changed:
        return
    text = "".join(
        json.dumps(
            row,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
        for row in sorted(current, key=lambda item: str(item.get("id", "")))
    )
    write_text_atomic(root / "data" / "memory" / "predictions.jsonl", text)


def _pir_payload(root: Path, generated: str, board: dict) -> dict:
    if not (root / "feeds" / "pirs.json").exists():
        return empty_pir_report(generated)
    report = pir_report(root, now=generated, board=board)
    report["present"] = True
    return report


def _empty_footprint_payload(generated: str) -> dict:
    graph = build_footprint_graph({})
    lenses = evaluate_lenses(graph, [], {}, {})
    summary = {
        "principals": 0,
        "compartments": 0,
        "nodes": 0,
        "edges": 0,
        "nodes_by_kind": {kind: 0 for kind in NODE_KINDS},
        "findings": 0,
        "bridges": 0,
        "bridge_by_subtype": {},
        "mobile_contacts": 0,
        "mobile_catalog_matches": 0,
        "mobile_background_repeats": 0,
        "purchase_rows": 0,
        "purchase_observations": 0,
        "purchase_travel_windows": 0,
        "purchase_cadences": 0,
        "purchase_security_stack": 0,
        "lens_observations": 0,
        "lens_by_id": {lens["id"]: 0 for lens in LENSES},
    }
    shareable = footprint_shareable_summary({
        "generated_at": generated,
        "summary": summary,
        "mobile": {},
    })
    return {
        "present": False,
        "api": FOOTPRINT_API,
        "generated_at": generated,
        "caveat": FOOTPRINT_CAVEAT,
        "summary": summary,
        "shareable": shareable,
        "principals": [],
        "bridges": [],
        "lenses": lenses,
    }


def _footprint_payload(root: Path, generated: str) -> dict:
    if not (root / "feeds" / "principals.csv").exists():
        return _empty_footprint_payload(generated)
    report = build_footprint_report(root, now=generated)
    return {
        "present": True,
        "api": report["api"],
        "generated_at": report["generated_at"],
        "caveat": report["caveat"],
        "summary": report["summary"],
        "shareable": report["shareable"],
        "principals": report["principals"],
        "bridges": report["bridges"],
        "lenses": report["lenses"],
    }


def build(
    root: str | os.PathLike = ".", now: str | None = None, crews: int | None = None
) -> dict:
    from .render import write_pages

    root = Path(root)
    if crews is not None:
        crews = validate_crews(crews, "crews")
    now_dt = parse_now(now)
    generated = iso(now_dt)
    config = load_config(root)

    raw_records: list[tuple[str, int, dict]] = []
    rejected: list[dict] = []
    rdir = root / "data" / "raw"
    if rdir.is_dir():
        for path in sorted(rdir.glob("*.jsonl")):
            good, bad = read_jsonl(path)
            rel = str(path.relative_to(root))
            for item in bad:
                rejected.append({"file": rel, "line": item.get("line"), "reason": item.get("reason", "malformed")})
            for rec in good:
                raw_records.append((rel, 0, rec))

    allowed_sources = {f.id for f in config.feeds}
    normalized: list[dict] = []
    for rel, _lineno, rec in raw_records:
        try:
            event = normalize_record(rec)
            event = validate_event(event, allowed_sources=allowed_sources)
        except (SchemaError, ValueError, KeyError, TypeError) as exc:
            rejected.append({"file": rel, "line": 0, "reason": str(exc)[:300]})
            continue
        normalized.append(event)

    events = upsert_events(root / "data" / "events.jsonl", normalized)
    # Re-validate stored events; keep only valid ones in payloads.
    clean_events = []
    for e in events:
        try:
            clean_events.append(validate_event(e, allowed_sources=allowed_sources))
        except (SchemaError, ValueError, KeyError, TypeError) as exc:
            rejected.append({"file": "data/events.jsonl", "line": 0, "reason": str(exc)[:300]})
    events = clean_events

    inventory = load_inventory(root)
    # OPSEC exposure: analyzed from stored snapshots with the build timestamp.
    exposure_payload = exposure_report(root, now=generated)
    verify_payload = verify_report(root, now=generated)
    enrich_payload = enrich_report(root, now=generated)
    providers_payload = providers_report(root, now=generated)
    correlations = correlate(inventory, events)
    assessments = assess_consequences(inventory, events, correlations)
    hits_payload, hit_summary_payload = build_hits(
        events, correlations, assessments, inventory
    )
    matched_by_event: dict[str, list[str]] = {}
    for corr in correlations:
        matched_by_event.setdefault(corr["event_id"], []).append(corr["asset_id"])
    for key in matched_by_event:
        matched_by_event[key] = sorted(set(matched_by_event[key]))
    assets_payload, asset_edges, asset_summary = _assets_payload(inventory, correlations)

    access_edges = load_access(root, asset_ids=set(inventory.assets))
    entry_ids = entry_ids_from_correlations(correlations)
    attack_path_rows = build_attack_paths(access_edges, inventory, entry_ids)
    attack_summary_payload = {
        "paths": len(attack_path_rows),
        "entries": sorted({row["entry"] for row in attack_path_rows}),
        "targets": sorted({row["target"] for row in attack_path_rows}),
        "max_depth": max((row["depth"] for row in attack_path_rows), default=0),
        "techniques": sorted({tech for row in attack_path_rows for tech in row["techniques"]}),
    }
    spread_payload = spread_over_time(
        inventory, access_edges, entry_ids, hours=SPREAD_HOURS
    )
    spread_summary_payload = {
        "hours": spread_payload["hours"],
        "entries": spread_payload["summary"]["entry_count"],
        "affected": spread_payload["summary"]["affected_count"],
        "critical_affected": spread_payload["summary"]["critical_affected"],
        "new_after_hour_zero": spread_payload["summary"]["new_after_hour_zero"],
        "first_spread_hour": spread_payload["summary"]["first_spread_hour"],
    }
    incidents_payload = compound_incidents(assessments)
    incidents_summary = incident_summary(incidents_payload)
    recovery_times = load_recovery(root, inventory)
    costs = load_costs(root, inventory)
    cost_map = costs if costs else None
    scenarios_payload = []
    for row in load_scenarios(root, inventory):
        evaluated = evaluate_scenario(inventory, row)
        scenario_crews = crews
        if scenario_crews is None:
            scenario_crews = row.get("crews", DEFAULT_CREWS)
        evaluated["recovery"] = recovery_plan(
            inventory,
            row,
            recovery_times,
            crews=scenario_crews,
            costs=cost_map,
        )
        evaluated["ranked"] = rank_interventions(
            inventory,
            access_edges,
            row["failures"],
            interventions=row["interventions"],
            budget=SPREAD_BUDGET,
            hours=SPREAD_HOURS,
        )
        scenarios_payload.append(evaluated)
    scenario_summary_payload = {
        "count": len(scenarios_payload),
        "with_improvement": sum(1 for row in scenarios_payload if row.get("best_intervention")),
        "with_downtime_improvement": sum(
            1 for row in scenarios_payload
            if row["recovery"].get("best_downtime_intervention")
        ),
        "best": [
            {"scenario_id": row["id"], "intervention_id": row["best_intervention"]}
            for row in scenarios_payload if row.get("best_intervention")
        ],
    }

    health = _load_health(root)
    build_no = read_build(root / "data" / "build.json") + 1
    node = os.environ.get("WATCHPOST_NODE", "POST-01") or "POST-01"
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", node):
        node = "POST-01"

    board = {
        "schema": 0,
        "generated_at": generated,
        "node": node,
        "build": build_no,
        "items": _items(config, events, matched_by_event),
        "feeds": _feed_health(config, health, events, now_dt),
        "services": _services(config, health),
        "actors": _actors(config, events, now_dt),
        "locations": [
            {"id": loc.id, "name": loc.name, "lat": loc.lat, "lon": loc.lon}
            for loc in config.locations
        ],
        "hist": _hist(events, now_dt),
        "assets": assets_payload,
        "asset_edges": asset_edges,
        "correlations": correlations,
        "asset_summary": asset_summary,
        "assessments": assessments,
        "consequence_summary": consequence_summary(assessments),
        "hits": hits_payload,
        "hit_summary": hit_summary_payload,
        "exposure": exposure_payload,
        "exposure_summary": exposure_payload["summary"],
        "verify": verify_payload,
        "verify_summary": verify_payload["summary"],
        "enrich": enrich_payload,
        "enrich_summary": enrich_payload["summary"],
        "providers": providers_payload,
        "providers_summary": providers_payload["summary"],
        "attack_paths": attack_path_rows,
        "attack_summary": attack_summary_payload,
        "spread": spread_payload,
        "spread_summary": spread_summary_payload,
        "incidents": incidents_payload,
        "incident_summary": incidents_summary,
        "scenarios": scenarios_payload,
        "scenario_summary": scenario_summary_payload,
    }
    prior_predictions = {row["id"]: row for row in load_predictions(root)}
    snapshot_memory(root, board)
    _preserve_prediction_recorded_at(root, prior_predictions)
    mem_report = memory_report(root)
    board["memory"] = {
        "summary": mem_report["summary"],
        "comparisons": mem_report["comparisons"],
        "corrections": mem_report["corrections"],
    }
    board["memory_summary"] = mem_report["summary"]
    board["federation"] = federation_inbox_report(root)
    backtest_result = run_backtest(root, as_of=generated)
    board["backtest"] = {
        "id": backtest_result["id"],
        "summary": backtest_result["summary"],
        "comparisons": backtest_result["comparisons"],
        "corrections": backtest_result["corrections"],
        "calibration": backtest_result["calibration"],
    }
    board["backtest_summary"] = backtest_result["summary"]
    board["calibration"] = backtest_result["calibration"]
    board["federation_status"] = federation_status_report(root)
    board["sef"] = sef_report(root, inventory)
    engagements = load_engagements(root, inventory)
    engagement_results, engagement_summary_payload = score_engagements(engagements, board)
    board["engagements"] = engagement_results
    board["engagement_summary"] = engagement_summary_payload
    board["pir"] = _pir_payload(root, generated, board)
    board["footprint"] = _footprint_payload(root, generated)
    board["cot"] = board_cot_payload(
        board, imported_records=count_imported_records(root)
    )
    wall = wall_payload(board, events, now_dt)

    write_json_atomic(root / "data" / "board.json", board)
    write_json_atomic(root / "data" / "wall.json", wall)
    # rejected log: one JSON object per line, deterministic order
    rej_text = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rejected)
    write_text_atomic(root / "data" / "rejected.jsonl", rej_text)
    write_pages(root, board, wall)
    write_build(root / "data" / "build.json", build_no)
    return {
        "items": len(board["items"]),
        "feeds": len(board["feeds"]),
        "services": len(board["services"]),
        "assets": len(board["assets"]),
        "correlations": len(board["correlations"]),
        "assessments": len(board["assessments"]),
        "hits": len(board["hits"]),
        "hit_summary": board["hit_summary"],
        "exposure_changes": board["exposure_summary"]["changes"],
        "exposure_findings": board["exposure_summary"]["findings"],
        "verify_changes": board["verify_summary"]["changes"],
        "verify_findings": board["verify_summary"]["findings"],
        "enrich_cves": board["enrich_summary"]["tracked"],
        "enrich_with_exploits": board["enrich_summary"]["with_exploits"],
        "attack_paths": len(board["attack_paths"]),
        "incidents": len(board["incidents"]),
        "scenarios": len(board["scenarios"]),
        "engagements": len(board["engagements"]),
        "engagement_missed": board["engagement_summary"]["missed"],
        "memory_outcomes": board["memory_summary"]["outcomes"],
        "federation_inbox": board["federation"]["count"],
        "backtest_compared": board["backtest_summary"]["compared"],
        "events": len(events),
        "rejected": len(rejected),
        "build": build_no,
    }
