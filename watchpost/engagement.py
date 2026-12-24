"""Engagement journal: authorized operations, ATT&CK TTP tagging and backtest.

One JSON file per engagement under ``feeds/engagements/<id>.json``. Files load
against the inventory exactly like ``feeds/scenarios`` and a malformed file
fails the build loudly. Scoring is pure: it compares the journal against the
board (items, correlations, attack paths) and reports, per TTP use, whether
Watchpost would have seen it: an OBSERVED correlated event, a SIMULATED
modeled attack path, a verified fired journal entry, or a plain miss.
Scores never claim detection accuracy.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

ENGAGEMENT_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")
TECHNIQUE_RE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?")
STATUS_VALUES = ("planned", "active", "closed")

MAX_NAME = 120
MAX_AUTHORIZATION = 500
MAX_NOTES = 1000
MAX_TTP_NAME = 120
MAX_TTP_DESCRIPTION = 500
MAX_TARGETS = 128
MAX_TTPS = 256
MAX_FIRED = 512
MAX_EVENT_ID = 128
MAX_SOURCE = 64
MAX_NOTE = 500
EVIDENCE_LIMIT = 5

TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

ENGAGEMENT_CAVEAT = (
    "Journal coverage counts correlated events, verified fired entries and "
    "modeled attack paths. It is a review signal, not a detection accuracy "
    "claim. Historical backtesting and calibration are required before any "
    "accuracy claim."
)

_ENGAGEMENT_KEYS = {
    "id", "name", "status", "authorization", "started_at", "ended_at",
    "targets", "notes", "ttps", "fired",
}
_TTP_KEYS = {"technique", "name", "target", "used_at", "description"}
_FIRED_KEYS = {"technique", "target", "at", "event_id", "source", "note"}

_TECHNIQUE_TOKEN_RE = re.compile(r"\bT[0-9]{4}(?:\.[0-9]{3})?\b")


class EngagementError(ValueError):
    """Raised when an engagement file or engagement document is invalid."""


def _err(filename: str, field: str, message: str) -> EngagementError:
    return EngagementError(f"{filename}: {field}: {message}")


def _parse_text(
    value,
    field: str,
    filename: str,
    *,
    max_len: int,
    required: bool,
    default: str = "",
) -> str:
    if not isinstance(value, str):
        raise _err(filename, field, "must be a string")
    text = value.strip()
    if required and not text:
        raise _err(filename, field, "must not be empty")
    if len(text) > max_len:
        raise _err(filename, field, f"exceeds {max_len} characters")
    return text if text or required else default


def _parse_timestamp(value, field: str, filename: str, *, required: bool):
    """Parse an ISO-8601 timestamp and normalize it to UTC ``Z`` seconds."""
    if value is None:
        if required:
            raise _err(filename, field, "must not be empty")
        return None
    if not isinstance(value, str):
        raise _err(filename, field, "must be a string")
    text = value.strip()
    if not text:
        if required:
            raise _err(filename, field, "must not be empty")
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise _err(filename, field, "must be ISO-8601") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    parsed = parsed.astimezone(timezone.utc).replace(microsecond=0)
    return parsed.strftime(TS_FORMAT)


def _ts_datetime(value):
    """Lenient parse for board timestamps and normalized journal stamps."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _parse_technique(value, field: str, filename: str) -> str:
    if not isinstance(value, str):
        raise _err(filename, field, "must be a string")
    technique = value.strip().upper()
    if not TECHNIQUE_RE.fullmatch(technique):
        raise _err(filename, field, "must match ^T[0-9]{4}(\\.[0-9]{3})?$")
    return technique


def _parse_targets(value, field: str, filename: str, inventory) -> list[str]:
    if not isinstance(value, list):
        raise _err(filename, field, "must be a list")
    if not value:
        raise _err(filename, field, "must not be empty")
    if len(value) > MAX_TARGETS:
        raise _err(filename, field, f"has more than {MAX_TARGETS} items")
    seen: set[str] = set()
    for index, item in enumerate(value):
        where = f"{field}[{index}]"
        if not isinstance(item, str):
            raise _err(filename, where, "must be a string")
        asset_id = item.strip()
        if not asset_id:
            raise _err(filename, where, "must not be empty")
        if inventory is not None and asset_id not in inventory.assets:
            raise _err(filename, where, f"unknown asset id: {asset_id}")
        if asset_id in seen:
            raise _err(filename, where, f"duplicate asset id: {asset_id}")
        seen.add(asset_id)
    return sorted(seen)


def _parse_window(
    value, field: str, filename: str, *, started_at: str, ended_at
) -> str | None:
    """Parse an optional timestamp that must fall inside the operation window."""
    stamp = _parse_timestamp(value, field, filename, required=False)
    if stamp is None:
        return None
    if stamp < started_at:
        raise _err(filename, field, "must not be before started_at")
    if ended_at is not None and stamp > ended_at:
        raise _err(filename, field, "must not be after ended_at")
    return stamp


def _parse_ttps(value, filename: str, targets: set[str], *, started_at, ended_at):
    if not isinstance(value, list):
        raise _err(filename, "ttps", "must be a list")
    if len(value) > MAX_TTPS:
        raise _err(filename, "ttps", f"has more than {MAX_TTPS} items")
    rows = []
    for index, item in enumerate(value):
        where = f"ttps[{index}]"
        if not isinstance(item, dict):
            raise _err(filename, where, "must be a JSON object")
        unknown = sorted(set(item) - _TTP_KEYS)
        if unknown:
            raise _err(filename, where, f"unknown field: {unknown[0]}")
        if "technique" not in item:
            raise _err(filename, where, "missing required field: technique")
        if "target" not in item:
            raise _err(filename, where, "missing required field: target")
        technique = _parse_technique(item["technique"], f"{where}.technique", filename)
        target = item["target"]
        if not isinstance(target, str) or not target.strip():
            raise _err(filename, f"{where}.target", "must be a string")
        target = target.strip()
        if target not in targets:
            raise _err(filename, f"{where}.target", f"unknown target: {target}")
        name = _parse_text(
            item.get("name", ""), f"{where}.name", filename,
            max_len=MAX_TTP_NAME, required=False,
        )
        used_at = _parse_window(
            item.get("used_at"), f"{where}.used_at", filename,
            started_at=started_at, ended_at=ended_at,
        ) if "used_at" in item else None
        description = _parse_text(
            item.get("description", ""), f"{where}.description", filename,
            max_len=MAX_TTP_DESCRIPTION, required=False,
        )
        rows.append({
            "technique": technique,
            "name": name,
            "target": target,
            "used_at": used_at,
            "description": description,
        })
    return rows


def _parse_fired(value, filename: str, targets: set[str], *, started_at, ended_at):
    if value is None:
        return []
    if not isinstance(value, list):
        raise _err(filename, "fired", "must be a list")
    if len(value) > MAX_FIRED:
        raise _err(filename, "fired", f"has more than {MAX_FIRED} items")
    rows = []
    for index, item in enumerate(value):
        where = f"fired[{index}]"
        if not isinstance(item, dict):
            raise _err(filename, where, "must be a JSON object")
        unknown = sorted(set(item) - _FIRED_KEYS)
        if unknown:
            raise _err(filename, where, f"unknown field: {unknown[0]}")
        if "technique" not in item:
            raise _err(filename, where, "missing required field: technique")
        if "target" not in item:
            raise _err(filename, where, "missing required field: target")
        technique = _parse_technique(item["technique"], f"{where}.technique", filename)
        target = item["target"]
        if not isinstance(target, str) or not target.strip():
            raise _err(filename, f"{where}.target", "must be a string")
        target = target.strip()
        if target not in targets:
            raise _err(filename, f"{where}.target", f"unknown target: {target}")
        at = _parse_window(
            item.get("at"), f"{where}.at", filename,
            started_at=started_at, ended_at=ended_at,
        ) if "at" in item else None
        event_id = _parse_text(
            item.get("event_id", ""), f"{where}.event_id", filename,
            max_len=MAX_EVENT_ID, required=False,
        ) or None
        source = _parse_text(
            item.get("source", ""), f"{where}.source", filename,
            max_len=MAX_SOURCE, required=False,
        )
        note = _parse_text(
            item.get("note", ""), f"{where}.note", filename,
            max_len=MAX_NOTE, required=False,
        )
        rows.append({
            "technique": technique,
            "target": target,
            "at": at,
            "event_id": event_id,
            "source": source,
            "note": note,
        })
    return rows


def parse_engagement(data, inventory=None, filename: str = "engagement") -> dict:
    """Validate engagement data against an inventory and return canonical form."""
    if not isinstance(data, dict):
        raise EngagementError(f"{filename}: engagement must be a JSON object")
    unknown = sorted(set(data) - _ENGAGEMENT_KEYS)
    if unknown:
        raise _err(filename, unknown[0], "unknown field")

    ident = data.get("id")
    if not isinstance(ident, str) or not ENGAGEMENT_ID_RE.fullmatch(ident.strip()):
        raise _err(filename, "id", "must match ^[a-z0-9][a-z0-9_.-]{0,63}$")
    ident = ident.strip()

    name = _parse_text(
        data.get("name"), "name", filename, max_len=MAX_NAME, required=True)

    status = data.get("status")
    if not isinstance(status, str) or status.strip() not in STATUS_VALUES:
        raise _err(filename, "status", "must be planned, active or closed")
    status = status.strip()

    authorization = _parse_text(
        data.get("authorization"), "authorization", filename,
        max_len=MAX_AUTHORIZATION, required=True,
    )

    started_at = _parse_timestamp(
        data.get("started_at"), "started_at", filename, required=True)
    ended_at = _parse_timestamp(
        data.get("ended_at"), "ended_at", filename, required=False)
    if ended_at is not None and ended_at < started_at:
        raise _err(filename, "ended_at", "must not be before started_at")
    if status == "closed" and ended_at is None:
        raise _err(filename, "status", "closed requires ended_at")

    targets = _parse_targets(data.get("targets"), "targets", filename, inventory)
    notes = _parse_text(
        data.get("notes", ""), "notes", filename, max_len=MAX_NOTES, required=False)
    ttps = _parse_ttps(
        data.get("ttps", []), filename, set(targets),
        started_at=started_at, ended_at=ended_at,
    )
    fired = _parse_fired(
        data.get("fired"), filename, set(targets),
        started_at=started_at, ended_at=ended_at,
    )
    return {
        "id": ident,
        "name": name,
        "status": status,
        "authorization": authorization,
        "started_at": started_at,
        "ended_at": ended_at,
        "targets": targets,
        "notes": notes,
        "ttps": ttps,
        "fired": fired,
    }


def load_engagement_file(path, inventory=None) -> dict:
    """Load and validate one engagement JSON file."""
    engagement_path = Path(path)
    display = engagement_path.name
    try:
        text = engagement_path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        raise EngagementError(f"{display}: engagement file not found") from None
    except OSError:
        raise EngagementError(f"{display}: cannot read engagement file") from None
    except UnicodeDecodeError:
        raise EngagementError(f"{display}: not valid UTF-8") from None
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise EngagementError(
            f"{display}:{exc.lineno}: invalid JSON: {exc.msg}") from None
    return parse_engagement(data, inventory, display)


def load_engagements(root, inventory=None) -> list[dict]:
    """Load every engagement under root/feeds/engagements sorted by id.

    A missing directory yields an empty list. Malformed files and duplicate
    engagement ids raise EngagementError with filename context so the build
    fails loudly, exactly like scenario files.
    """
    directory = Path(root) / "feeds" / "engagements"
    if not directory.is_dir():
        return []
    try:
        paths = sorted(directory.glob("*.json"), key=lambda item: item.name)
    except OSError as exc:
        raise EngagementError(f"{directory}: cannot list engagements: {exc}") from None
    rows = [load_engagement_file(path, inventory) for path in paths]
    seen: dict[str, str] = {}
    for row in rows:
        if row["id"] in seen:
            raise EngagementError(
                f"{row['id']}: duplicate engagement id (first seen in {seen[row['id']]})")
        seen[row["id"]] = row["id"]
    rows.sort(key=lambda row: row["id"])
    return rows


def _technique_tokens(text: str) -> set[str]:
    if not isinstance(text, str):
        return set()
    return {match.group(0).upper() for match in _TECHNIQUE_TOKEN_RE.finditer(text.upper())}


def _event_carries_technique(tokens: set[str], technique: str) -> bool:
    """Exact token match; a parent technique also matches its sub-techniques."""
    if technique in tokens:
        return True
    if "." not in technique:
        prefix = technique + "."
        return any(token.startswith(prefix) for token in tokens)
    return False


def _path_covers_technique(path_techniques, technique: str) -> bool:
    for candidate in path_techniques:
        if not isinstance(candidate, str):
            continue
        candidate = candidate.strip().upper()
        if candidate == technique:
            return True
        if "." not in technique and candidate.startswith(technique + "."):
            return True
    return False


def _evidence_sort_key(row: dict):
    if row["type"] == "observed_event":
        return (0, str(row.get("ts") or ""), str(row.get("event_id") or ""))
    if row["type"] == "modeled_path":
        path = row.get("path") or []
        return (1, int(row.get("depth") or 0), str(row.get("entry") or ""),
                tuple(str(x) for x in path))
    return (2, str(row.get("at") or ""), str(row.get("event_id") or ""))


def _coverage_fraction(covered: int, total: int):
    if total <= 0:
        return None
    return round(covered / total, 4)


def _headline(missed: int, ttp_uses: int) -> str:
    if ttp_uses <= 0:
        return "No TTP uses recorded"
    if missed:
        plural = "s" if ttp_uses != 1 else ""
        return f"Would have missed {missed} of {ttp_uses} TTP use{plural}"
    plural = "s" if ttp_uses != 1 else ""
    return f"Covered all {ttp_uses} TTP use{plural}"


def score_engagement(engagement: dict, board: dict) -> dict:
    """Score one engagement against a board. Pure and deterministic.

    ``board`` needs ``items``, ``correlations``, ``attack_paths`` and
    ``generated_at``; missing or malformed pieces are skipped. TTP rows keep
    input order. Evidence is capped at EVIDENCE_LIMIT rows per type while the
    counts stay intact.
    """
    board = board if isinstance(board, dict) else {}
    raw_items = board.get("items") if isinstance(board.get("items"), list) else []
    raw_correlations = (
        board.get("correlations") if isinstance(board.get("correlations"), list) else [])
    raw_paths = board.get("attack_paths") if isinstance(board.get("attack_paths"), list) else []

    items_by_id: dict[str, dict] = {}
    for item in raw_items:
        if isinstance(item, dict) and isinstance(item.get("id"), str):
            items_by_id.setdefault(item["id"], item)

    corr_by_pair: dict[tuple[str, str], dict] = {}
    for corr in raw_correlations:
        if not isinstance(corr, dict):
            continue
        event_id = corr.get("event_id")
        asset_id = corr.get("asset_id")
        if isinstance(event_id, str) and isinstance(asset_id, str):
            corr_by_pair.setdefault((event_id, asset_id), corr)

    generated_dt = _ts_datetime(board.get("generated_at"))
    started_dt = _ts_datetime(engagement.get("started_at"))
    ended_dt = _ts_datetime(engagement.get("ended_at"))
    upper_dt = ended_dt if ended_dt is not None else generated_dt

    ttps = engagement.get("ttps") if isinstance(engagement.get("ttps"), list) else []
    fired = engagement.get("fired") if isinstance(engagement.get("fired"), list) else []

    # Verify every fired entry once; verified rows attach to matching TTP uses.
    fired_rows = []
    for entry in fired:
        if not isinstance(entry, dict):
            continue
        technique = str(entry.get("technique") or "").upper()
        target = str(entry.get("target") or "")
        event_id = entry.get("event_id")
        matched_indexes = [
            index for index, ttp in enumerate(ttps)
            if isinstance(ttp, dict)
            and str(ttp.get("technique") or "").upper() == technique
            and str(ttp.get("target") or "") == target
        ]
        verified = False
        reason = "no event_id recorded"
        item = None
        if isinstance(event_id, str) and event_id:
            item = items_by_id.get(event_id)
            if item is None:
                reason = "event_id not in board items"
            elif (event_id, target) not in corr_by_pair:
                reason = "event not correlated with target"
            else:
                lower_dt = started_dt
                fired_at = _ts_datetime(entry.get("at"))
                if fired_at is not None and (lower_dt is None or fired_at > lower_dt):
                    lower_dt = fired_at
                event_dt = _ts_datetime(item.get("iso_ts"))
                if event_dt is None:
                    reason = "event timestamp unparseable"
                elif lower_dt is not None and event_dt < lower_dt:
                    reason = "event outside window"
                elif upper_dt is not None and event_dt > upper_dt:
                    reason = "event outside window"
                else:
                    verified = True
                    reason = "verified against correlated event"
        fired_rows.append({
            "technique": technique,
            "target": target,
            "at": entry.get("at") if isinstance(entry.get("at"), str) else None,
            "event_id": event_id if isinstance(event_id, str) and event_id else None,
            "source": entry.get("source") if isinstance(entry.get("source"), str) else "",
            "note": entry.get("note") if isinstance(entry.get("note"), str) else "",
            "verified": verified,
            "matched_ttp_indexes": matched_indexes,
            "verification_reason": reason,
        })

    result_ttps = []
    missed_rows = []
    covered_count = 0
    for index, ttp in enumerate(ttps):
        if not isinstance(ttp, dict):
            continue
        technique = str(ttp.get("technique") or "").upper()
        target = str(ttp.get("target") or "")
        used_at = ttp.get("used_at") if isinstance(ttp.get("used_at"), str) else None
        lower_dt = _ts_datetime(used_at) if used_at else started_dt
        if lower_dt is None:
            lower_dt = started_dt
        upper = ended_dt if ended_dt is not None else generated_dt

        evidence: list[dict] = []
        counts = {"observed_event": 0, "modeled_path": 0, "verified_fired": 0}

        # Observed: a correlated event inside the use window that carries the
        # technique as a whole token.
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            event_id = item.get("id")
            if not isinstance(event_id, str):
                continue
            corr = corr_by_pair.get((event_id, target))
            if corr is None:
                continue
            event_dt = _ts_datetime(item.get("iso_ts"))
            if event_dt is None:
                continue
            if lower_dt is not None and event_dt < lower_dt:
                continue
            if upper_dt is not None and event_dt > upper_dt:
                continue
            tokens: set[str] = set()
            for text in (item.get("title"), item.get("body")):
                tokens |= _technique_tokens(text)
            for field in ("tags", "entities"):
                values = item.get(field)
                if isinstance(values, list):
                    for value in values:
                        tokens |= _technique_tokens(value)
            if not _event_carries_technique(tokens, technique):
                continue
            evidence.append({
                "type": "observed_event",
                "classification": "OBSERVED",
                "event_id": event_id,
                "title": item.get("title") if isinstance(item.get("title"), str) else "",
                "ts": item.get("iso_ts") if isinstance(item.get("iso_ts"), str) else "",
                "rule": corr.get("rule") if isinstance(corr.get("rule"), str) else "",
                "confidence": corr.get("confidence") if isinstance(corr.get("confidence"), (int, float)) else 0.0,
                "evidence": corr.get("evidence") if isinstance(corr.get("evidence"), str) else "",
            })
            counts["observed_event"] += 1

        # Modeled: an attack path that includes the target and covers the
        # technique (a parent also matches sub-technique path steps).
        for path_row in raw_paths:
            if not isinstance(path_row, dict):
                continue
            path = path_row.get("path") if isinstance(path_row.get("path"), list) else []
            if target not in path:
                continue
            techniques = (
                path_row.get("techniques")
                if isinstance(path_row.get("techniques"), list) else [])
            if not _path_covers_technique(techniques, technique):
                continue
            evidence.append({
                "type": "modeled_path",
                "classification": "SIMULATED",
                "entry": path_row.get("entry") if isinstance(path_row.get("entry"), str) else "",
                "target": path_row.get("target") if isinstance(path_row.get("target"), str) else "",
                "path": [str(x) for x in path if isinstance(x, str)],
                "depth": path_row.get("depth") if isinstance(path_row.get("depth"), int) else 0,
                "techniques": [str(x) for x in techniques if isinstance(x, str)],
            })
            counts["modeled_path"] += 1

        # Verified fired journal entries for this technique and target.
        for row in fired_rows:
            if index not in row["matched_ttp_indexes"] or not row["verified"]:
                continue
            item = items_by_id.get(row["event_id"] or "") or {}
            evidence.append({
                "type": "verified_fired",
                "classification": "OBSERVED",
                "event_id": row["event_id"],
                "title": item.get("title") if isinstance(item.get("title"), str) else "",
                "at": row["at"] or "",
                "note": row["note"],
            })
            counts["verified_fired"] += 1

        evidence.sort(key=_evidence_sort_key)
        covered = bool(evidence)
        if covered:
            covered_count += 1
        classifications = {row["classification"] for row in evidence}
        if "OBSERVED" in classifications:
            classification = "OBSERVED"
        elif "SIMULATED" in classifications:
            classification = "SIMULATED"
        else:
            classification = "NONE"
        miss_reason = ""
        if not covered:
            miss_reason = (
                f"no correlated event, verified fired entry or modeled path "
                f"covered {technique} on {target} in the window")
            missed_rows.append({
                "technique": technique,
                "target": target,
                "used_at": used_at,
                "reason": miss_reason,
            })
        result_ttps.append({
            "technique": technique,
            "name": ttp.get("name") if isinstance(ttp.get("name"), str) else "",
            "target": target,
            "used_at": used_at,
            "description": ttp.get("description") if isinstance(ttp.get("description"), str) else "",
            "status": "covered" if covered else "missed",
            "classification": classification,
            "evidence": evidence[:EVIDENCE_LIMIT],
            "evidence_counts": counts,
            "would_have_missed": not covered,
            "miss_reason": miss_reason,
        })

    ttp_uses = len(result_ttps)
    missed = ttp_uses - covered_count
    fired_verified = sum(1 for row in fired_rows if row["verified"])
    score = {
        "ttp_uses": ttp_uses,
        "covered": covered_count,
        "missed": missed,
        "coverage_fraction": _coverage_fraction(covered_count, ttp_uses),
        "fired_recorded": len(fired_rows),
        "fired_verified": fired_verified,
        "fired_unverified": len(fired_rows) - fired_verified,
        "accuracy_claim": False,
        "caveat": ENGAGEMENT_CAVEAT,
    }
    return {
        "id": engagement.get("id") if isinstance(engagement.get("id"), str) else "",
        "name": engagement.get("name") if isinstance(engagement.get("name"), str) else "",
        "status": engagement.get("status") if isinstance(engagement.get("status"), str) else "",
        "authorization": (
            engagement.get("authorization")
            if isinstance(engagement.get("authorization"), str) else ""),
        "started_at": engagement.get("started_at"),
        "ended_at": engagement.get("ended_at"),
        "targets": (
            [str(x) for x in engagement.get("targets", []) if isinstance(x, str)]
            if isinstance(engagement.get("targets"), list) else []),
        "notes": engagement.get("notes") if isinstance(engagement.get("notes"), str) else "",
        "ttps": result_ttps,
        "fired": fired_rows,
        "missed": missed_rows,
        "score": score,
        "headline": _headline(missed, ttp_uses),
    }


def score_engagements(engagements, board: dict) -> tuple[list[dict], dict]:
    """Score every engagement and build the cross-operation summary."""
    results = [score_engagement(row, board) for row in engagements]
    by_technique: dict[str, dict] = {}
    ttp_uses = covered = 0
    fired_recorded = fired_verified = 0
    operations_with_missed = 0
    for result in results:
        score = result["score"]
        ttp_uses += score["ttp_uses"]
        covered += score["covered"]
        fired_recorded += score["fired_recorded"]
        fired_verified += score["fired_verified"]
        if score["missed"]:
            operations_with_missed += 1
        for row in result["ttps"]:
            entry = by_technique.setdefault(
                row["technique"], {"technique": row["technique"], "uses": 0,
                                   "covered": 0, "missed": 0})
            entry["uses"] += 1
            if row["status"] == "covered":
                entry["covered"] += 1
            else:
                entry["missed"] += 1
    missed = ttp_uses - covered
    summary = {
        "operations": len(results),
        "ttp_uses": ttp_uses,
        "covered": covered,
        "missed": missed,
        "coverage_fraction": _coverage_fraction(covered, ttp_uses),
        "by_technique": sorted(by_technique.values(), key=lambda row: row["technique"]),
        "fired_recorded": fired_recorded,
        "fired_verified": fired_verified,
        "fired_unverified": fired_recorded - fired_verified,
        "operations_with_missed": operations_with_missed,
        "accuracy_claim": False,
        "caveat": ENGAGEMENT_CAVEAT,
    }
    return results, summary


__all__ = [
    "ENGAGEMENT_CAVEAT",
    "EVIDENCE_LIMIT",
    "EngagementError",
    "TS_FORMAT",
    "load_engagement_file",
    "load_engagements",
    "parse_engagement",
    "score_engagement",
    "score_engagements",
]