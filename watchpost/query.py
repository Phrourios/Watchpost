"""Pure board queries: search, asset reports and hits listing.

Shared by the thin CLI (``watchpost/cli.py``) and the HTTP JSON API
(``watchpost/httpd.py``). Everything here is a pure function over an already
loaded board dict; nothing writes and nothing touches the network.
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path

QUERY_MAX_CHARS = 200
QUERY_MAX_TOKENS = 16
LIMIT_MIN = 1
LIMIT_MAX = 200
ASSET_ID_RE = re.compile(r"[a-z0-9][a-z0-9_.-]{0,63}")

STOPWORDS = frozenset({
    "match", "matches", "matching", "asset", "assets", "hit", "hits", "with",
    "on", "in", "for", "and", "or", "the", "to", "of", "show", "list", "find",
    "new",
})


class QueryError(ValueError):
    """Raised when a query, asset id or limit is invalid or the board is missing."""


def _tokenize(query) -> list[str]:
    if not isinstance(query, str):
        raise QueryError("query must be a string")
    text = query.strip()
    if not text:
        raise QueryError("empty query")
    if len(text) > QUERY_MAX_CHARS:
        raise QueryError(f"query exceeds {QUERY_MAX_CHARS} characters")
    try:
        parts = shlex.split(text, posix=True)
    except ValueError:
        # Unbalanced quote or similar: fall back to plain whitespace splitting
        # with manual quote stripping so a stray quote never hard-errors.
        parts = [part.strip("\"'") for part in text.split()]
    tokens: list[str] = []
    for part in parts:
        token = part.strip().lower()
        if not token or token in STOPWORDS:
            continue
        tokens.append(token)
    if not tokens:
        raise QueryError("no searchable terms")
    if len(tokens) > QUERY_MAX_TOKENS:
        raise QueryError(f"more than {QUERY_MAX_TOKENS} search terms")
    return tokens


def _limit(value, default: int) -> int:
    if value is None:
        value = default
    if isinstance(value, bool) or not isinstance(value, int):
        raise QueryError(f"limit must be an integer {LIMIT_MIN}..{LIMIT_MAX}")
    if not LIMIT_MIN <= value <= LIMIT_MAX:
        raise QueryError(f"limit must be an integer {LIMIT_MIN}..{LIMIT_MAX}")
    return value


def _board_dict(board) -> dict:
    if not isinstance(board, dict):
        raise QueryError("board must be a JSON object")
    return board


def _str_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(x) for x in value if isinstance(x, (str, int, float))]
    return []


def _int_or(value, default: int) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else default


def _float_or(value, default: float) -> float:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else default


def _asset_map(board: dict) -> dict[str, dict]:
    rows = board.get("assets") if isinstance(board.get("assets"), list) else []
    out: dict[str, dict] = {}
    for row in rows:
        if isinstance(row, dict) and isinstance(row.get("id"), str):
            out.setdefault(row["id"], row)
    return out


def _blast_of(hit: dict) -> dict:
    blast = hit.get("blast_radius") if isinstance(hit.get("blast_radius"), dict) else {}
    return {
        "affected_count": _int_or(blast.get("affected_count"), 0),
        "critical_affected": _int_or(blast.get("critical_affected"), 0),
        "max_depth": _int_or(blast.get("max_depth"), 0),
    }


def _impacted_rows(hit: dict, assets: dict[str, dict]) -> list[dict]:
    rows = hit.get("blast_radius", {})
    impacted = rows.get("impacted") if isinstance(rows, dict) else None
    if not isinstance(impacted, list):
        return []
    out = []
    for row in impacted:
        if not isinstance(row, dict):
            continue
        asset_id = str(row.get("asset_id", "") or "")
        if not asset_id:
            continue
        record = assets.get(asset_id, {})
        name = str(row.get("name", "") or record.get("name", "") or asset_id)
        criticality = _int_or(row.get("criticality"), _int_or(record.get("criticality"), 0))
        path = _str_list(row.get("path")) or [asset_id]
        out.append({
            "asset_id": asset_id,
            "name": name,
            "criticality": criticality,
            "depth": _int_or(row.get("depth"), 0),
            "path": path,
        })
    return out


def _trimmed_matches(hit: dict) -> list[dict]:
    matches = hit.get("matches") if isinstance(hit.get("matches"), list) else []
    out = []
    for row in matches:
        if not isinstance(row, dict):
            continue
        asset_id = str(row.get("asset_id", "") or "")
        if not asset_id:
            continue
        out.append({
            "asset_id": asset_id,
            "name": str(row.get("name", "") or ""),
            "criticality": _int_or(row.get("criticality"), 0),
            "rule": str(row.get("rule", "") or ""),
            "confidence": _float_or(row.get("confidence"), 0.0),
            "evidence": str(row.get("evidence", "") or ""),
        })
    return out


def trim_hit(hit: dict, assets: dict[str, dict]) -> dict:
    """Stable public shape for one hit, shared by search and listing."""
    return {
        "id": str(hit.get("id", "") or ""),
        "title": str(hit.get("title", "") or ""),
        "ts": str(hit.get("ts", "") or ""),
        "source": str(hit.get("source", "") or ""),
        "category": str(hit.get("category", "") or ""),
        "is_kev": hit.get("is_kev") is True,
        "hot": _float_or(hit.get("hot"), 0.0),
        "matched_count": _int_or(hit.get("matched_count"), 0),
        "matches": _trimmed_matches(hit),
        "blast_radius": {
            **_blast_of(hit),
            "impacted": _impacted_rows(hit, assets),
        },
        "headline": str(hit.get("headline", "") or ""),
    }


def _record_fields(record) -> list[str]:
    """Searchable board-asset record fields for one asset record."""
    if not isinstance(record, dict):
        return []
    parts: list[str] = []
    for field in ("software", "packages", "cpes", "asns", "cves",
                  "indicators", "tags", "name"):
        value = record.get(field)
        if isinstance(value, list):
            parts.extend(str(x) for x in value)
        elif isinstance(value, str):
            parts.append(value)
    return parts


def _hit_haystack(hit: dict, assets: dict[str, dict]) -> str:
    parts: list[str] = [
        str(hit.get("id", "") or ""),
        str(hit.get("title", "") or ""),
        str(hit.get("source", "") or ""),
        str(hit.get("category", "") or ""),
        str(hit.get("headline", "") or ""),
    ]
    parts.extend(_str_list(hit.get("tags")))
    parts.extend(_str_list(hit.get("entities")))
    if hit.get("is_kev") is True:
        parts.append("kev")
    matches = hit.get("matches") if isinstance(hit.get("matches"), list) else []
    for row in matches:
        if not isinstance(row, dict):
            continue
        asset_id = str(row.get("asset_id", "") or "")
        parts.append(asset_id)
        parts.append(str(row.get("name", "") or ""))
        parts.append(str(row.get("kind", "") or ""))
        parts.append(str(row.get("owner", "") or ""))
        parts.append(str(row.get("location", "") or ""))
        parts.extend(_str_list(row.get("tags")))
        parts.append(str(row.get("rule", "") or ""))
        parts.append(str(row.get("evidence", "") or ""))
        parts.extend(_record_fields(assets.get(asset_id)))
    blast = hit.get("blast_radius") if isinstance(hit.get("blast_radius"), dict) else {}
    impacted = blast.get("impacted") if isinstance(blast.get("impacted"), list) else []
    for row in impacted:
        if not isinstance(row, dict):
            continue
        asset_id = str(row.get("asset_id", "") or "")
        parts.append(asset_id)
        parts.append(str(row.get("name", "") or ""))
        parts.extend(_record_fields(assets.get(asset_id)))
    return " ".join(part for part in parts if part).lower()


def _derive_hits(board: dict) -> list[dict]:
    """Minimal hits for boards without a hits payload.

    Boards built before the hits payload existed still carry items with
    ``matched_assets`` and a correlations list; derive tiny hits from them so
    search never crashes on an old board.
    """
    items = board.get("items") if isinstance(board.get("items"), list) else []
    correlations = (
        board.get("correlations") if isinstance(board.get("correlations"), list) else [])
    matched: dict[str, list[str]] = {}
    for row in correlations:
        if not isinstance(row, dict):
            continue
        event_id = row.get("event_id")
        asset_id = row.get("asset_id")
        if isinstance(event_id, str) and isinstance(asset_id, str):
            matched.setdefault(event_id, []).append(asset_id)
    hits = []
    for item in items:
        if not isinstance(item, dict):
            continue
        event_id = item.get("id")
        if not isinstance(event_id, str):
            continue
        asset_ids = matched.get(event_id)
        own = _str_list(item.get("matched_assets"))
        if asset_ids is None and not own:
            continue
        asset_ids = sorted(set((asset_ids or []) + own))
        hits.append({
            "id": event_id,
            "title": str(item.get("title", "") or ""),
            "ts": str(item.get("iso_ts", "") or ""),
            "source": str(item.get("source", "") or ""),
            "category": str(item.get("category", "") or ""),
            "is_kev": False,
            "hot": 0,
            "matched_count": len(asset_ids),
            "matches": [{"asset_id": aid} for aid in asset_ids],
            "blast_radius": {"affected_count": 0, "critical_affected": 0,
                             "max_depth": 0, "impacted": []},
            "headline": "",
        })
    return hits


def _rank_key(hit: dict):
    blast = _blast_of(hit)
    return (
        0 if hit.get("is_kev") is True else 1,
        -_int_or(hit.get("matched_count"), 0),
        -blast["critical_affected"],
        -_float_or(hit.get("hot"), 0.0),
        str(hit.get("id", "") or ""),
    )


def search_board(board, query, limit=20) -> dict:
    """Search board hits and matched assets. Every token must appear.

    Quoted phrases match as an exact substring. Results are ranked KEV first,
    then matched_count, critical_affected, hot descending and id ascending.
    """
    board = _board_dict(board)
    tokens = _tokenize(query)
    limit = _limit(limit, 20)
    assets = _asset_map(board)
    hits = board.get("hits") if isinstance(board.get("hits"), list) else None
    if hits is None:
        hits = _derive_hits(board)
    matches = []
    for hit in hits:
        if not isinstance(hit, dict) or not isinstance(hit.get("id"), str):
            continue
        haystack = _hit_haystack(hit, assets)
        if all(token in haystack for token in tokens):
            matches.append(hit)
    matches.sort(key=_rank_key)
    total = len(matches)
    results = [trim_hit(hit, assets) for hit in matches[:limit]]
    return {
        "api": "watchpost-query/1",
        "generated_at": str(board.get("generated_at", "") or ""),
        "node": str(board.get("node", "") or ""),
        "build": _int_or(board.get("build"), 0),
        "query": query,
        "tokens": tokens,
        "total": total,
        "limit": limit,
        "results": results,
    }


def _computed_summary(hits: list[dict], assets: dict[str, dict]) -> dict:
    kev = 0
    matched_ids: set[str] = set()
    affected_ids: set[str] = set()
    top = None
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        if hit.get("is_kev") is True:
            kev += 1
        for row in hit.get("matches") if isinstance(hit.get("matches"), list) else []:
            if isinstance(row, dict) and isinstance(row.get("asset_id"), str):
                matched_ids.add(row["asset_id"])
        blast = hit.get("blast_radius") if isinstance(hit.get("blast_radius"), dict) else {}
        for row in blast.get("impacted") if isinstance(blast.get("impacted"), list) else []:
            if isinstance(row, dict) and isinstance(row.get("asset_id"), str):
                affected_ids.add(row["asset_id"])
        if top is None or hit.get("is_kev") is True:
            top = hit
    return {
        "total": len(hits),
        "kev": kev,
        "matched_assets": len(matched_ids),
        "critical_assets": sum(
            1 for aid in matched_ids
            if _int_or(assets.get(aid, {}).get("criticality"), 0) >= 4),
        "affected_assets": len(affected_ids),
        "top_event_id": str(top.get("id", "") if isinstance(top, dict) else ""),
        "top_title": str(top.get("title", "") if isinstance(top, dict) else ""),
    }


def list_hits(board, kev_only=False, limit=100) -> dict:
    """List hits with a stable envelope; optionally KEV only."""
    board = _board_dict(board)
    limit = _limit(limit, 100)
    assets = _asset_map(board)
    hits = board.get("hits") if isinstance(board.get("hits"), list) else []
    summary_raw = board.get("hit_summary")
    if isinstance(summary_raw, dict):
        summary = dict(summary_raw)
    else:
        summary = _computed_summary(hits, assets)
    if kev_only:
        hits = [hit for hit in hits
                if isinstance(hit, dict) and hit.get("is_kev") is True]
    results = [trim_hit(hit, assets) for hit in hits[:limit]]
    return {
        "api": "watchpost-hits/1",
        "generated_at": str(board.get("generated_at", "") or ""),
        "node": str(board.get("node", "") or ""),
        "build": _int_or(board.get("build"), 0),
        "summary": summary,
        "results": results,
    }


def asset_report(board, asset_id, blast=False) -> dict:
    """Full report for one asset: record, blast radius, hits and attack paths.

    ``blast`` is kept for API compatibility; the blast block is always
    included in the result.
    """
    board = _board_dict(board)
    if not isinstance(asset_id, str) or not ASSET_ID_RE.fullmatch(asset_id):
        raise QueryError(f"invalid asset id: {asset_id!r}")
    assets = _asset_map(board)
    asset = assets.get(asset_id)
    if asset is None:
        raise QueryError(f"asset not found: {asset_id}")

    impact = asset.get("impact") if isinstance(asset.get("impact"), list) else []
    impacted = []
    critical = 0
    max_depth = 0
    for row in impact:
        if not isinstance(row, dict):
            continue
        target = str(row.get("asset_id", "") or "")
        if not target:
            continue
        depth = _int_or(row.get("depth"), 0)
        criticality = _int_or(row.get("criticality"),
                               _int_or(assets.get(target, {}).get("criticality"), 0))
        impacted.append({
            "asset_id": target,
            "name": str(assets.get(target, {}).get("name", "") or target),
            "criticality": criticality,
            "depth": depth,
            "path": _str_list(row.get("path")) or [target],
        })
        if criticality >= 4:
            critical += 1
        max_depth = max(max_depth, depth)

    summary = board.get("asset_summary") if isinstance(board.get("asset_summary"), dict) else {}
    spof_ids = _str_list(summary.get("spofs"))
    impacted_ids = {row["asset_id"] for row in impacted}
    spofs = sorted({sid for sid in spof_ids if sid == asset_id or sid in impacted_ids})

    hits = board.get("hits") if isinstance(board.get("hits"), list) else []
    hit_rows = []
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        for row in hit.get("matches") if isinstance(hit.get("matches"), list) else []:
            if not isinstance(row, dict) or row.get("asset_id") != asset_id:
                continue
            hit_rows.append({
                "id": str(hit.get("id", "") or ""),
                "title": str(hit.get("title", "") or ""),
                "ts": str(hit.get("ts", "") or ""),
                "source": str(hit.get("source", "") or ""),
                "is_kev": hit.get("is_kev") is True,
                "rule": str(row.get("rule", "") or ""),
                "confidence": _float_or(row.get("confidence"), 0.0),
                "evidence": str(row.get("evidence", "") or ""),
            })
            break

    paths = board.get("attack_paths") if isinstance(board.get("attack_paths"), list) else []
    path_rows = []
    for row in paths:
        if not isinstance(row, dict):
            continue
        path = row.get("path") if isinstance(row.get("path"), list) else []
        if asset_id not in path:
            continue
        path_rows.append({
            "entry": str(row.get("entry", "") or ""),
            "target": str(row.get("target", "") or ""),
            "path": _str_list(path),
            "techniques": _str_list(row.get("techniques")),
            "depth": _int_or(row.get("depth"), 0),
        })

    return {
        "api": "watchpost-asset/1",
        "generated_at": str(board.get("generated_at", "") or ""),
        "node": str(board.get("node", "") or ""),
        "build": _int_or(board.get("build"), 0),
        "asset": asset,
        "blast": {
            "affected_count": len(impacted),
            "critical_affected": critical,
            "max_depth": max_depth,
            "spofs": spofs,
            "impacted": impacted,
        },
        "hits": hit_rows,
        "attack_paths": path_rows,
    }


def load_board(root) -> dict:
    """Read <root>/data/board.json. Never writes."""
    path = Path(root) / "data" / "board.json"
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise QueryError("board not found: run board.py first") from None
    except OSError:
        raise QueryError("board file is unreadable") from None
    try:
        board = json.loads(text)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise QueryError("board data is corrupt") from None
    if not isinstance(board, dict):
        raise QueryError("board data is corrupt")
    return board


__all__ = [
    "ASSET_ID_RE",
    "LIMIT_MAX",
    "LIMIT_MIN",
    "QUERY_MAX_CHARS",
    "QUERY_MAX_TOKENS",
    "QueryError",
    "STOPWORDS",
    "asset_report",
    "list_hits",
    "load_board",
    "search_board",
    "trim_hit",
]