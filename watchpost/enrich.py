"""CVE exploitability enrichment: EPSS scores and Exploit-DB availability.

EPSS scores come from the FIRST public API, one CVE per request, or from the
daily bulk CSV. Exploit-DB availability comes from the project's public CSV
export on GitLab; the site's live search endpoint is unreliable, so the bulk
export is the source of record. Both stores live under ``data/enrich/`` with
a fetch timestamp per entry; entries older than the TTL are reported stale
but never dropped. No API key is required and a board build never fetches:
only the CLI tools under ``tools/`` touch the network.
"""
from __future__ import annotations

import csv
import gzip
import io
import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import store
from .inventory import InventoryError, load_inventory

__all__ = [
    "EnrichError",
    "ENRICH_API",
    "ENRICH_CAVEAT",
    "EPSS_API_URL",
    "EPSS_BULK_URL",
    "EDB_CSV_URL",
    "EPSS_TTL_DAYS",
    "EXPLOIT_TTL_DAYS",
    "collect_cves",
    "default_fetch",
    "parse_epss_payload",
    "fetch_epss",
    "parse_bulk_epss",
    "import_bulk_epss",
    "parse_exploit_csv",
    "build_exploit_index",
    "load_epss_store",
    "load_exploit_index",
    "enrich_report",
    "enrich_run",
]

ENRICH_API = "watchpost-enrich/1"
ENRICH_CAVEAT = ("EPSS and Exploit-DB data cached from public sources. EPSS is "
                 "a probability model, not a risk score.")
EPSS_API_URL = "https://api.first.org/data/v1/epss?cve={cve}"
EPSS_BULK_URL = "https://epss.cyentia.com/epss_scores-current.csv.gz"
EDB_CSV_URL = "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv"
EPSS_TTL_DAYS = 7
EXPLOIT_TTL_DAYS = 30
MAX_ENRICH_ENTRIES = 500
MAX_EXPLOIT_ENTRIES_PER_CVE = 5
FETCH_TIMEOUT = 20.0
EPSS_JSON_CAP = 64 * 1024
BULK_READ_CAP = 16 * 1024 * 1024
EDB_READ_CAP = 32 * 1024 * 1024
USER_AGENT = "watchpost-enrich/1"

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class EnrichError(ValueError):
    """Raised when enrichment configuration, a fetch or a store fails."""


def _clip(value: object, limit: int = 64) -> str:
    text = "".join(ch for ch in str(value) if 32 <= ord(ch) < 127)
    return text[:limit]


def _utc_now_z() -> str:
    now = datetime.now(timezone.utc)
    return (f"{now.year:04d}-{now.month:02d}-{now.day:02d}"
            f"T{now.hour:02d}:{now.minute:02d}:{now.second:02d}Z")


def _resolve_now(now: object) -> str:
    if now is None:
        return _utc_now_z()
    if isinstance(now, datetime):
        resolved = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        return resolved.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(now, str) and now.strip():
        text = now.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            raise EnrichError("now: not an ISO timestamp") from None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raise EnrichError("now: must be a datetime, an ISO string or null")


def _age_days(fetched_at: object, now_str: str) -> int | None:
    if not isinstance(fetched_at, str) or not fetched_at:
        return None
    try:
        fetched = datetime.strptime(fetched_at, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        now = datetime.strptime(now_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0, (now - fetched).days)


# ---------------------------------------------------------------- CVE set

def collect_cves(root) -> list[str]:
    """Every CVE the board knows about: inventory assets plus stored events."""
    found: set[str] = set()
    try:
        inventory = load_inventory(root)
    except (InventoryError, OSError):
        inventory = None
    if inventory is not None:
        for asset in inventory.assets.values():
            for cve in asset.cves:
                if CVE_RE.match(str(cve).upper()):
                    found.add(str(cve).upper())
    events_path = Path(root) / "data" / "events.jsonl"
    if events_path.exists():
        try:
            events, _rejected = store.read_jsonl(events_path)
        except OSError:
            events = []
        for event in events:
            if not isinstance(event, dict):
                continue
            candidates = [event.get("id")]
            entities = event.get("entities")
            if isinstance(entities, (list, tuple)):
                candidates.extend(str(item) for item in entities)
            for candidate in candidates:
                if isinstance(candidate, str):
                    text = candidate.strip().upper()
                    if CVE_RE.match(text):
                        found.add(text)
    return sorted(found)


# ---------------------------------------------------------------- fetching

def default_fetch(url: str, headers: dict | None = None,
                  timeout: float = FETCH_TIMEOUT, cap: int = BULK_READ_CAP):
    """GET one URL and return ``(status, body_bytes)``; errors are sanitized.

    Redirects are followed (the EPSS bulk URL redirects). An HTTP error status
    is returned as a status with its capped body; transport failures raise
    :class:`EnrichError` without the URL query or any credential.
    """
    request_headers = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 200))
            data = response.read(cap + 1)
    except urllib.error.HTTPError as exc:
        try:
            data = exc.read(cap + 1)
        except Exception:
            data = b""
        return int(exc.code), data
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise EnrichError(f"fetch failed: {type(exc).__name__}") from None
    if len(data) > cap:
        raise EnrichError("response exceeds the read cap")
    return status, data


def parse_epss_payload(payload: object, cve: str) -> dict | None:
    """Normalize one FIRST EPSS API response; None when the CVE has no score."""
    if not isinstance(payload, dict) or payload.get("status") != "OK":
        return None
    data = payload.get("data")
    if not isinstance(data, list):
        return None
    for row in data:
        if not isinstance(row, dict):
            continue
        if str(row.get("cve", "")).upper() != cve.upper():
            continue
        try:
            score = float(row.get("epss"))
            percentile = float(row.get("percentile"))
        except (TypeError, ValueError):
            return None
        date = row.get("date")
        return {"score": score, "percentile": percentile,
                "date": date if isinstance(date, str) else ""}
    return None


def fetch_epss(cve: str, fetch=None, now: str | None = None) -> dict | None:
    """Fetch one CVE's EPSS score and return the store entry, or None."""
    if not CVE_RE.match(cve.upper()):
        raise EnrichError(f"invalid CVE id: {_clip(cve)}")
    cve = cve.upper()
    fetch = fetch or default_fetch
    status, body = fetch(EPSS_API_URL.format(cve=cve), cap=EPSS_JSON_CAP)
    if status != 200:
        return None
    try:
        payload = json.loads(body.decode("utf-8", errors="replace"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    parsed = parse_epss_payload(payload, cve)
    if parsed is None:
        return None
    parsed["fetched_at"] = now or _resolve_now(None)
    return parsed


def parse_bulk_epss(body: bytes, cves: set[str]) -> dict:
    """Parse the EPSS bulk CSV; return entries for ``cves`` plus metadata."""
    try:
        text = gzip.decompress(body).decode("utf-8", errors="replace")
    except (OSError, ValueError) as exc:
        raise EnrichError(f"bulk EPSS payload is not gzip ({_clip(exc, 80)})") from None
    entries: dict[str, dict] = {}
    model_version = ""
    score_date = ""
    reader = csv.reader(io.StringIO(text))
    for row in reader:
        if not row:
            continue
        if row[0].startswith("#"):
            # The CSV reader splits a comment line on commas, so the metadata
            # can span several fields of one row.
            for field in row:
                part = field.lstrip("#").strip()
                if part.startswith("model_version:"):
                    model_version = part.split(":", 1)[1].strip()
                elif part.startswith("score_date:"):
                    score_date = part.split(":", 1)[1].strip()
            continue
        if row[0] == "cve":
            continue
        if len(row) < 3:
            continue
        cve = row[0].strip().upper()
        if cve not in cves:
            continue
        try:
            score = float(row[1])
            percentile = float(row[2])
        except ValueError:
            continue
        entries[cve] = {"score": score, "percentile": percentile, "date": score_date[:10]}
    return {"entries": entries, "model_version": model_version, "score_date": score_date}


def import_bulk_epss(root, cves: list[str] | None = None, fetch=None,
                     now: str | None = None) -> dict:
    """Download the EPSS bulk CSV and update cached entries for store CVEs."""
    root = Path(root)
    fetched_at = _resolve_now(now)
    cve_set = {cve.upper() for cve in (collect_cves(root) if cves is None else cves)}
    cve_set = {cve for cve in cve_set if CVE_RE.match(cve)}
    fetch = fetch or default_fetch
    status, body = fetch(EPSS_BULK_URL, cap=BULK_READ_CAP)
    if status != 200:
        raise EnrichError(f"bulk EPSS download failed: HTTP {status}")
    parsed = parse_bulk_epss(body, cve_set)
    path = root / "data" / "enrich" / "epss.json"
    current = load_epss_store(root)
    for cve, entry in parsed["entries"].items():
        entry["fetched_at"] = fetched_at
        current["entries"][cve] = entry
    current["updated_at"] = fetched_at
    current["model_version"] = parsed["model_version"]
    current["score_date"] = parsed["score_date"]
    path.parent.mkdir(parents=True, exist_ok=True)
    store.write_json_atomic(path, current)
    return {"updated": len(parsed["entries"]), "requested": len(cve_set),
            "model_version": parsed["model_version"], "score_date": parsed["score_date"],
            "fetched_at": fetched_at}


def parse_exploit_csv(text: str, cves: set[str]) -> tuple[dict, int]:
    """Parse the Exploit-DB CSV export; keep rows whose codes name ``cves``."""
    reader = csv.DictReader(io.StringIO(text))
    by_cve: dict[str, list[dict]] = {}
    rows = 0
    for row in reader:
        rows += 1
        codes = row.get("codes") or ""
        matched = set()
        for code in codes.split(";"):
            code = code.strip().upper()
            if code in cves:
                matched.add(code)
        if not matched:
            continue
        entry = {
            "id": _clip(row.get("id"), 16),
            "file": _clip(row.get("file"), 200),
            "description": _clip(row.get("description"), 200),
            "date_published": _clip(row.get("date_published"), 16),
            "verified": str(row.get("verified")) == "1",
            "type": _clip(row.get("type"), 24),
            "platform": _clip(row.get("platform"), 24),
        }
        for cve in matched:
            by_cve.setdefault(cve, []).append(entry)
    for cve in by_cve:
        by_cve[cve].sort(key=lambda item: (not item["verified"], item["id"]))
    return by_cve, rows


def build_exploit_index(root, cves: list[str] | None = None, fetch=None,
                        now: str | None = None) -> dict:
    """Download the Exploit-DB CSV export and rebuild the CVE index."""
    root = Path(root)
    built_at = _resolve_now(now)
    cve_set = {cve.upper() for cve in (collect_cves(root) if cves is None else cves)}
    cve_set = {cve for cve in cve_set if CVE_RE.match(cve)}
    fetch = fetch or default_fetch
    status, body = fetch(EDB_CSV_URL, cap=EDB_READ_CAP)
    if status != 200:
        raise EnrichError(f"Exploit-DB download failed: HTTP {status}")
    try:
        text = body.decode("utf-8", errors="replace")
    except (UnicodeDecodeError, AttributeError):
        text = ""
    by_cve, rows = parse_exploit_csv(text, cve_set)
    index = {"built_at": built_at, "source": EDB_CSV_URL, "rows_scanned": rows,
             "by_cve": by_cve}
    path = root / "data" / "enrich" / "exploits.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    store.write_json_atomic(path, index)
    return {"indexed_cves": len(by_cve),
            "indexed_exploits": sum(len(v) for v in by_cve.values()),
            "requested": len(cve_set), "rows_scanned": rows, "built_at": built_at}


# ---------------------------------------------------------------- stores

def _read_store(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def load_epss_store(root) -> dict:
    """Return ``{"entries": {cve: entry}, "updated_at", "model_version", ...}``."""
    raw = _read_store(Path(root) / "data" / "enrich" / "epss.json")
    entries = raw.get("entries")
    entries = entries if isinstance(entries, dict) else {}
    clean = {}
    for cve, entry in entries.items():
        if not isinstance(entry, dict) or not CVE_RE.match(str(cve).upper()):
            continue
        try:
            clean[str(cve).upper()] = {
                "score": float(entry.get("score")),
                "percentile": float(entry.get("percentile")),
                "date": str(entry.get("date") or ""),
                "fetched_at": str(entry.get("fetched_at") or ""),
            }
        except (TypeError, ValueError):
            continue
    return {"entries": clean,
            "updated_at": str(raw.get("updated_at") or ""),
            "model_version": str(raw.get("model_version") or ""),
            "score_date": str(raw.get("score_date") or "")}


def load_exploit_index(root) -> dict:
    """Return the stored Exploit-DB index, or an empty index."""
    raw = _read_store(Path(root) / "data" / "enrich" / "exploits.json")
    by_cve = raw.get("by_cve")
    by_cve = by_cve if isinstance(by_cve, dict) else {}
    clean = {}
    for cve, entries in by_cve.items():
        if not isinstance(entries, list) or not CVE_RE.match(str(cve).upper()):
            continue
        clean[str(cve).upper()] = [entry for entry in entries if isinstance(entry, dict)]
    return {"built_at": str(raw.get("built_at") or ""),
            "source": str(raw.get("source") or ""),
            "rows_scanned": raw.get("rows_scanned") if isinstance(raw.get("rows_scanned"), int) else 0,
            "by_cve": clean}


# ---------------------------------------------------------------- report

def enrich_report(root, now=None) -> dict:
    """Build the deterministic CVE enrichment report for the board."""
    now_str = _resolve_now(now)
    cves = collect_cves(root)
    epss_store = load_epss_store(root)
    index = load_exploit_index(root)
    index_age = _age_days(index.get("built_at"), now_str)
    index_stale = index_age is None or index_age > EXPLOIT_TTL_DAYS
    all_cves = sorted(set(cves) | set(epss_store["entries"]) | set(index["by_cve"]))
    entries = []
    for cve in all_cves[:MAX_ENRICH_ENTRIES]:
        epss_entry = epss_store["entries"].get(cve)
        epss_stale = False
        if epss_entry:
            age = _age_days(epss_entry.get("fetched_at"), now_str)
            epss_stale = age is None or age > EPSS_TTL_DAYS
        exploit_rows = index["by_cve"].get(cve) or []
        entries.append({
            "cve": cve,
            "epss": epss_entry,
            "epss_stale": epss_stale,
            "exploits": {
                "count": len(exploit_rows),
                "verified_count": sum(1 for row in exploit_rows if row.get("verified")),
                "entries": exploit_rows[:MAX_EXPLOIT_ENTRIES_PER_CVE],
            },
            "index_stale": index_stale,
        })
    with_epss = sum(1 for entry in entries if entry["epss"])
    with_exploits = sum(1 for entry in entries if entry["exploits"]["count"])
    return {
        "api": ENRICH_API,
        "generated_at": now_str,
        "caveat": ENRICH_CAVEAT,
        "epss_model_version": epss_store.get("model_version", ""),
        "epss_score_date": epss_store.get("score_date", ""),
        "index_built_at": index.get("built_at", ""),
        "index_stale": index_stale,
        "entries": entries,
        "truncated": len(all_cves) > MAX_ENRICH_ENTRIES,
        "summary": {
            "cves": len(cves),
            "tracked": len(entries),
            "with_epss": with_epss,
            "with_exploits": with_exploits,
            "stale_epss": sum(1 for entry in entries
                              if entry["epss"] and entry["epss_stale"]),
            "index_stale": index_stale,
        },
    }


def enrich_run(root, cves: list[str] | None = None, bulk: bool = False,
               exploits: bool = True, fetch=None, now: str | None = None) -> dict:
    """Fetch EPSS and (optionally) rebuild the exploit index for store CVEs."""
    root = Path(root)
    now_str = _resolve_now(now)
    target = [cve.upper() for cve in (collect_cves(root) if cves is None else cves)]
    target = sorted({cve for cve in target if CVE_RE.match(cve)})
    result: dict = {"fetched_at": now_str, "epss": None, "exploits": None}
    if bulk:
        result["epss"] = import_bulk_epss(root, target, fetch=fetch, now=now_str)
    elif target:
        fetched_at = now_str
        store_path = root / "data" / "enrich" / "epss.json"
        current = load_epss_store(root)
        updated = 0
        for cve in target:
            entry = fetch_epss(cve, fetch=fetch, now=fetched_at)
            if entry is not None:
                current["entries"][cve] = entry
                updated += 1
        current["updated_at"] = fetched_at
        store_path.parent.mkdir(parents=True, exist_ok=True)
        store.write_json_atomic(store_path, current)
        result["epss"] = {"updated": updated, "requested": len(target),
                          "fetched_at": fetched_at}
    if exploits:
        result["exploits"] = build_exploit_index(root, target, fetch=fetch, now=now_str)
    return result