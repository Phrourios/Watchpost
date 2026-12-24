"""Optional API enrichment for declared network assets.

Shodan host lookup, GreyNoise community classification and Have I Been
Pwned domain breach search, each behind its own API key read from the
environment. Providers run on demand from the CLI over declared subjects
(the exposure config's IPs and domains, plus explicit CLI subjects), cache
the last answer per subject and provider under ``data/enrich/assets.json``
and never store a credential. Keys are read at call time, sent only to the
matching provider and never printed. A board build never fetches.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from . import store
from .enrich import EnrichError, _clip, _resolve_now, default_fetch
from .exposure import validate_domain, validate_ip

__all__ = [
    "PROVIDERS",
    "PROVIDER_TTL_HOURS",
    "provider_status",
    "fetch_shodan",
    "fetch_greynoise",
    "fetch_hibp",
    "subjects_from_config",
    "run_providers",
    "load_provider_cache",
    "providers_report",
]

PROVIDER_TTL_HOURS = 24
MAX_SUBJECTS_PER_RUN = 32
MAX_CACHE_SUBJECTS = 512
MAX_HOSTNAMES = 8
MAX_PORTS = 32
MAX_VULN_CVES = 32
MAX_BREACHES = 32
USER_AGENT = "watchpost-enrich/1"

PROVIDERS = {
    "shodan": {
        "subject": "ip",
        "key_env": "WATCHPOST_SHODAN_KEY",
        "note": "credit-based; a free account works, lookups cost credits",
    },
    "greynoise": {
        "subject": "ip",
        "key_env": "WATCHPOST_GREYNOISE_KEY",
        "note": "key optional; 10 lookups per day without one, 50 per week free",
    },
    "hibp": {
        "subject": "domain",
        "key_env": "WATCHPOST_HIBP_KEY",
        "note": "Core or Pro subscription; the domain must be verified in HIBP",
    },
}

SHODAN_HOST_URL = "https://api.shodan.io/shodan/host/{ip}"
GREYNOISE_COMMUNITY_URL = "https://api.greynoise.io/v3/community/{ip}"
HIBP_DOMAIN_URL = "https://haveibeenpwned.com/api/v3/breacheddomain/{domain}"


def provider_status(env: dict | None = None) -> dict:
    """Which providers have a key in the environment (never the value)."""
    env = os.environ if env is None else env
    status = {}
    for name, spec in PROVIDERS.items():
        key = str(env.get(spec["key_env"]) or "").strip()
        status[name] = {
            "configured": bool(key),
            "key_env": spec["key_env"],
            "subject": spec["subject"],
            "note": spec["note"],
        }
    return status


def _get_json(fetch, url: str, headers: dict | None = None):
    """Fetch and decode one JSON response; return ``(status, payload)``."""
    status, body = fetch(url, headers=headers)
    if status != 200:
        return status, None
    try:
        return status, json.loads(body.decode("utf-8", errors="replace"))
    except (UnicodeDecodeError, json.JSONDecodeError, AttributeError):
        return status, None


def _shodan_facts(payload: dict) -> dict:
    facts = {
        "org": _clip(payload.get("org"), 120),
        "country_name": _clip(payload.get("country_name"), 64),
        "last_update": _clip(payload.get("last_update"), 32),
        "hostnames": sorted({_clip(item, 120) for item in payload.get("hostnames") or []
                             if isinstance(item, str)})[:MAX_HOSTNAMES],
    }
    ports = set()
    for banner in payload.get("data") or []:
        if isinstance(banner, dict) and isinstance(banner.get("port"), int):
            ports.add(banner["port"])
    facts["ports"] = sorted(ports)[:MAX_PORTS]
    vulns = payload.get("vulns")
    if isinstance(vulns, dict):
        vuln_list = [str(item) for item in vulns]
    elif isinstance(vulns, list):
        vuln_list = [str(item) for item in vulns if isinstance(item, str)]
    else:
        vuln_list = []
    facts["vuln_cves"] = sorted(vuln_list)[:MAX_VULN_CVES]
    return facts


def fetch_shodan(ip: str, key: str, fetch=None):
    """Shodan host lookup; returns ``(status, facts_or_none, detail)``."""
    ip = validate_ip(ip)
    fetch = fetch or default_fetch
    status, payload = _get_json(fetch, SHODAN_HOST_URL.format(ip=ip) + "?key=" + key)
    if status == 200 and isinstance(payload, dict):
        return "ok", _shodan_facts(payload), ""
    if status == 401:
        return "bad_key", None, "Shodan rejected the API key"
    if status == 403:
        return "forbidden", None, "Shodan key lacks access"
    if status == 404:
        return "not_found", None, "IP not known to Shodan"
    if status == 429:
        return "rate_limited", None, "Shodan rate limit"
    if status == 400 and isinstance(payload, dict):
        return "error", None, _clip(payload.get("error"), 120) or "bad request"
    return "error", None, f"HTTP {status}"


def fetch_greynoise(ip: str, key: str | None, fetch=None):
    """GreyNoise community lookup; returns ``(status, facts_or_none, detail)``."""
    ip = validate_ip(ip)
    fetch = fetch or default_fetch
    headers = {"key": key} if key else None
    status, payload = _get_json(fetch, GREYNOISE_COMMUNITY_URL.format(ip=ip),
                                headers=headers)
    if status == 200 and isinstance(payload, dict):
        facts = {
            "observed": True,
            "noise": bool(payload.get("noise")),
            "riot": bool(payload.get("riot")),
            "classification": _clip(payload.get("classification"), 32),
            "name": _clip(payload.get("name"), 120),
            "last_seen": _clip(payload.get("last_seen"), 32),
        }
        return "ok", facts, ""
    if status == 404:
        return "not_found", {"observed": False}, "IP not observed by GreyNoise"
    if status == 401:
        return "bad_key", None, "GreyNoise rejected the API key"
    if status == 429:
        detail = ""
        if isinstance(payload, dict):
            detail = _clip(payload.get("message"), 160)
        return "rate_limited", None, detail or "GreyNoise rate limit"
    return "error", None, f"HTTP {status}"


def fetch_hibp(domain: str, key: str, fetch=None):
    """HIBP domain breach search; returns ``(status, facts_or_none, detail)``."""
    domain = validate_domain(domain)
    fetch = fetch or default_fetch
    headers = {"hibp-api-key": key, "User-Agent": USER_AGENT}
    status, payload = _get_json(fetch, HIBP_DOMAIN_URL.format(domain=domain),
                                headers=headers)
    if status == 200 and isinstance(payload, dict):
        breaches = set()
        for names in payload.values():
            if isinstance(names, list):
                breaches.update(_clip(item, 64) for item in names if isinstance(item, str))
        facts = {"breached_aliases": len(payload),
                 "breaches": sorted(breaches)[:MAX_BREACHES]}
        return "ok", facts, ""
    if status == 401:
        return "bad_key", None, "HIBP rejected the API key"
    if status == 403:
        return "unavailable", None, "no breaches returned or domain not subscribed"
    if status == 400:
        return "invalid_domain", None, "HIBP rejected the domain"
    if status == 429:
        return "rate_limited", None, "HIBP rate limit"
    return "error", None, f"HTTP {status}"


_FETCHERS = {"shodan": fetch_shodan, "greynoise": fetch_greynoise, "hibp": fetch_hibp}


def subjects_from_config(root) -> tuple[list[str], list[str]]:
    """Declared subjects from the exposure config: IPs and domains."""
    from .exposure import load_exposure_config

    try:
        config = load_exposure_config(root)
    except EnrichError:
        return [], []
    except Exception:
        return [], []
    ips = [str(item) for item in config.get("ips") or []]
    domains = [str(item) for item in config.get("domains") or []]
    return sorted(set(ips)), sorted(set(domains))


def _cache_path(root) -> Path:
    return Path(root) / "data" / "enrich" / "assets.json"


def load_provider_cache(root) -> dict:
    """Return ``{subject: {provider: record}}`` from the asset cache."""
    path = _cache_path(root)
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}
    clean: dict[str, dict] = {}
    for subject, records in raw.items():
        if not isinstance(subject, str) or not subject or len(clean) >= MAX_CACHE_SUBJECTS:
            continue
        if not isinstance(records, dict):
            continue
        kept = {}
        for provider, record in records.items():
            if provider not in PROVIDERS or not isinstance(record, dict):
                continue
            kept[provider] = {
                "status": _clip(record.get("status"), 24) or "error",
                "facts": record.get("facts") if isinstance(record.get("facts"), dict) else {},
                "detail": _clip(record.get("detail") or "", 160),
                "fetched_at": _clip(record.get("fetched_at"), 32),
            }
        if kept:
            clean[subject] = kept
    return clean


def run_providers(root, ips: list[str] | None = None, domains: list[str] | None = None,
                  providers: list[str] | None = None, env: dict | None = None,
                  fetch=None, now: str | None = None,
                  max_subjects: int = MAX_SUBJECTS_PER_RUN) -> dict:
    """Run the selected providers over the given subjects and cache answers.

    Subjects are validated, deduped and capped. Each provider runs at most
    once per subject; a failing provider records an error status instead of
    aborting the run. Credentials are never written to the cache.
    """
    root = Path(root)
    env = os.environ if env is None else env
    fetched_at = _resolve_now(now)
    selected = [name for name in (providers or list(PROVIDERS)) if name in PROVIDERS]
    if not selected:
        raise EnrichError("no providers selected")
    status = provider_status(env)

    ip_list: list[str] = []
    domain_list: list[str] = []
    for item in ips or []:
        try:
            value = validate_ip(item)
        except ValueError:
            raise EnrichError(f"invalid IP subject: {_clip(item)}") from None
        if value not in ip_list:
            ip_list.append(value)
    for item in domains or []:
        try:
            value = validate_domain(item)
        except ValueError:
            raise EnrichError(f"invalid domain subject: {_clip(item)}") from None
        if value not in domain_list:
            domain_list.append(value)
    subjects = [("ip", ip) for ip in sorted(ip_list)] + \
               [("domain", domain) for domain in sorted(domain_list)]
    max_subjects = max(1, min(int(max_subjects), MAX_SUBJECTS_PER_RUN))
    subjects = subjects[:max_subjects]

    cache = load_provider_cache(root)
    results = []
    for kind, subject in subjects:
        for name in selected:
            spec = PROVIDERS[name]
            if spec["subject"] != kind:
                continue
            key = str(env.get(spec["key_env"]) or "").strip()
            if not key and name != "greynoise":
                record = {"status": "no_key", "facts": {}, "detail": "",
                          "fetched_at": fetched_at}
                cache.setdefault(subject, {})[name] = record
                results.append({"subject": subject, "provider": name, **record})
                continue
            try:
                call_status, facts, detail = _FETCHERS[name](subject, key or None,
                                                             fetch=fetch)
            except EnrichError as exc:
                call_status, facts, detail = "error", None, str(exc)
            except Exception as exc:
                call_status, facts, detail = "error", None, type(exc).__name__
            record = {"status": call_status, "facts": facts or {}, "detail": detail,
                      "fetched_at": fetched_at}
            cache.setdefault(subject, {})[name] = record
            results.append({"subject": subject, "provider": name, **record})

    # Keep the cache bounded: newest fetched_at wins when over the cap.
    if len(cache) > MAX_CACHE_SUBJECTS:
        ordered = sorted(cache.items(),
                         key=lambda item: max(
                             (record.get("fetched_at", "")
                              for record in item[1].values()), default=""),
                         reverse=True)
        cache = dict(ordered[:MAX_CACHE_SUBJECTS])
    path = _cache_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    store.write_json_atomic(path, cache)
    summary = {"subjects": len(subjects), "checked": len(results),
               "ok": sum(1 for row in results if row["status"] == "ok"),
               "errors": sum(1 for row in results if row["status"] == "error"),
               "rate_limited": sum(1 for row in results if row["status"] == "rate_limited"),
               "no_key": sum(1 for row in results if row["status"] == "no_key"),
               "fetched_at": fetched_at}
    return {"results": results, "summary": summary}


def _age_hours(fetched_at: object, now_str: str) -> int | None:
    if not isinstance(fetched_at, str) or not fetched_at:
        return None
    try:
        fetched = datetime.strptime(fetched_at, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        now = datetime.strptime(now_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0, int((now - fetched).total_seconds() // 3600))


def providers_report(root, env: dict | None = None, now=None) -> dict:
    """Build the deterministic provider report for the board."""
    now_str = _resolve_now(now)
    status = provider_status(env)
    cache = load_provider_cache(root)
    rows = []
    for subject in sorted(cache):
        for provider in sorted(cache[subject]):
            record = cache[subject][provider]
            age = _age_hours(record.get("fetched_at"), now_str)
            rows.append({
                "subject": subject,
                "provider": provider,
                "status": record["status"],
                "facts": record["facts"],
                "detail": record["detail"],
                "fetched_at": record["fetched_at"],
                "stale": age is None or age > PROVIDER_TTL_HOURS,
            })
    summary = {
        "providers_configured": sum(1 for item in status.values() if item["configured"]),
        "providers_total": len(PROVIDERS),
        "subjects": len(cache),
        "records": len(rows),
        "ok": sum(1 for row in rows if row["status"] == "ok"),
        "stale": sum(1 for row in rows if row["stale"]),
    }
    return {
        "api": "watchpost-providers/1",
        "generated_at": now_str,
        "caveat": ("Provider answers are cached from public APIs. Keys stay in "
                   "the environment and are never stored."),
        "providers": status,
        "results": rows,
        "summary": summary,
    }