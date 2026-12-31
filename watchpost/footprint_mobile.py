"""Local iOS App Privacy Report parser and catalog analyzer for Footprint."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from .footprint_common import (
    CORRELATED,
    INFERRED,
    OBSERVED,
    clean_value,
    iter_csv_records,
    line_error,
    normalize_device,
    normalize_domain,
    normalize_timestamp,
    read_text,
    short_id,
)

RTB_CATALOG_HEADER = ("category", "domain", "note", "source")
RTB_CATEGORIES = ("ad-tech", "location-broker", "telemetry")
MOBILE_RECORD_KEYS = ("ts", "app", "domain", "contact", "principal",
                      "compartment", "device")
MOBILE_REQUIRED_KEYS = ("ts", "app", "domain", "contact", "principal", "compartment")
MOBILE_CONTACTS = ("background", "foreground")
MAX_MOBILE_RECORDS = 50000
MOBILE_API = "watchpost-footprint-mobile/1"
MOBILE_CAVEAT = (
    "Contact counts from a local iOS App Privacy Report export. Catalog "
    "categories are declared matches, not proof of tracking purpose or data sale."
)


@dataclass(frozen=True)
class RtbEntry:
    category: str
    domain: str
    note: str
    source: str


@dataclass(frozen=True)
class MobileContact:
    ts: str
    app: str
    domain: str
    contact: str
    principal: str
    compartment: str
    device: str = ""
    line: int = 0


def parse_rtb_catalog_csv(text: str, filename: str = "rtb_catalog.csv") -> tuple:
    records = iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return ()
    header_line, header_row = header
    if tuple(cell.strip() for cell in header_row) != RTB_CATALOG_HEADER:
        expected = ",".join(RTB_CATALOG_HEADER)
        raise line_error(filename, header_line,
                         f"invalid rtb_catalog header; expected {expected}")
    entries = []
    seen = set()
    for lineno, row in records:
        if len(row) != len(RTB_CATALOG_HEADER):
            raise line_error(filename, lineno,
                             f"expected {len(RTB_CATALOG_HEADER)} columns, got {len(row)}")
        category, domain_raw, note, source = (cell.strip() for cell in row)
        if category not in RTB_CATEGORIES:
            raise line_error(filename, lineno,
                             "category must be ad-tech, location-broker or telemetry")
        try:
            domain = normalize_domain(domain_raw)
        except ValueError as exc:
            raise line_error(filename, lineno, str(exc)) from None
        if domain in seen:
            raise line_error(filename, lineno, f"duplicate catalog domain: {domain}")
        seen.add(domain)
        if not note or len(note) > 240:
            raise line_error(filename, lineno, "note must be 1-240 characters")
        if not source or len(source) > 64:
            raise line_error(filename, lineno, "source must be 1-64 characters")
        entries.append(RtbEntry(category=category, domain=domain,
                                note=clean_value(note, 240),
                                source=clean_value(source, 64)))
    return tuple(entries)


def load_rtb_catalog(root) -> tuple:
    path = Path(root) / "feeds" / "rtb_catalog.csv"
    display = "feeds/rtb_catalog.csv"
    text = read_text(path, display)
    if text is None:
        return ()
    return parse_rtb_catalog_csv(text, display)


def match_catalog(domain: str, catalog) -> tuple:
    """Return (entry, match_kind) for the longest catalog suffix match."""
    best = None
    for entry in catalog:
        if domain == entry.domain:
            kind = "exact"
        elif domain.endswith("." + entry.domain):
            kind = "subdomain"
        else:
            continue
        if best is None or len(entry.domain) > len(best[0].domain):
            best = (entry, kind)
    return best if best is not None else (None, "")


def _check_principal(principals, principal_id, compartment, device, filename, lineno):
    principal = principals.get(principal_id) if principals is not None else None
    if principal is None:
        raise line_error(filename, lineno, f"undeclared principal: {principal_id}")
    compartments = getattr(principal, "compartments", ())
    if compartment not in compartments:
        raise line_error(
            filename, lineno,
            f"compartment {compartment} not declared for principal {principal_id}")
    if device:
        devices = getattr(principal, "devices", ())
        if not any(getattr(item, "compartment", "") == compartment
                   and getattr(item, "value", "") == device for item in devices):
            raise line_error(
                filename, lineno,
                f"device {device} not declared for principal {principal_id} "
                f"in compartment {compartment}")


def parse_mobile_ndjson(text: str, filename: str, principals) -> tuple:
    if text.startswith("\ufeff"):
        text = text[1:]
    contacts = []
    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            raise line_error(filename, lineno, "malformed JSON") from None
        if not isinstance(obj, dict):
            raise line_error(filename, lineno, "record must be a JSON object")
        unknown = sorted(set(obj) - set(MOBILE_RECORD_KEYS))
        if unknown:
            raise line_error(filename, lineno, f"unknown field: {unknown[0]}")
        for key in MOBILE_REQUIRED_KEYS:
            if key not in obj:
                raise line_error(filename, lineno, f"missing field: {key}")
            if not isinstance(obj[key], str):
                raise line_error(filename, lineno, f"field {key} must be a string")
        ts = normalize_timestamp(obj["ts"], filename, lineno, "ts")
        app_raw = obj["app"].strip()
        if not app_raw:
            raise line_error(filename, lineno, "app is required")
        if len(app_raw) > 120:
            raise line_error(filename, lineno, "app exceeds 120 characters")
        app = clean_value(app_raw, 120)
        try:
            domain = normalize_domain(obj["domain"])
        except ValueError as exc:
            raise line_error(filename, lineno, str(exc)) from None
        contact = obj["contact"].strip().lower()
        if contact not in MOBILE_CONTACTS:
            raise line_error(filename, lineno,
                             "contact must be background or foreground")
        principal_id = obj["principal"].strip()
        compartment = obj["compartment"].strip()
        if not principal_id:
            raise line_error(filename, lineno, "principal is required")
        if not compartment:
            raise line_error(filename, lineno, "compartment is required")
        device = ""
        if "device" in obj:
            if not isinstance(obj["device"], str):
                raise line_error(filename, lineno, "field device must be a string")
            if obj["device"].strip():
                try:
                    device = normalize_device(obj["device"])
                except ValueError as exc:
                    raise line_error(filename, lineno, str(exc)) from None
        _check_principal(principals, principal_id, compartment, device,
                         filename, lineno)
        if len(contacts) >= MAX_MOBILE_RECORDS:
            raise line_error(filename, lineno,
                             f"more than {MAX_MOBILE_RECORDS} records")
        contacts.append(MobileContact(
            ts=ts, app=app, domain=domain, contact=contact,
            principal=principal_id, compartment=compartment,
            device=device, line=lineno))
    return tuple(contacts)


def serialize_mobile_ndjson(records) -> str:
    ordered = sorted(
        records,
        key=lambda item: (item.ts, item.principal, item.compartment, item.app,
                          item.domain, item.contact, item.device),
    )
    lines = []
    for item in ordered:
        obj = {
            "ts": item.ts,
            "app": item.app,
            "domain": item.domain,
            "contact": item.contact,
            "principal": item.principal,
            "compartment": item.compartment,
        }
        if item.device:
            obj["device"] = item.device
        lines.append(json.dumps(obj, sort_keys=True, separators=(",", ":")))
    return "\n".join(lines) + ("\n" if lines else "")


def load_mobile_records(root, principals) -> tuple:
    path = Path(root) / "data" / "footprint" / "mobile_privacy.ndjson"
    display = "data/footprint/mobile_privacy.ndjson"
    text = read_text(path, display)
    if text is None:
        return (), False
    records = parse_mobile_ndjson(text, display, principals)
    return records, True


def analyze_mobile(records, catalog, configured: bool = True,
                   source_file: str = "data/footprint/mobile_privacy.ndjson") -> dict:
    contacts = list(records or ())
    catalog = tuple(catalog or ())
    domains_seen = {}
    for item in contacts:
        if item.domain not in domains_seen:
            domains_seen[item.domain] = match_catalog(item.domain, catalog)

    app_domain = {}
    by_app = {}
    by_domain = {}
    by_compartment = {}
    windows = {}
    category_rows = {}
    match_rows = {}
    matched_domains = set()
    background_contacts = 0
    foreground_contacts = 0

    for item in contacts:
        day = item.ts[:10]
        is_bg = item.contact == "background"
        if is_bg:
            background_contacts += 1
        else:
            foreground_contacts += 1
        entry, kind = domains_seen[item.domain]
        category = entry.category if entry is not None else ""
        if entry is not None:
            matched_domains.add(item.domain)

        key = (item.app, item.domain)
        row = app_domain.get(key)
        if row is None:
            row = app_domain[key] = {
                "total": 0, "background": 0, "foreground": 0,
                "bg_windows": set(), "windows": set(),
                "principals": set(), "compartments": set(),
                "first_ts": item.ts, "last_ts": item.ts,
                "first_line": item.line or 0,
                "bg_first_ts": "", "bg_last_ts": "",
            }
        row["total"] += 1
        row["background" if is_bg else "foreground"] += 1
        row["windows"].add(day)
        row["principals"].add(item.principal)
        row["compartments"].add(item.compartment)
        if item.ts < row["first_ts"]:
            row["first_ts"] = item.ts
        if item.ts > row["last_ts"]:
            row["last_ts"] = item.ts
        if item.line and (row["first_line"] == 0 or item.line < row["first_line"]):
            row["first_line"] = item.line
        if is_bg:
            row["bg_windows"].add(day)
            if not row["bg_first_ts"] or item.ts < row["bg_first_ts"]:
                row["bg_first_ts"] = item.ts
            if item.ts > row["bg_last_ts"]:
                row["bg_last_ts"] = item.ts

        app_row = by_app.setdefault(item.app, {
            "total": 0, "background": 0, "foreground": 0,
            "domains": set(), "first_ts": item.ts, "last_ts": item.ts,
        })
        app_row["total"] += 1
        app_row["background" if is_bg else "foreground"] += 1
        app_row["domains"].add(item.domain)
        app_row["first_ts"] = min(app_row["first_ts"], item.ts)
        app_row["last_ts"] = max(app_row["last_ts"], item.ts)

        dom_row = by_domain.setdefault(item.domain, {
            "total": 0, "background": 0, "foreground": 0,
            "apps": set(), "first_ts": item.ts, "last_ts": item.ts,
            "categories": set(),
        })
        dom_row["total"] += 1
        dom_row["background" if is_bg else "foreground"] += 1
        dom_row["apps"].add(item.app)
        dom_row["first_ts"] = min(dom_row["first_ts"], item.ts)
        dom_row["last_ts"] = max(dom_row["last_ts"], item.ts)
        if category:
            dom_row["categories"].add(category)

        comp_key = (item.principal, item.compartment)
        comp_row = by_compartment.setdefault(comp_key, {
            "total": 0, "background": 0, "foreground": 0,
            "apps": set(), "domains": set(), "categories": set(),
        })
        comp_row["total"] += 1
        comp_row["background" if is_bg else "foreground"] += 1
        comp_row["apps"].add(item.app)
        comp_row["domains"].add(item.domain)
        if category:
            comp_row["categories"].add(category)

        win_row = windows.setdefault(day, {
            "total": 0, "background": 0, "foreground": 0,
            "apps": set(), "domains": set(),
        })
        win_row["total"] += 1
        win_row["background" if is_bg else "foreground"] += 1
        win_row["apps"].add(item.app)
        win_row["domains"].add(item.domain)

        if entry is not None:
            base_cat = category_rows.setdefault(category, {
                "contact_count": 0, "background": 0, "foreground": 0,
                "apps": set(), "domains": set(), "catalog_domains": set(),
                "windows": set(),
            })
            base_cat["contact_count"] += 1
            base_cat["background" if is_bg else "foreground"] += 1
            base_cat["apps"].add(item.app)
            base_cat["domains"].add(item.domain)
            base_cat["catalog_domains"].add(entry.domain)
            base_cat["windows"].add(day)
            mkey = (item.app, item.domain, entry.category, entry.domain)
            mrow = match_rows.setdefault(mkey, {
                "contact_count": 0, "background": 0, "foreground": 0,
                "windows": set(), "principals": set(), "compartments": set(),
                "first_ts": item.ts, "last_ts": item.ts,
                "first_line": item.line or 0,
                "entry": entry, "match": kind,
            })
            mrow["contact_count"] += 1
            mrow["background" if is_bg else "foreground"] += 1
            mrow["windows"].add(day)
            mrow["principals"].add(item.principal)
            mrow["compartments"].add(item.compartment)
            mrow["first_ts"] = min(mrow["first_ts"], item.ts)
            mrow["last_ts"] = max(mrow["last_ts"], item.ts)
            if item.line and (mrow["first_line"] == 0 or item.line < mrow["first_line"]):
                mrow["first_line"] = item.line

    app_domains_out = []
    catalog_matches_out = []
    background_repeats_out = []
    for (app, domain), row in sorted(app_domain.items()):
        entry, kind = domains_seen[domain]
        categories = [entry.category] if entry is not None else []
        app_domains_out.append({
            "id": short_id("MD", f"{app}|{domain}"),
            "app": app,
            "domain": domain,
            "total": row["total"],
            "background": row["background"],
            "foreground": row["foreground"],
            "first_ts": row["first_ts"],
            "last_ts": row["last_ts"],
            "windows": sorted(row["windows"]),
            "principals": sorted(row["principals"]),
            "compartments": sorted(row["compartments"]),
            "categories": categories,
            "first_line": row["first_line"],
            "label": OBSERVED,
        })
        if entry is not None:
            catalog_matches_out.append({
                "id": short_id("MC", f"{app}|{domain}|{entry.category}|{entry.domain}"),
                "app": app,
                "domain": domain,
                "category": entry.category,
                "catalog_domain": entry.domain,
                "match": kind,
                "note": entry.note,
                "source": entry.source,
                "contact_count": row["total"],
                "background": row["background"],
                "foreground": row["foreground"],
                "windows": sorted(row["windows"]),
                "principals": sorted(row["principals"]),
                "compartments": sorted(row["compartments"]),
                "first_ts": row["first_ts"],
                "last_ts": row["last_ts"],
                "first_line": row["first_line"],
                "basis": (
                    f"{domain} matches catalog domain {entry.domain} "
                    f"({kind} match) in category {entry.category}"),
                "label": CORRELATED,
            })
        if row["background"] >= 2 and len(row["bg_windows"]) >= 2:
            background_repeats_out.append({
                "id": short_id("MB", f"{app}|{domain}"),
                "app": app,
                "domain": domain,
                "background_count": row["background"],
                "window_count": len(row["bg_windows"]),
                "windows": sorted(row["bg_windows"]),
                "first_ts": row["bg_first_ts"],
                "last_ts": row["bg_last_ts"],
                "principals": sorted(row["principals"]),
                "compartments": sorted(row["compartments"]),
                "first_line": row["first_line"],
                "basis": (
                    f"{row['background']} background contacts in "
                    f"{len(row['bg_windows'])} UTC-day windows"),
                "label": INFERRED,
            })

    by_app_out = []
    for app, row in sorted(by_app.items()):
        by_app_out.append({
            "app": app,
            "total": row["total"],
            "background": row["background"],
            "foreground": row["foreground"],
            "domains": sorted(row["domains"]),
            "first_ts": row["first_ts"],
            "last_ts": row["last_ts"],
            "label": OBSERVED,
        })

    by_domain_out = []
    for domain, row in sorted(by_domain.items()):
        by_domain_out.append({
            "domain": domain,
            "total": row["total"],
            "background": row["background"],
            "foreground": row["foreground"],
            "apps": sorted(row["apps"]),
            "first_ts": row["first_ts"],
            "last_ts": row["last_ts"],
            "categories": sorted(row["categories"]),
            "label": OBSERVED,
        })

    by_compartment_out = []
    for (principal, compartment), row in sorted(by_compartment.items()):
        by_compartment_out.append({
            "principal": principal,
            "compartment": compartment,
            "total": row["total"],
            "background": row["background"],
            "foreground": row["foreground"],
            "apps": sorted(row["apps"]),
            "domains": sorted(row["domains"]),
            "categories": sorted(row["categories"]),
            "label": OBSERVED,
        })

    windows_out = []
    for day, row in sorted(windows.items()):
        windows_out.append({
            "window": day,
            "total": row["total"],
            "background": row["background"],
            "foreground": row["foreground"],
            "apps": sorted(row["apps"]),
            "domains": sorted(row["domains"]),
            "label": OBSERVED,
        })

    by_category_out = []
    category_counts = {}
    for category in RTB_CATEGORIES:
        row = category_rows.get(category)
        if row is None:
            continue
        category_counts[category] = row["contact_count"]
        by_category_out.append({
            "id": short_id("CAT", category),
            "category": category,
            "contact_count": row["contact_count"],
            "background": row["background"],
            "foreground": row["foreground"],
            "apps": sorted(row["apps"]),
            "domains": sorted(row["domains"]),
            "catalog_domains": sorted(row["catalog_domains"]),
            "windows": sorted(row["windows"]),
            "label": CORRELATED,
        })

    catalog_matches_out.sort(key=lambda item: (item["app"], item["domain"]))
    background_repeats_out.sort(key=lambda item: (item["app"], item["domain"]))

    latest_ts = max((item.ts for item in contacts), default="")
    summary = {
        "records": len(contacts),
        "apps": len(by_app_out),
        "domains": len(by_domain_out),
        "compartments": len(by_compartment_out),
        "windows": len(windows_out),
        "background_contacts": background_contacts,
        "foreground_contacts": foreground_contacts,
        "catalog_matches": len(catalog_matches_out),
        "catalog_domains": len(matched_domains),
        "catalog_contact_count": sum(category_counts.values()),
        "background_repeats": len(background_repeats_out),
        "by_category": category_counts,
    }
    return {
        "api": MOBILE_API,
        "configured": bool(configured),
        "source_file": source_file if configured else "",
        "latest_ts": latest_ts,
        "record_count": len(contacts),
        "by_app": by_app_out,
        "by_domain": by_domain_out,
        "by_category": by_category_out,
        "by_compartment": by_compartment_out,
        "windows": windows_out,
        "app_domains": app_domains_out,
        "catalog_matches": catalog_matches_out,
        "background_repeats": background_repeats_out,
        "summary": summary,
        "caveat": MOBILE_CAVEAT,
    }


__all__ = [
    "MOBILE_API",
    "MOBILE_CAVEAT",
    "MOBILE_RECORD_KEYS",
    "RTB_CATALOG_HEADER",
    "RTB_CATEGORIES",
    "MobileContact",
    "RtbEntry",
    "analyze_mobile",
    "load_mobile_records",
    "load_rtb_catalog",
    "match_catalog",
    "parse_mobile_ndjson",
    "parse_rtb_catalog_csv",
    "serialize_mobile_ndjson",
]
