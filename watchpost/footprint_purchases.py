"""Local purchase CSV/OFX-like parser and MCC temporal analyzer for Footprint."""

from __future__ import annotations

import csv
import datetime as dt
import io
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from .footprint_common import (
    INFERRED,
    OBSERVED,
    clean_value,
    iter_csv_records,
    line_error,
    normalize_location,
    normalize_timestamp,
    read_text,
    short_id,
    split_pipe,
)

MCC_RULES_HEADER = ("mcc", "label", "tags", "note", "source")
MCC_TAGS = ("household", "health", "travel", "security-stack", "dining", "other")
PURCHASE_HEADER = (
    "ts", "amount", "currency", "mcc", "merchant", "location",
    "principal", "compartment", "source",
)
PURCHASES_API = "watchpost-footprint-purchases/1"
PURCHASES_CAVEAT = (
    "Derived from local purchase records with fixed MCC and temporal rules. "
    "No currency conversion, no financial advice, no probability claim."
)
TRAVEL_GAP_DAYS = 2
CADENCE_MIN_PURCHASES = 3
CADENCE_MIN_GAP_DAYS = 2
CADENCE_MAX_GAP_DAYS = 45
CADENCE_MAX_SPAN_DAYS = 120
OBSERVATION_RULE_ORDER = {
    "travel_window": 0,
    "household_health_cadence": 1,
    "security_stack_purchase": 2,
}

_AMOUNT_RE = re.compile(r"^-?[0-9]+(?:\.[0-9]{1,4})?$")
_CURRENCY_RE = re.compile(r"^[A-Za-z]{3}$")
_MCC_RE = re.compile(r"^[0-9]{4}$")
_OFX_BLOCK_RE = re.compile(r"<STMTTRN>(.*?)</STMTTRN>", re.IGNORECASE | re.DOTALL)
_OFX_TAG_RE = re.compile(r"<([A-Za-z0-9]+)>([^<]*)")
_OFX_CURDEF_RE = re.compile(r"<CURDEF>([^<]*)", re.IGNORECASE)
_OFX_DTPOSTED_RE = re.compile(r"^([0-9]{8})([0-9]{6})?$")
_OFX_KNOWN_TAGS = frozenset({
    "TRNTYPE", "DTPOSTED", "TRNAMT", "FITID", "NAME", "MEMO", "MCC",
    "LOCATION", "PRINCIPAL", "COMPARTMENT", "CURRENCY",
})


@dataclass(frozen=True)
class MccRule:
    mcc: str
    label: str
    tags: tuple[str, ...]
    note: str
    source: str


@dataclass(frozen=True)
class PurchaseRow:
    ts: str
    amount: str
    currency: str
    mcc: str
    merchant: str
    location: str
    principal: str
    compartment: str
    source: str
    line: int = 0


def parse_mcc_rules_csv(text: str, filename: str = "mcc_rules.csv") -> tuple:
    records = iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return ()
    header_line, header_row = header
    if tuple(cell.strip() for cell in header_row) != MCC_RULES_HEADER:
        expected = ",".join(MCC_RULES_HEADER)
        raise line_error(filename, header_line,
                         f"invalid mcc_rules header; expected {expected}")
    rules = []
    seen = set()
    for lineno, row in records:
        if len(row) != len(MCC_RULES_HEADER):
            raise line_error(filename, lineno,
                             f"expected {len(MCC_RULES_HEADER)} columns, got {len(row)}")
        mcc, label, tags_raw, note, source = (cell.strip() for cell in row)
        if not _MCC_RE.fullmatch(mcc):
            raise line_error(filename, lineno, "mcc must be 4 digits")
        if mcc in seen:
            raise line_error(filename, lineno, f"duplicate mcc: {mcc}")
        seen.add(mcc)
        if not label or len(label) > 120:
            raise line_error(filename, lineno, "label must be 1-120 characters")
        tags = tuple(split_pipe(tags_raw))
        if not tags:
            raise line_error(filename, lineno, "tags must not be empty")
        for tag in tags:
            if tag not in MCC_TAGS:
                raise line_error(filename, lineno, f"invalid mcc tag: {tag}")
        if len(set(tags)) != len(tags):
            raise line_error(filename, lineno, "duplicate mcc tag")
        if not note or len(note) > 240:
            raise line_error(filename, lineno, "note must be 1-240 characters")
        if not source or len(source) > 64:
            raise line_error(filename, lineno, "source must be 1-64 characters")
        rules.append(MccRule(
            mcc=mcc, label=clean_value(label, 120), tags=tags,
            note=clean_value(note, 240), source=clean_value(source, 64)))
    return tuple(rules)


def load_mcc_rules(root) -> tuple:
    path = Path(root) / "feeds" / "mcc_rules.csv"
    display = "feeds/mcc_rules.csv"
    text = read_text(path, display)
    if text is None:
        return ()
    return parse_mcc_rules_csv(text, display)


def validate_amount(value: str, filename: str, lineno: int,
                    field: str = "amount") -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not _AMOUNT_RE.fullmatch(text) or len(text) > 32:
        raise line_error(
            filename, lineno,
            f"invalid {field}; use a plain decimal string without symbols")
    return text


def validate_currency(value: str, filename: str, lineno: int) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not _CURRENCY_RE.fullmatch(text):
        raise line_error(filename, lineno, "currency must be a 3-letter code")
    return text.upper()


def validate_mcc(value: str, filename: str, lineno: int) -> str:
    text = value.strip() if isinstance(value, str) else ""
    if not _MCC_RE.fullmatch(text):
        raise line_error(filename, lineno, "mcc must be 4 digits")
    return text


def _check_principal(principals, principal_id, compartment, filename, lineno):
    principal = principals.get(principal_id) if principals is not None else None
    if principal is None:
        raise line_error(filename, lineno, f"undeclared principal: {principal_id}")
    if compartment not in getattr(principal, "compartments", ()):
        raise line_error(
            filename, lineno,
            f"compartment {compartment} not declared for principal {principal_id}")


def _build_row(*, ts_raw, amount_raw, currency_raw, mcc_raw, merchant_raw,
               location_raw, principal_raw, compartment_raw, source_raw,
               principals, filename, lineno, default_source) -> PurchaseRow:
    ts = normalize_timestamp(ts_raw, filename, lineno, "ts")
    amount = validate_amount(amount_raw, filename, lineno)
    currency = validate_currency(currency_raw, filename, lineno)
    mcc = validate_mcc(mcc_raw, filename, lineno)
    merchant_trimmed = merchant_raw.strip() if isinstance(merchant_raw, str) else ""
    if not merchant_trimmed:
        raise line_error(filename, lineno, "merchant is required")
    if len(merchant_trimmed) > 120:
        raise line_error(filename, lineno, "merchant exceeds 120 characters")
    merchant = clean_value(merchant_trimmed, 120)
    location = ""
    if location_raw is not None and location_raw.strip():
        try:
            location = normalize_location(location_raw)
        except ValueError as exc:
            raise line_error(filename, lineno, str(exc)) from None
    principal = principal_raw.strip() if isinstance(principal_raw, str) else ""
    compartment = compartment_raw.strip() if isinstance(compartment_raw, str) else ""
    if not principal:
        raise line_error(filename, lineno, "principal is required")
    if not compartment:
        raise line_error(filename, lineno, "compartment is required")
    _check_principal(principals, principal, compartment, filename, lineno)
    source_trimmed = source_raw.strip() if isinstance(source_raw, str) else ""
    if len(source_trimmed) > 64:
        raise line_error(filename, lineno, "source exceeds 64 characters")
    source = clean_value(source_trimmed, 64) or default_source
    return PurchaseRow(
        ts=ts, amount=amount, currency=currency, mcc=mcc,
        merchant=merchant, location=location, principal=principal,
        compartment=compartment, source=source, line=lineno)


def parse_purchases_csv(text: str, filename: str, principals) -> tuple:
    records = iter_csv_records(text, filename)
    header = next(records, None)
    if header is None:
        return ()
    header_line, header_row = header
    if tuple(cell.strip() for cell in header_row) != PURCHASE_HEADER:
        expected = ",".join(PURCHASE_HEADER)
        raise line_error(filename, header_line,
                         f"invalid purchases header; expected {expected}")
    rows = []
    for lineno, row in records:
        if len(row) != len(PURCHASE_HEADER):
            raise line_error(filename, lineno,
                             f"expected {len(PURCHASE_HEADER)} columns, got {len(row)}")
        cells = [cell.strip() for cell in row]
        rows.append(_build_row(
            ts_raw=cells[0], amount_raw=cells[1], currency_raw=cells[2],
            mcc_raw=cells[3], merchant_raw=cells[4], location_raw=cells[5],
            principal_raw=cells[6], compartment_raw=cells[7],
            source_raw=cells[8], principals=principals, filename=filename,
            lineno=lineno, default_source="manual"))
    return tuple(rows)


def _parse_ofx_dtposted(value: str, filename: str, lineno: int) -> str:
    text = value.strip()
    match = _OFX_DTPOSTED_RE.fullmatch(text)
    if not match:
        raise line_error(filename, lineno, "invalid DTPOSTED; use YYYYMMDD or YYYYMMDDHHMMSS")
    date_part, time_part = match.group(1), match.group(2) or "000000"
    try:
        stamp = dt.datetime(
            int(date_part[0:4]), int(date_part[4:6]), int(date_part[6:8]),
            int(time_part[0:2]), int(time_part[2:4]), int(time_part[4:6]))
    except ValueError:
        raise line_error(filename, lineno, "invalid DTPOSTED timestamp") from None
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ofx_purchases(text: str, filename: str, principals) -> tuple:
    curdef_match = _OFX_CURDEF_RE.search(text)
    curdef = curdef_match.group(1).strip() if curdef_match else ""
    blocks = list(_OFX_BLOCK_RE.finditer(text))
    if not blocks:
        if "<STMTTRN" in text.upper():
            raise line_error(filename, 1, "malformed OFX transaction block")
        raise line_error(filename, 1, "no STMTTRN records")
    rows = []
    for block in blocks:
        block_offset = block.start(1)
        start_line = text.count("\n", 0, block.start()) + 1
        values = {}
        tag_lines = {}
        for tag_match in _OFX_TAG_RE.finditer(block.group(1)):
            tag = tag_match.group(1).upper()
            if tag not in _OFX_KNOWN_TAGS:
                continue
            lineno = text.count("\n", 0, block_offset + tag_match.start()) + 1
            if tag in values:
                raise line_error(filename, lineno, f"duplicate OFX tag: {tag}")
            values[tag] = tag_match.group(2).strip()
            tag_lines[tag] = lineno
        for required in ("DTPOSTED", "TRNAMT", "NAME", "MCC", "PRINCIPAL",
                         "COMPARTMENT"):
            if required not in values:
                raise line_error(filename, start_line,
                                 f"missing OFX tag: {required}")
        dt_line = tag_lines["DTPOSTED"]
        ts = _parse_ofx_dtposted(values["DTPOSTED"], filename, dt_line)
        currency_raw = values.get("CURRENCY", curdef)
        if not currency_raw:
            raise line_error(filename, start_line,
                             "missing OFX currency: CURDEF or CURRENCY")
        rows.append(_build_row(
            ts_raw=ts, amount_raw=values["TRNAMT"],
            currency_raw=currency_raw, mcc_raw=values["MCC"],
            merchant_raw=values["NAME"], location_raw=values.get("LOCATION", ""),
            principal_raw=values["PRINCIPAL"],
            compartment_raw=values["COMPARTMENT"], source_raw="ofx",
            principals=principals, filename=filename, lineno=start_line,
            default_source="ofx"))
    return tuple(rows)


def parse_purchases_text(text: str, filename: str, principals) -> tuple:
    stripped = text.lstrip("\ufeff \t\r\n")
    first = ""
    for line in stripped.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            first = line.strip()
            break
    upper = stripped.upper()
    if first.startswith("<") or first.upper().startswith("OFXHEADER") or "<STMTTRN>" in upper:
        return parse_ofx_purchases(text, filename, principals)
    return parse_purchases_csv(text, filename, principals)


def serialize_purchases_csv(rows) -> str:
    ordered = sorted(
        rows,
        key=lambda row: (row.ts, row.principal, row.compartment, row.mcc,
                         row.merchant.lower(), row.amount, row.currency,
                         row.location, row.source),
    )
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(PURCHASE_HEADER)
    for row in ordered:
        writer.writerow([
            row.ts, row.amount, row.currency, row.mcc, row.merchant,
            row.location, row.principal, row.compartment, row.source,
        ])
    return out.getvalue()


def load_purchases(root, principals) -> tuple:
    path = Path(root) / "data" / "footprint" / "purchases.csv"
    display = "data/footprint/purchases.csv"
    text = read_text(path, display)
    if text is None:
        return (), False
    rows = parse_purchases_text(text, display, principals)
    return rows, True


def _day(ts: str) -> dt.date:
    return dt.date.fromisoformat(ts[:10])


def _travel_windows(rows_with_rules):
    groups = defaultdict(list)
    for row, rule in rows_with_rules:
        if "travel" in rule.tags:
            groups[(row.principal, row.compartment)].append((row, rule))
    observations = []
    for (principal, compartment), items in sorted(groups.items()):
        items.sort(key=lambda pair: (pair[0].ts, pair[0].line))
        current = []
        for item in items:
            if current:
                prev_day = _day(current[-1][0].ts)
                this_day = _day(item[0].ts)
                if (this_day - prev_day).days > TRAVEL_GAP_DAYS:
                    if len(current) >= 2:
                        observations.append(_travel_observation(
                            principal, compartment, current))
                    current = []
            current.append(item)
        if len(current) >= 2:
            observations.append(_travel_observation(
                principal, compartment, current))
    return observations


def _travel_observation(principal, compartment, items):
    rows = [pair[0] for pair in items]
    days = sorted({row.ts[:10] for row in rows})
    locations = sorted({row.location for row in rows if row.location})
    labels = sorted({pair[1].label for pair in items})
    first_line = min(row.line for row in rows)
    return {
        "rule": "travel_window",
        "label": INFERRED,
        "principal": principal,
        "compartment": compartment,
        "start_ts": rows[0].ts,
        "end_ts": rows[-1].ts,
        "last_ts": rows[-1].ts,
        "days": days,
        "purchase_count": len(rows),
        "locations": locations,
        "mcc_labels": labels,
        "first_line": first_line,
        "basis": (
            f"{len(rows)} travel-tagged purchases across {len(days)} UTC days "
            f"with gaps at most {TRAVEL_GAP_DAYS} days"),
    }


def _cadence_observations(rows_with_rules):
    groups = defaultdict(list)
    for row, rule in rows_with_rules:
        for tag in ("household", "health"):
            if tag in rule.tags:
                key = (row.principal, row.compartment, tag, row.mcc,
                       row.merchant.lower())
                groups[key].append((row, rule))
    observations = []
    for (principal, compartment, tag, mcc, _merchant_key), items in sorted(groups.items()):
        items.sort(key=lambda pair: (pair[0].ts, pair[0].line))
        dates = sorted({_day(row.ts) for row, _rule in items})
        if len(dates) < CADENCE_MIN_PURCHASES:
            continue
        gaps = [(dates[i + 1] - dates[i]).days for i in range(len(dates) - 1)]
        if any(gap < CADENCE_MIN_GAP_DAYS or gap > CADENCE_MAX_GAP_DAYS for gap in gaps):
            continue
        if (dates[-1] - dates[0]).days > CADENCE_MAX_SPAN_DAYS:
            continue
        rows = [pair[0] for pair in items]
        first_line = min(row.line for row in rows)
        gaps_text = ", ".join(str(gap) for gap in gaps)
        observations.append({
            "rule": "household_health_cadence",
            "label": INFERRED,
            "group": tag,
            "principal": principal,
            "compartment": compartment,
            "merchant": rows[0].merchant,
            "mcc": mcc,
            "mcc_label": items[0][1].label,
            "purchase_count": len(rows),
            "date_count": len(dates),
            "first_ts": rows[0].ts,
            "last_ts": rows[-1].ts,
            "gaps_days": gaps,
            "first_line": first_line,
            "basis": (
                f"{len(rows)} {tag} purchases at one merchant on "
                f"{len(dates)} UTC dates with gaps {gaps_text} days"),
        })
    return observations


def _security_stack_observations(rows_with_rules):
    observations = []
    for row, rule in rows_with_rules:
        if "security-stack" not in rule.tags:
            continue
        observations.append({
            "rule": "security_stack_purchase",
            "label": INFERRED,
            "principal": row.principal,
            "compartment": row.compartment,
            "ts": row.ts,
            "last_ts": row.ts,
            "mcc": row.mcc,
            "mcc_label": rule.label,
            "merchant": row.merchant,
            "location": row.location,
            "first_line": row.line,
            "basis": f"MCC {row.mcc} has tag security-stack in feeds/mcc_rules.csv",
        })
    return observations


def analyze_purchases(rows, rules, configured: bool = True,
                      source_file: str = "data/footprint/purchases.csv") -> dict:
    rows = tuple(rows or ())
    rule_map = {rule.mcc: rule for rule in (rules or ())}
    detail_rows = []
    classified = []
    unmatched = 0
    for row in rows:
        rule = rule_map.get(row.mcc)
        if rule is None:
            unmatched += 1
            tags = ()
        else:
            tags = rule.tags
            classified.append((row, rule))
        detail_rows.append({
            "ts": row.ts,
            "amount": row.amount,
            "currency": row.currency,
            "mcc": row.mcc,
            "merchant": row.merchant,
            "location": row.location,
            "principal": row.principal,
            "compartment": row.compartment,
            "source": row.source,
            "line": row.line,
            "mcc_label": rule.label if rule is not None else "",
            "tags": list(tags),
            "label": OBSERVED,
        })
    observations = []
    observations.extend(_travel_windows(classified))
    observations.extend(_cadence_observations(classified))
    observations.extend(_security_stack_observations(classified))
    observations.sort(key=lambda item: (
        OBSERVATION_RULE_ORDER[item["rule"]],
        item["principal"],
        item["compartment"],
        item.get("start_ts", item.get("ts", "")),
        item.get("merchant", ""),
        item.get("group", ""),
        item["first_line"],
    ))
    for item in observations:
        if item["rule"] == "travel_window":
            key = (f"travel_window|{item['principal']}|{item['compartment']}|"
                   f"{item['start_ts']}|{item['end_ts']}|{item['first_line']}")
        elif item["rule"] == "household_health_cadence":
            key = (f"household_health_cadence|{item['principal']}|"
                   f"{item['compartment']}|{item['group']}|{item['mcc']}|"
                   f"{item['first_ts']}|{item['last_ts']}|"
                   f"{item['merchant'].lower()}|{item['first_line']}")
        else:
            key = (f"security_stack_purchase|{item['principal']}|"
                   f"{item['compartment']}|{item['ts']}|{item['mcc']}|"
                   f"{item['first_line']}")
        item["id"] = short_id("PD", key)
    travel_windows = sum(1 for item in observations if item["rule"] == "travel_window")
    cadences = sum(1 for item in observations
                   if item["rule"] == "household_health_cadence")
    security_stack = sum(1 for item in observations
                         if item["rule"] == "security_stack_purchase")
    currencies = sorted({row.currency for row in rows})
    tag_counts = {}
    for row, rule in classified:
        for tag in rule.tags:
            tag_counts[tag] = tag_counts.get(tag, 0) + 1
    latest_ts = max((row.ts for row in rows), default="")
    summary = {
        "rows": len(rows),
        "matched_rows": len(rows) - unmatched,
        "unmatched_mcc": unmatched,
        "travel_windows": travel_windows,
        "household_health_cadences": cadences,
        "security_stack_purchases": security_stack,
        "observations": len(observations),
        "currencies": currencies,
        "tag_counts": {key: tag_counts[key] for key in sorted(tag_counts)},
    }
    return {
        "api": PURCHASES_API,
        "configured": bool(configured),
        "source_file": source_file if configured else "",
        "latest_ts": latest_ts,
        "row_count": len(rows),
        "summary": summary,
        "rows": detail_rows,
        "observations": observations,
        "caveat": PURCHASES_CAVEAT,
    }


__all__ = [
    "CADENCE_MAX_GAP_DAYS",
    "CADENCE_MAX_SPAN_DAYS",
    "CADENCE_MIN_GAP_DAYS",
    "CADENCE_MIN_PURCHASES",
    "MCC_RULES_HEADER",
    "MCC_TAGS",
    "PURCHASE_HEADER",
    "PURCHASES_API",
    "PURCHASES_CAVEAT",
    "TRAVEL_GAP_DAYS",
    "MccRule",
    "PurchaseRow",
    "analyze_purchases",
    "load_mcc_rules",
    "load_purchases",
    "parse_mcc_rules_csv",
    "parse_ofx_purchases",
    "parse_purchases_csv",
    "parse_purchases_text",
    "serialize_purchases_csv",
    "validate_amount",
    "validate_currency",
    "validate_mcc",
]
