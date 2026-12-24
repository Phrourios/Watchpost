"""Local verification of declared assets: probes, stored runs and drift.

Watchpost verifies only the targets an operator declares in
``feeds/verify.json``. One run performs a TCP connect on every declared port,
an unverified TLS certificate read and an HTTP header grab per target. Nothing
outside the declared targets is contacted and no port scan is performed.

Runs are stored as content-addressed records under
``data/verify/observations.jsonl`` (newest 50 kept). The board report compares
the newest run with the previous one and turns the difference into changes and
findings: port state transitions, certificate status transitions, header
changes and absolute findings such as an expired certificate or an unreachable
target. No risk score is computed.
"""
from __future__ import annotations

import hashlib
import json
import re
import socket
from datetime import datetime, timezone
from pathlib import Path

from . import store
from .exposure import validate_host_or_ip
from .exposure_net import http_fetch, tls_fetch

__all__ = [
    "VerifyError",
    "VERIFY_API",
    "VERIFY_CAVEAT",
    "MAX_TARGETS",
    "MAX_STORED_RUNS",
    "DEFAULT_THRESHOLDS",
    "empty_verify_config",
    "config_template",
    "load_verify_config",
    "verify_run_id",
    "load_runs",
    "load_latest_runs",
    "save_run",
    "collect_observation",
    "analyze_verify",
    "verify_report",
    "collect_and_save",
]

VERIFY_API = "watchpost-verify/1"
VERIFY_CAVEAT = ("Local probes of declared targets only. No internet-wide "
                 "measurement and no risk score.")
MAX_TARGETS = 64
MAX_PORTS_PER_TARGET = 16
MAX_STORED_RUNS = 50
RUN_STORE_MAX_LINES = 200
RUN_LINE_BYTES = 4_000_000
DEFAULT_THRESHOLDS = {"cert_expiry_days": 30, "probe_timeout_seconds": 2.0}
CONFIG_KEYS = ("targets", "thresholds")
_TARGET_KEYS = ("id", "host", "ports", "tls", "http")
_PORT_STATE_ORDER = {"open": 0, "closed": 1, "error": 2}
_STATUS_ORDER = {"ok": 0, "expiring": 1, "expired": 2, "error": 3, "none": 4}

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,127}$")
_VER_ID_RE = re.compile(r"^VER-[0-9a-f]{12}$")


class VerifyError(ValueError):
    """Raised when verify configuration, a run record or analysis fails."""


def _clip(value: object, limit: int = 64) -> str:
    text = "".join(ch for ch in str(value) if 32 <= ord(ch) < 127)
    return text[:limit]


def empty_verify_config() -> dict:
    return {
        "configured": False,
        "targets": [],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    }


def config_template() -> dict:
    """Starter verify config for operators.

    Targets use the reserved documentation range and the reserved ``.invalid``
    TLD so a fresh config never probes by accident.
    """
    return {
        "targets": [
            {"id": "edge-web", "host": "edge.example.invalid",
             "ports": [443, 80], "tls": True, "http": True},
            {"id": "db-internal", "host": "203.0.113.10",
             "ports": [5432], "tls": False, "http": False},
        ],
        "thresholds": dict(DEFAULT_THRESHOLDS),
    }


def _thresholds(raw: object) -> dict:
    value = {} if raw is None else raw
    if not isinstance(value, dict):
        raise VerifyError("verify.json: thresholds must be an object")
    unknown = sorted(set(value) - set(DEFAULT_THRESHOLDS))
    if unknown:
        raise VerifyError(
            f"verify.json: unknown threshold key(s): {', '.join(_clip(k) for k in unknown)}")
    out = dict(DEFAULT_THRESHOLDS)
    days = value.get("cert_expiry_days", DEFAULT_THRESHOLDS["cert_expiry_days"])
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 3650:
        raise VerifyError("verify.json: cert_expiry_days must be an integer 1-3650")
    timeout = value.get("probe_timeout_seconds", DEFAULT_THRESHOLDS["probe_timeout_seconds"])
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise VerifyError("verify.json: probe_timeout_seconds must be a number")
    timeout = float(timeout)
    if not 0.1 <= timeout <= 30.0:
        raise VerifyError("verify.json: probe_timeout_seconds must be 0.1-30")
    out["cert_expiry_days"] = days
    out["probe_timeout_seconds"] = timeout
    return out


def _target_list(raw: object) -> list[dict]:
    value = [] if raw is None else raw
    if not isinstance(value, list):
        raise VerifyError("verify.json: targets must be a list")
    if len(value) > MAX_TARGETS:
        raise VerifyError(f"verify.json: targets allows at most {MAX_TARGETS} items")
    targets: dict[str, dict] = {}
    for item in value:
        if not isinstance(item, dict):
            raise VerifyError("verify.json: each target must be an object")
        unknown = sorted(set(item) - set(_TARGET_KEYS))
        if unknown:
            raise VerifyError(
                f"verify.json: unknown target key(s): {', '.join(_clip(k) for k in unknown)}")
        target_id = item.get("id")
        if not isinstance(target_id, str) or not _ID_RE.match(target_id):
            raise VerifyError(
                "verify.json: target id must match ^[a-z0-9][a-z0-9_.:-]{0,127}$")
        if target_id in targets:
            raise VerifyError(f"verify.json: duplicate target id: {_clip(target_id)}")
        host = item.get("host")
        try:
            host = validate_host_or_ip(host)
        except ValueError as exc:
            raise VerifyError(f"verify.json: target {_clip(target_id)}: host {exc}") from None
        ports_raw = item.get("ports") or []
        if not isinstance(ports_raw, list):
            raise VerifyError(f"verify.json: target {_clip(target_id)}: ports must be a list")
        if len(ports_raw) > MAX_PORTS_PER_TARGET:
            raise VerifyError(
                f"verify.json: target {_clip(target_id)}: at most "
                f"{MAX_PORTS_PER_TARGET} ports per target")
        ports: list[int] = []
        for port in ports_raw:
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise VerifyError(
                    f"verify.json: target {_clip(target_id)}: ports must be integers 1-65535")
            if port not in ports:
                ports.append(port)
        ports.sort()
        tls = item.get("tls", False)
        http = item.get("http", False)
        if not isinstance(tls, bool) or not isinstance(http, bool):
            raise VerifyError(f"verify.json: target {_clip(target_id)}: tls and http must be booleans")
        targets[target_id] = {
            "id": target_id,
            "host": host,
            "ports": ports,
            "tls": tls,
            "http": http,
        }
    return [targets[key] for key in sorted(targets)]


def load_verify_config(root, path: str | Path | None = None) -> dict:
    """Load ``feeds/verify.json``; a missing file is an empty config."""
    root = Path(root)
    config_path = Path(path) if path is not None else root / "feeds" / "verify.json"
    if not config_path.exists():
        return empty_verify_config()
    try:
        raw = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise VerifyError(f"verify.json: unreadable config ({_clip(exc, 160)})") from None
    if not isinstance(raw, dict):
        raise VerifyError("verify.json: config must be a JSON object")
    unknown = sorted(set(raw) - set(CONFIG_KEYS))
    if unknown:
        raise VerifyError(
            f"verify.json: unknown key(s): {', '.join(_clip(k) for k in unknown)}")
    targets = _target_list(raw.get("targets"))
    thresholds = _thresholds(raw.get("thresholds"))
    return {"configured": bool(targets), "targets": targets, "thresholds": thresholds}


# ---------------------------------------------------------------- run store

def verify_run_id(run: dict) -> str:
    """Content-addressed id: VER- plus 12 hex of sha256 over canonical JSON."""
    body = {key: value for key, value in run.items() if key != "id"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, allow_nan=False)
    return "VER-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]


def _utc_now_z() -> str:
    now = datetime.now(timezone.utc)
    return (f"{now.year:04d}-{now.month:02d}-{now.day:02d}"
            f"T{now.hour:02d}:{now.minute:02d}:{now.second:02d}Z")


def _normalize_ts(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise VerifyError(f"verify run: {field} must be a non-empty string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise VerifyError(f"verify run: {field} is not an ISO timestamp") from None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _normalize_port(row: object) -> dict | None:
    if not isinstance(row, dict):
        return None
    port = row.get("port")
    state = row.get("state")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        return None
    if state not in _PORT_STATE_ORDER:
        return None
    return {"port": port, "state": state, "detail": _clip(row.get("detail") or "", 120)}


def _normalize_tls(row: object) -> dict:
    row = row if isinstance(row, dict) else {}
    status = row.get("status")
    if status not in ("ok", "expiring", "expired", "error", "none", "unknown"):
        status = "unknown"
    out = {"port": row.get("port") if isinstance(row.get("port"), int) else None,
           "status": status,
           "fingerprint": _clip(row.get("fingerprint") or "", 80),
           "issuer": _clip(row.get("issuer") or "", 200),
           "not_after": row.get("not_after") if isinstance(row.get("not_after"), str) else None,
           "days_remaining": row.get("days_remaining") if isinstance(row.get("days_remaining"), int) else None,
           "error": _clip(row.get("error") or "", 120)}
    return out


def _normalize_http(row: object) -> dict | None:
    if not isinstance(row, dict):
        return None
    url = row.get("url")
    if not isinstance(url, str) or not url:
        return None
    status = row.get("status")
    if status is not None and (isinstance(status, bool) or not isinstance(status, int)):
        status = None
    headers = row.get("headers")
    headers = {str(k): _clip(v, 200) for k, v in headers.items()} if isinstance(headers, dict) else {}
    return {"url": url[:300], "status": status, "headers": headers,
            "set_cookie_insecure": bool(row.get("set_cookie_insecure")),
            "error": _clip(row.get("error") or "", 120)}


def _normalize_result(row: object) -> dict | None:
    if not isinstance(row, dict):
        return None
    target_id = row.get("target_id")
    host = row.get("host")
    if not isinstance(target_id, str) or not _ID_RE.match(target_id):
        return None
    if not isinstance(host, str) or not host:
        return None
    ports = []
    for item in row.get("ports") or []:
        normalized = _normalize_port(item)
        if normalized is not None:
            ports.append(normalized)
    http = []
    for item in row.get("http") or []:
        normalized = _normalize_http(item)
        if normalized is not None:
            http.append(normalized)
    return {"target_id": target_id, "host": host, "ports": ports,
            "tls": _normalize_tls(row.get("tls")), "http": http}


def normalize_run(raw: object) -> dict:
    """Validate one stored run record; raise VerifyError when malformed."""
    if not isinstance(raw, dict):
        raise VerifyError("verify run: record must be an object")
    run_id = raw.get("id")
    if not isinstance(run_id, str) or not _VER_ID_RE.match(run_id):
        raise VerifyError("verify run: id must be VER- plus 12 hex characters")
    observed_at = _normalize_ts(raw.get("observed_at"), "observed_at")
    results = []
    for item in raw.get("results") or []:
        normalized = _normalize_result(item)
        if normalized is not None:
            results.append(normalized)
    return {"id": run_id, "observed_at": observed_at, "results": results}


def verify_store_path(root) -> Path:
    return Path(root) / "data" / "verify" / "observations.jsonl"


def load_runs(root, limit: int = RUN_STORE_MAX_LINES) -> list[dict]:
    """Read stored runs oldest first, skipping corrupt lines and records."""
    path = verify_store_path(root)
    if not path.exists():
        return []
    records, _rejected = store.read_jsonl(path, max_line_bytes=RUN_LINE_BYTES)
    merged: dict[str, dict] = {}
    for record in records:
        try:
            run = normalize_run(record)
        except VerifyError:
            continue
        merged[run["id"]] = run
    runs = sorted(merged.values(), key=lambda run: (run["observed_at"], run["id"]))
    limit = int(limit)
    if limit > 0 and len(runs) > limit:
        runs = runs[-limit:]
    return runs


def load_latest_runs(root, count: int = 1) -> list[dict]:
    """Return the newest runs first, at most ``count`` of them."""
    count = max(1, int(count))
    return list(reversed(load_runs(root, limit=count)))


def save_run(root, run: object) -> dict:
    """Normalize, dedupe by id, keep the newest runs and write the store."""
    normalized = normalize_run(run)
    path = verify_store_path(root)
    merged = {existing["id"]: existing for existing in load_runs(root)}
    merged[normalized["id"]] = normalized
    ordered = sorted(merged.values(), key=lambda run: (run["observed_at"], run["id"]))
    ordered = ordered[-MAX_STORED_RUNS:]
    text = "".join(
        json.dumps(run, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False, allow_nan=False) + "\n"
        for run in ordered
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    store.write_text_atomic(path, text)
    return normalized


# ---------------------------------------------------------------- probes

def tcp_probe(host: str, port: int, timeout: float) -> dict:
    """One TCP connect. State is open, closed or error; detail is sanitized."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return {"port": port, "state": "open", "detail": ""}
    except (ConnectionRefusedError,) as exc:
        return {"port": port, "state": "closed", "detail": type(exc).__name__}
    except (OSError, ValueError) as exc:
        return {"port": port, "state": "error", "detail": type(exc).__name__}


class Probes:
    """Default network probes; tests inject fakes with the same methods."""

    def __init__(self, timeout: float = DEFAULT_THRESHOLDS["probe_timeout_seconds"]):
        self.timeout = float(timeout)

    def tcp(self, host: str, port: int) -> dict:
        return tcp_probe(host, port, self.timeout)

    def tls(self, host: str, port: int) -> dict:
        return tls_fetch(host, port, timeout=self.timeout)

    def http(self, url: str) -> dict:
        return http_fetch(url, timeout=self.timeout)


def _tls_row(probes, host: str, port: int, warn_days: int, now_str: str) -> dict:
    """Read a certificate and compute its expiry status against ``now_str``."""
    raw = probes.tls(host, port)
    row = {"port": port, "status": "unknown", "fingerprint": "", "issuer": "",
           "not_after": None, "days_remaining": None, "error": ""}
    if not isinstance(raw, dict):
        row["status"] = "error"
        row["error"] = "probe_failed"
        return row
    row["error"] = _clip(raw.get("error") or "", 120)
    row["fingerprint"] = _clip(raw.get("fingerprint") or "", 80)
    row["issuer"] = _clip(raw.get("issuer") or "", 200)
    not_after = raw.get("not_after")
    row["not_after"] = not_after if isinstance(not_after, str) else None
    if row["error"]:
        row["status"] = "error"
        return row
    if not row["not_after"]:
        row["status"] = "none"
        return row
    try:
        expiry = datetime.strptime(row["not_after"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
        now = datetime.strptime(now_str, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        row["status"] = "unknown"
        return row
    days = (expiry - now).days
    row["days_remaining"] = days
    if days < 0:
        row["status"] = "expired"
    elif days <= warn_days:
        row["status"] = "expiring"
    else:
        row["status"] = "ok"
    return row


def collect_observation(config: dict | None, observed_at: str, probes=None) -> dict:
    """Probe every configured target and return one normalized run.

    ``probes`` may be any object with ``tcp``, ``tls`` and ``http`` methods;
    the default :class:`Probes` uses the real network. A single failing target
    is recorded as an error field, never raised. Only a bad config or bad
    ``observed_at`` raises :class:`VerifyError`.
    """
    config = config or {}
    observed_at = _normalize_ts(observed_at, "observed_at")
    targets = config.get("targets") or []
    thresholds = config.get("thresholds") or DEFAULT_THRESHOLDS
    timeout = float(thresholds.get("probe_timeout_seconds",
                                   DEFAULT_THRESHOLDS["probe_timeout_seconds"]))
    warn_days = int(thresholds.get("cert_expiry_days",
                                   DEFAULT_THRESHOLDS["cert_expiry_days"]))
    probes = probes if probes is not None else Probes(timeout)
    results = []
    for target in targets:
        host = target["host"]
        ports = []
        for port in target.get("ports") or []:
            try:
                ports.append(_normalize_port(probes.tcp(host, port)) or
                             {"port": port, "state": "error", "detail": "probe_failed"})
            except Exception as exc:  # one bad target never aborts the run
                ports.append({"port": port, "state": "error",
                              "detail": _clip(type(exc).__name__, 120)})
        tls = {"port": None, "status": "none", "fingerprint": "", "issuer": "",
               "not_after": None, "days_remaining": None, "error": ""}
        if target.get("tls"):
            tls_port = 443 if 443 in (target.get("ports") or []) else (
                (target.get("ports") or [443])[0])
            try:
                tls = _tls_row(probes, host, tls_port, warn_days, observed_at)
            except Exception as exc:
                tls = {"port": tls_port, "status": "error", "fingerprint": "",
                       "issuer": "", "not_after": None, "days_remaining": None,
                       "error": _clip(type(exc).__name__, 120)}
        http = []
        if target.get("http"):
            for url in (f"https://{host}/", f"http://{host}/"):
                try:
                    row = probes.http(url)
                    normalized = _normalize_http(row)
                    if normalized is not None:
                        http.append(normalized)
                except Exception as exc:
                    http.append({"url": url, "status": None, "headers": {},
                                 "set_cookie_insecure": False,
                                 "error": _clip(type(exc).__name__, 120)})
        results.append({"target_id": target["id"], "host": host, "ports": ports,
                        "tls": tls, "http": http})
    run = {"id": "", "observed_at": observed_at, "results": results}
    run["id"] = verify_run_id(run)
    return run


# ---------------------------------------------------------------- analyzer

def _run_summary(results: list[dict]) -> dict:
    ports_open = ports_closed = ports_error = 0
    unreachable = 0
    cert_counts = {"ok": 0, "expiring": 0, "expired": 0, "error": 0, "none": 0, "unknown": 0}
    http_ok = http_error = 0
    for result in results:
        states = [row["state"] for row in result.get("ports") or []]
        ports_open += states.count("open")
        ports_closed += states.count("closed")
        ports_error += states.count("error")
        if _is_unreachable(result):
            unreachable += 1
        tls = result.get("tls") or {}
        status = tls.get("status") if tls.get("status") in cert_counts else "unknown"
        cert_counts[status] += 1
        for row in result.get("http") or []:
            status_code = row.get("status")
            if status_code is None or row.get("error") or status_code >= 500:
                http_error += 1
            else:
                http_ok += 1
    return {
        "targets": len(results),
        "ports_open": ports_open,
        "ports_closed": ports_closed,
        "ports_error": ports_error,
        "targets_unreachable": unreachable,
        "certs_ok": cert_counts["ok"],
        "certs_expiring": cert_counts["expiring"],
        "certs_expired": cert_counts["expired"],
        "certs_error": cert_counts["error"],
        "http_ok": http_ok,
        "http_error": http_error,
    }


def _result_by_target(run: dict | None) -> dict[str, dict]:
    if not run:
        return {}
    return {result["target_id"]: result for result in run.get("results") or []}


def _change(type_: str, level: str, target: str, detail: str) -> dict:
    return {"type": type_, "level": level, "target": target, "detail": detail}


def _finding(level: str, target: str, detail: str) -> dict:
    return {"level": level, "target": target, "detail": detail}


_CHANGE_TYPE_ORDER = {"port_state_change": 0, "cert_status_change": 1,
                      "header_change": 2, "reachability_change": 3}
_LEVEL_RANK = {"critical": 0, "warning": 1, "info": 2}


def _change_sort_key(change: dict):
    return (_CHANGE_TYPE_ORDER.get(change.get("type", ""), 9),
            _LEVEL_RANK.get(change.get("level", ""), 9),
            change.get("target", ""), change.get("detail", ""))


def _finding_sort_key(finding: dict):
    return (_LEVEL_RANK.get(finding.get("level", ""), 9),
            finding.get("target", ""), finding.get("detail", ""))


def _compare_ports(current: dict, previous: dict, changes: list[dict]) -> None:
    target = current.get("target_id", "")
    previous_states = {row["port"]: row["state"] for row in previous.get("ports") or []}
    for row in current.get("ports") or []:
        before = previous_states.get(row["port"])
        if before is None or before == row["state"]:
            continue
        if before == "open" and row["state"] != "open":
            level = "warning"
        else:
            level = "info"
        changes.append(_change("port_state_change", level, target,
                               f"port {row['port']}: {before} -> {row['state']}"))


def _compare_tls(current: dict, previous: dict, changes: list[dict]) -> None:
    target = current.get("target_id", "")
    before = (previous.get("tls") or {}).get("status", "unknown")
    after = (current.get("tls") or {}).get("status", "unknown")
    if before == after:
        return
    if after == "expired":
        level = "critical"
    elif after == "expiring":
        level = "warning"
    else:
        level = "info"
    changes.append(_change("cert_status_change", level, target,
                           f"certificate: {before} -> {after}"))


def _compare_http(current: dict, previous: dict, changes: list[dict]) -> None:
    target = current.get("target_id", "")
    previous_rows = {row["url"]: row for row in previous.get("http") or []}
    for row in current.get("http") or []:
        before = previous_rows.get(row["url"])
        if before is None:
            continue
        if before.get("status") != row.get("status"):
            changes.append(_change("header_change", "info", target,
                                   f"{row['url']}: status "
                                   f"{before.get('status')} -> {row.get('status')}"))
            continue
        before_headers = before.get("headers") or {}
        after_headers = row.get("headers") or {}
        changed = sorted(
            name for name in set(before_headers) | set(after_headers)
            if before_headers.get(name) != after_headers.get(name)
        )
        if changed:
            shown = ", ".join(_clip(name, 40) for name in changed[:5])
            more = f" (+{len(changed) - 5} more)" if len(changed) > 5 else ""
            changes.append(_change("header_change", "info", target,
                                   f"{row['url']}: headers changed: {shown}{more}"))


def _is_unreachable(result: dict) -> bool:
    """True when the target declares probes and every one of them failed.

    A target with no declared probes at all is unprobed, not unreachable.
    """
    ports = result.get("ports") or []
    if any(row.get("state") == "open" for row in ports):
        return False
    for row in result.get("http") or []:
        code = row.get("status")
        if not row.get("error") and isinstance(code, int) and code < 500:
            return False
    tls = result.get("tls") or {}
    if tls.get("status") in ("ok", "expiring", "expired"):
        return False
    return bool(ports) or bool(result.get("http")) or tls.get("port") is not None


def _compare_reachability(current: dict, previous: dict, changes: list[dict]) -> None:
    target = current.get("target_id", "")
    before = _is_unreachable(previous)
    after = _is_unreachable(current)
    if before == after:
        return
    if after:
        changes.append(_change("reachability_change", "warning", target,
                               "target became unreachable"))
    else:
        changes.append(_change("reachability_change", "info", target,
                               "target reachable again"))


def _absolute_findings(result: dict, warn_days: int) -> list[dict]:
    target = result.get("target_id", "")
    findings = []
    tls = result.get("tls") or {}
    status = tls.get("status")
    if status == "expired":
        findings.append(_finding("critical", target,
                                 f"certificate expired {tls.get('not_after') or '?'}"))
    elif status == "expiring":
        days = tls.get("days_remaining")
        findings.append(_finding("warning", target,
                                 f"certificate expires in {days} day(s) "
                                 f"(threshold {warn_days})" if days is not None
                                 else f"certificate expires within {warn_days} day(s)"))
    for row in result.get("ports") or []:
        if row["state"] == "closed":
            findings.append(_finding("info", target,
                                     f"declared port {row['port']} is closed"))
    for row in result.get("http") or []:
        code = row.get("status")
        if row.get("error") or code is None:
            findings.append(_finding("warning", target,
                                     f"{row['url']}: unreachable ({row.get('error') or 'no response'})"))
        elif code >= 500:
            findings.append(_finding("warning", target,
                                     f"{row['url']}: server error HTTP {code}"))
        if row.get("set_cookie_insecure"):
            findings.append(_finding("info", target,
                                     f"{row['url']}: Set-Cookie without Secure flag"))
    if _is_unreachable(result):
        findings.append(_finding("warning", target, "all declared probes failed"))
    return findings


def _config_findings(config: dict, current: dict | None) -> list[dict]:
    """Findings from the declared config that probes alone cannot show."""
    findings = []
    observed = _result_by_target(current)
    for target in config.get("targets") or []:
        result = observed.get(target["id"])
        if result is None:
            continue
        if target.get("tls") and (result.get("tls") or {}).get("status") in ("error", "none"):
            findings.append(_finding("warning", target["id"],
                                     "declares TLS but no certificate was read"))
    return findings


def _resolve_now(now: object, current: dict | None) -> str:
    if now is None:
        return current.get("observed_at", "") if current else ""
    if isinstance(now, datetime):
        resolved = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        return resolved.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(now, str):
        return _normalize_ts(now, "now")
    raise VerifyError("now: must be a datetime, an ISO string or null")


def analyze_verify(config: dict | None, current: dict | None,
                   previous: dict | None = None, now=None) -> dict:
    """Build the deterministic verify report from stored runs.

    ``current`` and ``previous`` are normalized runs; ``previous`` may be
    None (baseline run). Neither input is mutated.
    """
    config = config or {}
    thresholds = config.get("thresholds") or DEFAULT_THRESHOLDS
    warn_days = int(thresholds.get("cert_expiry_days",
                                   DEFAULT_THRESHOLDS["cert_expiry_days"]))
    if current is None:
        changes: list[dict] = []
        findings: list[dict] = []
        summary = {"targets": 0, "ports_open": 0, "ports_closed": 0,
                   "ports_error": 0, "targets_unreachable": 0, "certs_ok": 0,
                   "certs_expiring": 0, "certs_expired": 0, "certs_error": 0,
                   "http_ok": 0, "http_error": 0, "changes": 0, "findings": 0}
    else:
        results = current.get("results") or []
        previous_by_target = _result_by_target(previous)
        changes: list[dict] = []
        for result in results:
            before = previous_by_target.get(result["target_id"])
            if before is None:
                continue
            _compare_ports(result, before, changes)
            _compare_tls(result, before, changes)
            _compare_http(result, before, changes)
            _compare_reachability(result, before, changes)
        changes.sort(key=_change_sort_key)
        findings = []
        for result in results:
            findings.extend(_absolute_findings(result, warn_days))
        findings.extend(_config_findings(config, current))
        findings.sort(key=_finding_sort_key)
        summary = _run_summary(results)
        summary["changes"] = len(changes)
        summary["findings"] = len(findings)
    generated = _resolve_now(now, current)
    targets = config.get("targets") or []
    return {
        "api": VERIFY_API,
        "generated_at": generated,
        "configured": bool(config.get("configured")) or bool(targets),
        "run_id": current.get("id", "") if current else "",
        "run_at": current.get("observed_at", "") if current else "",
        "previous_run_id": previous.get("id", "") if previous else "",
        "targets": {"count": len(targets),
                    "ids": sorted(target["id"] for target in targets)},
        "results": (current.get("results") or []) if current else [],
        "changes": changes,
        "findings": findings,
        "summary": summary,
        "caveat": VERIFY_CAVEAT,
    }


def verify_report(root, now=None) -> dict:
    """Analyze the latest stored run pair for the root's verify config."""
    config = load_verify_config(root)
    runs = load_latest_runs(root, 2)
    current = runs[0] if runs else None
    previous = runs[1] if len(runs) > 1 else None
    return analyze_verify(config, current, previous, now=now)


# ---------------------------------------------------------------- collector

def collect_and_save(root, now=None, dry_run: bool = False, probes=None) -> dict:
    """Probe every declared target, optionally store the run, and analyze it.

    Returns ``{"run": ..., "report": ...}``. The report compares the new run
    against the latest stored run taken before this collection. ``dry_run``
    skips the store write. A missing config raises :class:`VerifyError`.
    """
    config = load_verify_config(root)
    if not config.get("configured"):
        raise VerifyError("no verify config: feeds/verify.json")
    observed = _resolve_now(now, None) or _utc_now_z()
    previous_runs = load_latest_runs(root, 1)
    previous = previous_runs[0] if previous_runs else None
    run = collect_observation(config, observed, probes=probes)
    if not dry_run:
        save_run(root, run)
    report = analyze_verify(config, run, previous, now=observed)
    return {"run": run, "report": report}