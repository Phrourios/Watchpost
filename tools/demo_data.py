#!/usr/bin/env python3
"""Deterministic offline demo data for Watchpost (no network)."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.aggregate import parse_now  # noqa: E402
from watchpost.consequence import assess as assess_consequences  # noqa: E402
from watchpost.config import load_config  # noqa: E402
from watchpost.correlate import correlate  # noqa: E402
from watchpost.exposure import save_snapshot, snapshot_path  # noqa: E402
from watchpost.federation import build_bundle, import_bundle  # noqa: E402
from watchpost.inventory import load_inventory  # noqa: E402
from watchpost.memory import snapshot_board  # noqa: E402
from watchpost.normalize import normalize_record  # noqa: E402
from watchpost.schema import SchemaError, validate_event  # noqa: E402
from watchpost.store import write_json_atomic, write_text_atomic  # noqa: E402
from watchpost.verify import save_run, verify_run_id  # noqa: E402

SENTINEL = "WPSENTINEL-7f3a9c"
ASSET_SENTINEL = "WPASSET-9c4e2b"

# Demo OPSEC exposure config. Written by _seed_exposure only when missing, so
# operator edits to feeds/exposure.json survive a demo rerun. The committed
# feeds/exposure.json in the repo is byte-identical to this text.
SEED_EXPOSURE = """{
  "domains": ["portal.example.invalid", "vpn.example.invalid"],
  "ips": ["203.0.113.10"],
  "asns": ["AS64512"],
  "certs": [
    {"id": "portal-tls", "host": "portal.example.invalid", "port": 443},
    {"id": "vpn-tls", "host": "vpn.example.invalid", "port": 443},
    {"id": "legacy-tls", "host": "legacy.example.invalid", "port": 443}
  ],
  "endpoints": [
    {"id": "portal-web", "url": "https://portal.example.invalid/"},
    {"id": "vpn-web", "url": "https://vpn.example.invalid/"}
  ],
  "auto_probe": false,
  "thresholds": {"cert_expiry_days": 30, "ct_max_entries": 200}
}
"""

SEED_VERIFY = """{
  "targets": [
    {"id": "portal-web", "host": "portal.example.invalid", "ports": [443, 80],
     "tls": true, "http": true},
    {"id": "db-internal", "host": "203.0.113.10", "ports": [5432],
     "tls": false, "http": false}
  ],
  "thresholds": {"cert_expiry_days": 30, "probe_timeout_seconds": 2.0}
}
"""

SEED_FEEDS = """# Watchpost feed registry: id, name, kind (rss|kev), url, interval_min (1-1440)
# Blank lines and lines starting with # are ignored.
# The example.invalid URLs are demo sources; replace them with real feeds.
news\tSEC NEWS WIRE\trss\thttps://example.invalid/sec-news.xml\t15
patch\tPATCH DISPATCH\trss\thttps://example.invalid/patch.xml\t30
kev\tCISA KEV\tkev\thttps://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json\t60
board\tUNDERGROUND BOARD\trss\thttps://example.invalid/board.xml\t10
adv\tVENDOR ADVISORIES\trss\thttps://example.invalid/adv.xml\t120
inbox\tRAW INBOX\trss\thttps://example.invalid/inbox.xml\t5
cot\tCOT INGEST\trss\thttps://example.invalid/cot.xml\t60
"""

SEED_CHECKS = """# Watchpost service checks: id, name, probe (HTTP|HTTPS|TCP), target, interval_min
# Targets are operator-configured; the collector never sends credentials.
edge-gw-01\tedge-gw-01\tHTTPS\thttps://example.invalid\t5
build-01\tbuild-01\tTCP\tbuild-01.invalid:22\t5
mail-relay\tmail-relay\tTCP\tmail-relay.invalid:587\t5
vpn-hub\tvpn-hub\tTCP\tvpn-hub.invalid:51820\t5
"""

SEED_ACTORS = """# Watchpost actor watchlist: handle, role, cves (comma list), tags (comma list)
NIGHTBRIDGE\tinitial access broker\tCVE-2026-12034,CVE-2024-21762\tSD-WAN,Edge
CINDERPACK\textortion crew\tCVE-2026-11002\tFinance,Ivanti
GREY TIDE\tlog4j-era access broker\tCVE-2021-44228\tLog4Shell
HELIOSTAT\tselective leaker\t\tPastes
"""

SEED_LOCATIONS = """# Optional monitored locations: id, name, lat, lon
home\tOPS-DENVER\t39.73\t-104.98
relay\tNODE-EU\t50.11\t8.68
"""

SEED_ASSETS = """id,name,kind,criticality,owner,location,software,packages,cpes,indicators,tags,cves,asns,source
acme-isp,Acme Transit ISP,vendor,5,Vendor Management,WAN,,,,https://acme-isp.example.invalid,isp|vendor,,,seed
build-01,Build Server 01,server,4,Platform Engineering,HQ Rack A,Debian 12|OpenSSH 9.6,openssh-server|openssl,cpe:2.3:a:openssh:openssh:*:*:*:*:*:*:*:*|cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*,build-01.example.invalid,build|ci,,,seed
cloud-backup,Offsite Backup Bucket,cloud,3,WPASSET-9c4e2b,Cloud Region A,,,,https://backup.example.invalid,backup|cloud,,,seed
edge-gw-01,Edge Gateway 01,network,5,Network Operations,HQ Edge,Edge Appliance 4.2,,cpe:2.3:a:edge_vendor:edge_appliance:*:*:*:*:*:*:*:*,edge-gw-01.example.invalid,edge|perimeter,CVE-2026-11002,AS64512,seed
forgejo,Forgejo Source Control,application,4,Platform Engineering,HQ Rack B,Forgejo 9.0,,,https://forgejo.example.invalid,scm|development,,,seed
internal-app,Internal Portal,application,4,Business Systems,HQ Rack B,Internal Portal 3.1,,,https://portal.example.invalid,portal|internal,,,seed
internal-db,Internal Database,service,5,Platform Engineering,HQ Rack A,PostgreSQL 16,postgresql|openssl,cpe:2.3:a:postgresql:postgresql:*:*:*:*:*:*:*:*|cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*,db.example.invalid,database|core,,,seed
isp-upstream,Upstream ISP Transport,network,5,Network Operations,WAN,,,,isp-upstream.example.invalid,wan|isp,,AS64512,seed
mail-relay,Mail Relay,server,3,Platform Engineering,HQ Rack A,Postfix 3.9,,,mail-relay.example.invalid,mail|smtp,,,seed
office-fiber,Office Fiber Circuit,network,5,Network Operations,HQ Edge,,,,office-fiber.example.invalid,wan|fiber,,,seed
office-power,Office Power Feed,facility,5,Facilities,HQ,,,,office-power.example.invalid,power|facility,,,seed
vpn-hub,VPN Hub,network,5,Network Operations,HQ Edge,Ivanti Secure Workspace 22.7,ivanti-secure-workspace,cpe:2.3:a:ivanti:secure_workspace:*:*:*:*:*:*:*:*,vpn-hub.example.invalid,vpn|remote-access,CVE-2026-12034,,seed
"""

SEED_DEPENDENCIES = """from,to,kind,reason,source
office-fiber,isp-upstream,depends_on,Fiber circuit rides the upstream ISP transport,seed
isp-upstream,acme-isp,supplied_by,Transport is provided under the ISP contract,seed
vpn-hub,office-fiber,depends_on,VPN concentrator uses the primary WAN circuit,seed
edge-gw-01,office-fiber,depends_on,Edge gateway forwards traffic over the primary WAN circuit,seed
forgejo,internal-db,depends_on,Stores repositories and users in the internal database,seed
forgejo,vpn-hub,depends_on,Remote developers reach it through the VPN,seed
internal-db,build-01,runs_on,Database host is a virtual machine on build-01,seed
internal-db,office-fiber,depends_on,Replication and updates use the WAN circuit,seed
mail-relay,office-fiber,depends_on,Outbound mail goes through the WAN circuit,seed
build-01,office-power,powered_by,Rack A power feed supplies the host,seed
internal-app,internal-db,depends_on,Portal reads and writes the internal database,seed
cloud-backup,office-fiber,depends_on,Backups upload over the WAN circuit,seed
"""


SEED_ACCESS = """from,to,technique,reason,source
edge-gw-01,vpn-hub,T1133,Reach the remote access service from the edge gateway,seed
edge-gw-01,internal-app,T1190,Exploit the public-facing portal from the edge gateway,seed
vpn-hub,forgejo,T1078,Authenticate to source control with compromised VPN credentials,seed
forgejo,internal-db,T1078,Reach the internal database with credentials found in source control,seed
forgejo,build-01,T1072,Trigger a CI job that runs on the build server,seed
internal-app,internal-db,T1078,Reach the internal database with the portal service account,seed
internal-db,build-01,T1021.004,Open SSH from the database host to the build server,seed
build-01,internal-db,T1021.004,Reach the database host over SSH from the build server,seed
build-01,mail-relay,T1021.004,Use deploy keys on the build server to reach the mail relay,seed
"""

SEED_RECOVERY = """asset_id,restore_min,reason,source
acme-isp,1440,ISP escalation and carrier repair,seed
build-01,240,Rebuild or restore build server,seed
cloud-backup,480,Restore cloud backup access,seed
edge-gw-01,180,Swap or reconfigure edge gateway,seed
forgejo,240,Restore source control from backup,seed
internal-app,360,Restore internal portal and verify data,seed
internal-db,360,Restore database from backup and verify,seed
isp-upstream,960,Carrier transport repair,seed
mail-relay,300,Rebuild or restore mail relay,seed
office-fiber,720,Fiber circuit repair or bypass provisioning,seed
office-power,480,Facilities power feed repair,seed
vpn-hub,120,Reinstall or fail over VPN hub,seed
"""

SEED_COSTS = """asset_id,cost_per_hour,currency,source
acme-isp,1500.00,USD,seed
build-01,250.00,USD,seed
cloud-backup,120.00,USD,seed
edge-gw-01,800.00,USD,seed
forgejo,300.00,USD,seed
internal-app,450.00,USD,seed
internal-db,900.00,USD,seed
isp-upstream,1200.00,USD,seed
mail-relay,200.00,USD,seed
office-fiber,2000.00,USD,seed
office-power,1000.00,USD,seed
vpn-hub,600.00,USD,seed
"""

SEED_SCENARIOS = {
    'fiber-cut.json': """{
  "id": "fiber-cut",
  "name": "Office fiber circuit cut",
  "description": "The primary WAN fiber circuit fails and no alternate path is available.",
  "duration_min": 720,
  "failures": ["office-fiber"],
  "interventions": [
    {
      "id": "backup-link",
      "name": "Protect VPN hub and edge gateway behind a backup link",
      "type": "protect",
      "assets": ["edge-gw-01", "vpn-hub"],
      "assumption": "A backup link keeps the edge gateway and VPN hub reachable."
    },
    {
      "id": "critical-services",
      "name": "Protect the database, portal and source control",
      "type": "protect",
      "assets": ["forgejo", "internal-app", "internal-db"],
      "assumption": "The database has a protected path and the portal and source control stay available."
    },
    {
      "id": "priority-path",
      "name": "Protect the edge gateway, VPN hub and database",
      "type": "protect",
      "assets": ["edge-gw-01", "internal-db", "vpn-hub"],
      "assumption": "A priority access path keeps the edge gateway, VPN hub and database reachable."
    }
  ]
}
""",
    'vpn-exploit.json': """{
  "id": "vpn-exploit",
  "name": "VPN hub vulnerability exploited",
  "description": "An exploited vulnerability disables the VPN hub that remote developers use.",
  "duration_min": 240,
  "failures": ["vpn-hub"],
  "interventions": [
    {
      "id": "patch-vpn",
      "name": "Patch the VPN hub before exploitation",
      "type": "prevent",
      "assets": ["vpn-hub"],
      "assumption": "The patch removes the exploited vulnerability and the VPN hub stays up."
    },
    {
      "id": "cut-path",
      "name": "Protect source control access",
      "type": "protect",
      "assets": ["forgejo"],
      "assumption": "Source control remains reachable through a separate access path."
    }
  ]
}
""",
}


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _line(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False) + "\n"


def _health(collector: str, source: str, run_id: str, fetched_at: datetime, ok: bool,
            result: str, interval: int, check: dict | None = None) -> dict:
    return {
        "v": 0, "kind": "health", "collector": collector, "source": source,
        "run_id": run_id, "fetched_at": _iso(fetched_at), "ok": ok, "result": result,
        "duration_ms": 42, "interval_min": interval, "check": check,
    }


def _raw_event(collector: str, source: str, eid: str, run_id: str, fetched_at: datetime, raw: dict) -> dict:
    return {
        "v": 0, "kind": "event", "collector": collector, "source": source, "id": eid,
        "run_id": run_id, "fetched_at": _iso(fetched_at), "raw": raw,
    }


def _norm_event(source: str, eid: str, ts: datetime, domain: str, category: str,
                title: str, body: str, *, tags=None, entities=None, ll=None,
                hot=None, confidence=0.7, priv=False, collector="rss") -> dict:
    event = {
        "id": eid, "ts": _iso(ts), "source": source, "domain": domain,
        "category": category, "title": title, "body": body,
        "tags": tags or [], "entities": entities or [], "ll": ll,
        "confidence": confidence, "priv": priv,
        "prov": {"collector": collector, "run_id": "demo", "fetched_at": _iso(ts),
                 "raw_ref": "demo"},
    }
    if hot is not None:
        event["hot"] = hot
    return event


def _seed_engagements(root: Path, now: datetime) -> None:
    """Write the demo engagement journal with timestamps relative to now.

    Always writes: rerunning demo_data at a later --now must refresh the
    journal timestamps, or observed and verified coverage would go stale.
    """
    engagements_dir = root / "feeds" / "engagements"
    engagements_dir.mkdir(parents=True, exist_ok=True)
    path = engagements_dir / "edge-exercise.json"
    started = (now - timedelta(hours=24)).replace(microsecond=0)
    ended = (now - timedelta(minutes=30)).replace(microsecond=0)
    engagement = {
        "id": "edge-exercise",
        "name": "Edge gateway exercise",
        "status": "closed",
        "authorization": "Written authorization: internal red-team exercise 2026-12-20",
        "started_at": _iso(started),
        "ended_at": _iso(ended),
        "targets": ["vpn-hub", "internal-app", "mail-relay"],
        "notes": "Demo journal: synthetic exercise against the seed inventory.",
        "ttps": [
            {"technique": "T1133", "name": "External Remote Services",
             "target": "vpn-hub", "used_at": _iso(now - timedelta(hours=20)),
             "description": "Remote support tool session against the VPN hub."},
            {"technique": "T1190", "name": "Exploit Public-Facing Application",
             "target": "internal-app", "used_at": _iso(now - timedelta(hours=18)),
             "description": "Portal exploit attempt recorded by the exercise team."},
            {"technique": "T1566", "name": "Phishing",
             "target": "mail-relay", "used_at": _iso(now - timedelta(hours=16)),
             "description": "Spear-phish attachment delivered to the mail relay operator."},
        ],
        "fired": [
            {"technique": "T1133", "target": "vpn-hub",
             "at": _iso(now - timedelta(hours=20)), "event_id": "demo-xexercise-1",
             "source": "exercise telemetry", "note": "Correlated by indicator match."},
            {"technique": "T1190", "target": "internal-app",
             "at": _iso(now - timedelta(hours=18)), "event_id": "demo-news-sensor",
             "source": "operator note",
             "note": "Event exists on the board but is not correlated with the target."},
            {"technique": "T1566", "target": "mail-relay",
             "at": _iso(now - timedelta(hours=16)), "event_id": "demo-xexercise-missing",
             "source": "operator note",
             "note": "Event id not on the board; journal only."},
        ],
    }
    write_text_atomic(
        path, json.dumps(engagement, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def _seed_memory(root: Path, now: datetime, raw_records: list[dict]) -> None:
    path = root / "data" / "memory" / "outcomes.jsonl"
    if not path.exists():
        rows = [
            {"id": "OUT-DEMO-001", "kind": "consequence", "subject_id": "demo-fiber-cut",
             "observed_at": _iso(now - timedelta(minutes=30)),
             "actual_affected": ["acme-isp", "build-01", "cloud-backup", "edge-gw-01",
                                 "forgejo", "internal-app", "internal-db", "isp-upstream",
                                 "mail-relay", "office-fiber", "vpn-hub"],
             "notes": "Demo outcome: CI builds also stalled while replication recovered over the WAN."},
            {"id": "OUT-DEMO-002", "kind": "consequence", "subject_id": "CVE-2026-11002",
             "observed_at": _iso(now - timedelta(minutes=20)),
             "actual_affected": ["edge-gw-01"],
             "notes": "Demo outcome: edge gateway stayed contained during the maintenance window."},
        ]
        write_text_atomic(path, "".join(_line(row) for row in rows))
    pred_path = root / "data" / "memory" / "predictions.jsonl"
    if pred_path.exists():
        return
    config = load_config(root)
    allowed = {feed.id for feed in config.feeds}
    events = []
    for rec in raw_records:
        try:
            events.append(validate_event(normalize_record(rec), allowed_sources=allowed))
        except (SchemaError, ValueError, KeyError, TypeError):
            continue
    if not events:
        return
    inventory = load_inventory(root)
    correlations = correlate(inventory, events)
    assessments = assess_consequences(inventory, events, correlations)
    if not assessments:
        return
    snapshot_board(
        root,
        {"assessments": assessments},
        recorded_at=_iso(now - timedelta(minutes=60)),
    )


def _seed_federation(root: Path, now: datetime, normal_events: list[dict]) -> None:
    path = root / "data" / "federation" / "inbox.jsonl"
    if path.exists():
        return
    event = next((e for e in normal_events if e.get("id") == "demo-board-1"), None)
    if event is None:
        return
    bundle = build_bundle([event], peer="demo-peer", generated_at=_iso(now))
    import_bundle(root, bundle, received_at=_iso(now))


def _exposure_observations(now: datetime) -> list[dict]:
    """Two synthetic exposure snapshots: baseline one day back, current 10 min back.

    Fixed timestamps relative to ``now`` keep the snapshot file deterministic:
    the same ``now`` always produces byte-identical stored lines. No network.
    """
    baseline_at = _iso((now - timedelta(days=1)).replace(microsecond=0))
    current_at = _iso((now - timedelta(minutes=10)).replace(microsecond=0))

    def ts(days: float) -> str:
        return _iso((now + timedelta(days=days)).replace(microsecond=0))

    def fingerprint(host: str) -> str:
        return "sha256:" + hashlib.sha256(("demo-" + host).encode("utf-8")).hexdigest()

    def cert_row(host: str, not_before: str, not_after: str, days: int) -> dict:
        return {"host": host, "port": 443, "fingerprint": fingerprint(host),
                "subject": "CN=" + host, "issuer": "Demo TLS CA",
                "not_before": not_before, "not_after": not_after,
                "days_remaining": days, "error": None}

    portal_old_cert = {"id": "demo-ct-portal-old",
                       "common_name": "portal.example.invalid",
                       "name_value": ["portal.example.invalid"],
                       "issuer_name": "Demo TLS CA",
                       "not_before": ts(-730), "not_after": ts(-365)}
    portal_new_cert = {"id": "demo-ct-portal-new",
                       "common_name": "portal.example.invalid",
                       "name_value": ["portal.example.invalid"],
                       "issuer_name": "Demo TLS CA",
                       "not_before": current_at, "not_after": ts(365)}
    vpn_stable_cert = {"id": "demo-ct-vpn-stable",
                       "common_name": "vpn.example.invalid",
                       "name_value": ["vpn.example.invalid"],
                       "issuer_name": "Demo TLS CA",
                       "not_before": ts(-30), "not_after": ts(335)}

    portal_headers = {"server": "demo-web/0.9", "x-powered-by": "Demo/2.0",
                      "access-control-allow-origin": "*"}
    vpn_headers = {"strict-transport-security": "max-age=31536000; includeSubDomains"}

    dns_base = {
        "portal.example.invalid": {
            "a": ["203.0.113.10"], "aaaa": [],
            "ptr": {"203.0.113.10": "portal-a.example.invalid"}, "error": None},
        "vpn.example.invalid": {
            "a": ["198.51.100.5"], "aaaa": [],
            "ptr": {"198.51.100.5": "vpn-gw.example.invalid"}, "error": None},
        "203.0.113.10": {
            "a": [], "aaaa": [],
            "ptr": {"203.0.113.10": "gw1.example.invalid"}, "error": None},
    }
    tls_base = {
        "portal-tls": cert_row("portal.example.invalid", ts(-185), ts(180), 180),
        "vpn-tls": cert_row("vpn.example.invalid", ts(-353), ts(12), 12),
        "legacy-tls": cert_row("legacy.example.invalid", ts(-400), ts(-2), -2),
    }
    http_base = {
        "portal-web": {"url": "https://portal.example.invalid/", "status": 200,
                       "headers": dict(portal_headers), "set_cookie_insecure": False,
                       "error": None},
        "vpn-web": {"url": "https://vpn.example.invalid/", "status": 200,
                    "headers": dict(vpn_headers), "set_cookie_insecure": False,
                    "error": None},
    }

    baseline = {
        "observed_at": baseline_at,
        "dns": {k: dict(v) for k, v in dns_base.items()},
        "ct": {
            "portal.example.invalid": {"entries": [dict(portal_old_cert)], "error": None},
            "vpn.example.invalid": {"entries": [dict(vpn_stable_cert)], "error": None},
        },
        "http": {k: dict(v, headers=dict(v["headers"])) for k, v in http_base.items()},
        "tls": {k: dict(v) for k, v in tls_base.items()},
        "asns": {"AS64512": {"prefixes": ["198.51.100.0/24"], "error": None}},
    }
    current_portal_headers = dict(portal_headers, server="demo-web/1.0")
    current = {
        "observed_at": current_at,
        "dns": {k: dict(v) for k, v in dns_base.items()},
        "ct": {
            "portal.example.invalid": {
                "entries": [dict(portal_old_cert), dict(portal_new_cert)], "error": None},
            "vpn.example.invalid": {"entries": [dict(vpn_stable_cert)], "error": None},
        },
        "http": {
            "portal-web": {"url": "https://portal.example.invalid/", "status": 200,
                           "headers": current_portal_headers,
                           "set_cookie_insecure": True, "error": None},
            "vpn-web": {"url": "https://vpn.example.invalid/", "status": 200,
                        "headers": dict(vpn_headers), "set_cookie_insecure": False,
                        "error": None},
        },
        "tls": {k: dict(v) for k, v in tls_base.items()},
        "asns": {"AS64512": {"prefixes": ["192.0.2.0/24", "198.51.100.0/24"],
                             "error": None}},
    }
    current["dns"]["portal.example.invalid"]["a"] = ["203.0.113.10", "203.0.113.11"]
    return [baseline, current]


def _seed_exposure(root: Path, now: datetime) -> None:
    """Write the demo exposure config if missing and rebuild demo snapshots.

    The config is only written when absent so operator edits survive. The
    snapshot store is always rebuilt from the fixed synthetic observations,
    so rerunning demo_data at the same --now writes identical bytes.
    """
    config_path = root / "feeds" / "exposure.json"
    if not config_path.exists():
        write_text_atomic(config_path, SEED_EXPOSURE)
    path = snapshot_path(root)
    if path.exists():
        path.unlink()
    for snapshot in _exposure_observations(now):
        save_snapshot(root, snapshot)


def _verify_runs(now: datetime) -> list[dict]:
    """Two synthetic verify runs: baseline one day back, current 10 min back.

    The pair exercises the drift types the analyzer reports: a declared port
    that closed, a certificate that began expiring and a changed response
    header. Fixed timestamps relative to ``now`` keep the stored runs
    byte-identical on every demo build. No network; hosts use the reserved
    documentation range and the ``.invalid`` TLD.
    """
    baseline_at = _iso((now - timedelta(days=1)).replace(microsecond=0))
    current_at = _iso((now - timedelta(minutes=10)).replace(microsecond=0))

    def run(observed_at: str, results: list[dict]) -> dict:
        body = {"observed_at": observed_at, "results": results}
        body["id"] = verify_run_id(body)
        return body

    def tls_row(port: int | None, status: str, days_left: int | None) -> dict:
        not_after = _iso((now + timedelta(days=days_left)).replace(microsecond=0)) \
            if days_left is not None else None
        return {"port": port, "status": status, "fingerprint": "sha256:demo-portal",
                "issuer": "Demo TLS CA", "not_after": not_after,
                "days_remaining": days_left, "error": ""}

    def portal(port_80_state: str, tls_status: str, days_left: int,
               server: str) -> dict:
        return {
            "target_id": "portal-web",
            "host": "portal.example.invalid",
            "ports": [{"port": 443, "state": "open", "detail": ""},
                      {"port": 80, "state": port_80_state, "detail": ""}],
            "tls": tls_row(443, tls_status, days_left),
            "http": [{"url": "https://portal.example.invalid/", "status": 200,
                      "headers": {"server": server}, "set_cookie_insecure": False,
                      "error": ""}],
        }

    def db(port_state: str) -> dict:
        return {"target_id": "db-internal", "host": "203.0.113.10",
                "ports": [{"port": 5432, "state": port_state, "detail": ""}],
                "tls": {"port": None, "status": "none", "fingerprint": "",
                        "issuer": "", "not_after": None, "days_remaining": None,
                        "error": ""},
                "http": []}

    return [
        run(baseline_at, [portal("open", "ok", 300, "demo-web/0.9"), db("open")]),
        run(current_at, [portal("closed", "expiring", 12, "demo-web/1.0"),
                         db("closed")]),
    ]


def _seed_verify(root: Path, now: datetime) -> None:
    """Write the demo verify config if missing and rebuild the demo runs.

    The config is only written when absent so operator edits survive. The run
    store is always rebuilt from the two synthetic runs, so rerunning demo_data
    at the same --now writes identical bytes.
    """
    config_path = root / "feeds" / "verify.json"
    if not config_path.exists():
        write_text_atomic(config_path, SEED_VERIFY)
    store_path = root / "data" / "verify" / "observations.jsonl"
    if store_path.exists():
        store_path.unlink()
    for record in _verify_runs(now):
        save_run(root, record)


def _seed_enrich(root: Path, now: datetime) -> None:
    """Write cached EPSS and Exploit-DB data for the demo CVEs.

    Synthetic scores and exploit rows for the CVEs the demo events mention, so
    the ENRICH view has content with no network. ``fetched_at`` is fixed to the
    demo timestamp, so the entries read as fresh on the same build and the
    store is byte-identical on every rerun.
    """
    fetched_at = _iso(now.replace(microsecond=0))
    score_date = fetched_at[:10]

    def epss_entry(score: float, percentile: float) -> dict:
        return {"score": score, "percentile": percentile, "date": score_date,
                "fetched_at": fetched_at}

    epss = {
        "updated_at": fetched_at,
        "model_version": "v2026.06.15",
        "score_date": score_date,
        "entries": {
            "CVE-2026-12034": epss_entry(0.9341, 0.9721),
            "CVE-2026-11002": epss_entry(0.8812, 0.9503),
            "CVE-2026-13001": epss_entry(0.7523, 0.9102),
            "CVE-2021-44228": epss_entry(0.9999, 0.9999),
        },
    }
    enrich_dir = root / "data" / "enrich"
    enrich_dir.mkdir(parents=True, exist_ok=True)
    write_json_atomic(enrich_dir / "epss.json", epss)

    index = {
        "built_at": fetched_at,
        "source": "https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv",
        "rows_scanned": 47182,
        "by_cve": {
            "CVE-2026-12034": [
                {"id": "51800", "file": "ivanti_swl_auth.py", "description":
                    "Ivanti Secure Workspace auth bypass", "date_published": "2026-11-02",
                 "verified": True, "type": "remote", "platform": "Multiple"},
            ],
            "CVE-2021-44228": [
                {"id": "50592", "file": "log4j_rce.rb", "description":
                    "Apache Log4j 2 - Remote Code Execution (Log4Shell)",
                 "date_published": "2021-12-11", "verified": True, "type": "webapps",
                 "platform": "Java"},
                {"id": "50593", "file": "log4j_jndi_probe.txt", "description":
                    "Apache Log4j 2 - JNDI lookup probe", "date_published": "2021-12-12",
                 "verified": False, "type": "webapps", "platform": "Java"},
            ],
        },
    }
    write_json_atomic(enrich_dir / "exploits.json", index)


def generate(root: Path, now: datetime, seed: int = 1) -> dict:
    root = Path(root)
    feeds_dir = root / "feeds"
    feeds_dir.mkdir(parents=True, exist_ok=True)
    for name, text in (("feeds.txt", SEED_FEEDS), ("checks.txt", SEED_CHECKS),
                       ("actors.tsv", SEED_ACTORS), ("locations.tsv", SEED_LOCATIONS),
                       ("assets.csv", SEED_ASSETS), ("dependencies.csv", SEED_DEPENDENCIES),
                       ("access.csv", SEED_ACCESS), ("recovery.csv", SEED_RECOVERY),
                       ("costs.csv", SEED_COSTS)):
        path = feeds_dir / name
        if not path.exists():
            write_text_atomic(path, text)
    for name in ("pirs.json", "admiralty.csv", "principals.csv",
                 "rtb_catalog.csv", "mcc_rules.csv"):
        path = feeds_dir / name
        if not path.exists():
            write_text_atomic(
                path, (ROOT / "feeds" / name).read_text(encoding="utf-8"))
    scenarios_dir = feeds_dir / "scenarios"
    scenarios_dir.mkdir(parents=True, exist_ok=True)
    for name, text in SEED_SCENARIOS.items():
        path = scenarios_dir / name
        if not path.exists():
            write_text_atomic(path, text)

    run_id = f"demo-{seed:04d}"
    raw_records: list[dict] = []

    # RSS raw records (collector contract shape)
    rss = [
        ("news", "demo-news-1", 5, "Payment processor confirms breach touching 2.1M cards",
         "<p>The processor says an attacker walked in through a third-party support tool.</p><script>alert(1)</script>",
         ["BREACH", "FINANCE"]),
        ("news", "demo-news-2", 110, "Bulletproof hoster seized, customers still online",
         "Law enforcement seized the panel but hosted fronts persist.", ["INFRASTRUCTURE", "SEIZURE"]),
        ("patch", "demo-patch-1", 190, "Edge appliance auth bypass disclosed, no patch yet",
         "Pre-auth bypass on the management interface. Management plane off the WAN, now.",
         ["EDGE", "0DAY", "CVE-2026-11002"]),
        ("adv", "demo-adv-1", 300, "Vendor advisory: remote support tool update",
         "Updates available for the remote support agent.", ["ADVISORY", "SUPPORT"]),
        ("inbox", "demo-inbox-1", 44, "Paste site: 3 files with leaked session tokens",
         "Session tokens for a regional bank portal, timestamped this morning.", ["PASTES", "FINANCE"]),
    ]
    for source, eid, mins, title, summary, cats in rss:
        ts = now - timedelta(minutes=mins)
        raw_records.append(_raw_event("rss", source, eid, run_id, ts, {
            "title": title, "link": f"https://example.invalid/{eid}",
            "summary": summary, "published": _iso(ts), "categories": cats,
            "feed": {"title": source.upper(), "link": "https://example.invalid/"},
        }))

    # KEV raw records
    for cve, mins, vendor, product, name, desc in (
        ("CVE-2026-12034", 22 * 60, "Ivanti", "Secure Workspace",
         "Ivanti Secure Workspace auth bypass",
         "Active exploitation reported. Patch or disconnect."),
        ("CVE-2026-11002", 30 * 60, "Edge Vendor", "Edge Appliance",
         "Edge appliance auth bypass", "Pre-auth bypass on the management interface."),
        ("CVE-2026-13001", 18 * 60, "OpenSSL", "OpenSSL",
         "OpenSSL provider memory corruption actively exploited",
         "CISA adds CVE-2026-13001 to the KEV catalog. OpenSSL 3.0.13 is affected. "
         "CPE cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*:*"),
    ):
        ts = now - timedelta(minutes=mins)
        raw_records.append(_raw_event("kev", "kev", cve, run_id, ts, {
            "cveID": cve, "vendorProject": vendor, "product": product,
            "vulnerabilityName": name, "dateAdded": ts.date().isoformat(),
            "shortDescription": desc, "requiredAction": "Patch or disconnect.",
        }))

    # Normalized events supplied directly in the raw stream (scene, raw, geo, sensor, net).
    normal = [
        _norm_event("board", "demo-board-1", now - timedelta(minutes=40), "cyber", "scene",
                    "NIGHTBRIDGE access broker pack advertised for two payment processors",
                    "Seller claims 140 seats, VPN and RDP only. CVE-2026-12034 mentioned.",
                    tags=["ACCESS-BROKER", "FINANCE"], entities=["CVE-2026-12034"],
                    ll=[48.85, 2.35], hot=74),
        _norm_event("board", "demo-board-2", now - timedelta(minutes=80), "geo", "scene",
                    "GREY TIDE recruitment thread for a US SECPROXY node, 4 cities",
                    "Asks for residential connections. CVE-2021-44228 mentioned.",
                    tags=["INFRA", "ACCESS-BROKER"], entities=["CVE-2021-44228"],
                    ll=[40.71, -74.0], hot=51),
        _norm_event("inbox", "demo-inbox-private", now - timedelta(minutes=150), "cyber", "raw",
                    "HELIOSTAT paste site: 3 files with leaked session tokens",
                    "Private handling; session tokens for a regional bank portal.",
                    tags=["PASTES", "FINANCE"], priv=True, confidence=0.5),
        _norm_event("inbox", "demo-sentinel", now - timedelta(minutes=60), "cyber", "raw",
                    f"PRIVATE SENTINEL {SENTINEL} internal note",
                    "Internal-only sentinel event; must never appear in wall output.",
                    tags=["SENTINEL"], priv=True, confidence=0.9),
        _norm_event("news", "demo-news-sensor", now - timedelta(minutes=410), "sensor", "scene",
                    "AQI 168 at the operations site, wildfire smoke band",
                    "Public sensor. HVAC recirculation recommended for the duration.",
                    tags=["AQI", "ENV"], ll=[39.73, -104.98], hot=12),
        _norm_event("news", "demo-news-net", now - timedelta(minutes=95), "net", "news",
                    "BGP route leak observed on upstream transit",
                    "Transit provider reports a short route leak affecting regional peer AS64512.",
                    tags=["BGP", "TRANSIT"], hot=58),
        _norm_event("patch", "demo-patch-3", now - timedelta(minutes=150), "cyber", "vuln",
                    "OpenSSH chroot leak exposes build and database hosts",
                    "Package openssh-server 9.8 leaks user existence through a faulty chroot check.",
                    tags=["VULN", "OPENSSH"], entities=["OpenSSH"], hot=66),
        _norm_event("patch", "demo-patch-2", now - timedelta(minutes=230), "cyber", "vuln",
                    "CINDERPACK extortion crew targets CVE-2026-11002 edge appliances",
                    "Group claims access to edge appliances via CVE-2026-11002.",
                    tags=["EXTORTION", "EDGE"], entities=["CVE-2026-11002"], hot=83),
        _norm_event("news", "demo-news-indicator", now - timedelta(minutes=75), "cyber", "news",
                    "SSH brute-force burst against build-01.example.invalid",
                    "Credential stuffing against build-01.example.invalid; no success observed.",
                    tags=["SSH", "BRUTE-FORCE"], entities=["build-01.example.invalid"], hot=45, priv=True),
        _norm_event("news", "demo-fiber-cut", now - timedelta(minutes=90), "net", "news",
                    "Upstream fiber cut reported for office-fiber.example.invalid",
                    "Provider reports a cut on the primary circuit serving office-fiber.example.invalid; no restoration time given.",
                    tags=["FIBER", "ISP", "OUTAGE"], entities=["office-fiber.example.invalid"],
                    hot=62, priv=True),
        _norm_event("inbox", "demo-xexercise-1", now - timedelta(minutes=20 * 60), "cyber", "raw",
                    "Exercise telemetry: T1133 remote service session against vpn-hub.example.invalid",
                    "Authorized red-team exercise used a remote support tool against the VPN hub.",
                    tags=["RED-TEAM", "T1133", "EXERCISE"], entities=["vpn-hub.example.invalid"],
                    hot=38, priv=True),
    ]
    raw_records.extend(normal)

    root_raw = root / "data" / "raw"
    rss_path = root_raw / "rss.jsonl"
    kev_path = root_raw / "kev.jsonl"
    rss_lines = [_line(r) for r in raw_records if r.get("collector") == "rss" or "domain" in r]
    kev_lines = [_line(r) for r in raw_records if r.get("collector") == "kev"]
    write_text_atomic(rss_path, "".join(rss_lines))
    write_text_atomic(kev_path, "".join(kev_lines))

    # Health: rss and kev feeds.
    feed_health = [
        ("rss", "news", 6, True, "ok", 15),
        ("rss", "patch", 23, True, "slow", 30),
        ("kev", "kev", 20, True, "ok", 60),
        ("rss", "board", 12, True, "ok", 10),
        ("rss", "adv", 600, True, "ok", 120),  # stale: older than 2x interval
        ("rss", "inbox", 2, True, "ok", 5),
    ]
    rss_health = []
    kev_health = []
    for collector, source, mins, ok, result, interval in feed_health:
        line = _health(collector, source, run_id, now - timedelta(minutes=mins), ok, result, interval)
        line["duration_ms"] = 40 + (seed % 7)
        if collector == "kev":
            kev_health.append(line)
        else:
            rss_health.append(line)
    write_text_atomic(root / "data" / "health" / "rss.jsonl",
                      "".join(_line(h) for h in rss_health))
    write_text_atomic(root / "data" / "health" / "kev.jsonl",
                      "".join(_line(h) for h in kev_health))
    cot_line = _health("cot", "cot", run_id, now, True, "ok", 60)
    cot_line["duration_ms"] = 40 + (seed % 7)
    write_text_atomic(root / "data" / "health" / "cot.jsonl",
                      _line(cot_line))

    # Checks health: three samples per target, one DOWN at the end for mail-relay.
    check_rows = [
        ("edge-gw-01", "HTTPS", [41, 44, 40], "UP"),
        ("build-01", "TCP", [9, 10, 9], "UP"),
        ("mail-relay", "TCP", [70, 66, None], "DOWN"),
        ("vpn-hub", "TCP", [14, 15, 14], "UP"),
    ]
    check_lines = []
    for cid, probe, samples, state in check_rows:
        for i, ms in enumerate(samples):
            when = now - timedelta(minutes=(len(samples) - 1 - i) * 5 + 1)
            uptime = ms is not None
            line = _health("checks", cid, run_id, when, uptime,
                           "ok" if uptime else "down", 5,
                           check={"probe": probe, "state": "UP" if uptime else "DOWN",
                                  "ms": ms})
            check_lines.append(line)
    write_text_atomic(root / "data" / "health" / "checks.jsonl",
                      "".join(_line(h) for h in check_lines))

    _seed_memory(root, now, raw_records)
    _seed_federation(root, now, normal)
    _seed_engagements(root, now)
    _seed_exposure(root, now)
    _seed_verify(root, now)
    _seed_enrich(root, now)

    return {"raw": len(rss_lines) + len(kev_lines),
            "health": len(rss_health) + len(kev_health) + len(check_lines) + 1,
            "sentinel": SENTINEL, "assets": len(SEED_ASSETS.splitlines()) - 1,
            "asset_sentinel": ASSET_SENTINEL, "engagements": 1,
            "exposure_snapshots": 2, "verify_runs": 2, "enrich_cves": 4}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write deterministic Watchpost demo data.")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--now", default=None)
    parser.add_argument("--seed", type=int, default=1)
    args = parser.parse_args(argv)
    try:
        now = parse_now(args.now)
        summary = generate(Path(args.root), now, args.seed)
    except Exception as exc:
        print(f"demo_data: error: {exc}", file=sys.stderr)
        return 1
    print(f"demo: raw={summary['raw']} health={summary['health']} sentinel={summary['sentinel']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
