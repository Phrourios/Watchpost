#!/usr/bin/env python3
"""Push notification CLI: send Watchpost alerts to configured webhook routes."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.notify import NotifyError, run_notify  # noqa: E402


def _human_lines(result: dict) -> list[str]:
    lines = []
    config = result.get("config_path") or "env auto-detect"
    active = sum(1 for row in result["routes"] if row["active"])
    lines.append(
        f"notify: config={config} routes={len(result['routes'])} active={active}"
    )
    for row in result["routes"]:
        state = "active" if row["active"] else (
            "disabled" if not row["enabled"] else "inactive")
        suffix = f" missing={','.join(row['missing'])}" if row["missing"] else ""
        lines.append(f"notify: route {row['id']} {row['kind']} {state}{suffix}")
    for alert in result["alerts"]:
        lines.append(f"notify: alert {alert['id']} {alert['title']}")
    for item in result["deliveries"]:
        lines.append(f"notify: delivered {item['route_id']} {item['status']} {item['alert_id']}")
    for item in result["failures"]:
        lines.append(f"notify: failed {item['route_id']} {item['error']} {item['alert_id']}")
    for item in result["skipped"]:
        lines.append(f"notify: skipped {item['route_id']} {item['reason']} {item['alert_id']}")
    if result["status"] == "error":
        lines.append(f"notify: error: {result.get('error', 'error')}")
    else:
        lines.append(
            f"notify: state={result['state_path']} changed={str(result['state_changed']).lower()}"
        )
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Send Watchpost alerts (KEV matches, criticality changes, silent feeds).")
    parser.add_argument("--root", default=str(ROOT), help="repository root")
    parser.add_argument("--now", default=None, help="UTC timestamp for deterministic runs")
    parser.add_argument("--dry-run", action="store_true",
                        help="report alerts without sending or writing state")
    parser.add_argument("--json", action="store_true", help="print the JSON result")
    parser.add_argument("--config", default=None,
                        help="notify config path (default: <root>/feeds/notify.json)")
    args = parser.parse_args(argv)
    try:
        result = run_notify(
            args.root,
            now=args.now,
            dry_run=args.dry_run,
            config_path=args.config,
        )
    except NotifyError as exc:
        print(f"notify: error: {exc}", file=sys.stderr)
        return 1
    except Exception as exc:  # keep error output free of tracebacks and secrets
        print(f"notify: error: {type(exc).__name__}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
    else:
        for line in _human_lines(result):
            print(line)
    return 0 if result["status"] != "error" else 1


if __name__ == "__main__":
    raise SystemExit(main())
