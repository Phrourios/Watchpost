#!/usr/bin/env python3
"""Build the Watchpost normalized store, payloads and generated pages."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.aggregate import build  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Watchpost board.json, wall.json and pages.")
    parser.add_argument("--root", default=str(ROOT), help="repository root")
    parser.add_argument("--now", default=None, help="UTC timestamp for deterministic builds")
    parser.add_argument(
        "--crews",
        type=int,
        default=None,
        help="override recovery crew count (1..16) for every scenario",
    )
    parser.add_argument("--demo", action="store_true",
                        help="build a fresh synthetic demo board and print a guided tour")
    parser.add_argument("--demo-dir", default=None,
                        help="demo directory (default: <root>/.watchpost-demo)")
    parser.add_argument("--no-serve", action="store_true",
                        help="with --demo: build only, do not start the loopback server")
    parser.add_argument("--port", type=int, default=8470,
                        help="with --demo: loopback port to serve on (0 picks a free port)")
    args = parser.parse_args(argv)
    if args.port < 0 or args.port > 65535:
        print("board: error: --port must be 0..65535", file=sys.stderr)
        return 2
    try:
        if args.demo:
            from watchpost.demo import run_demo
            return run_demo(args.root, args.demo_dir, now=args.now,
                            serve=not args.no_serve, port=args.port)
        summary = build(args.root, now=args.now, crews=args.crews)
    except Exception as exc:  # keep error output free of tracebacks and secrets
        print(f"board: error: {exc}", file=sys.stderr)
        return 1
    hit_summary = json.dumps(
        summary["hit_summary"], sort_keys=True, separators=(",", ":")
    )
    print(
        f"items={summary['items']} feeds={summary['feeds']} services={summary['services']} "
        f"assets={summary['assets']} correlations={summary['correlations']} "
        f"assessments={summary['assessments']} hits={summary['hits']} hit_summary={hit_summary} "
        f"exposure_changes={summary['exposure_changes']} "
        f"exposure_findings={summary['exposure_findings']} "
        f"verify_changes={summary['verify_changes']} "
        f"verify_findings={summary['verify_findings']} "
        f"enrich_cves={summary['enrich_cves']} "
        f"enrich_with_exploits={summary['enrich_with_exploits']} "
        f"attack_paths={summary['attack_paths']} "
        f"incidents={summary['incidents']} scenarios={summary['scenarios']} "
        f"engagements={summary['engagements']} engagement_missed={summary['engagement_missed']} "
        f"memory_outcomes={summary['memory_outcomes']} federation_inbox={summary['federation_inbox']} "
        f"backtest_compared={summary['backtest_compared']} "
        f"events={summary['events']} rejected={summary['rejected']} build={summary['build']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
