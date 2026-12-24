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
    args = parser.parse_args(argv)
    try:
        summary = build(args.root, now=args.now)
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
