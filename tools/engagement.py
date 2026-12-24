#!/usr/bin/env python3
"""Engagement journal CLI: list, score and template for feeds/engagements.

Reads the scored board payload (data/board.json, written by board.py) so the
numbers always match the board the UI shows. No network, no writes.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.engagement import EngagementError  # noqa: E402

TEMPLATE = {
    "id": "new-exercise",
    "name": "New exercise",
    "status": "planned",
    "authorization": "Written authorization: replace with your reference",
    "started_at": "2026-12-23T12:00:00Z",
    "targets": ["vpn-hub"],
    "notes": "",
    "ttps": [
        {
            "technique": "T1133",
            "name": "External Remote Services",
            "target": "vpn-hub",
            "description": "Replace with what was used on this asset.",
        }
    ],
    "fired": [],
}


def _load_board(root: Path) -> dict:
    path = root / "data" / "board.json"
    if not path.is_file():
        raise EngagementError(
            f"data/board.json: not found; run board.py --root {root} first")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError:
        raise EngagementError("data/board.json: cannot read board file") from None
    except json.JSONDecodeError as exc:
        raise EngagementError(f"data/board.json:{exc.lineno}: invalid JSON: {exc.msg}") from None
    if not isinstance(data, dict):
        raise EngagementError("data/board.json: board must be a JSON object")
    return data


def _engagements(board: dict) -> list[dict]:
    rows = board.get("engagements")
    if not isinstance(rows, list):
        return []
    return [row for row in rows if isinstance(row, dict)]


def cmd_list(args) -> int:
    board = _load_board(Path(args.root))
    rows = sorted(_engagements(board), key=lambda row: str(row.get("id", "")))
    if not rows:
        print("no engagements; add JSON files under feeds/engagements/ and rebuild")
        return 0
    for row in rows:
        score = row.get("score") if isinstance(row.get("score"), dict) else {}
        print(
            f"{row.get('id', '')}  {row.get('name', '')}  [{row.get('status', '')}]  "
            f"coverage {score.get('covered', 0)}/{score.get('ttp_uses', 0)}  "
            f"{row.get('headline', '')}")
    return 0


def cmd_score(args) -> int:
    board = _load_board(Path(args.root))
    match = None
    for row in _engagements(board):
        if row.get("id") == args.id:
            match = row
            break
    if match is None:
        raise EngagementError(f"{args.id}: engagement not found in data/board.json")
    if args.json:
        print(json.dumps(match, indent=2, sort_keys=True))
        return 0
    score = match.get("score") if isinstance(match.get("score"), dict) else {}
    print(f"engagement {match.get('id', '')}: {match.get('name', '')}")
    print(f"status {match.get('status', '')}  window {match.get('started_at', '')} .. "
          f"{match.get('ended_at') or 'open'}")
    print(f"authorization: {match.get('authorization', '')}")
    print(f"headline: {match.get('headline', '')}")
    print(f"TTP uses {score.get('ttp_uses', 0)}  covered {score.get('covered', 0)}  "
          f"missed {score.get('missed', 0)}  fired verified "
          f"{score.get('fired_verified', 0)}/{score.get('fired_recorded', 0)}")
    for row in match.get("ttps", []):
        if not isinstance(row, dict):
            continue
        print(f"  {row.get('technique', '')} on {row.get('target', '')}: "
              f"{row.get('status', '')} ({row.get('classification', '')})")
        if row.get("would_have_missed"):
            print(f"    would have missed this: {row.get('technique', '')} "
                  f"on {row.get('target', '')}")
    for row in match.get("fired", []):
        if not isinstance(row, dict):
            continue
        state = "verified" if row.get("verified") else "unverified"
        print(f"  fired {row.get('technique', '')} on {row.get('target', '')}: "
              f"{state} ({row.get('verification_reason', '')})")
    return 0


def cmd_template(args) -> int:
    print(json.dumps(TEMPLATE, indent=2, sort_keys=True))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--root", default=".")

    p_list = sub.add_parser("list", parents=[parent], help="list scored engagements")
    p_list.set_defaults(func=cmd_list)

    p_score = sub.add_parser("score", parents=[parent], help="score one engagement")
    p_score.add_argument("id")
    p_score.add_argument("--json", action="store_true")
    p_score.set_defaults(func=cmd_score)

    p_template = sub.add_parser(
        "template", parents=[parent], help="print a starter engagement skeleton")
    p_template.add_argument("--json", action="store_true")
    p_template.set_defaults(func=cmd_template)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except EngagementError as exc:
        print(f"engagement: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())