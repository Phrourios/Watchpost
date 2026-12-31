#!/usr/bin/env python3
"""Export and import Cursor-on-Target (CoT) XML on the local machine only.

Export reads data/board.json and writes CoT 2.0 event XML to stdout or a file.
Import reads a local CoT XML file or stdin and appends raw Watchpost records
under collector cot. Neither command opens a network connection.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools._collector import (  # noqa: E402
    append_health,
    duration_ms,
    make_health,
    new_run_id,
    result_for_duration,
    utc_now,
)
from watchpost.config import ConfigError, parse_feeds  # noqa: E402
from watchpost.cot import (  # noqa: E402
    CotError,
    MAX_IMPORT_BYTES,
    board_to_cot,
    import_cot,
    render_cot,
)
from watchpost.schema import SchemaError, normalize_ts  # noqa: E402
from watchpost.store import write_text_atomic  # noqa: E402


def _load_board(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise CotError(f"board file not found: {path}") from None
    except IsADirectoryError:
        raise CotError(f"board path is a directory: {path}") from None
    except UnicodeDecodeError:
        raise CotError(f"board file is not valid UTF-8: {path}") from None
    except OSError:
        raise CotError(f"cannot read board file: {path}") from None
    try:
        board = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CotError(f"board file is not valid JSON: {path}: {exc.msg}") from None
    if not isinstance(board, dict):
        raise CotError("board file must contain a JSON object")
    return board


def _read_input(path: str, max_bytes: int) -> bytes:
    if path == "-":
        stream = getattr(sys.stdin, "buffer", sys.stdin)
        data = stream.read(max_bytes + 1)
        if isinstance(data, str):
            data = data.encode("utf-8")
    else:
        source = Path(path)
        try:
            handle = open(source, "rb")
        except FileNotFoundError:
            raise CotError(f"input file not found: {path}") from None
        except IsADirectoryError:
            raise CotError(f"input path is a directory: {path}") from None
        except OSError:
            raise CotError(f"cannot read input file: {path}") from None
        with handle:
            data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise CotError(f"CoT input exceeds {max_bytes} bytes")
    return data


def _feed_interval(root: Path, source: str) -> int:
    path = root / "feeds" / "feeds.txt"
    if not path.exists():
        return 60
    try:
        text = path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        raise CotError("feeds/feeds.txt: not valid UTF-8") from None
    except OSError:
        raise CotError("feeds/feeds.txt: cannot read config file") from None
    try:
        feeds = parse_feeds(text, "feeds/feeds.txt")
    except ConfigError as exc:
        raise CotError(str(exc)) from None
    for feed in feeds:
        if feed.id == source:
            return feed.interval_min
    raise CotError(f"source '{source}' is not a feed id in feeds/feeds.txt")


def _cmd_export(args) -> int:
    root = Path(args.root)
    board_path = Path(args.board)
    if not board_path.is_absolute():
        board_path = root / board_path
    board = _load_board(board_path)
    events = board_to_cot(
        board,
        include_items=args.kind in ("all", "items"),
        include_assets=args.kind in ("all", "assets"),
        domains=args.domain,
        categories=args.category,
    )
    text = render_cot(events)
    if args.out == "-":
        sys.stdout.write(text)
        return 0
    out_path = Path(args.out)
    try:
        write_text_atomic(out_path, text)
    except OSError:
        raise CotError(f"cannot write output file: {args.out}") from None
    return 0


def _cmd_import(args) -> int:
    root = Path(args.root)
    source = args.source.strip() if isinstance(args.source, str) else args.source
    if not isinstance(source, str) or not source:
        raise CotError("source must not be empty")
    run_id = args.run_id if args.run_id is not None else new_run_id()
    fetched_at = args.fetched_at if args.fetched_at is not None else utc_now()
    try:
        fetched_at = normalize_ts(fetched_at)
    except SchemaError:
        raise CotError("invalid fetched_at timestamp") from None
    interval = _feed_interval(root, source)
    started = time.monotonic()
    data = _read_input(args.input, MAX_IMPORT_BYTES)
    result = import_cot(
        root, data, source=source, run_id=run_id, fetched_at=fetched_at
    )
    ms = duration_ms(started)
    try:
        append_health(
            root,
            "cot",
            make_health(
                "cot",
                source,
                run_id,
                fetched_at,
                True,
                result_for_duration(ms),
                ms,
                interval,
            ),
        )
    except OSError:
        raise CotError("cannot write health record") from None
    print(
        f"cot: events={result['events']} new={result['added']} "
        f"duplicate={result['duplicates']}"
    )
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cot.py",
        description="Export or import Watchpost Cursor-on-Target (CoT) XML locally.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    export = sub.add_parser("export", help="write CoT XML from data/board.json")
    export.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    export.add_argument("--board", default="data/board.json", help="Board JSON path")
    export.add_argument("--out", default="-", help="Output file, or - for stdout")
    export.add_argument(
        "--kind",
        choices=("all", "items", "assets"),
        default="all",
        help="Record kind to export (default all)",
    )
    export.add_argument(
        "--domain",
        action="append",
        default=None,
        help="Item domain filter (repeatable)",
    )
    export.add_argument(
        "--category",
        action="append",
        default=None,
        help="Item category filter (repeatable)",
    )

    ingest = sub.add_parser("import", help="append raw records from local CoT XML")
    ingest.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    ingest.add_argument(
        "--input", default="-", help="CoT XML file, or - for stdin"
    )
    ingest.add_argument(
        "--source", default="cot", help="Watchpost source id (default cot)"
    )
    ingest.add_argument("--run-id", default=None, help="Collector run id")
    ingest.add_argument("--fetched-at", default=None, help="ISO UTC fetched time")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "export":
            return _cmd_export(args)
        return _cmd_import(args)
    except (CotError, ConfigError, OSError) as exc:
        print(f"cot: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
