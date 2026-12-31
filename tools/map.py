#!/usr/bin/env python3
"""Render an offline Watchpost map as SVG or standalone HTML.

Reads a local board JSON file, for example data/board.json, and writes one map
document to a file or stdout. The tool uses the standard library only, makes
no network connection and renders no scripts.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.mapview import (  # noqa: E402
    MapError,
    map_summary,
    render_map_html,
    render_map_svg,
)
from watchpost.store import write_text_atomic  # noqa: E402


def _km_text(value) -> str:
    text = f"{float(value):.3f}".rstrip("0").rstrip(".")
    return text or "0"


def _load_board(path: Path) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise MapError(f"board file not found: {path}") from None
    except IsADirectoryError:
        raise MapError(f"board path is a directory: {path}") from None
    except UnicodeDecodeError:
        raise MapError(f"board file is not valid UTF-8: {path}") from None
    except OSError:
        raise MapError(f"cannot read board file: {path}") from None
    try:
        board = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MapError(f"board file is not valid JSON: {path}: {exc.msg}") from None
    if not isinstance(board, dict):
        raise MapError("board file must contain a JSON object")
    return board


def _resolve_format(out: str, fmt: str | None) -> str:
    if fmt is not None:
        return fmt
    if out == "-":
        return "svg"
    suffix = Path(out).suffix.lower()
    if suffix in (".html", ".htm"):
        return "html"
    if suffix == ".svg":
        return "svg"
    raise MapError(
        f"cannot infer output format for {out}; use --format svg or --format html"
    )


def _parse_center(text) -> tuple[float, float]:
    if not isinstance(text, str):
        raise MapError("center must be LAT,LON")
    parts = text.split(",")
    if len(parts) != 2:
        raise MapError("center must be LAT,LON")
    try:
        lat = float(parts[0].strip())
        lon = float(parts[1].strip())
    except ValueError:
        raise MapError("center must be LAT,LON with numbers") from None
    return (lat, lon)


def _parse_radii(text) -> list[float]:
    if not isinstance(text, str):
        raise MapError("radii must be a comma separated list of km values")
    values = []
    for token in text.split(","):
        cleaned = token.strip()
        if not cleaned:
            raise MapError("radii must be a comma separated list of km values")
        try:
            values.append(float(cleaned))
        except ValueError:
            raise MapError(f"invalid radius: {cleaned}") from None
    return values


def _json_summary(args, fmt, info, byte_count) -> dict:
    return {
        "out": args.out,
        "format": fmt,
        "center": info["center"],
        "radii": info["radii"],
        "extent_km": info["extent_km"],
        "items": info["items"],
        "assets": info["assets"],
        "locations": info["locations"],
        "clipped": info["clipped"],
        "clipped_items": info["clipped_items"],
        "clipped_assets": info["clipped_assets"],
        "clipped_locations": info["clipped_locations"],
        "private_skipped": info["private_skipped"],
        "bytes": byte_count,
    }


def _summary_line(args, fmt, info, byte_count) -> str:
    center = info["center"]
    radii_text = ",".join(_km_text(r) for r in info["radii"])
    return (
        f"map: out={args.out} format={fmt} "
        f"center={center['lat']:.6f},{center['lon']:.6f} radii={radii_text} "
        f"items={info['items']} assets={info['assets']} locations={info['locations']} "
        f"clipped={info['clipped']} private={info['private_skipped']} "
        f"bytes={byte_count}"
    )


def _cmd_build(args) -> int:
    root = Path(args.root)
    board_path = Path(args.board)
    if not board_path.is_absolute():
        board_path = root / board_path
    fmt = _resolve_format(args.out, args.format)
    board = _load_board(board_path)
    center = _parse_center(args.center) if args.center is not None else None
    radii = _parse_radii(args.radii)
    kwargs = {
        "center": center,
        "location_id": args.location,
        "radii_km": radii,
        "max_radius_km": args.max_radius_km,
    }
    if fmt == "svg":
        text = render_map_svg(board, **kwargs)
    else:
        text = render_map_html(board, **kwargs)
    info = map_summary(board, **kwargs)
    data = text.encode("utf-8")
    if args.out == "-":
        sys.stdout.write(text)
        summary_stream = sys.stderr
    else:
        try:
            write_text_atomic(args.out, text)
        except OSError:
            raise MapError(f"cannot write output file: {args.out}") from None
        summary_stream = sys.stdout
    if args.json:
        line = json.dumps(_json_summary(args, fmt, info, len(data)), sort_keys=True)
    else:
        line = _summary_line(args, fmt, info, len(data))
    print(line, file=summary_stream)
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="map.py",
        description="Render an offline Watchpost map as SVG or standalone HTML.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("build", help="render a map from a board JSON file")
    build.add_argument("--root", default=str(ROOT), help="Watchpost root directory")
    build.add_argument(
        "--board",
        default="data/board.json",
        help="Board JSON path, relative to the root by default",
    )
    build.add_argument(
        "--out",
        default="-",
        help="Output file path, or - for stdout (default)",
    )
    build.add_argument(
        "--format",
        choices=("svg", "html"),
        default=None,
        help="Output format (default: from --out extension, svg for stdout)",
    )
    group = build.add_mutually_exclusive_group()
    group.add_argument(
        "--location",
        metavar="ID",
        default=None,
        help="Center location id or name",
    )
    group.add_argument(
        "--center",
        metavar="LAT,LON",
        default=None,
        help="Center latitude and longitude",
    )
    build.add_argument(
        "--radii",
        default="5,10,25",
        help="Comma separated ring radii in km (default 5,10,25)",
    )
    build.add_argument(
        "--max-radius-km",
        type=float,
        default=None,
        help="View extent radius in km",
    )
    build.add_argument(
        "--json",
        action="store_true",
        help="Print a JSON summary instead of one summary line",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "build":
            return _cmd_build(args)
        return 1
    except (MapError, OSError) as exc:
        print(f"map: error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
