"""Thin CLI for board queries: query, asset and hits, local or remote.

Local mode reads <root>/data/board.json through watchpost.query. Remote mode
talks to a running Watchpost HTTP server over http/https loopback or LAN with
optional Basic auth from the environment. Credentials are never printed.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

from .query import (
    QueryError,
    asset_report,
    list_hits,
    load_board,
    search_board,
)

API_TIMEOUT = 10


def _print_json(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _human_query(payload: dict) -> None:
    results = payload.get("results") or []
    print(f"{payload.get('total', 0)} matches for "
          f"{' '.join(payload.get('tokens') or [])}")
    if not results:
        print("no results")
        return
    for hit in results:
        print(f"\n{hit.get('headline') or hit.get('title') or hit.get('id')}")
        print(f"  {hit.get('id')}  {hit.get('ts')}  {hit.get('source')}  "
              f"KEV={hit.get('is_kev')}")
        blast = hit.get("blast_radius") or {}
        print(f"  blast: affected={blast.get('affected_count', 0)} "
              f"critical={blast.get('critical_affected', 0)} "
              f"depth={blast.get('max_depth', 0)}")
        for match in hit.get("matches") or []:
            print(f"    {match.get('asset_id')} crit={match.get('criticality')} "
                  f"{match.get('rule')} conf={match.get('confidence')} "
                  f"| {match.get('evidence')}")


def _human_asset(payload: dict, blast: bool) -> None:
    asset = payload.get("asset") or {}
    print(f"{asset.get('name')} [{asset.get('id')}]")
    print(f"  kind={asset.get('kind')} criticality={asset.get('criticality')} "
          f"owner={asset.get('owner') or '-'} location={asset.get('location') or '-'}")
    for field in ("tags", "software", "packages", "cpes", "asns"):
        values = asset.get(field) or []
        if values:
            print(f"  {field}: {', '.join(str(v) for v in values)}")
    deps = asset.get("dependencies") or []
    if deps:
        print("  dependencies: " + ", ".join(
            f"{row.get('id')} ({row.get('kind')})" if isinstance(row, dict) else str(row)
            for row in deps))
    block = payload.get("blast") or {}
    if blast:
        print(f"  blast: affected={block.get('affected_count', 0)} "
              f"critical={block.get('critical_affected', 0)} "
              f"depth={block.get('max_depth', 0)}")
        for row in block.get("impacted") or []:
            print(f"    {row.get('asset_id')} depth={row.get('depth')} "
                  f"crit={row.get('criticality')} path={' -> '.join(row.get('path') or [])}")
    hits = payload.get("hits") or []
    if hits:
        print(f"  matched hits ({len(hits)}):")
        for row in hits[:10]:
            print(f"    {row.get('id')} KEV={row.get('is_kev')} "
                  f"{row.get('rule')} conf={row.get('confidence')}")
    paths = payload.get("attack_paths") or []
    if paths:
        print(f"  attack paths through this asset: {len(paths)}")


def _human_hits(payload: dict, kev_only: bool) -> None:
    summary = payload.get("summary") or {}
    print(f"hits: total={summary.get('total', 0)} kev={summary.get('kev', 0)} "
          f"matched_assets={summary.get('matched_assets', 0)} "
          f"critical_assets={summary.get('critical_assets', 0)} "
          f"affected_assets={summary.get('affected_assets', 0)}")
    results = payload.get("results") or []
    if not results:
        print("no results")
        return
    for hit in results:
        print(f"\n{hit.get('headline') or hit.get('title') or hit.get('id')}")
        print(f"  {hit.get('id')}  {hit.get('ts')}  KEV={hit.get('is_kev')}  "
              f"matches={hit.get('matched_count')}")


def _basic_headers(env: dict) -> dict[str, str]:
    user = env.get("WATCHPOST_USER", "")
    password = env.get("WATCHPOST_PASS", "")
    if not user and not password:
        return {}
    if not user or not password:
        raise QueryError("WATCHPOST_USER and WATCHPOST_PASS must be set together")
    token = base64.b64encode(f"{user}:{password}".encode("utf-8")).decode("ascii")
    return {"Authorization": f"Basic {token}"}


def _fetch(url: str, env: dict) -> dict:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise QueryError("--url must be http or https")
    if parsed.username is not None or parsed.password is not None:
        raise QueryError("--url must not contain credentials")
    request = urllib.request.Request(url, method="GET")
    for key, value in _basic_headers(env).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=API_TIMEOUT) as response:
            body = response.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            raise QueryError("authentication required") from None
        message = "server returned an error"
        try:
            data = json.loads(exc.read().decode("utf-8", errors="replace"))
            if isinstance(data, dict) and isinstance(data.get("message"), str):
                message = data["message"]
        except Exception:
            pass
        raise QueryError(f"http {exc.code}: {message}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise QueryError("request failed") from None
    try:
        data = json.loads(body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise QueryError("server returned invalid JSON") from None
    if not isinstance(data, dict):
        raise QueryError("server returned invalid JSON")
    return data


def _remote_url(base: str, path_and_query: str) -> str:
    parsed = urllib.parse.urlsplit(base)
    return urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, path_and_query, parsed.query, ""))


def cmd_query(args, env: dict) -> int:
    text = " ".join(args.text)
    if args.url:
        url = _remote_url(args.url, "/api/v1/query?" + urllib.parse.urlencode(
            {"q": text, "limit": args.limit}))
        payload = _fetch(url, env)
    else:
        board = load_board(args.root)
        payload = search_board(board, text, limit=args.limit)
    if args.json:
        _print_json(payload)
    else:
        _human_query(payload)
    return 0


def cmd_asset(args, env: dict) -> int:
    if args.url:
        url = _remote_url(args.url, "/api/v1/assets/"
                          + urllib.parse.quote(args.id, safe="")
                          + ("?blast=1" if args.blast else ""))
        payload = _fetch(url, env)
    else:
        board = load_board(args.root)
        payload = asset_report(board, args.id, blast=args.blast)
    if args.json:
        _print_json(payload)
    else:
        _human_asset(payload, args.blast)
    return 0


def cmd_hits(args, env: dict) -> int:
    if args.url:
        url = _remote_url(args.url, "/api/v1/hits?" + urllib.parse.urlencode(
            {"kev": "1" if args.kev else "0", "limit": args.limit}))
        payload = _fetch(url, env)
    else:
        board = load_board(args.root)
        payload = list_hits(board, kev_only=args.kev, limit=args.limit)
    if args.json:
        _print_json(payload)
    else:
        _human_hits(payload, args.kev)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="watchpost",
        description="Query the Watchpost board: intel matches, asset reports and hits.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_query = sub.add_parser("query", help="search board hits and matched assets")
    p_query.add_argument("text", nargs="+", help="search terms; quote phrases")
    p_query.add_argument("--json", action="store_true")
    p_query.add_argument("--limit", type=int, default=20)
    p_query.add_argument("--root", default=os.environ.get("WATCHPOST_ROOT", "."))
    p_query.add_argument("--url", default=None, help="remote API base URL")
    p_query.set_defaults(func=cmd_query)

    p_asset = sub.add_parser("asset", help="full report for one asset")
    p_asset.add_argument("id")
    p_asset.add_argument("--blast", action="store_true")
    p_asset.add_argument("--json", action="store_true")
    p_asset.add_argument("--root", default=os.environ.get("WATCHPOST_ROOT", "."))
    p_asset.add_argument("--url", default=None, help="remote API base URL")
    p_asset.set_defaults(func=cmd_asset)

    p_hits = sub.add_parser("hits", help="list correlated intel hits")
    p_hits.add_argument("--kev", action="store_true")
    p_hits.add_argument("--limit", type=int, default=100)
    p_hits.add_argument("--json", action="store_true")
    p_hits.add_argument("--root", default=os.environ.get("WATCHPOST_ROOT", "."))
    p_hits.add_argument("--url", default=None, help="remote API base URL")
    p_hits.set_defaults(func=cmd_hits)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args, dict(os.environ))
    except QueryError as exc:
        print(f"watchpost: error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"watchpost: error: {exc.strerror or exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())