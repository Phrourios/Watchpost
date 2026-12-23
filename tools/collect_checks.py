#!/usr/bin/env python3
"""Keyless HTTP, HTTPS and TCP service checks. Appends health lines only."""
from __future__ import annotations

import argparse
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.config import ConfigError, parse_checks  # noqa: E402

from tools._collector import (  # noqa: E402
    append_health,
    make_health,
    new_run_id,
    utc_now,
)


def probe_http(url: str, timeout: float) -> tuple[bool, int | None]:
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPHandler(),
    )
    req = urllib.request.Request(url, headers={"User-Agent": "watchpost-check/0.1"})
    started = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            resp.read(1)
            ms = int(round((time.monotonic() - started) * 1000))
            return resp.status < 500, ms
    except urllib.error.HTTPError as exc:
        ms = int(round((time.monotonic() - started) * 1000))
        return exc.code < 500, ms
    except Exception:
        return False, None


def probe_tcp(target: str, timeout: float) -> tuple[bool, int | None]:
    host, sep, port_text = target.rpartition(":")
    if not sep or not host:
        return False, None
    try:
        port = int(port_text)
    except ValueError:
        return False, None
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            ms = int(round((time.monotonic() - started) * 1000))
            return True, ms
    except OSError:
        return False, None


def check_target(check, timeout: float) -> tuple[bool, int | None]:
    if check.probe in ("HTTP", "HTTPS"):
        return probe_http(check.target, timeout)
    if check.probe == "TCP":
        return probe_tcp(check.target, timeout)
    return False, None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Probe configured HTTP, HTTPS and TCP targets.")
    parser.add_argument("--root", default=str(ROOT))
    parser.add_argument("--config", default="feeds/checks.txt")
    parser.add_argument("--timeout", type=float, default=5)
    args = parser.parse_args(argv)
    root = Path(args.root)
    cfg_path = Path(args.config)
    if not cfg_path.is_absolute():
        cfg_path = root / cfg_path
    try:
        checks = parse_checks(cfg_path.read_text(encoding="utf-8"))
    except (OSError, ConfigError) as exc:
        print(f"collect_checks: error: {exc}", file=sys.stderr)
        return 2
    rc = 0
    for check in checks:
        run_id = new_run_id()
        fetched_at = utc_now()
        started = time.monotonic()
        up, ms = check_target(check, args.timeout)
        elapsed = int(round((time.monotonic() - started) * 1000))
        state = "UP" if up else "DOWN"
        if not up:
            rc = 1
        line = make_health(
            "checks", check.id, run_id, fetched_at, up,
            "ok" if up else "down", elapsed, check.interval_min,
            check={"probe": check.probe, "state": state, "ms": ms if up else None},
        )
        append_health(root, "checks", line)
        print(f"{check.id}: {state}" + (f" {ms}ms" if up and ms is not None else ""))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
