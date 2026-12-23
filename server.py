#!/usr/bin/env python3
"""Serve the Watchpost board on loopback with basic auth and an optional kiosk token."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from watchpost.httpd import ConfigError, create_server  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Serve Watchpost on 127.0.0.1.")
    parser.add_argument("--root", default=str(ROOT), help="repository root")
    parser.add_argument("--port", type=int, default=8470, help="loopback port (0 picks a free port)")
    args = parser.parse_args(argv)
    if args.port < 0 or args.port > 65535:
        print("server: error: port must be 0..65535", file=sys.stderr)
        return 2
    try:
        server = create_server(args.root, port=args.port, creds_path=os.environ.get("WATCHPOST_CREDS"))
    except ConfigError as exc:
        print(f"server: error: {exc}", file=sys.stderr)
        return 2
    host, port = server.server_address[:2]
    print(f"watchpost serving http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
