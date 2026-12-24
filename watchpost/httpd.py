"""Loopback HTTP server with basic auth, kiosk token and strict headers."""
from __future__ import annotations

import base64
import hmac
import json
import os
import stat
import sys
from collections.abc import Mapping
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from . import federation, federation_keys, transport
from .federation import FederationError
from .federation_keys import KeyRingError
from .query import (
    ASSET_ID_RE,
    LIMIT_MAX,
    LIMIT_MIN,
    QueryError,
    asset_report,
    list_hits,
    load_board,
    search_board,
)
from .render import script_hashes

JSON_TYPE = "application/json; charset=utf-8"
HTML_TYPE = "text/html; charset=utf-8"
KIOSK_COOKIE = "wp_kiosk"
API_SCHEMA = "watchpost-api/1"
API_ASSET_PREFIX = "/api/v1/assets/"
PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), payment=(), usb=()"


class ConfigError(ValueError):
    pass


def load_creds(path: str | os.PathLike | None) -> tuple[str, str]:
    if not path:
        raise ConfigError("WATCHPOST_CREDS is required")
    p = Path(path)
    try:
        st = p.stat()
    except OSError:
        raise ConfigError("WATCHPOST_CREDS file is missing") from None
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError("WATCHPOST_CREDS must be a regular file")
    if st.st_mode & 0o077:
        raise ConfigError("WATCHPOST_CREDS must not be readable by group or others (chmod 600)")
    lines = [ln for ln in p.read_text(encoding="utf-8", errors="strict").splitlines() if ln.strip()]
    if len(lines) != 1:
        raise ConfigError("WATCHPOST_CREDS must contain exactly one user:password line")
    user, sep, password = lines[0].partition(":")
    if not sep or not user or not password:
        raise ConfigError("WATCHPOST_CREDS line must be user:password")
    return user, password


def load_kiosk_token(env: dict | None = None) -> str | None:
    env = os.environ if env is None else env
    token = None
    path = env.get("WATCHPOST_KIOSK_TOKEN_FILE")
    if path:
        try:
            token = Path(path).read_text(encoding="utf-8").strip()
        except OSError:
            raise ConfigError("WATCHPOST_KIOSK_TOKEN_FILE is unreadable") from None
    else:
        token = env.get("WATCHPOST_KIOSK_TOKEN")
    if not token:
        return None
    if len(token) < 32:
        raise ConfigError("kiosk token must be at least 32 characters")
    return token


def _ct_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


class WatchpostHandler(BaseHTTPRequestHandler):
    server_version = "watchpost"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def version_string(self) -> str:  # no Python or framework version
        return "watchpost"

    # Sanitized logging: method and path only, never query strings or headers.
    def log_request(self, code="-", size="-"):
        path = urlsplit(self.path).path
        self.log_message('"%s %s" %s', self.command, path, code)

    def log_message(self, fmt, *args):
        try:
            msg = fmt % args if args else str(fmt)
        except Exception:
            msg = str(fmt)
        sys.stderr.write(f"watchpost: {self.address_string()} {msg}\n")

    def log_error(self, fmt, *args):
        self.log_message(fmt, *args)

    def _csp(self, html_bytes: bytes | None) -> str:
        if html_bytes is not None:
            hashes = script_hashes(html_bytes.decode("utf-8", errors="replace"))
            script_src = " ".join(f"'{h}'" for h in hashes) if hashes else "'none'"
        else:
            script_src = "'none'"
        return (
            "default-src 'none'; "
            f"script-src {script_src}; "
            "style-src 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'none'"
        )

    def _common_headers(self, ctype: str, html_bytes: bytes | None = None) -> None:
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Security-Policy", self._csp(html_bytes))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", PERMISSIONS_POLICY)
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")

    def _respond(self, status: int, body: bytes = b"", ctype: str = "text/plain; charset=utf-8",
                 extra: list[tuple[str, str]] | None = None, html_bytes: bytes | None = None) -> None:
        self.send_response(status)
        self._common_headers(ctype, html_bytes)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra or []:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def _unauthorized(self) -> None:
        self._respond(
            HTTPStatus.UNAUTHORIZED,
            b"401 Unauthorized\n",
            extra=[("WWW-Authenticate", 'Basic realm="Watchpost"')],
        )

    def _not_found(self) -> None:
        self._respond(HTTPStatus.NOT_FOUND, b"404 Not Found\n")

    def _method_not_allowed(self) -> None:
        self._respond(
            HTTPStatus.METHOD_NOT_ALLOWED,
            b"405 Method Not Allowed\n",
            extra=[("Allow", "GET, HEAD")],
        )

    def _federation_error(self, status: int, text: str, extra=None) -> None:
        self.close_connection = True
        self._respond(status, text.encode("utf-8") + b"\n", extra=extra)

    def _federation_unauthorized(self) -> None:
        self._federation_error(
            HTTPStatus.UNAUTHORIZED,
            "401 Unauthorized",
            extra=[("WWW-Authenticate", "Bearer")],
        )

    def _federation_inbox(self) -> None:
        root = self.server.root
        try:
            tokens = federation_keys.inbound_peer_tokens(root)
        except (KeyRingError, OSError):
            tokens = {}
        if not isinstance(tokens, Mapping) or not tokens:
            self.close_connection = True
            self._not_found()
            return

        header = self.headers.get("Authorization", "")
        scheme, sep, supplied = header.partition(" ")
        if not sep or scheme.lower() != "bearer":
            self._federation_unauthorized()
            return
        supplied_text = supplied.strip()
        if not supplied_text:
            self._federation_unauthorized()
            return
        supplied_bytes = supplied_text.encode("utf-8", errors="replace")
        matched_peer = None
        for name in sorted(tokens):
            expected = tokens[name]
            if isinstance(expected, str):
                expected = expected.encode("utf-8", errors="replace")
            elif isinstance(expected, (bytes, bytearray)):
                expected = bytes(expected)
            else:
                continue
            if hmac.compare_digest(supplied_bytes, expected):
                if matched_peer is None:
                    matched_peer = name
        if matched_peer is None:
            self._federation_unauthorized()
            return

        ctype = self.headers.get("Content-Type", "")
        media = ctype.split(";", 1)[0].strip().lower()
        if media != "application/json":
            self._federation_error(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "415 Unsupported Media Type"
            )
            return

        length_values = self.headers.get_all("Content-Length") or []
        if not length_values:
            self._federation_error(HTTPStatus.LENGTH_REQUIRED, "411 Length Required")
            return
        if len(length_values) != 1:
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        raw_length = length_values[0].strip()
        if (
            not raw_length
            or not raw_length.isascii()
            or not raw_length.isdigit()
        ):
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        digits = raw_length.lstrip("0")
        if not digits:
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        limit_text = str(transport.MAX_BUNDLE_BYTES)
        if len(digits) > len(limit_text):
            self._federation_error(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "413 Payload Too Large"
            )
            return
        length = int(digits)
        if length > transport.MAX_BUNDLE_BYTES:
            self._federation_error(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "413 Payload Too Large"
            )
            return

        try:
            self.connection.settimeout(transport.DEFAULT_TIMEOUT)
            body = self.rfile.read(length)
        except (OSError, TimeoutError):
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        if len(body) != length:
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        try:
            bundle = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        if not isinstance(bundle, dict):
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        if "peer" in bundle and bundle.get("peer") != matched_peer:
            self._federation_error(HTTPStatus.FORBIDDEN, "403 Forbidden")
            return

        try:
            validated = federation_keys.validate_bundle_with_ring(
                root, bundle, expected_peer=matched_peer
            )
        except (KeyRingError, FederationError):
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        if not isinstance(validated, Mapping) or validated.get("peer") != matched_peer:
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        try:
            key = transport.resolve_bundle_key(
                root, validated, peer=matched_peer, original=bundle
            )
            result = federation.import_bundle(root, validated, key=key)
        except (transport.TransportError, KeyRingError, FederationError):
            self._federation_error(HTTPStatus.BAD_REQUEST, "400 Bad Request")
            return
        payload = {
            "count": result["count"],
            "added": result["added"],
            "updated": result["updated"],
            "inbox_total": result["inbox_total"],
        }
        data = json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        self._respond(HTTPStatus.OK, data, ctype=JSON_TYPE)

    def _basic_ok(self) -> bool:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Basic "):
            return False
        try:
            raw = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
        except Exception:
            return False
        user, sep, password = raw.partition(":")
        if not sep:
            return False
        ok_user = _ct_eq(user, self.server.creds[0])
        ok_pass = _ct_eq(password, self.server.creds[1])
        return ok_user and ok_pass

    def _kiosk_cookie_ok(self) -> bool:
        token = self.server.kiosk_token
        if not token:
            return False
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            name, sep, value = part.strip().partition("=")
            if sep and name == KIOSK_COOKIE and _ct_eq(value, token):
                return True
        return False

    def _api_error(self, status: int, error: str, message: str,
                   extra: list[tuple[str, str]] | None = None) -> None:
        body = json.dumps(
            {"api": API_SCHEMA, "error": error, "message": message},
            sort_keys=True).encode("utf-8")
        self._respond(status, body, ctype=JSON_TYPE, extra=extra)

    def _api_board(self):
        try:
            return load_board(self.server.root), None
        except QueryError:
            self._api_error(HTTPStatus.SERVICE_UNAVAILABLE, "board_unavailable",
                            "board data unavailable")
            return None

    def _api(self, query_string: str, path: str) -> None:
        # Basic auth only: the kiosk cookie must not grant API access.
        if not self._basic_ok():
            self._api_error(
                HTTPStatus.UNAUTHORIZED, "unauthorized", "authentication required",
                extra=[("WWW-Authenticate", 'Basic realm="Watchpost"')])
            return
        try:
            if path == "/api/v1/query":
                self._api_query(query_string)
            elif path.startswith(API_ASSET_PREFIX):
                self._api_asset(path[len(API_ASSET_PREFIX):])
            elif path == "/api/v1/hits":
                self._api_hits(query_string)
            else:
                self._api_error(HTTPStatus.NOT_FOUND, "not_found", "unknown endpoint")
        except Exception:
            # Never leak exception text, paths or stack traces.
            self._api_error(HTTPStatus.SERVICE_UNAVAILABLE, "board_unavailable",
                            "board data unavailable")

    def _api_query(self, query_string: str) -> None:
        params = parse_qs(query_string, keep_blank_values=True)
        q_values = params.get("q") or []
        q = q_values[0] if q_values else ""
        if not q.strip():
            self._api_error(HTTPStatus.BAD_REQUEST, "invalid_parameter", "q is required")
            return
        limit = self._api_limit(params, default=20)
        if limit is None:
            return
        board, failed = self._api_board()
        if failed:
            return
        try:
            payload = search_board(board, q, limit=limit)
        except QueryError:
            self._api_error(HTTPStatus.BAD_REQUEST, "invalid_query", "invalid query")
            return
        self._api_json(payload)

    def _api_limit(self, params, default: int):
        raw = (params.get("limit") or [str(default)])[0]
        try:
            limit = int(raw)
        except ValueError:
            self._api_error(HTTPStatus.BAD_REQUEST, "invalid_parameter",
                            "limit must be an integer")
            return None
        if not LIMIT_MIN <= limit <= LIMIT_MAX:
            self._api_error(HTTPStatus.BAD_REQUEST, "invalid_parameter",
                            f"limit must be {LIMIT_MIN}..{LIMIT_MAX}")
            return None
        return limit

    def _api_asset(self, segment: str) -> None:
        # Decode the URL segment and reject slashes, traversal and bad slugs.
        asset_id = unquote(segment)
        if not ASSET_ID_RE.fullmatch(asset_id):
            self._api_error(HTTPStatus.NOT_FOUND, "not_found", "unknown asset")
            return
        board, failed = self._api_board()
        if failed:
            return
        try:
            payload = asset_report(board, asset_id)
        except QueryError:
            self._api_error(HTTPStatus.NOT_FOUND, "not_found", "unknown asset")
            return
        self._api_json(payload)

    def _api_hits(self, query_string: str) -> None:
        params = parse_qs(query_string, keep_blank_values=True)
        kev_raw = (params.get("kev") or ["0"])[0].strip().lower()
        if kev_raw in ("1", "true"):
            kev_only = True
        elif kev_raw in ("0", "false", ""):
            kev_only = False
        else:
            self._api_error(HTTPStatus.BAD_REQUEST, "invalid_parameter",
                            "kev must be 1, 0, true or false")
            return
        limit = self._api_limit(params, default=100)
        if limit is None:
            return
        board, failed = self._api_board()
        if failed:
            return
        payload = list_hits(board, kev_only=kev_only, limit=limit)
        self._api_json(payload)

    def _api_json(self, payload: dict) -> None:
        body = json.dumps(payload, sort_keys=True).encode("utf-8")
        self._respond(HTTPStatus.OK, body, ctype=JSON_TYPE)

    def _serve_file(self, path: Path, ctype: str, html: bool = False) -> None:
        try:
            data = path.read_bytes()
        except OSError:
            self._not_found()
            return
        extras = [("X-Content-Type-Options", "nosniff")]
        self._respond(HTTPStatus.OK, data, ctype=ctype, html_bytes=data if html else None)

    def _handle(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path

        if path == "/wall":
            query = parse_qs(parsed.query, keep_blank_values=True)
            if "kiosk" in query:
                supplied = query.get("kiosk", [""])[0]
                token = self.server.kiosk_token
                if not token or not _ct_eq(supplied, token):
                    self._unauthorized()
                    return
                cookie = f"{KIOSK_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/wall"
                self._respond(
                    HTTPStatus.FOUND,
                    b"",
                    extra=[("Location", "/wall"), ("Set-Cookie", cookie)],
                )
                return
            if not (self._basic_ok() or self._kiosk_cookie_ok()):
                self._unauthorized()
                return
            self._serve_file(self.server.root / "web" / "wall.html", HTML_TYPE, html=True)
            return

        if path == "/":
            if not self._basic_ok():
                self._unauthorized()
                return
            self._serve_file(self.server.root / "web" / "index.html", HTML_TYPE, html=True)
            return

        if path == "/board.json":
            if not self._basic_ok():
                self._unauthorized()
                return
            self._serve_file(self.server.root / "data" / "board.json", JSON_TYPE)
            return

        if path == "/api/v1" or path.startswith("/api/v1/"):
            self._api(parsed.query, path)
            return

        self._not_found()

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle()

    def do_POST(self):
        if urlsplit(self.path).path == "/federation/inbox":
            self._federation_inbox()
            return
        self._method_not_allowed()

    def do_PUT(self):
        self._method_not_allowed()

    def do_PATCH(self):
        self._method_not_allowed()

    def do_DELETE(self):
        self._method_not_allowed()

    def do_OPTIONS(self):
        self._method_not_allowed()

    def do_TRACE(self):
        self._method_not_allowed()

    def do_CONNECT(self):
        self._method_not_allowed()


class WatchpostServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, root: Path, port: int, creds: tuple[str, str], kiosk_token: str | None):
        self.root = Path(root)
        self.creds = creds
        self.kiosk_token = kiosk_token
        super().__init__(("127.0.0.1", int(port)), WatchpostHandler)


def create_server(root: str | os.PathLike, port: int = 8470, creds_path: str | os.PathLike | None = None,
                  kiosk_token: str | None = None, env: dict | None = None) -> WatchpostServer:
    creds = load_creds(creds_path)
    token = kiosk_token if kiosk_token is not None else load_kiosk_token(env)
    if token is not None and len(token) < 32:
        raise ConfigError("kiosk token must be at least 32 characters")
    return WatchpostServer(Path(root), port, creds, token)
