"""Loopback server: auth, kiosk, routes, headers and config refusal tests."""
from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import io
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from watchpost.httpd import ConfigError, create_server, load_creds, load_kiosk_token

TOKEN = "k" * 40
USER = "admin"
PASS = "correct-horse-battery"


class TestServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "web").mkdir()
        (self.root / "data").mkdir()
        script = "<script>window.WP_PAYLOAD = {};</script>"
        self.index_html = f"<!DOCTYPE html><html><head></head><body>{script}</body></html>"
        self.wall_html = f"<!DOCTYPE html><html><head></head><body>WALL {script}</body></html>"
        (self.root / "web" / "index.html").write_text(self.index_html, encoding="utf-8")
        (self.root / "web" / "wall.html").write_text(self.wall_html, encoding="utf-8")
        (self.root / "data" / "board.json").write_text(json.dumps({"schema": 0}), encoding="utf-8")
        self.creds = self.root / "creds"
        self.creds.write_text(f"{USER}:{PASS}\n", encoding="utf-8")
        os.chmod(self.creds, 0o600)
        self.server = create_server(self.root, port=0, creds_path=self.creds, kiosk_token=TOKEN)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def request(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            conn.request(method, path, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
        finally:
            conn.close()

    def auth(self, user=USER, password=PASS):
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        return {"Authorization": f"Basic {token}"}

    def _check_headers(self, headers):
        for name in ("content-security-policy", "x-content-type-options", "x-frame-options",
                     "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
                     "cross-origin-resource-policy", "cache-control"):
            self.assertIn(name, headers)
        self.assertEqual(headers["x-content-type-options"], "nosniff")
        self.assertEqual(headers["x-frame-options"], "DENY")
        self.assertEqual(headers["referrer-policy"], "no-referrer")
        self.assertEqual(headers["cache-control"], "no-store")
        self.assertNotIn("access-control-allow-origin", headers)
        self.assertNotIn("python", headers.get("server", "").lower())
        csp = headers["content-security-policy"]
        self.assertIn("default-src 'none'", csp)
        self.assertIn("connect-src 'none'", csp)
        self.assertIn("frame-ancestors 'none'", csp)

    def test_bind_and_auth(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        status, headers, body = self.request("GET", "/")
        self.assertEqual(status, 401)
        self.assertIn("Basic", headers.get("www-authenticate", ""))
        self._check_headers(headers)
        baseline = body
        for hdr in (self.auth(USER, "wrong"), self.auth("other", PASS),
                    {"Authorization": "Basic !!!"}, {"Authorization": "Bearer x"}):
            status, headers, body = self.request("GET", "/", hdr)
            self.assertEqual(status, 401)
            self.assertEqual(body, baseline)
            self._check_headers(headers)
        status, headers, body = self.request("GET", "/", self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "text/html; charset=utf-8")
        self.assertEqual(body.decode(), self.index_html)
        self._check_headers(headers)
        digest = hashlib.sha256(b"window.WP_PAYLOAD = {};").digest()
        self.assertIn("sha256-" + base64.b64encode(digest).decode(), headers["content-security-policy"])
        status, headers, body = self.request("HEAD", "/", self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertEqual(headers["content-length"], str(len(self.index_html)))
        status, headers, body = self.request("GET", "/board.json", self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/json; charset=utf-8")
        self.assertEqual(json.loads(body), {"schema": 0})
        self._check_headers(headers)

    def test_methods_and_routes(self):
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"):
            status, headers, body = self.request(method, "/", self.auth())
            self.assertEqual(status, 405)
            self.assertEqual(headers.get("allow"), "GET, HEAD")
            self._check_headers(headers)
        for path in ("/../data/board.json", "/%2e%2e/data/board.json", "/data/board.json",
                     "/feeds/feeds.txt", "/web/shell.html", "/data/wall.json", "/app.js",
                     "/favicon.ico", "/nope"):
            status, headers, body = self.request("GET", path, self.auth())
            self.assertEqual(status, 404, path)
            self._check_headers(headers)
        status, headers, body = self.request("GET", "/board.json")
        self.assertEqual(status, 401)

    def test_kiosk(self):
        status, headers, body = self.request("GET", f"/wall?kiosk={TOKEN}")
        self.assertEqual(status, 302)
        self.assertEqual(headers.get("location"), "/wall")
        cookie = headers.get("set-cookie", "")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertIn("Path=/wall", cookie)
        self._check_headers(headers)
        cookie_hdr = {"Cookie": f"wp_kiosk={TOKEN}"}
        status, headers, body = self.request("GET", "/wall", cookie_hdr)
        self.assertEqual(status, 200)
        self.assertEqual(body.decode(), self.wall_html)
        self.assertEqual(headers["content-type"], "text/html; charset=utf-8")
        self._check_headers(headers)
        for path in ("/", "/board.json"):
            status, _, _ = self.request("GET", path, cookie_hdr)
            self.assertEqual(status, 401, path)
        status, _, _ = self.request("GET", "/wall?kiosk=wrong")
        self.assertEqual(status, 401)
        status, _, _ = self.request("GET", "/wall")
        self.assertEqual(status, 401)
        status, _, _ = self.request("GET", "/wall", self.auth())
        self.assertEqual(status, 200)

    def test_kiosk_token_not_logged(self):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            status, _, _ = self.request("GET", f"/wall?kiosk={TOKEN}")
            # give the handler thread a moment to finish logging
            import time
            time.sleep(0.1)
        self.assertEqual(status, 302)
        self.assertNotIn(TOKEN, buf.getvalue())

    def test_config_refusals(self):
        with self.assertRaises(ConfigError):
            load_creds(self.root / "missing")
        bad = self.root / "badcreds"
        bad.write_text(f"{USER}:{PASS}\n", encoding="utf-8")
        os.chmod(bad, 0o644)
        with self.assertRaises(ConfigError):
            load_creds(bad)
        os.chmod(bad, 0o600)
        bad.write_text("one\ntwo\n", encoding="utf-8")
        with self.assertRaises(ConfigError):
            load_creds(bad)
        bad.write_text("nocolon\n", encoding="utf-8")
        with self.assertRaises(ConfigError):
            load_creds(bad)
        with self.assertRaises(ConfigError):
            load_kiosk_token({"WATCHPOST_KIOSK_TOKEN": "short"})
        self.assertIsNone(load_kiosk_token({}))
        tokfile = self.root / "ktok"
        tokfile.write_text(TOKEN + "\n", encoding="utf-8")
        self.assertEqual(load_kiosk_token({"WATCHPOST_KIOSK_TOKEN_FILE": str(tokfile)}), TOKEN)

    def test_no_kiosk_configured(self):
        server = create_server(self.root, port=0, creds_path=self.creds, env={})
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", f"/wall?kiosk={TOKEN}")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
            conn.close()
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
