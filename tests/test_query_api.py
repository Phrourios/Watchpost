"""Loopback server tests for the query API: /api/v1/query, /assets, /hits."""
from __future__ import annotations

import base64
import http.client
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path

from tests.test_query import make_board
from watchpost.httpd import create_server

TOKEN = "k" * 40
USER = "admin"
PASS = "correct-horse-battery"


class TestQueryApi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "web").mkdir()
        (self.root / "data").mkdir()
        script = "<script>window.WP_PAYLOAD = {};</script>"
        (self.root / "web" / "index.html").write_text(
            f"<!DOCTYPE html><html><head></head><body>{script}</body></html>",
            encoding="utf-8")
        (self.root / "web" / "wall.html").write_text(
            f"<!DOCTYPE html><html><head></head><body>WALL {script}</body></html>",
            encoding="utf-8")
        board = make_board()
        (self.root / "data" / "board.json").write_text(
            json.dumps(board), encoding="utf-8")
        self.creds = self.root / "creds"
        self.creds.write_text(f"{USER}:{PASS}\n", encoding="utf-8")
        os.chmod(self.creds, 0o600)
        self.server = create_server(self.root, port=0, creds_path=self.creds,
                                    kiosk_token=TOKEN)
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

    def auth(self):
        token = base64.b64encode(f"{USER}:{PASS}".encode()).decode()
        return {"Authorization": f"Basic {token}"}

    def get_json(self, path, headers=None):
        status, resp_headers, body = self.request("GET", path, headers=headers)
        return status, resp_headers, json.loads(body)

    # --- auth -----------------------------------------------------------

    def test_query_requires_auth(self):
        status, headers, payload = self.get_json("/api/v1/query?q=edge")
        self.assertEqual(status, 401)
        self.assertEqual(payload["error"], "unauthorized")
        self.assertIn("Basic", headers.get("www-authenticate", ""))

    def test_kiosk_cookie_does_not_grant_api_access(self):
        status, headers, payload = self.get_json(
            "/api/v1/query?q=edge", headers={"Cookie": f"wp_kiosk={TOKEN}"})
        self.assertEqual(status, 401)

    # --- /api/v1/query --------------------------------------------------

    def test_query_ok(self):
        status, headers, payload = self.get_json("/api/v1/query?q=auth+bypass",
                                                 headers=self.auth())
        self.assertEqual(status, 200)
        self.assertTrue(headers["content-type"].startswith("application/json"))
        self.assertEqual(payload["api"], "watchpost-query/1")
        self.assertEqual(payload["generated_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(payload["node"], "POST-01")
        self.assertEqual(payload["build"], 3)
        self.assertEqual(payload["query"], "auth bypass")
        self.assertEqual(payload["tokens"], ["auth", "bypass"])
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["results"][0]["id"], "CVE-2026-11002")

    def test_query_limit_param(self):
        status, headers, payload = self.get_json(
            "/api/v1/query?q=edge&limit=1", headers=self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(payload["limit"], 1)

    def test_query_missing_q(self):
        status, headers, payload = self.get_json("/api/v1/query", headers=self.auth())
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"], "invalid_parameter")

    def test_query_bad_limit(self):
        for bad in ("abc", "0", "99999999999999999999"):
            status, headers, payload = self.get_json(
                f"/api/v1/query?q=edge&limit={bad}", headers=self.auth())
            self.assertEqual(status, 400, bad)
            self.assertEqual(payload["error"], "invalid_parameter")

    # --- /api/v1/assets/<id> --------------------------------------------

    def test_asset_report(self):
        status, headers, payload = self.get_json("/api/v1/assets/edge-gw-01",
                                                 headers=self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(payload["asset"]["id"], "edge-gw-01")
        self.assertEqual(payload["generated_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(payload["node"], "POST-01")
        self.assertEqual(payload["build"], 3)

    def test_asset_unknown_is_404(self):
        status, headers, payload = self.get_json("/api/v1/assets/does-not-exist",
                                                 headers=self.auth())
        self.assertEqual(status, 404)
        self.assertEqual(payload["error"], "not_found")

    def test_asset_bad_slug_and_traversal(self):
        for bad in ("..%2Fsecret", "A%20B", "x" * 65):
            status, headers, payload = self.get_json(f"/api/v1/assets/{bad}",
                                                     headers=self.auth())
            self.assertEqual(status, 404, bad)

    # --- /api/v1/hits ----------------------------------------------------

    def test_hits_envelope(self):
        status, headers, payload = self.get_json("/api/v1/hits", headers=self.auth())
        self.assertEqual(status, 200)
        self.assertEqual(payload["api"], "watchpost-hits/1")
        self.assertEqual(payload["node"], "POST-01")
        self.assertEqual(payload["build"], 3)
        self.assertEqual(len(payload["results"]), 2)

    def test_hits_kev_filter(self):
        status, headers, payload = self.get_json("/api/v1/hits?kev=1",
                                                 headers=self.auth())
        self.assertEqual(status, 200)
        ids = [row["id"] for row in payload["results"]]
        self.assertEqual(ids, ["CVE-2026-11002"])
        for row in payload["results"]:
            self.assertTrue(row["is_kev"])

    def test_hits_bad_kev_value(self):
        status, headers, payload = self.get_json("/api/v1/hits?kev=maybe",
                                                 headers=self.auth())
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"], "invalid_parameter")

    # --- misc ------------------------------------------------------------

    def test_unknown_api_endpoint(self):
        status, headers, payload = self.get_json("/api/v1/nope", headers=self.auth())
        self.assertEqual(status, 404)
        self.assertEqual(payload["api"], "watchpost-api/1")
        self.assertEqual(payload["error"], "not_found")


if __name__ == "__main__":
    unittest.main()