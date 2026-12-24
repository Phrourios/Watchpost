"""Subprocess tests for bin/watchpost: local mode over a built demo root
and remote mode against a live loopback server."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BIN = REPO / "bin" / "watchpost"
NOW = "2026-12-23T12:00:00Z"
USER = "cliuser"
PASS = "cli-pass-123"

sys.path.insert(0, str(REPO))

from tools import demo_data  # noqa: E402
from watchpost.aggregate import build, parse_now  # noqa: E402
from watchpost.httpd import create_server  # noqa: E402


class CliTestBase(unittest.TestCase):
    """Builds one deterministic demo root for the whole class."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        web = cls.root / "web"
        web.mkdir()
        for name in ("shell.html", "app.css", "app.js"):
            shutil.copyfile(REPO / "web" / name, web / name)
        demo_data.generate(cls.root, parse_now(NOW), seed=7)
        build(cls.root, now=NOW)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_cli(self, *args, env=None):
        run_env = dict(os.environ)
        for key in ("WATCHPOST_USER", "WATCHPOST_PASS", "WATCHPOST_ROOT"):
            run_env.pop(key, None)
        if env:
            run_env.update(env)
        return subprocess.run(
            [sys.executable, str(BIN), *args],
            capture_output=True, text=True, cwd=REPO, env=run_env,
            timeout=60)

    def run_json(self, *args, env=None):
        proc = self.run_cli(*args, env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads(proc.stdout)


class TestLocalCli(CliTestBase):
    def test_bin_executable_and_compiles(self):
        self.assertTrue(os.access(BIN, os.X_OK))
        # The shebang entry point must work on its own.
        proc = subprocess.run(
            [str(BIN), "hits", "--limit", "1", "--root", str(self.root)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        compiled = subprocess.run(
            [sys.executable, "-m", "py_compile", str(BIN)],
            capture_output=True, text=True, timeout=60)
        self.assertEqual(compiled.returncode, 0, compiled.stderr)

    def test_query_json_envelope(self):
        # Seed 7 keeps this deterministic: exactly one KEV OpenSSL hit.
        payload = self.run_json("query", "kev", "openssl", "--json",
                                "--root", str(self.root))
        self.assertEqual(payload["api"], "watchpost-query/1")
        self.assertEqual(payload["generated_at"], NOW)
        self.assertEqual(payload["node"], "POST-01")
        self.assertEqual(payload["build"], 1)
        self.assertEqual(payload["query"], "kev openssl")
        self.assertEqual(payload["tokens"], ["kev", "openssl"])
        self.assertEqual(payload["total"], 1)
        hit = payload["results"][0]
        self.assertEqual(hit["id"], "CVE-2026-13001")
        self.assertTrue(hit["is_kev"])
        self.assertEqual(hit["matches"][0]["rule"], "cpe_match")
        for key in ("affected_count", "critical_affected", "max_depth",
                    "impacted"):
            self.assertIn(key, hit["blast_radius"])
        match = hit["matches"][0]
        for key in ("asset_id", "rule", "confidence", "evidence"):
            self.assertIn(key, match)

    def test_query_drops_stopwords(self):
        plain = self.run_json("query", "kev", "openssl", "--json",
                              "--root", str(self.root))
        padded = self.run_json("query", "kev", "matching", "openssl",
                               "--json", "--root", str(self.root))
        self.assertEqual(padded["tokens"], ["kev", "openssl"])
        self.assertEqual(padded["query"], "kev matching openssl")
        self.assertEqual(padded["total"], plain["total"])
        self.assertEqual([r["id"] for r in padded["results"]],
                         [r["id"] for r in plain["results"]])

    def test_asset_blast_json(self):
        payload = self.run_json("asset", "edge-gw-01", "--blast", "--json",
                                "--root", str(self.root))
        self.assertEqual(payload["api"], "watchpost-asset/1")
        self.assertEqual(payload["asset"]["id"], "edge-gw-01")
        self.assertIn("cpe:2.3:a:edge_vendor:edge_appliance:*:*:*:*:*:*:*:*",
                      payload["asset"]["cpes"])
        for key in ("affected_count", "critical_affected", "max_depth",
                    "impacted", "spofs"):
            self.assertIn(key, payload["blast"])
        self.assertIsInstance(payload["hits"], list)
        self.assertIsInstance(payload["attack_paths"], list)

    def test_asset_human_output(self):
        proc = self.run_cli("asset", "edge-gw-01", "--blast",
                            "--root", str(self.root))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("Edge Gateway 01 [edge-gw-01]", proc.stdout)
        self.assertIn("blast: affected=", proc.stdout)
        self.assertIn("cpe:2.3:a:edge_vendor", proc.stdout)
        self.assertIn("matched hits", proc.stdout)

    def test_hits_kev_json(self):
        payload = self.run_json("hits", "--kev", "--json",
                                "--root", str(self.root))
        self.assertEqual(payload["api"], "watchpost-hits/1")
        self.assertGreaterEqual(payload["summary"]["kev"], 1)
        self.assertTrue(payload["results"])
        self.assertTrue(all(hit["is_kev"] for hit in payload["results"]))

    def test_unknown_asset_exit_1(self):
        proc = self.run_cli("asset", "no-such-asset",
                            "--root", str(self.root))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("watchpost: error:", proc.stderr)
        self.assertIn("asset not found", proc.stderr)

    def test_bad_limit_exit_1(self):
        proc = self.run_cli("query", "openssl", "--limit", "0",
                            "--root", str(self.root))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("limit", proc.stderr)

    def test_empty_and_stopword_only_queries_exit_1(self):
        empty = self.run_cli("query", "", "--root", str(self.root))
        self.assertEqual(empty.returncode, 1)
        self.assertIn("empty query", empty.stderr)
        stop = self.run_cli("query", "the", "--root", str(self.root))
        self.assertEqual(stop.returncode, 1)
        self.assertIn("no searchable terms", stop.stderr)

    def test_argparse_misuse_exit_2(self):
        no_command = self.run_cli()
        self.assertEqual(no_command.returncode, 2)
        self.assertIn("usage:", no_command.stderr)
        no_terms = self.run_cli("query", "--root", str(self.root))
        self.assertEqual(no_terms.returncode, 2)
        unknown = self.run_cli("bogus")
        self.assertEqual(unknown.returncode, 2)


class TestRemoteCli(CliTestBase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.creds = cls.root / "creds"
        cls.creds.write_text(f"{USER}:{PASS}\n", encoding="utf-8")
        os.chmod(cls.creds, 0o600)
        cls.server = create_server(cls.root, port=0, creds_path=cls.creds,
                                   kiosk_token="k" * 40)
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        super().tearDownClass()

    def test_remote_query_with_credentials(self):
        payload = self.run_json("query", "kev", "openssl", "--json",
                                "--url", self.base,
                                env={"WATCHPOST_USER": USER,
                                     "WATCHPOST_PASS": PASS})
        self.assertEqual(payload["api"], "watchpost-query/1")
        self.assertEqual(payload["tokens"], ["kev", "openssl"])
        self.assertEqual(payload["total"], 1)
        self.assertEqual(payload["results"][0]["id"], "CVE-2026-13001")

    def test_remote_query_without_credentials_401(self):
        proc = self.run_cli("query", "kev", "openssl", "--json",
                            "--url", self.base)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("authentication required", proc.stderr)
        self.assertNotIn(PASS, proc.stdout)
        self.assertNotIn(PASS, proc.stderr)


if __name__ == "__main__":
    unittest.main()