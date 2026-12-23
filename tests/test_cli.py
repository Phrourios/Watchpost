"""End-to-end CLI smoke tests on a temporary root."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"


class TestCLI(unittest.TestCase):
    def test_fresh_root_demo_build_and_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "web").mkdir()
            for name in ("shell.html", "app.css", "app.js"):
                shutil.copyfile(REPO / "web" / name, root / "web" / name)
            demo = subprocess.run(
                [sys.executable, str(REPO / "tools" / "demo_data.py"), "--root", str(root), "--now", NOW],
                capture_output=True, text=True, cwd=str(REPO))
            self.assertEqual(demo.returncode, 0, demo.stderr)
            build = subprocess.run(
                [sys.executable, str(REPO / "board.py"), "--root", str(root), "--now", NOW],
                capture_output=True, text=True, cwd=str(REPO))
            self.assertEqual(build.returncode, 0, build.stderr)
            self.assertIn("items=", build.stdout)
            for rel in ("data/events.jsonl", "data/board.json", "data/wall.json",
                        "web/index.html", "web/wall.html"):
                p = root / rel
                self.assertTrue(p.exists(), rel)
                self.assertGreater(p.stat().st_size, 0, rel)
            board = json.loads((root / "data" / "board.json").read_text())
            wall = json.loads((root / "data" / "wall.json").read_text())
            self.assertGreater(len(board["items"]), 0)
            self.assertTrue(wall["wall"])
            self.assertNotIn("WPSENTINEL-7f3a9c", (root / "data" / "wall.json").read_text())
            self.assertNotIn("WPSENTINEL-7f3a9c", (root / "web" / "wall.html").read_text())
            import re
            for page in (root / "web" / "index.html", root / "web" / "wall.html"):
                text = page.read_text()
                self.assertIsNone(re.search(r'(?:src|href)\s*=\s*["\']https?://', text))
                self.assertIsNone(re.search(r'https?://(?:cdn|unpkg|fonts|googleapis|jsdelivr)', text))

            creds = root / "creds"
            creds.write_text("admin:secretpass\n", encoding="utf-8")
            creds.chmod(0o600)
            env = dict(**__import__("os").environ, WATCHPOST_CREDS=str(creds))
            proc = subprocess.Popen(
                [sys.executable, str(REPO / "server.py"), "--root", str(root), "--port", "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env, cwd=str(REPO))
            try:
                line = proc.stdout.readline().strip()
                self.assertTrue(line.startswith("watchpost serving http://127.0.0.1:"), line)
                url = line.split()[-1]
                port = int(url.rsplit(":", 1)[1])
                import base64
                import http.client
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
                conn.request("GET", "/")
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 401)
                token = base64.b64encode(b"admin:secretpass").decode()
                conn.request("GET", "/", headers={"Authorization": f"Basic {token}"})
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)
                self.assertIn(b"WATCHPOST", body)
                conn.close()
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                proc.stdout.close()
                proc.stderr.close()

    def test_generated_pages_ignored(self):
        ignore = (REPO / ".gitignore").read_text()
        self.assertIn("web/index.html", ignore)
        self.assertIn("web/wall.html", ignore)
        self.assertIn("data/", ignore)

    def test_compileall(self):
        res = subprocess.run(
            [sys.executable, "-m", "compileall", "-q", "board.py", "server.py", "tools",
             "watchpost", "tests"],
            cwd=str(REPO), capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
