"""Feature 6: one-command guided demo. Offline tests on temp dirs only."""
from __future__ import annotations

import base64
import contextlib
import http.client
import io
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"

from watchpost.aggregate import parse_now  # noqa: E402
from watchpost.demo import (prepare_demo, run_demo, tour_text,  # noqa: E402
                            write_demo_creds)


def tree_snapshot(root: Path) -> dict:
    """Map of relative path -> (size, mtime_ns) for files, None for dirs."""
    if not root.exists():
        return {}
    out = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        if path.is_file():
            st = path.stat()
            out[rel] = (st.st_size, st.st_mtime_ns)
        else:
            out[rel] = None
    return out


class TestDemoModule(unittest.TestCase):
    def test_prepare_demo_builds_tour_source_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_root = Path(tmp) / "demo board"  # spaces on purpose
            before = {name: tree_snapshot(REPO / name)
                      for name in ("feeds", "web", "tools", "data")}
            board = prepare_demo(REPO, demo_root, parse_now(NOW))
            self.assertEqual(before, {name: tree_snapshot(REPO / name)
                                      for name in ("feeds", "web", "tools", "data")})
            for rel in ("web/shell.html", "web/app.css", "web/app.js", "web/index.html",
                        "data/board.json", "data/exposure/snapshots.jsonl",
                        "feeds/exposure.json", "feeds/engagements/edge-exercise.json"):
                self.assertTrue((demo_root / rel).is_file(), rel)
            tour = tour_text(board)
            hits = board["hit_summary"]
            self.assertIn(f"{hits['total']} hits", tour)
            self.assertIn(f"{hits['kev']} KEV", tour)
            self.assertIn(f"{hits['matched_assets']} matched assets", tour)
            self.assertIn(f"{hits['critical_assets']} critical assets", tour)
            self.assertIn(board["hit_summary"]["top_title"], tour)
            exposure = board["exposure_summary"]
            self.assertIn(f"New CT certificates: {exposure['new_ct']}", tour)
            self.assertIn(f"DNS changes: {exposure['dns_changes']}", tour)
            self.assertIn(f"header findings: {exposure['findings']}", tour)
            self.assertIn(f"{exposure['certs_expiring']} expiring", tour)
            self.assertIn(f"{exposure['certs_expired']} expired", tour)
            engagements = board["engagement_summary"]
            self.assertIn(f"Would have missed {engagements['missed']} of"
                          f" {engagements['ttp_uses']} TTP uses", tour)
            self.assertIn('./bin/watchpost query "kev openssl"', tour)
            self.assertIn("./bin/watchpost asset edge-gw-01 --blast", tour)
            self.assertIn("python3 tools/notify.py --root <demo> --dry-run", tour)
            self.assertIn("python3 tools/exposure.py status --root <demo>", tour)
            self.assertLessEqual(len(tour.splitlines()), 45)
            self.assertNotIn("\u2014", tour)

    def test_prepare_demo_reuses_existing_demo_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_root = Path(tmp) / "demo"
            board1 = prepare_demo(REPO, demo_root, parse_now(NOW))
            board2 = prepare_demo(REPO, demo_root, parse_now(NOW))
            # Refreshing reuses the directory; the build number increments and
            # the deterministic demo data stays identical.
            self.assertEqual(board2["build"], board1["build"] + 1)
            self.assertEqual(board1["hit_summary"], board2["hit_summary"])
            self.assertTrue((demo_root / "data" / "board.json").is_file())

    def test_prepare_demo_refuses_source_root(self):
        # demo_root == source_root would copy the web shell onto itself and
        # overwrite repo feeds/data, so prepare_demo must refuse it.
        with self.assertRaises(ValueError) as ctx:
            prepare_demo(REPO, REPO, parse_now(NOW))
        self.assertIn("must not be the repository root", str(ctx.exception))

    def test_write_demo_creds(self):
        with tempfile.TemporaryDirectory() as tmp:
            user, password, path = write_demo_creds(Path(tmp))
            self.assertEqual(user, "demo")
            self.assertGreaterEqual(len(password), 16)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(path.read_text(encoding="utf-8"), f"demo:{password}\n")

    def test_run_demo_no_serve(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_root = Path(tmp) / "demo"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = run_demo(REPO, demo_root, now=NOW, serve=False)
            out = buf.getvalue()
            self.assertEqual(code, 0)
            self.assertIn("WATCHPOST DEMO - 5-MINUTE TOUR", out)
            creds = demo_root / "demo.creds"
            self.assertTrue(creds.is_file())
            self.assertEqual(stat.S_IMODE(creds.stat().st_mode), 0o600)
            user, _, password = creds.read_text(encoding="utf-8").strip().partition(":")
            self.assertEqual(user, "demo")
            self.assertTrue(password)
            self.assertNotIn(password, out)
            self.assertIn(str(creds), out)
            self.assertIn(f"WATCHPOST_CREDS={creds} python3 server.py --root {demo_root}",
                          out)


class TestDemoCLI(unittest.TestCase):
    def run_board(self, args: list[str], timeout: int = 180) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(REPO / "board.py"), *args],
            capture_output=True, text=True, cwd=str(REPO), timeout=timeout)

    def test_cli_no_serve(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_dir = Path(tmp) / "demo board"
            result = self.run_board(["--demo", "--no-serve", "--demo-dir",
                                     str(demo_dir), "--now", NOW])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("WATCHPOST DEMO - 5-MINUTE TOUR", result.stdout)
            self.assertIn("Would have missed", result.stdout)
            for rel in ("web/index.html", "web/wall.html", "data/board.json",
                        "data/exposure/snapshots.jsonl",
                        "feeds/engagements/edge-exercise.json", "demo.creds"):
                self.assertTrue((demo_dir / rel).is_file(), rel)
            board = json.loads((demo_dir / "data" / "board.json").read_text())
            self.assertIn(board["hit_summary"]["top_title"], result.stdout)
            self.assertFalse((REPO / ".watchpost-demo").exists())
            self.assertNotIn("Traceback", result.stderr)

    def test_cli_serve_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo_dir = Path(tmp) / "demo"
            proc = subprocess.Popen(
                [sys.executable, str(REPO / "board.py"), "--demo",
                 "--demo-dir", str(demo_dir), "--now", NOW, "--port", "0"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=str(REPO))
            err = ""
            try:
                banner = None
                while True:
                    line = proc.stdout.readline()
                    if not line:
                        break
                    if line.startswith("watchpost demo serving"):
                        banner = line.strip()
                        break
                self.assertIsNotNone(banner, "no banner; stderr: " + err)
                port = int(banner.rsplit(":", 1)[1])
                login = proc.stdout.readline().strip()
                self.assertTrue(login.startswith("demo login: demo / "), login)
                password = login.split(" / ", 1)[1]
                self.assertTrue(password)
                self.assertEqual(proc.stdout.readline().strip(), "press Ctrl-C to stop")
                self.assertEqual(proc.stdout.readline().strip(), f"demo data: {demo_dir}")
                auth = base64.b64encode(f"demo:{password}".encode()).decode()
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                conn.request("GET", "/", headers={"Authorization": f"Basic {auth}"})
                resp = conn.getresponse()
                body = resp.read().decode("utf-8", "replace")
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertIn("WATCHPOST", body)
                conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
                conn.request("GET", "/api/v1/hits",
                             headers={"Authorization": f"Basic {auth}"})
                resp = conn.getresponse()
                payload = json.loads(resp.read().decode("utf-8"))
                conn.close()
                self.assertEqual(resp.status, 200)
                self.assertEqual(payload["api"], "watchpost-hits/1")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
                if proc.stdout:
                    proc.stdout.close()
                if proc.stderr:
                    err = proc.stderr.read()
                    proc.stderr.close()
            self.assertIn(proc.returncode, (0, -15))
            self.assertNotIn("Traceback", err)

    def test_help_lists_demo_flags(self):
        result = self.run_board(["--help"])
        self.assertEqual(result.returncode, 0)
        for flag in ("--demo", "--demo-dir", "--no-serve", "--port"):
            self.assertIn(flag, result.stdout)

    def test_port_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_board(["--demo", "--no-serve", "--demo-dir", tmp,
                                     "--port", "70000"])
            self.assertEqual(result.returncode, 2)
            self.assertIn("--port", result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_invalid_now_clean_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_board(["--demo", "--no-serve", "--demo-dir", tmp,
                                     "--now", "not-a-date"])
            self.assertEqual(result.returncode, 1)
            self.assertTrue(result.stderr.startswith("board: error:"), result.stderr)
            self.assertNotIn("Traceback", result.stderr)

    def test_cli_demo_dir_source_root_refused(self):
        # --demo-dir pointing at the repository root must exit 1 cleanly and
        # leave every repo file untouched.
        before = {name: tree_snapshot(REPO / name)
                  for name in ("feeds", "web", "tools", "data")}
        result = self.run_board(["--demo", "--no-serve", "--demo-dir", str(REPO),
                                 "--now", NOW])
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertTrue(result.stderr.startswith("board: error:"), result.stderr)
        self.assertIn("must not be the repository root", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertEqual("", result.stdout)
        after = {name: tree_snapshot(REPO / name)
                 for name in ("feeds", "web", "tools", "data")}
        self.assertEqual(before, after)

    def test_readme_origin_preserved(self):
        text = (REPO / "README.md").read_text(encoding="utf-8")
        self.assertIn("## Origin", text)
        self.assertIn("Try it in one command", text)


if __name__ == "__main__":
    unittest.main()