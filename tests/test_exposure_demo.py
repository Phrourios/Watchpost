"""Demo exposure seeding tests: deterministic snapshots, board flow, CLI."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tools import demo_data
from watchpost.aggregate import build, parse_now
from watchpost.exposure import load_exposure_config, snapshot_path

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


class TestExposureDemo(unittest.TestCase):
    def test_demo_board_exposure_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            wall_text = (root / "data" / "wall.json").read_text()

            summary = board["exposure_summary"]
            self.assertEqual(board["exposure"]["configured"], True)
            self.assertTrue(board["exposure"]["snapshot_id"].startswith("EXP-"))
            self.assertEqual(summary, board["exposure"]["summary"])
            # Required demo signals.
            self.assertGreaterEqual(summary["new_ct"], 1)
            self.assertGreaterEqual(summary["dns_changes"], 1)
            self.assertGreaterEqual(summary["header_changes"], 1)
            self.assertGreaterEqual(summary["asn_changes"], 1)
            self.assertGreaterEqual(summary["findings"], 3)
            self.assertGreaterEqual(summary["certs_expiring"], 1)
            self.assertGreaterEqual(summary["certs_expired"], 1)
            self.assertEqual(summary["certs_ok"], 1)
            self.assertEqual(summary["errors"], 0)
            # Target counts come from the demo config.
            self.assertEqual((summary["domains"], summary["ips"], summary["asns"],
                              summary["certs"], summary["endpoints"]), (2, 1, 1, 3, 2))

            report = board["exposure"]
            # DNS: portal gained 203.0.113.11, PTR for the config IP is present.
            portal_dns = report["dns"]["portal.example.invalid"]
            self.assertIn("203.0.113.11", portal_dns["a"])
            self.assertEqual(portal_dns["changes"]["a"]["added"], ["203.0.113.11"])
            self.assertIn("203.0.113.10", report["dns"])
            self.assertTrue(report["dns"]["203.0.113.10"]["ptr"])
            # CT: one new certificate on portal, none on vpn.
            self.assertEqual(report["ct"]["portal.example.invalid"]["new_count"], 1)
            self.assertEqual(report["ct"]["vpn.example.invalid"]["new_count"], 0)
            self.assertEqual(report["ct"]["portal.example.invalid"]["removed"], [])
            # HTTP: portal-web carries the full finding set and one header change.
            portal_http = report["http"]["portal-web"]
            portal_ids = {f["id"] for f in portal_http["findings"]}
            for finding in ("missing_hsts", "missing_csp", "cors_wildcard",
                            "exposed_server_banner", "x_powered_by", "insecure_cookie"):
                self.assertIn(finding, portal_ids)
            self.assertTrue(portal_http["set_cookie_insecure"])
            self.assertEqual(len(portal_http["changes"]), 1)
            self.assertEqual(portal_http["changes"][0]["header"], "server")
            self.assertEqual(portal_http["changes"][0]["before"], "demo-web/0.9")
            self.assertEqual(portal_http["changes"][0]["after"], "demo-web/1.0")
            # vpn-web is secure-ish: HSTS present, CSP missing.
            vpn_ids = {f["id"] for f in report["http"]["vpn-web"]["findings"]}
            self.assertNotIn("missing_hsts", vpn_ids)
            self.assertIn("missing_csp", vpn_ids)
            # TLS statuses and stored day counts.
            self.assertEqual(report["tls"]["portal-tls"]["status"], "ok")
            self.assertEqual(report["tls"]["portal-tls"]["days_remaining"], 180)
            self.assertEqual(report["tls"]["vpn-tls"]["status"], "expiring")
            self.assertEqual(report["tls"]["vpn-tls"]["days_remaining"], 12)
            self.assertEqual(report["tls"]["legacy-tls"]["status"], "expired")
            self.assertEqual(report["tls"]["legacy-tls"]["days_remaining"], -2)
            # ASN prefix addition.
            asn = report["asn"]["AS64512"]
            self.assertIn("192.0.2.0/24", asn["prefixes"])
            self.assertEqual(asn["changes"]["added"], ["192.0.2.0/24"])
            # Change row types cover the demo signals.
            types = {row["type"] for row in report["changes"]}
            self.assertTrue({"dns_change", "header_change", "asn_change", "ct_new"} <= types)
            # Wall stays free of exposure keys, targets and certificate values.
            for token in ('"exposure"', '"exposure_summary"', "203.0.113.10",
                          "203.0.113.11", "portal-tls", "vpn-tls", "legacy-tls",
                          "demo-ct-portal-new", "sha256:", "AS64512",
                          "portal.example.invalid", "vpn.example.invalid"):
                self.assertNotIn(token, wall_text, token)

    def test_demo_board_verify_and_enrich_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            wall_text = (root / "data" / "wall.json").read_text()

            # VERIFY: two declared targets, drift across every change type.
            verify = board["verify"]
            summary = board["verify_summary"]
            self.assertTrue(verify["configured"])
            self.assertTrue(verify["run_id"].startswith("VER-"))
            self.assertTrue(verify["previous_run_id"].startswith("VER-"))
            self.assertEqual(summary["targets"], 2)
            self.assertGreaterEqual(summary["changes"], 4)
            self.assertGreaterEqual(summary["findings"], 3)
            change_types = {row["type"] for row in verify["changes"]}
            for expected in ("port_state_change", "cert_status_change",
                             "header_change", "reachability_change"):
                self.assertIn(expected, change_types)

            # ENRICH: the demo CVEs carry cached EPSS and exploit data.
            enrich = board["enrich"]
            esum = board["enrich_summary"]
            self.assertEqual(esum["cves"], 4)
            self.assertEqual(esum["tracked"], 4)
            self.assertEqual(esum["with_exploits"], 2)
            by_cve = {entry["cve"]: entry for entry in enrich["entries"]}
            self.assertAlmostEqual(by_cve["CVE-2021-44228"]["epss"]["score"], 0.9999)
            self.assertEqual(by_cve["CVE-2021-44228"]["exploits"]["verified_count"], 1)

            # The wall allowlist keeps the verify and enrich payloads out.
            for token in ('"verify"', '"enrich"'):
                self.assertNotIn(token, wall_text, token)

            # Determinism: regenerating at the same --now rewrites identical runs.
            runs_path = root / "data" / "verify" / "observations.jsonl"
            first = runs_path.read_bytes()
            demo_data.generate(root, parse_now(NOW), seed=1)
            self.assertEqual(runs_path.read_bytes(), first)

    def test_demo_snapshot_determinism_and_config_preservation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            demo_data.generate(root, parse_now(NOW), seed=1)
            first = snapshot_path(root).read_bytes()
            self.assertEqual(len(first.splitlines()), 2)
            demo_data.generate(root, parse_now(NOW), seed=1)
            self.assertEqual(snapshot_path(root).read_bytes(), first)
            # Operator config edits survive a rerun.
            config = root / "feeds" / "exposure.json"
            config.write_text('{"domains": ["kept.example.invalid"], "auto_probe": false}',
                              encoding="utf-8")
            demo_data.generate(root, parse_now(NOW), seed=1)
            self.assertEqual(
                config.read_text(),
                '{"domains": ["kept.example.invalid"], "auto_probe": false}')
            # A later --now refreshes the snapshot timestamps.
            demo_data.generate(root, parse_now("2026-12-24T00:00:00Z"), seed=1)
            self.assertNotEqual(snapshot_path(root).read_bytes(), first)

    def test_committed_config_matches_generator(self):
        committed = (REPO / "feeds" / "exposure.json").read_text(encoding="utf-8")
        self.assertEqual(committed, demo_data.SEED_EXPOSURE)
        config = load_exposure_config(REPO)
        self.assertTrue(config["configured"])
        self.assertEqual(config["domains"], ["portal.example.invalid", "vpn.example.invalid"])
        self.assertEqual(config["ips"], ["203.0.113.10"])
        self.assertEqual(config["asns"], ["AS64512"])
        self.assertEqual([cert["id"] for cert in config["certs"]],
                         ["legacy-tls", "portal-tls", "vpn-tls"])
        self.assertEqual([endpoint["id"] for endpoint in config["endpoints"]],
                         ["portal-web", "vpn-web"])
        self.assertFalse(config["auto_probe"])
        self.assertEqual(config["thresholds"], {"cert_expiry_days": 30, "ct_max_entries": 200})

    def test_cli_status_json_on_demo_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            result = subprocess.run(
                [sys.executable, str(REPO / "tools" / "exposure.py"), "status",
                 "--root", str(root), "--now", NOW, "--json"],
                capture_output=True, text=True, cwd=str(REPO))
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(result.stdout)
            self.assertTrue(report["configured"])
            self.assertTrue(report["snapshot_id"].startswith("EXP-"))
            self.assertGreaterEqual(report["summary"]["new_ct"], 1)
            self.assertEqual(report["summary"]["certs_expired"], 1)
            # An empty root reports the unconfigured state instead of failing.
            with tempfile.TemporaryDirectory() as empty:
                empty_root = Path(empty)
                (empty_root / "feeds").mkdir()
                result = subprocess.run(
                    [sys.executable, str(REPO / "tools" / "exposure.py"), "status",
                     "--root", str(empty_root), "--json"],
                    capture_output=True, text=True, cwd=str(REPO))
                self.assertEqual(result.returncode, 0, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["configured"])
                self.assertEqual(report["snapshot_id"], "")


if __name__ == "__main__":
    unittest.main()