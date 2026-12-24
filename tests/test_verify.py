"""Config, probe, drift and CLI tests for watchpost.verify (offline)."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

from watchpost.verify import (
    VerifyError,
    analyze_verify,
    collect_and_save,
    collect_observation,
    config_template,
    empty_verify_config,
    load_latest_runs,
    load_runs,
    load_verify_config,
    normalize_run,
    save_run,
    verify_report,
    verify_run_id,
)
from tools import demo_data

TOOLS_PATH = Path(__file__).resolve().parent.parent / "tools" / "verify.py"
REPO = Path(__file__).resolve().parent.parent


def write_config(root: Path, obj) -> None:
    path = root / "feeds" / "verify.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj), encoding="utf-8")


def port_open(port: int) -> dict:
    return {"port": port, "state": "open", "detail": ""}


def port_closed(port: int) -> dict:
    return {"port": port, "state": "closed", "detail": "ConnectionRefusedError"}


def tls_ok(not_after: str = "2030-01-01T00:00:00Z") -> dict:
    return {"host": "h", "port": 443, "fingerprint": "sha256:aa", "subject": "CN=test",
            "issuer": "CN=Test CA", "not_before": "2025-01-01T00:00:00Z",
            "not_after": not_after, "error": None}


def tls_err(error: str = "timeout") -> dict:
    return {"host": "h", "port": 443, "fingerprint": "", "subject": "", "issuer": "",
            "not_before": None, "not_after": None, "error": error}


def http_ok(url: str, status: int = 200, headers: dict | None = None) -> dict:
    return {"url": url, "status": status, "headers": headers or {},
            "set_cookie_insecure": False, "error": None}


def http_err(url: str, error: str = "timeout") -> dict:
    return {"url": url, "status": None, "headers": {},
            "set_cookie_insecure": False, "error": error}


class FakeProbes:
    """Deterministic probe stand-in; defaults fail every probe."""

    def __init__(self, ports: dict | None = None, tls: dict | None = None,
                 http: dict | None = None):
        # Attribute names must not shadow the probe method names.
        self.port_map = ports or {}
        self.tls_map = tls or {}
        self.http_map = http or {}

    def tcp(self, host: str, port: int) -> dict:
        return self.port_map.get((host, port), port_closed(port))

    def tls(self, host: str, port: int) -> dict:
        return self.tls_map.get((host, port), tls_err())

    def http(self, url: str) -> dict:
        return self.http_map.get(url, http_err(url))


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_missing_file_returns_empty_config(self):
        config = load_verify_config(self.root)
        self.assertEqual(config, empty_verify_config())
        self.assertFalse(config["configured"])

    def test_empty_object_is_unconfigured(self):
        write_config(self.root, {})
        config = load_verify_config(self.root)
        self.assertFalse(config["configured"])
        self.assertEqual(config["targets"], [])
        self.assertEqual(config["thresholds"]["cert_expiry_days"], 30)

    def test_targets_sorted_and_ports_normalized(self):
        write_config(self.root, {"targets": [
            {"id": "zeta", "host": "Example.COM", "ports": [443, 80, 80]},
            {"id": "alpha", "host": "192.0.2.10", "ports": [22]},
        ]})
        config = load_verify_config(self.root)
        self.assertTrue(config["configured"])
        self.assertEqual([t["id"] for t in config["targets"]], ["alpha", "zeta"])
        self.assertEqual(config["targets"][0]["ports"], [22])
        self.assertEqual(config["targets"][1]["host"], "example.com")
        self.assertEqual(config["targets"][1]["ports"], [80, 443])

    def test_duplicate_target_id_rejected(self):
        write_config(self.root, {"targets": [
            {"id": "same", "host": "192.0.2.1", "ports": [80]},
            {"id": "same", "host": "192.0.2.2", "ports": [80]},
        ]})
        with self.assertRaises(VerifyError):
            load_verify_config(self.root)

    def test_bad_target_rejected(self):
        for target in ({"id": "Bad Id", "host": "192.0.2.1"},
                       {"id": "ok", "host": "http://192.0.2.1"},
                       {"id": "ok", "host": "192.0.2.1", "ports": [0]},
                       {"id": "ok", "host": "192.0.2.1", "ports": "80"},
                       {"id": "ok", "host": "192.0.2.1", "tls": "yes"},
                       {"id": "ok", "host": "192.0.2.1", "surprise": 1}):
            write_config(self.root, {"targets": [target]})
            with self.assertRaises(VerifyError):
                load_verify_config(self.root)

    def test_unknown_top_level_key_rejected(self):
        write_config(self.root, {"targets": [], "ips": ["192.0.2.1"]})
        with self.assertRaises(VerifyError):
            load_verify_config(self.root)

    def test_thresholds_validated(self):
        write_config(self.root, {"thresholds": {"cert_expiry_days": 0}})
        with self.assertRaises(VerifyError):
            load_verify_config(self.root)
        write_config(self.root, {"thresholds": {"probe_timeout_seconds": 99}})
        with self.assertRaises(VerifyError):
            load_verify_config(self.root)
        write_config(self.root, {"thresholds": {"surprise": 1}})
        with self.assertRaises(VerifyError):
            load_verify_config(self.root)

    def test_template_is_a_valid_config(self):
        template = config_template()
        path = self.root / "feeds" / "verify.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(template), encoding="utf-8")
        config = load_verify_config(self.root)
        self.assertTrue(config["configured"])
        self.assertEqual([t["id"] for t in config["targets"]], ["db-internal", "edge-web"])

    def test_committed_config_matches_generator(self):
        committed = (REPO / "feeds" / "verify.json").read_text(encoding="utf-8")
        self.assertEqual(committed, demo_data.SEED_VERIFY)
        config = load_verify_config(REPO)
        self.assertTrue(config["configured"])
        self.assertEqual([t["id"] for t in config["targets"]],
                         ["db-internal", "portal-web"])
        self.assertEqual(config["thresholds"]["cert_expiry_days"], 30)


class NormalizeTests(unittest.TestCase):
    def test_run_id_is_content_addressed(self):
        run = {"id": "", "observed_at": "2026-12-23T22:00:00Z", "results": []}
        first = verify_run_id(run)
        self.assertRegex(first, r"^VER-[0-9a-f]{12}$")
        self.assertEqual(first, verify_run_id(dict(run)))
        run["observed_at"] = "2026-12-23T23:00:00Z"
        self.assertNotEqual(first, verify_run_id(run))

    def test_round_trip_preserves_payload(self):
        run = {
            "id": "VER-" + "0123456789ab",
            "observed_at": "2026-12-23T22:00:00Z",
            "results": [{"target_id": "edge", "host": "192.0.2.1",
                         "ports": [port_open(443)],
                         "tls": {"port": 443, "status": "ok",
                                 "fingerprint": "sha256:aa", "issuer": "CN=Test",
                                 "not_after": "2030-01-01T00:00:00Z",
                                 "days_remaining": 1000, "error": ""},
                         "http": [{"url": "https://192.0.2.1/", "status": 200,
                                   "headers": {"Server": "nginx"},
                                   "set_cookie_insecure": False, "error": ""}]}],
        }
        normalized = normalize_run(run)
        self.assertEqual(normalized["id"], run["id"])
        self.assertEqual(normalized["results"][0]["ports"][0]["state"], "open")
        self.assertEqual(normalized["results"][0]["tls"]["status"], "ok")

    def test_bad_id_rejected(self):
        with self.assertRaises(VerifyError):
            normalize_run({"id": "run1", "observed_at": "2026-12-23T22:00:00Z"})

    def test_missing_observed_at_rejected(self):
        with self.assertRaises(VerifyError):
            normalize_run({"id": "VER-" + "0123456789ab"})

    def test_bad_observed_at_rejected(self):
        with self.assertRaises(VerifyError):
            normalize_run({"id": "VER-" + "0123456789ab",
                           "observed_at": "not-a-time"})


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def _run(self, observed_at: str) -> dict:
        run = {"id": "", "observed_at": observed_at,
               "results": [{"target_id": "t", "host": "192.0.2.1",
                            "ports": [port_open(443)],
                            "tls": {"port": None, "status": "none",
                                    "fingerprint": "", "issuer": "",
                                    "not_after": None, "days_remaining": None,
                                    "error": ""},
                            "http": []}]}
        run["id"] = verify_run_id(run)
        return run

    def test_save_dedupes_and_keeps_newest(self):
        for index in range(55):
            save_run(self.root, self._run(f"2026-12-{index % 9 + 1:02d}"
                                          f"T{index % 24:02d}:00:00Z"))
        runs = load_runs(self.root)
        self.assertLessEqual(len(runs), 50)
        latest = load_latest_runs(self.root, 1)
        self.assertEqual(len(latest), 1)

    def test_corrupt_lines_skipped(self):
        path = self.root / "data" / "verify" / "observations.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text("{not json\n" + json.dumps(self._run("2026-12-23T22:00:00Z"))
                        + "\n", encoding="utf-8")
        runs = load_runs(self.root)
        self.assertEqual(len(runs), 1)


class CollectTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_collect_observation_records_every_probe(self):
        config = {"configured": True,
                  "targets": [{"id": "edge", "host": "192.0.2.1", "ports": [443],
                               "tls": True, "http": True}],
                  "thresholds": {"cert_expiry_days": 30,
                                 "probe_timeout_seconds": 2.0}}
        probes = FakeProbes(ports={("192.0.2.1", 443): port_open(443)},
                            tls={("192.0.2.1", 443): tls_ok()},
                            http={"https://192.0.2.1/": http_ok(
                                "https://192.0.2.1/", 200, {"Server": "nginx"}),
                                "http://192.0.2.1/": http_err("http://192.0.2.1/")})
        run = collect_observation(config, "2026-12-23T22:00:00Z", probes=probes)
        self.assertRegex(run["id"], r"^VER-[0-9a-f]{12}$")
        result = run["results"][0]
        self.assertEqual(result["ports"][0]["state"], "open")
        self.assertEqual(result["tls"]["status"], "ok")
        self.assertEqual(len(result["http"]), 2)

    def test_expired_certificate_is_marked(self):
        config = {"configured": True,
                  "targets": [{"id": "edge", "host": "192.0.2.1", "ports": [443],
                               "tls": True, "http": False}],
                  "thresholds": {"cert_expiry_days": 30,
                                 "probe_timeout_seconds": 2.0}}
        probes = FakeProbes(ports={("192.0.2.1", 443): port_open(443)},
                            tls={("192.0.2.1", 443): tls_ok(
                                not_after="2020-01-01T00:00:00Z")})
        run = collect_observation(config, "2026-12-23T22:00:00Z", probes=probes)
        self.assertEqual(run["results"][0]["tls"]["status"], "expired")

    def test_target_without_ports_judges_reachability_by_http(self):
        config = {"configured": True,
                  "targets": [{"id": "api", "host": "192.0.2.10", "ports": [],
                               "tls": False, "http": True}],
                  "thresholds": {"cert_expiry_days": 30,
                                 "probe_timeout_seconds": 2.0}}
        probes = FakeProbes(http={"https://192.0.2.10/": http_ok(
            "https://192.0.2.10/", 200),
            "http://192.0.2.10/": http_ok("http://192.0.2.10/", 200)})
        run = collect_observation(config, "2026-12-23T22:00:00Z", probes=probes)
        report = analyze_verify(config, run, None, now="2026-12-23T22:00:00Z")
        self.assertEqual(report["summary"]["targets_unreachable"], 0)
        self.assertEqual(report["summary"]["http_ok"], 2)
        self.assertEqual(report["findings"], [])

    def test_target_without_ports_and_failed_http_is_unreachable(self):
        config = {"configured": True,
                  "targets": [{"id": "api", "host": "192.0.2.10", "ports": [],
                               "tls": False, "http": True}],
                  "thresholds": {"cert_expiry_days": 30,
                                 "probe_timeout_seconds": 2.0}}
        probes = FakeProbes()
        run = collect_observation(config, "2026-12-23T22:00:00Z", probes=probes)
        report = analyze_verify(config, run, None, now="2026-12-23T22:00:00Z")
        self.assertEqual(report["summary"]["targets_unreachable"], 1)
        self.assertIn("all declared probes failed",
                      [row["detail"] for row in report["findings"]])

    def test_target_with_no_probes_is_unprobed_not_unreachable(self):
        config = {"configured": True,
                  "targets": [{"id": "bare", "host": "192.0.2.11", "ports": [],
                               "tls": False, "http": False}],
                  "thresholds": {"cert_expiry_days": 30,
                                 "probe_timeout_seconds": 2.0}}
        run = collect_observation(config, "2026-12-23T22:00:00Z", probes=FakeProbes())
        report = analyze_verify(config, run, None, now="2026-12-23T22:00:00Z")
        self.assertEqual(report["summary"]["targets_unreachable"], 0)
        self.assertEqual(report["findings"], [])

    def test_tls_only_target_with_readable_cert_is_reachable(self):
        config = {"configured": True,
                  "targets": [{"id": "cert", "host": "192.0.2.12", "ports": [],
                               "tls": True, "http": False}],
                  "thresholds": {"cert_expiry_days": 30,
                                 "probe_timeout_seconds": 2.0}}
        probes = FakeProbes(tls={("192.0.2.12", 443): tls_ok()})
        run = collect_observation(config, "2026-12-23T22:00:00Z", probes=probes)
        report = analyze_verify(config, run, None, now="2026-12-23T22:00:00Z")
        self.assertEqual(report["summary"]["targets_unreachable"], 0)
        self.assertEqual(report["summary"]["certs_ok"], 1)

    def test_collect_and_save_writes_and_reports(self):
        write_config(self.root, {"targets": [
            {"id": "edge", "host": "192.0.2.1", "ports": [443],
             "tls": True, "http": True}]})
        probes = FakeProbes(ports={("192.0.2.1", 443): port_open(443)},
                            tls={("192.0.2.1", 443): tls_ok()},
                            http={"https://192.0.2.1/": http_ok(
                                "https://192.0.2.1/", 200)})
        result = collect_and_save(self.root, now="2026-12-23T22:00:00Z",
                                  probes=probes)
        self.assertTrue(result["report"]["configured"])
        self.assertRegex(result["report"]["run_id"], r"^VER-")
        self.assertEqual(result["report"]["previous_run_id"], "")
        self.assertEqual(len(load_runs(self.root)), 1)

    def test_dry_run_writes_nothing(self):
        write_config(self.root, {"targets": [
            {"id": "edge", "host": "192.0.2.1", "ports": [443]}]})
        result = collect_and_save(self.root, now="2026-12-23T22:00:00Z",
                                  probes=FakeProbes(), dry_run=True)
        self.assertRegex(result["run"]["id"], r"^VER-")
        self.assertEqual(load_runs(self.root), [])

    def test_missing_config_raises(self):
        with self.assertRaises(VerifyError):
            collect_and_save(self.root, now="2026-12-23T22:00:00Z",
                             probes=FakeProbes())

    def test_second_run_reports_drift(self):
        write_config(self.root, {"targets": [
            {"id": "edge", "host": "192.0.2.1", "ports": [443],
             "tls": True, "http": True}]})
        healthy = FakeProbes(ports={("192.0.2.1", 443): port_open(443)},
                             tls={("192.0.2.1", 443): tls_ok()},
                             http={"https://192.0.2.1/": http_ok(
                                 "https://192.0.2.1/", 200, {"Server": "nginx"})})
        collect_and_save(self.root, now="2026-12-23T22:00:00Z", probes=healthy)
        # Every probe fails: port closed, cert unread, http unreachable.
        result = collect_and_save(self.root, now="2026-12-23T23:00:00Z",
                                  probes=FakeProbes())
        report = result["report"]
        self.assertNotEqual(report["previous_run_id"], "")
        types = {row["type"] for row in report["changes"]}
        self.assertIn("port_state_change", types)
        self.assertIn("reachability_change", types)
        self.assertIn("header_change", types)


class AnalyzeTests(unittest.TestCase):
    def test_none_run_reports_zeros(self):
        report = analyze_verify({"configured": True, "targets": []}, None, None,
                                now="2026-12-23T22:00:00Z")
        self.assertEqual(report["summary"]["targets"], 0)
        self.assertEqual(report["changes"], [])
        self.assertEqual(report["run_id"], "")

    def test_report_is_deterministic(self):
        config = {"configured": True,
                  "targets": [{"id": "edge", "host": "192.0.2.1", "ports": [443],
                               "tls": False, "http": False}],
                  "thresholds": {"cert_expiry_days": 30,
                                 "probe_timeout_seconds": 2.0}}
        run = normalize_run({
            "id": "VER-" + "0123456789ab",
            "observed_at": "2026-12-23T22:00:00Z",
            "results": [{"target_id": "edge", "host": "192.0.2.1",
                         "ports": [port_closed(443)],
                         "tls": {"port": None, "status": "none",
                                 "fingerprint": "", "issuer": "",
                                 "not_after": None, "days_remaining": None,
                                 "error": ""},
                         "http": []}],
        })
        first = analyze_verify(config, run, None, now="2026-12-23T22:00:00Z")
        second = analyze_verify(config, run, None, now="2026-12-23T22:00:00Z")
        self.assertEqual(json.dumps(first, sort_keys=True),
                         json.dumps(second, sort_keys=True))

    def test_inputs_are_not_mutated(self):
        config = {"configured": True, "targets": [], "thresholds": {}}
        run = normalize_run({
            "id": "VER-" + "0123456789ab",
            "observed_at": "2026-12-23T22:00:00Z",
            "results": [],
        })
        snapshot = json.dumps(run, sort_keys=True)
        analyze_verify(config, run, None, now="2026-12-23T22:00:00Z")
        self.assertEqual(json.dumps(run, sort_keys=True), snapshot)


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_unconfigured_root_reports_empty(self):
        report = verify_report(self.root, now="2026-12-23T22:00:00Z")
        self.assertFalse(report["configured"])
        self.assertEqual(report["run_id"], "")
        self.assertEqual(report["summary"]["targets"], 0)


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        spec = importlib.util.spec_from_file_location("watchpost_tools_verify",
                                                      TOOLS_PATH)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)

    def _run(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.tool.main(argv)
        return code, out.getvalue()

    def test_template_prints_valid_json(self):
        code, text = self._run(["template"])
        self.assertEqual(code, 0)
        json.loads(text)

    def test_status_json_on_empty_root(self):
        code, text = self._run(["status", "--root", str(self.root), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(text)
        self.assertFalse(payload["configured"])

    def test_collect_with_real_probes_on_localhost(self):
        # Localhost probes never leave the machine; any status is fine.
        write_config(self.root, {"targets": [
            {"id": "local", "host": "127.0.0.1", "ports": [1]}]})
        code, text = self._run(["collect", "--root", str(self.root), "--json",
                                "--now", "2026-12-23T22:00:00Z"])
        self.assertEqual(code, 0)
        payload = json.loads(text)
        self.assertRegex(payload["run_id"], r"^VER-")
        self.assertEqual(len(payload["results"]), 1)

    def test_status_without_config_exits_zero(self):
        code, text = self._run(["status", "--root", str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("configured: no", text)


if __name__ == "__main__":
    unittest.main()