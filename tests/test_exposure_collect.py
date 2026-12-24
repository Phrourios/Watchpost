"""Collector, fetcher, parser and CLI tests for Watchpost exposure (offline).

No test reaches an external host: fetchers are faked, and the default
``http_fetch`` runs against a loopback ``http.server`` on 127.0.0.1.
"""
from __future__ import annotations

import contextlib
import copy
import http.server
import importlib.util
import io
import json
import os
import ssl
import tempfile
import threading
import unittest
from pathlib import Path

from watchpost.exposure import (
    DEFAULT_THRESHOLDS,
    ExposureError,
    analyze_exposure,
    collect_and_save,
    collect_observation,
    load_exposure_config,
    load_snapshots,
    normalize_snapshot,
    snapshot_path,
)
from watchpost.exposure_net import (
    _decode_cert_der,
    http_fetch,
    parse_asn_payload,
    parse_cert_timestamp,
    parse_ct_payload,
)

FAKE_CONFIG = {
    "configured": True,
    "domains": ["example.com"],
    "ips": ["203.0.113.10"],
    "asns": ["AS64512"],
    "certs": [{"id": "vpn-tls", "host": "vpn.example.com", "port": 443}],
    "endpoints": [{"id": "portal", "url": "https://portal.example.com/"}],
    "auto_probe": True,
    "thresholds": {"cert_expiry_days": 30, "ct_max_entries": 200},
}

GOOD_HEADERS = {"strict-transport-security": "max-age=31536000"}


def make_fetchers(**overrides):
    """Fake fetchers covering every config target; override per test."""
    def dns(domain):
        return {"a": ["203.0.113.1"], "aaaa": ["2001:db8::1"], "error": None}

    def ptr(ip):
        return "web.example.com"

    def ct(domain):
        return {"entries": [{
            "id": "e1", "issuer_name": "Demo CA", "common_name": "*.example.com",
            "name_value": ["example.com"], "not_before": "2025-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z"}], "error": None}

    def http(url):
        return {"url": url, "status": 200, "headers": dict(GOOD_HEADERS),
                "set_cookie_insecure": False, "error": None}

    def tls(host, port):
        return {"host": host, "port": port, "fingerprint": "sha256:abcd",
                "subject": "CN=vpn.example.com", "issuer": "Demo CA",
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z", "error": None}

    def asn(asn):
        return {"prefixes": ["198.51.100.0/24"], "error": None}

    fetchers = {"dns": dns, "ptr": ptr, "ct": ct, "http": http, "tls": tls,
                "asn": asn}
    fetchers.update(overrides)
    return fetchers


def raising(*args, **kwargs):
    raise RuntimeError("token=secretvalue exploded https://user:pass@host/?q=1")


# ---------------------------------------------------------------- collectors

class CollectObservationTests(unittest.TestCase):
    def test_full_snapshot_from_fake_fetchers(self):
        snapshot = collect_observation(FAKE_CONFIG, "2026-02-01T00:00:00Z",
                                       fetchers=make_fetchers())
        self.assertRegex(snapshot["id"], r"^EXP-[0-9a-f]{12}$")
        self.assertEqual(snapshot["observed_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(snapshot["dns"]["example.com"]["a"], ["203.0.113.1"])
        self.assertEqual(snapshot["dns"]["example.com"]["aaaa"], ["2001:db8::1"])
        self.assertEqual(snapshot["dns"]["203.0.113.10"],
                         {"a": [], "aaaa": [],
                          "ptr": {"203.0.113.10": "web.example.com"},
                          "error": None})
        self.assertEqual(snapshot["ct"]["example.com"]["entries"][0]["id"], "e1")
        self.assertEqual(snapshot["http"]["portal"]["status"], 200)
        self.assertEqual(snapshot["http"]["portal"]["url"],
                         "https://portal.example.com/")
        self.assertEqual(snapshot["tls"]["vpn-tls"]["fingerprint"], "sha256:abcd")
        self.assertEqual(snapshot["tls"]["vpn-tls"]["port"], 443)
        self.assertEqual(snapshot["asns"]["AS64512"]["prefixes"],
                         ["198.51.100.0/24"])
        for section in ("dns", "ct", "http", "tls", "asns"):
            for row in snapshot[section].values():
                self.assertIsNone(row["error"])

    def test_single_target_errors_are_recorded_not_raised(self):
        fetchers = make_fetchers(dns=raising, ptr=raising, http=raising,
                                 asn=raising,
                                 ct=lambda domain: {"entries": [],
                                                    "error": "HTTPError:503"},
                                 tls=lambda host, port: {
                                     "host": host, "port": port,
                                     "fingerprint": "", "subject": "",
                                     "issuer": "", "not_before": None,
                                     "not_after": None,
                                     "error": "ConnectionRefusedError"})
        snapshot = collect_observation(FAKE_CONFIG, "2026-02-01T00:00:00Z",
                                       fetchers=fetchers)
        self.assertEqual(snapshot["dns"]["example.com"]["error"], "RuntimeError")
        self.assertEqual(snapshot["dns"]["203.0.113.10"]["error"], "RuntimeError")
        self.assertEqual(snapshot["http"]["portal"]["error"], "RuntimeError")
        self.assertEqual(snapshot["asns"]["AS64512"]["error"], "RuntimeError")
        self.assertEqual(snapshot["ct"]["example.com"]["error"], "HTTPError:503")
        self.assertEqual(snapshot["tls"]["vpn-tls"]["error"],
                         "ConnectionRefusedError")
        dumped = json.dumps(snapshot)
        self.assertNotIn("secretvalue", dumped)
        self.assertNotIn("exploded", dumped)
        self.assertNotIn("user:pass", dumped)
        self.assertIn("RuntimeError", dumped)

    def test_bad_observed_at_or_config_raises(self):
        with self.assertRaises(ExposureError):
            collect_observation(FAKE_CONFIG, "not-a-date",
                                fetchers=make_fetchers())
        with self.assertRaises(ExposureError):
            collect_observation({"domains": "example.com"},
                                "2026-02-01T00:00:00Z",
                                fetchers=make_fetchers())
        with self.assertRaises(ExposureError):
            collect_observation({"endpoints": ["portal"]},
                                "2026-02-01T00:00:00Z",
                                fetchers=make_fetchers())

    def test_ct_entries_capped_and_sorted(self):
        config = copy.deepcopy(FAKE_CONFIG)
        config["thresholds"]["ct_max_entries"] = 2

        def ct_many(domain):
            return {"entries": [
                {"id": "old", "not_after": "2026-06-01T00:00:00Z"},
                {"id": "null"},
                {"id": "newest", "not_after": "2027-06-01T00:00:00Z"},
            ], "error": None}

        snapshot = collect_observation(config, "2026-02-01T00:00:00Z",
                                       fetchers=make_fetchers(ct=ct_many))
        entries = snapshot["ct"]["example.com"]["entries"]
        self.assertEqual([entry["id"] for entry in entries], ["newest", "old"])


class CollectAndSaveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        (self.root / "feeds").mkdir(parents=True, exist_ok=True)
        (self.root / "feeds" / "exposure.json").write_text(json.dumps({
            "domains": ["example.com"], "auto_probe": False}),
            encoding="utf-8")

    def test_saves_and_diffs_against_previous(self):
        first = collect_and_save(self.root, now="2026-01-01T00:00:00Z",
                                 fetchers=make_fetchers())
        self.assertTrue(snapshot_path(self.root).exists())

        def dns_changed(domain):
            return {"a": ["203.0.113.2"], "aaaa": [], "error": None}

        second = collect_and_save(self.root, now="2026-02-01T00:00:00Z",
                                  fetchers=make_fetchers(dns=dns_changed))
        self.assertEqual(len(load_snapshots(self.root)), 2)
        report = second["report"]
        self.assertEqual(report["generated_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(report["snapshot_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(report["dns"]["example.com"]["changes"]["a"],
                         {"added": ["203.0.113.2"], "removed": ["203.0.113.1"]})
        self.assertEqual(second["snapshot"]["observed_at"], "2026-02-01T00:00:00Z")

    def test_dry_run_does_not_write(self):
        collect_and_save(self.root, now="2026-01-01T00:00:00Z",
                         fetchers=make_fetchers())

        def dns_changed(domain):
            return {"a": ["203.0.113.2"], "aaaa": [], "error": None}

        dry = collect_and_save(self.root, now="2026-02-01T00:00:00Z",
                               dry_run=True,
                               fetchers=make_fetchers(dns=dns_changed))
        self.assertEqual(len(load_snapshots(self.root)), 1)
        # The dry run still reports against the stored previous snapshot.
        self.assertEqual(
            dry["report"]["dns"]["example.com"]["changes"]["a"]["added"],
            ["203.0.113.2"])
        self.assertNotEqual(dry["snapshot"]["id"],
                            load_snapshots(self.root)[0]["id"])

    def test_missing_config_raises_exact_message(self):
        empty_root = Path(self.tmp.name) / "empty"
        empty_root.mkdir()
        with self.assertRaises(ExposureError) as caught:
            collect_and_save(empty_root, now="2026-01-01T00:00:00Z",
                             fetchers=make_fetchers())
        self.assertEqual(str(caught.exception),
                         "no exposure config: feeds/exposure.json")

    def test_now_defaults_to_utc_now(self):
        result = collect_and_save(self.root, fetchers=make_fetchers())
        observed = result["snapshot"]["observed_at"]
        self.assertRegex(observed, r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


# ---------------------------------------------------------------- parsers

class CtpayloadTests(unittest.TestCase):
    def test_normalizes_names_and_timestamps(self):
        entries = parse_ct_payload([{
            "issuer_name": " Demo CA ",
            "common_name": "example.com",
            "name_value": "example.com\n*.example.com\nexample.com\n",
            "not_before": "2025-01-01T00:00:00",
            "not_after": "2027-01-01T00:00:00.123456Z",
            "serial_number": "12345",
        }])
        self.assertEqual(len(entries), 1)
        entry = entries[0]
        self.assertEqual(entry["issuer_name"], "Demo CA")
        self.assertEqual(entry["common_name"], "example.com")
        self.assertEqual(entry["name_value"], ["*.example.com", "example.com"])
        self.assertEqual(entry["not_before"], "2025-01-01T00:00:00Z")
        self.assertEqual(entry["not_after"], "2027-01-01T00:00:00Z")
        self.assertRegex(entry["id"], r"^[0-9a-f]{16}$")

    def test_existing_ids_preserved(self):
        entries = parse_ct_payload([{"id": " existing "}, {"id": 12345}])
        self.assertEqual(entries[0]["id"], "existing")
        self.assertEqual(entries[1]["id"], "12345")

    def test_computed_id_is_deterministic_and_distinct(self):
        base = {"issuer_name": "Demo CA", "name_value": "a.example.com",
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z"}
        first = parse_ct_payload([dict(base, serial_number="1")])[0]["id"]
        again = parse_ct_payload([dict(base, serial_number="1")])[0]["id"]
        other = parse_ct_payload([dict(base, serial_number="2")])[0]["id"]
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)

    def test_bad_payloads_and_items(self):
        with self.assertRaises(ValueError):
            parse_ct_payload({"entries": []})
        self.assertEqual(parse_ct_payload(["junk", 5, None]), [])

    def test_unparseable_timestamps_become_null(self):
        entries = parse_ct_payload([{"not_before": "garbage", "not_after": None}])
        self.assertIsNone(entries[0]["not_before"])
        self.assertIsNone(entries[0]["not_after"])


class AsnpayloadTests(unittest.TestCase):
    def test_parses_and_dedupes_prefixes(self):
        payload = {"data": {"prefixes": [
            {"prefix": "198.51.100.0/24"},
            {"prefix": " 203.0.113.0/24 "},
            {"prefix": "198.51.100.0/24"},
            {"resource": "AS64512"},
        ]}}
        self.assertEqual(parse_asn_payload(payload),
                         ["198.51.100.0/24", "203.0.113.0/24"])

    def test_bad_shapes_raise(self):
        for bad in ([], {}, {"data": []}, {"data": {}},
                    {"data": {"prefixes": {}}}):
            with self.assertRaises(ValueError):
                parse_asn_payload(bad)


class CertTimestampTests(unittest.TestCase):
    def test_supported_formats(self):
        self.assertEqual(parse_cert_timestamp("2026-01-01T00:00:00Z"),
                         "2026-01-01T00:00:00Z")
        self.assertEqual(parse_cert_timestamp("2026-01-01T00:00:00"),
                         "2026-01-01T00:00:00Z")
        self.assertEqual(parse_cert_timestamp("2026-01-01T05:30:00+02:00"),
                         "2026-01-01T03:30:00Z")
        self.assertEqual(parse_cert_timestamp("Jan  1 00:00:00 2026 GMT"),
                         "2026-01-01T00:00:00Z")

    def test_unparseable_values_become_none(self):
        for value in ("garbage", "", None, 5, []):
            self.assertIsNone(parse_cert_timestamp(value))


HAS_DECODE_HELPER = callable(
    getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None))


class DerCertDecodeTests(unittest.TestCase):
    """_decode_cert_der converts DER to PEM before the C helper reads it.

    The helper ``ssl._ssl._test_decode_cert`` only accepts PEM, so raw DER
    must be wrapped first. Pure stdlib: no network, no openssl subprocess.
    """

    FIXTURES = Path(__file__).resolve().parent / "fixtures"

    @unittest.skipUnless(HAS_DECODE_HELPER, "ssl._ssl._test_decode_cert unavailable")
    def test_static_der_fixture_decodes_subject_and_not_after(self):
        der = (self.FIXTURES / "test-cert.der").read_bytes()
        decoded = _decode_cert_der(der)
        self.assertIsInstance(decoded, dict)
        # Subject is a tuple of groups of (key, value) pairs; flatten it.
        flat = {key: value
                for group in decoded.get("subject", ())
                for key, value in group}
        self.assertEqual(flat.get("commonName"), "watchpost-test.example")
        self.assertEqual(flat.get("organizationName"), "Phrourios")
        self.assertTrue(decoded.get("issuer"))
        self.assertEqual(decoded.get("notAfter"), "Dec 21 05:08:14 2036 GMT")

    @unittest.skipUnless(HAS_DECODE_HELPER, "ssl._ssl._test_decode_cert unavailable")
    def test_der_matches_pem_fixture_decode(self):
        # The DER path must yield the same fields as decoding the PEM
        # fixture directly, proving the DER->PEM conversion is faithful.
        der = (self.FIXTURES / "test-cert.der").read_bytes()
        pem = (self.FIXTURES / "test-cert.pem").read_text()
        from_der = _decode_cert_der(der)
        handle = tempfile.NamedTemporaryFile(suffix=".pem", delete=False, mode="w")
        handle.write(pem)
        handle.close()
        try:
            from_pem = ssl._ssl._test_decode_cert(handle.name)
        finally:
            os.unlink(handle.name)
        self.assertEqual(from_der, from_pem)

    def test_invalid_der_returns_none_without_raising(self):
        # Garbage DER fails the PEM decode and is swallowed as None.
        self.assertIsNone(_decode_cert_der(b"not a certificate"))
        self.assertIsNone(_decode_cert_der(b""))


# ---------------------------------------------------------------- loopback HTTP

class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "testd/1.0"
    sys_version = ""

    def do_GET(self):
        if self.path == "/headers":
            body = b"x" * 200000
            self.send_response(200)
            self.send_header("Strict-Transport-Security", "max-age=31536000")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Powered-By", "Test/1")
            self.send_header("X-Custom", "dropped")
            self.send_header("Set-Cookie", "session=abc123; Path=/")
            self.send_header("Set-Cookie", "theme=dark; Secure; Path=/")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/secure":
            self.send_response(200)
            self.send_header("Set-Cookie", "session=def456; Secure; Path=/")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/headers")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/missing":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:  # /bare and anything unknown
            self.send_response(200 if self.path == "/bare" else 404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, fmt, *args):
        pass


class _LoopbackServer:
    def __enter__(self):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc_info):
        self.httpd.shutdown()
        self.httpd.server_close()

    @property
    def base(self) -> str:
        host, port = self.httpd.server_address
        return f"http://{host}:{port}"


class HttpFetchLoopbackTests(unittest.TestCase):
    def test_selected_headers_and_cookie_flags(self):
        with _LoopbackServer() as server:
            result = http_fetch(server.base + "/headers")
        self.assertIsNone(result["error"])
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["headers"]["strict-transport-security"],
                         "max-age=31536000")
        self.assertEqual(result["headers"]["x-frame-options"], "DENY")
        self.assertEqual(result["headers"]["server"].strip(), "testd/1.0")
        self.assertEqual(result["headers"]["x-powered-by"], "Test/1")
        self.assertNotIn("x-custom", result["headers"])
        self.assertTrue(result["set_cookie_insecure"])
        dumped = json.dumps(result)
        self.assertNotIn("abc123", dumped)
        self.assertNotIn("def456", dumped)

    def test_secure_cookie_only_is_not_insecure(self):
        with _LoopbackServer() as server:
            result = http_fetch(server.base + "/secure")
        self.assertFalse(result["set_cookie_insecure"])
        self.assertNotIn("def456", json.dumps(result))

    def test_redirects_are_followed(self):
        with _LoopbackServer() as server:
            result = http_fetch(server.base + "/redirect")
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["headers"]["server"].strip(), "testd/1.0")

    def test_http_error_captures_status_and_headers(self):
        with _LoopbackServer() as server:
            result = http_fetch(server.base + "/missing")
        self.assertEqual(result["status"], 404)
        self.assertIn("server", result["headers"])
        self.assertIsNone(result["error"])

    def test_url_errors_are_sanitized(self):
        result = http_fetch("not a url")
        self.assertEqual(result["error"], "ValueError")
        self.assertIsNone(result["status"])
        self.assertEqual(result["headers"], {})

    def test_bare_endpoint_findings_through_analyzer(self):
        with _LoopbackServer() as server:
            url = server.base + "/bare"
            row = http_fetch(url)
        snapshot = normalize_snapshot({
            "observed_at": "2026-02-01T00:00:00Z",
            "http": {"bare": row},
        })
        config = {
            "configured": True, "domains": [], "ips": [], "asns": [],
            "certs": [], "endpoints": [{"id": "bare", "url": url}],
            "auto_probe": False, "thresholds": dict(DEFAULT_THRESHOLDS),
        }
        report = analyze_exposure(config, snapshot)
        ids = {finding["id"] for finding in report["findings"]}
        self.assertEqual(ids, {"exposed_server_banner", "missing_csp",
                               "missing_referrer_policy",
                               "missing_x_content_type_options",
                               "missing_x_frame_options"})


# ---------------------------------------------------------------- CLI

def _load_cli():
    path = Path(__file__).resolve().parent.parent / "tools" / "exposure.py"
    spec = importlib.util.spec_from_file_location("watchpost_tools_exposure",
                                                  path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cli = _load_cli()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        (self.root / "feeds").mkdir(parents=True, exist_ok=True)

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = self.cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_template_prints_starter_config(self):
        code, out, err = self._run(["template"])
        self.assertEqual(code, 0)
        config = json.loads(out)
        self.assertEqual(config["domains"], ["example.invalid"])
        self.assertIn("certs", config)
        self.assertIn("endpoints", config)

    def test_status_without_config(self):
        code, out, err = self._run(["status", "--root", str(self.root),
                                    "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertFalse(report["configured"])
        self.assertEqual(report["targets"]["domains"], [])
        self.assertEqual(report["summary"]["targets"], 0)

    def test_status_human_output(self):
        code, out, err = self._run(["status", "--root", str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("exposure status", out)
        self.assertIn("configured: no", out)
        self.assertIn("snapshot: none stored", out)
        self.assertIn("summary:", out)

    def test_import_stores_and_reports(self):
        raw = {"observed_at": "2026-02-01T00:00:00Z",
               "dns": {"example.com": {"a": ["203.0.113.1"], "aaaa": [],
                                       "ptr": {}, "error": None}}}
        source = self.root / "snapshot.json"
        source.write_text(json.dumps(raw), encoding="utf-8")
        code, out, err = self._run(["import", "--file", str(source),
                                    "--root", str(self.root), "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertRegex(report["snapshot_id"], r"^EXP-[0-9a-f]{12}$")
        self.assertEqual(report["snapshot_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(len(load_snapshots(self.root)), 1)

    def test_import_human_output(self):
        raw = {"observed_at": "2026-02-01T00:00:00Z"}
        source = self.root / "snapshot.json"
        source.write_text(json.dumps(raw), encoding="utf-8")
        code, out, err = self._run(["import", "--file", str(source),
                                    "--root", str(self.root)])
        self.assertEqual(code, 0)
        self.assertIn("exposure import: stored EXP-", out)

    def test_import_bad_json_exits_1(self):
        source = self.root / "bad.json"
        source.write_text("{not json", encoding="utf-8")
        code, out, err = self._run(["import", "--file", str(source),
                                    "--root", str(self.root)])
        self.assertEqual(code, 1)
        self.assertTrue(err.startswith("exposure: error: "))

    def test_import_missing_file_exits_1(self):
        code, out, err = self._run(
            ["import", "--file", str(self.root / "nope.json"),
             "--root", str(self.root)])
        self.assertEqual(code, 1)
        self.assertTrue(err.startswith("exposure: error: "))

    def test_collect_dry_run_then_real_run(self):
        (self.root / "feeds" / "exposure.json").write_text(json.dumps({
            "domains": [], "ips": [], "asns": [], "certs": [],
            "endpoints": [], "auto_probe": False}), encoding="utf-8")
        code, out, err = self._run(
            ["collect", "--root", str(self.root), "--now",
             "2026-02-01T00:00:00Z", "--dry-run", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertTrue(report["configured"])
        self.assertFalse(snapshot_path(self.root).exists())

        code, out, err = self._run(
            ["collect", "--root", str(self.root), "--now",
             "2026-02-01T00:00:00Z"])
        self.assertEqual(code, 0)
        self.assertIn("exposure collect (saved): EXP-", out)
        self.assertEqual(len(load_snapshots(self.root)), 1)

    def test_argparse_misuse_exits_2(self):
        for argv in ([], ["nope"], ["import"], ["status", "--bogus"]):
            with self.assertRaises(SystemExit) as caught:
                self._run(argv)
            self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()