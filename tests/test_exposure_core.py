"""Config and snapshot store tests for watchpost.exposure (offline)."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from watchpost.exposure import (
    ExposureError,
    config_template,
    empty_exposure_config,
    load_exposure_config,
    load_latest_snapshots,
    load_snapshots,
    normalize_snapshot,
    save_snapshot,
    snapshot_id,
    snapshot_path,
)


def write_config(root: Path, obj=None, text: str | None = None) -> None:
    path = root / "feeds" / "exposure.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text if text is not None else json.dumps(obj), encoding="utf-8")


def make_snapshot(observed_at: str, **sections) -> dict:
    snap = {"observed_at": observed_at}
    snap.update(sections)
    return snap


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_missing_file_returns_empty_config(self):
        config = load_exposure_config(self.root)
        self.assertEqual(config, {
            "configured": False,
            "domains": [],
            "ips": [],
            "asns": [],
            "certs": [],
            "endpoints": [],
            "thresholds": {"cert_expiry_days": 30, "ct_max_entries": 200},
        })

    def test_empty_object_is_configured_with_defaults(self):
        write_config(self.root, {})
        config = load_exposure_config(self.root)
        self.assertTrue(config["configured"])
        self.assertEqual(config["domains"], [])
        self.assertEqual(config["certs"], [])
        self.assertEqual(config["thresholds"], {"cert_expiry_days": 30, "ct_max_entries": 200})
        self.assertTrue(config["auto_probe"])

    def test_valid_config_normalized_and_sorted(self):
        write_config(self.root, {
            "domains": ["B.example.com", "a.example.com"],
            "ips": ["2001:DB8::0001", "203.0.113.10"],
            "asns": ["as64512", "65000"],
            "certs": [{"id": "vpn-tls", "host": "VPN.Example.com"},
                      {"id": "mail-tls", "host": "203.0.113.5", "port": 8443}],
            "endpoints": [{"id": "portal", "url": "https://portal.example.com/"}],
            "thresholds": {"cert_expiry_days": 45},
        })
        config = load_exposure_config(self.root)
        self.assertTrue(config["configured"])
        self.assertEqual(config["domains"], ["a.example.com", "b.example.com"])
        self.assertEqual(config["ips"], ["2001:db8::1", "203.0.113.10"])
        self.assertEqual(config["asns"], ["AS64512", "AS65000"])
        self.assertEqual(config["thresholds"], {"cert_expiry_days": 45, "ct_max_entries": 200})
        cert_ids = [cert["id"] for cert in config["certs"]]
        self.assertEqual(cert_ids, sorted(cert_ids))
        self.assertIn({"id": "vpn-tls", "host": "vpn.example.com", "port": 443},
                      config["certs"])
        self.assertIn({"id": "mail-tls", "host": "203.0.113.5", "port": 8443},
                      config["certs"])

    def test_auto_probe_adds_cert_and_endpoint_per_domain(self):
        write_config(self.root, {"domains": ["a.example.com"]})
        config = load_exposure_config(self.root)
        self.assertIn({"id": "tls:a.example.com:443", "host": "a.example.com", "port": 443},
                      config["certs"])
        self.assertIn({"id": "http:a.example.com", "url": "https://a.example.com/"},
                      config["endpoints"])

    def test_auto_probe_respects_explicit_coverage(self):
        write_config(self.root, {
            "domains": ["a.example.com", "b.example.com"],
            "certs": [{"id": "vpn-tls", "host": "A.example.com.", "port": 443}],
            "endpoints": [{"id": "portal", "url": "https://B.EXAMPLE.COM/"}],
        })
        config = load_exposure_config(self.root)
        cert_ids = [cert["id"] for cert in config["certs"]]
        self.assertEqual(cert_ids, ["tls:b.example.com:443", "vpn-tls"])
        endpoint_ids = [endpoint["id"] for endpoint in config["endpoints"]]
        self.assertEqual(endpoint_ids, ["http:a.example.com", "portal"])

    def test_auto_probe_disabled(self):
        write_config(self.root, {"domains": ["a.example.com"], "auto_probe": False})
        config = load_exposure_config(self.root)
        self.assertEqual(config["certs"], [])
        self.assertEqual(config["endpoints"], [])

    def test_unknown_top_level_key_rejected(self):
        write_config(self.root, {"domains": [], "extra": 1})
        with self.assertRaises(ExposureError) as ctx:
            load_exposure_config(self.root)
        self.assertIn("unknown key", str(ctx.exception))

    def test_wrong_types_rejected(self):
        cases = [
            {"domains": "a.example.com"},
            {"certs": ["vpn-tls"]},
            {"certs": [{"id": "x", "host": "a.example.com", "port": True}]},
            {"certs": [{"id": "x", "host": "a.example.com", "port": "443"}]},
            {"endpoints": [{"id": "x", "url": "https://a.example.com"}], "auto_probe": "yes"},
            {"thresholds": 30},
            {"thresholds": {"cert_expiry_days": 1.5}},
            {"thresholds": {"nope": 1}},
        ]
        for case in cases:
            write_config(self.root, case)
            with self.assertRaises(ExposureError):
                load_exposure_config(self.root)

    def test_duplicates_rejected(self):
        cases = [
            {"domains": ["a.example.com", "A.EXAMPLE.COM"]},
            {"ips": ["203.0.113.1", "203.0.113.1"]},
            {"asns": ["as64512", "AS64512"]},
            {"certs": [{"id": "dup", "host": "a.example.com"},
                       {"id": "dup", "host": "b.example.com"}]},
            {"endpoints": [{"id": "dup", "url": "https://a.example.com/"},
                           {"id": "dup", "url": "https://b.example.com/"}]},
        ]
        for case in cases:
            write_config(self.root, case)
            with self.assertRaises(ExposureError):
                load_exposure_config(self.root)

    def test_invalid_values_rejected(self):
        cases = [
            {"domains": ["https://a.example.com"]},
            {"domains": ["a.example.com/path"]},
            {"domains": ["203.0.113.10"]},
            {"domains": ["a example.com"]},
            {"ips": ["203.0.113.256"]},
            {"ips": ["not-an-ip"]},
            {"asns": ["AS12345678901"]},
            {"asns": ["AS-1"]},
            {"certs": [{"id": "Bad_ID", "host": "a.example.com"}]},
            {"certs": [{"id": "x", "host": "a.example.com", "port": 0}]},
            {"certs": [{"id": "x", "host": "a.example.com", "port": 70000}]},
            {"certs": [{"id": "x", "host": "a.example.com", "secret": 1}]},
            {"endpoints": [{"id": "x", "url": "ftp://a.example.com/"}]},
            {"endpoints": [{"id": "x", "url": "https://user:pass@a.example.com/"}]},
            {"endpoints": [{"id": "x", "url": "https://a.example.com/#frag"}]},
            {"endpoints": [{"id": "x", "url": "https://a.example.com/ a"}]},
            {"endpoints": [{"id": "x", "url": "https://"}]},
        ]
        for case in cases:
            write_config(self.root, case)
            with self.assertRaises(ExposureError):
                load_exposure_config(self.root)

    def test_list_cap_rejected(self):
        write_config(self.root, {"domains": [f"host{i}.example.com" for i in range(129)]})
        with self.assertRaises(ExposureError):
            load_exposure_config(self.root)

    def test_malformed_json_rejected(self):
        write_config(self.root, text="{not json")
        with self.assertRaises(ExposureError):
            load_exposure_config(self.root)

    def test_non_object_json_rejected(self):
        write_config(self.root, text="[1, 2]")
        with self.assertRaises(ExposureError):
            load_exposure_config(self.root)

    def test_template_is_loadable(self):
        write_config(self.root, config_template())
        config = load_exposure_config(self.root)
        self.assertTrue(config["configured"])
        self.assertIn({"id": "tls:example.invalid:443",
                       "host": "example.invalid", "port": 443},
                      config["certs"])

    def test_empty_config_helper_matches_missing_file(self):
        self.assertEqual(empty_exposure_config()["configured"], False)


class SnapshotIdTests(unittest.TestCase):
    def test_id_format_and_determinism(self):
        snap = make_snapshot("2026-01-01T00:00:00Z",
                             dns={"a.example.com": {"a": ["203.0.113.1"]}})
        first = snapshot_id(snap)
        second = snapshot_id(dict(snap))
        self.assertRegex(first, r"^EXP-[0-9a-f]{12}$")
        self.assertEqual(first, second)

    def test_id_ignores_id_key_and_covers_content(self):
        snap = make_snapshot("2026-01-01T00:00:00Z")
        with_id = dict(snap, id="EXP-000000000000")
        self.assertEqual(snapshot_id(with_id), snapshot_id(snap))
        changed = dict(snap, observed_at="2026-01-02T00:00:00Z")
        self.assertNotEqual(snapshot_id(changed), snapshot_id(snap))


class NormalizeSnapshotTests(unittest.TestCase):
    def test_observed_at_normalized_to_utc_seconds(self):
        snap = normalize_snapshot(make_snapshot("2026-01-01T12:00:00.123456+02:00"))
        self.assertEqual(snap["observed_at"], "2026-01-01T10:00:00Z")

    def test_observed_at_required_and_valid(self):
        with self.assertRaises(ExposureError):
            normalize_snapshot({"dns": {}})
        with self.assertRaises(ExposureError):
            normalize_snapshot({"observed_at": "not-a-date"})

    def test_full_snapshot_normalization(self):
        raw = {
            "id": "EXP-000000000000",
            "observed_at": "2026-01-01T12:00:00Z",
            "extra_top_level": "dropped",
            "dns": {"EXAMPLE.com": {
                "a": ["203.0.113.2", "203.0.113.2", "198.51.100.7"],
                "aaaa": ["2001:db8::1"],
                "ptr": {"198.51.100.7": "web.example.com", "203.0.113.2": None},
                "error": None,
                "junk": 1,
            }},
            "ct": {"example.com": {"entries": [
                {"id": "abc123", "common_name": "*.example.com",
                 "name_value": ["b.example.com", "a.example.com", "b.example.com"],
                 "issuer_name": "Demo CA",
                 "not_before": "2025-01-01T00:00:00Z",
                 "not_after": "2027-01-01T00:00:00Z"},
                {"id": "abc123", "common_name": "duplicate dropped"},
                {"common_name": "computed id"},
            ], "error": None}},
            "http": {"portal": {
                "url": "https://portal.example.com/",
                "status": 200,
                "headers": {"Server": "nginx/1.0", "set-cookie": "session=secret",
                            "X-Frame-Options": "DENY", "weird": "x"},
                "set_cookie_insecure": True,
                "error": None,
                "extra": 1,
            }},
            "tls": {"vpn-tls": {
                "host": "vpn.example.com", "port": 443,
                "fingerprint": "sha256:ab", "subject": "CN=vpn", "issuer": "Demo CA",
                "not_before": "2025-01-01T00:00:00Z",
                "not_after": "2027-01-01T00:00:00Z",
                "days_remaining": 42, "error": None,
            }},
            "asns": {"as64512": {"prefixes": ["198.51.100.0/24", "198.51.100.0/24"],
                                 "error": None}},
        }
        snap = normalize_snapshot(raw, filename="imported")
        self.assertEqual(list(snap), ["id", "observed_at", "dns", "ct", "http", "tls", "asns"])
        self.assertNotIn("extra_top_level", snap)
        self.assertEqual(snap["id"], snapshot_id({k: v for k, v in snap.items() if k != "id"}))

        dns = snap["dns"]["example.com"]
        self.assertEqual(dns["a"], ["198.51.100.7", "203.0.113.2"])
        self.assertEqual(dns["ptr"], {"198.51.100.7": "web.example.com",
                                      "203.0.113.2": ""})
        self.assertNotIn("junk", dns)

        entries = snap["ct"]["example.com"]["entries"]
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["id"], "abc123")
        self.assertEqual(entries[0]["name_value"], ["a.example.com", "b.example.com"])
        self.assertRegex(entries[1]["id"], r"^[0-9a-f]{16}$")
        self.assertEqual(entries[1]["common_name"], "computed id")

        portal = snap["http"]["portal"]
        self.assertEqual(portal["headers"], {"server": "nginx/1.0",
                                             "x-frame-options": "DENY"})
        self.assertTrue(portal["set_cookie_insecure"])
        self.assertNotIn("extra", portal)

        self.assertEqual(snap["tls"]["vpn-tls"]["days_remaining"], 42)
        self.assertEqual(snap["asns"]["AS64512"]["prefixes"], ["198.51.100.0/24"])

    def test_missing_sections_become_empty(self):
        snap = normalize_snapshot(make_snapshot("2026-01-01T00:00:00Z"))
        self.assertEqual(snap["dns"], {})
        self.assertEqual(snap["ct"], {})
        self.assertEqual(snap["http"], {})
        self.assertEqual(snap["tls"], {})
        self.assertEqual(snap["asns"], {})

    def test_rejects_bad_values_with_field_paths(self):
        cases = [
            ([], "must be a JSON object"),
            ({"observed_at": "2026-01-01T00:00:00Z", "dns": []}, "must be an object"),
            ({"observed_at": "2026-01-01T00:00:00Z",
              "dns": {"a.example.com": {"a": ["999.1.1.1"]}}}, "invalid IP"),
            ({"observed_at": "2026-01-01T00:00:00Z",
              "dns": {"a.example.com": {"aaaa": ["203.0.113.1"]}}}, "IPv6"),
            ({"observed_at": "2026-01-01T00:00:00Z",
              "ct": {"example.com": {"entries": [
                  {"id": "x", "not_after": "garbage"}]}}}, "invalid timestamp"),
            ({"observed_at": "2026-01-01T00:00:00Z",
              "http": {"x": {"headers": ["server"]}}}, "headers"),
            ({"observed_at": "2026-01-01T00:00:00Z",
              "http": {"x": {"status": True}}}, "status"),
            ({"observed_at": "2026-01-01T00:00:00Z",
              "tls": {"x": {"port": 70000}}}, "port"),
            ({"observed_at": "2026-01-01T00:00:00Z",
              "asns": {"AS1": {"prefixes": "198.51.100.0/24"}}}, "prefixes"),
        ]
        for raw, needle in cases:
            with self.assertRaises(ExposureError) as ctx:
                normalize_snapshot(raw)
            self.assertIn(needle, str(ctx.exception))

    def test_large_lists_are_capped(self):
        ips = [f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}" for i in range(6000)]
        raw = make_snapshot("2026-01-01T00:00:00Z",
                            dns={"a.example.com": {"a": ips}})
        snap = normalize_snapshot(raw)
        self.assertEqual(len(snap["dns"]["a.example.com"]["a"]), 5000)


class SnapshotStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def _snap(self, stamp: str, host: str = "a.example.com") -> dict:
        return make_snapshot(stamp, dns={host: {"a": ["203.0.113.1"]}})

    def test_save_and_load_roundtrip(self):
        snap = self._snap("2026-01-01T00:00:00Z")
        saved = save_snapshot(self.root, snap)
        self.assertEqual(saved["id"], snapshot_id({k: v for k, v in saved.items() if k != "id"}))
        self.assertTrue(snapshot_path(self.root).exists())
        loaded = load_latest_snapshots(self.root)
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0]["id"], saved["id"])

    def test_save_dedupes_same_id(self):
        snap = self._snap("2026-01-01T00:00:00Z")
        save_snapshot(self.root, snap)
        save_snapshot(self.root, dict(snap))
        lines = snapshot_path(self.root).read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        self.assertEqual(len(load_snapshots(self.root)), 1)

    def test_save_prunes_to_latest_200(self):
        base = datetime(2026, 1, 1, tzinfo=timezone.utc)
        for i in range(250):
            stamp = (base + timedelta(minutes=i)).strftime("%Y-%m-%dT%H:%M:%SZ")
            save_snapshot(self.root, self._snap(stamp, host=f"host{i}.example.com"))
        snaps = load_snapshots(self.root)
        self.assertEqual(len(snaps), 200)
        base2 = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertEqual(snaps[0]["observed_at"],
                         (base2 + timedelta(minutes=50)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        self.assertEqual(snaps[-1]["observed_at"],
                         (base2 + timedelta(minutes=249)).strftime("%Y-%m-%dT%H:%M:%SZ"))

    def test_load_tolerates_corrupt_lines(self):
        good = normalize_snapshot(self._snap("2026-01-01T00:00:00Z"))
        path = snapshot_path(self.root)
        path.parent.mkdir(parents=True, exist_ok=True)
        text = (json.dumps(good) + "\n"
                + "{not json\n"
                + "\n"
                + json.dumps({"observed_at": "bad"}) + "\n"
                + json.dumps(["not", "an", "object"]) + "\n")
        path.write_text(text, encoding="utf-8")
        snaps = load_snapshots(self.root)
        self.assertEqual(len(snaps), 1)
        self.assertEqual(snaps[0]["id"], good["id"])
        # Saving rewrites the store without the corrupt lines.
        save_snapshot(self.root, good)
        self.assertEqual(len(snapshot_path(self.root).read_text().splitlines()), 1)

    def test_partial_final_line_is_ignored(self):
        good = normalize_snapshot(self._snap("2026-01-01T00:00:00Z"))
        path = snapshot_path(self.root)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(good) + "\n" + json.dumps(good)[:-5], encoding="utf-8")
        snaps = load_snapshots(self.root)
        self.assertEqual(len(snaps), 1)

    def test_latest_order_and_count(self):
        stamps = ["2026-01-01T00:00:00Z", "2026-01-03T00:00:00Z", "2026-01-02T00:00:00Z"]
        for stamp in stamps:
            save_snapshot(self.root, self._snap(stamp, host=f"h{stamp[:10]}.example.com"))
        ordered = load_snapshots(self.root)
        self.assertEqual([s["observed_at"] for s in ordered], sorted(stamps))
        latest = load_latest_snapshots(self.root, count=2)
        self.assertEqual([s["observed_at"] for s in latest],
                         ["2026-01-03T00:00:00Z", "2026-01-02T00:00:00Z"])
        self.assertEqual(len(load_latest_snapshots(self.root, count=1)), 1)

    def test_load_missing_store_is_empty(self):
        self.assertEqual(load_snapshots(self.root), [])
        self.assertEqual(load_latest_snapshots(self.root), [])


if __name__ == "__main__":
    unittest.main()