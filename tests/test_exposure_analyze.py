"""Analyzer tests for watchpost.exposure: baseline, diffs, findings, summary."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from watchpost.exposure import (
    ExposureError,
    _metrics,
    analyze_exposure,
    exposure_report,
    normalize_snapshot,
    save_snapshot,
)

REPORT_KEYS = ["api", "generated_at", "configured", "snapshot_id", "snapshot_at",
               "targets", "dns", "ct", "http", "tls", "asn", "changes", "findings",
               "summary", "caveat"]
SUMMARY_KEYS = ["targets", "domains", "ips", "asns", "endpoints", "certs", "ct_entries",
                "new_ct", "dns_changes", "header_changes", "certs_ok", "certs_expiring",
                "certs_expired", "certs_error", "asn_changes", "changes", "findings",
                "errors"]
CAVEAT = "Observed exposure signals from stored snapshots. No risk score or accuracy claim."

CONFIG = {
    "configured": True,
    "domains": ["example.com"],
    "ips": ["203.0.113.10"],
    "asns": ["AS64512"],
    "certs": [{"id": "vpn-tls", "host": "vpn.example.com", "port": 443}],
    "endpoints": [{"id": "portal", "url": "https://portal.example.com/"}],
    "auto_probe": True,
    "thresholds": {"cert_expiry_days": 30, "ct_max_entries": 200},
}

GOOD_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'none'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "no-referrer",
    "permissions-policy": "geolocation=()",
    "access-control-allow-origin": "https://partner.example.com",
}


def snap(observed_at: str, dns=None, ct=None, http=None, tls=None, asns=None) -> dict:
    return normalize_snapshot({
        "observed_at": observed_at,
        "dns": dns or {},
        "ct": ct or {},
        "http": http or {},
        "tls": tls or {},
        "asns": asns or {},
    })


def ct_entry(entry_id: str, not_after: str | None = None,
             common_name: str = "*.example.com") -> dict:
    return {
        "id": entry_id,
        "common_name": common_name,
        "name_value": ["example.com"],
        "issuer_name": "Demo CA",
        "not_before": "2025-01-01T00:00:00Z",
        "not_after": not_after,
    }


def tls_row(days: int | None = None, error: str | None = None,
            not_after: str | None = "2027-01-01T00:00:00Z") -> dict:
    return {
        "host": "vpn.example.com", "port": 443, "fingerprint": "sha256:ab",
        "subject": "CN=vpn.example.com", "issuer": "Demo CA",
        "not_before": "2025-01-01T00:00:00Z", "not_after": not_after,
        "days_remaining": days, "error": error,
    }


class BaselineTests(unittest.TestCase):
    def _current(self) -> dict:
        return snap(
            "2026-02-01T00:00:00Z",
            dns={"example.com": {"a": ["203.0.113.1"], "aaaa": ["2001:db8::1"],
                                 "ptr": {"203.0.113.1": "web.example.com"},
                                 "error": None}},
            ct={"example.com": {"entries": [ct_entry("e1", "2027-01-01T00:00:00Z")],
                                "error": None}},
            http={"portal": {"url": "https://portal.example.com/", "status": 200,
                             "headers": GOOD_HEADERS, "set_cookie_insecure": False,
                             "error": None}},
            tls={"vpn-tls": tls_row(days=100, not_after=None)},
            asns={"AS64512": {"prefixes": ["198.51.100.0/24"], "error": None}},
        )

    def test_baseline_report_shape(self):
        current = self._current()
        report = analyze_exposure(CONFIG, current)
        self.assertEqual(list(report), REPORT_KEYS)
        self.assertEqual(report["api"], "watchpost-exposure/1")
        self.assertEqual(report["generated_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(report["snapshot_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(report["snapshot_id"], current["id"])
        self.assertTrue(report["configured"])
        self.assertEqual(report["caveat"], CAVEAT)
        self.assertEqual(report["targets"], {
            "domains": ["example.com"], "ips": ["203.0.113.10"], "asns": ["AS64512"],
            "certs": ["vpn-tls"], "endpoints": ["portal"]})
        self.assertEqual(list(report["summary"]), SUMMARY_KEYS)

    def test_baseline_has_no_changes_or_new_flags(self):
        report = analyze_exposure(CONFIG, self._current())
        self.assertEqual(report["changes"], [])
        entries = report["ct"]["example.com"]["entries"]
        self.assertEqual(len(entries), 1)
        self.assertFalse(entries[0]["new"])
        self.assertEqual(report["ct"]["example.com"]["new_count"], 0)
        self.assertEqual(report["ct"]["example.com"]["removed"], [])
        dns = report["dns"]["example.com"]
        self.assertEqual(dns["changes"], {"a": {"added": [], "removed": []},
                                          "aaaa": {"added": [], "removed": []},
                                          "ptr": {"added": [], "removed": []}})
        self.assertEqual(report["http"]["portal"]["changes"], [])
        self.assertEqual(report["http"]["portal"]["findings"], [])
        self.assertEqual(report["tls"]["vpn-tls"]["status"], "ok")
        self.assertIsNone(report["tls"]["vpn-tls"]["previous_status"])
        self.assertFalse(report["tls"]["vpn-tls"]["status_changed"])
        self.assertEqual(report["asn"]["AS64512"]["changes"],
                         {"added": [], "removed": []})
        self.assertEqual(report["findings"], [])

    def test_baseline_summary_counts(self):
        report = analyze_exposure(CONFIG, self._current())
        self.assertEqual(report["summary"], {
            "targets": 5, "domains": 1, "ips": 1, "asns": 1, "endpoints": 1,
            "certs": 1, "ct_entries": 1, "new_ct": 0, "dns_changes": 0,
            "header_changes": 0, "certs_ok": 1, "certs_expiring": 0,
            "certs_expired": 0, "certs_error": 0, "asn_changes": 0, "changes": 0,
            "findings": 0, "errors": 0})

    def test_no_snapshot_gives_empty_sections_but_config_targets(self):
        report = analyze_exposure(CONFIG, None)
        for section in ("dns", "ct", "http", "tls", "asn"):
            self.assertEqual(report[section], {})
        self.assertEqual(report["changes"], [])
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["snapshot_id"], "")
        self.assertEqual(report["snapshot_at"], "")
        self.assertEqual(report["generated_at"], "")
        self.assertEqual(report["targets"]["domains"], ["example.com"])
        self.assertEqual(report["summary"]["targets"], 0)
        self.assertEqual(report["summary"]["domains"], 0)
        self.assertEqual(report["summary"]["errors"], 0)

    def test_empty_config(self):
        current = self._current()
        report = analyze_exposure({}, current)
        self.assertFalse(report["configured"])
        self.assertEqual(report["targets"], {"domains": [], "ips": [], "asns": [],
                                             "certs": [], "endpoints": []})
        for section in ("dns", "ct", "http", "tls", "asn"):
            self.assertEqual(report[section], {})
        self.assertEqual(report["summary"]["targets"], 0)

    def test_now_resolution(self):
        current = self._current()
        report = analyze_exposure(CONFIG, current,
                                  now="2026-03-01T12:00:00+02:00")
        self.assertEqual(report["generated_at"], "2026-03-01T10:00:00Z")
        report = analyze_exposure(CONFIG, current,
                                  now=datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc))
        self.assertEqual(report["generated_at"], "2026-03-01T12:00:00Z")
        report = analyze_exposure(CONFIG, None, now="2026-03-01T00:00:00Z")
        self.assertEqual(report["generated_at"], "2026-03-01T00:00:00Z")
        with self.assertRaises(ExposureError):
            analyze_exposure(CONFIG, current, now="not-a-date")
        with self.assertRaises(ExposureError):
            analyze_exposure(CONFIG, current, now=5)


class DnsDiffTests(unittest.TestCase):
    def test_dns_added_removed_and_ptr(self):
        previous = snap("2026-01-01T00:00:00Z", dns={"example.com": {
            "a": ["203.0.113.1"], "aaaa": [], "ptr": {"203.0.113.1": "old.example.com"},
            "error": None}})
        current = snap("2026-02-01T00:00:00Z", dns={"example.com": {
            "a": ["203.0.113.2"], "aaaa": ["2001:db8::1"],
            "ptr": {"203.0.113.2": "new.example.com"}, "error": None}})
        report = analyze_exposure(CONFIG, current, previous)
        dns = report["dns"]["example.com"]
        self.assertEqual(dns["changes"]["a"], {"added": ["203.0.113.2"],
                                               "removed": ["203.0.113.1"]})
        self.assertEqual(dns["changes"]["aaaa"], {"added": ["2001:db8::1"],
                                                  "removed": []})
        self.assertEqual(dns["changes"]["ptr"], {"added": ["203.0.113.2"],
                                                 "removed": ["203.0.113.1"]})
        details = [(change["detail"]) for change in report["changes"]]
        self.assertIn("A record added: 203.0.113.2", details)
        self.assertIn("A record removed: 203.0.113.1", details)
        self.assertIn("AAAA record added: 2001:db8::1", details)
        self.assertTrue(all(change["type"] == "dns_change" and change["level"] == "info"
                            for change in report["changes"]))
        self.assertEqual(report["summary"]["dns_changes"], 5)

    def test_dns_error_skips_diff(self):
        previous = snap("2026-01-01T00:00:00Z", dns={"example.com": {
            "a": ["203.0.113.1"], "aaaa": [], "ptr": {}, "error": None}})
        current = snap("2026-02-01T00:00:00Z", dns={"example.com": {
            "a": [], "aaaa": [], "ptr": {}, "error": "resolution failed"}})
        report = analyze_exposure(CONFIG, current, previous)
        self.assertEqual(report["changes"], [])
        self.assertEqual(report["dns"]["example.com"]["error"], "resolution failed")
        self.assertEqual(report["summary"]["errors"], 1)


class CtdiffTests(unittest.TestCase):
    def test_new_and_removed_entries(self):
        previous = snap("2026-01-01T00:00:00Z", ct={"example.com": {
            "entries": [ct_entry("e1", "2027-01-01T00:00:00Z")], "error": None}})
        current = snap("2026-02-01T00:00:00Z", ct={"example.com": {
            "entries": [ct_entry("e1", "2027-01-01T00:00:00Z"),
                        ct_entry("e2", "2027-06-01T00:00:00Z", "mail.example.com")],
            "error": None}})
        report = analyze_exposure(CONFIG, current, previous)
        ct = report["ct"]["example.com"]
        self.assertEqual(ct["count"], 2)
        self.assertEqual(ct["new_count"], 1)
        self.assertEqual(ct["removed"], [])
        flags = {entry["id"]: entry["new"] for entry in ct["entries"]}
        self.assertEqual(flags, {"e1": False, "e2": True})
        self.assertEqual(len(report["changes"]), 1)
        change = report["changes"][0]
        self.assertEqual(change["type"], "ct_new")
        self.assertEqual(change["level"], "info")
        self.assertEqual(change["target"], "example.com")
        self.assertIn("mail.example.com", change["detail"])
        self.assertIn("2027-06-01T00:00:00Z", change["detail"])
        self.assertEqual(report["summary"]["new_ct"], 1)

    def test_removed_ids(self):
        previous = snap("2026-01-01T00:00:00Z", ct={"example.com": {
            "entries": [ct_entry("e1"), ct_entry("e2")], "error": None}})
        current = snap("2026-02-01T00:00:00Z", ct={"example.com": {
            "entries": [ct_entry("e1")], "error": None}})
        report = analyze_exposure(CONFIG, current, previous)
        self.assertEqual(report["ct"]["example.com"]["removed"], ["e2"])

    def test_sort_newest_first_and_cap(self):
        config = copy.deepcopy(CONFIG)
        config["thresholds"]["ct_max_entries"] = 2
        current = snap("2026-02-01T00:00:00Z", ct={"example.com": {"entries": [
            ct_entry("old", "2026-06-01T00:00:00Z"),
            ct_entry("null"),
            ct_entry("newest", "2027-06-01T00:00:00Z"),
        ], "error": None}})
        report = analyze_exposure(config, current)
        ct = report["ct"]["example.com"]
        self.assertEqual(ct["count"], 3)
        self.assertEqual(len(ct["entries"]), 2)
        self.assertEqual([entry["id"] for entry in ct["entries"]], ["newest", "old"])

    def test_ct_error_skips_new_flags(self):
        previous = snap("2026-01-01T00:00:00Z", ct={"example.com": {
            "entries": [ct_entry("e1")], "error": None}})
        current = snap("2026-02-01T00:00:00Z", ct={"example.com": {
            "entries": [ct_entry("e2")], "error": "lookup failed"}})
        report = analyze_exposure(CONFIG, current, previous)
        ct = report["ct"]["example.com"]
        self.assertTrue(all(not entry["new"] for entry in ct["entries"]))
        self.assertEqual(ct["new_count"], 0)
        self.assertEqual(ct["removed"], [])
        self.assertEqual(report["changes"], [])


class HttpTests(unittest.TestCase):
    def _config(self, url="https://portal.example.com/"):
        config = copy.deepcopy(CONFIG)
        config["certs"] = []
        config["endpoints"] = [{"id": "portal", "url": url}]
        return config

    def test_all_header_findings(self):
        current = snap("2026-02-01T00:00:00Z", http={"portal": {
            "url": "https://portal.example.com/", "status": 200,
            "headers": {"server": "nginx/1.0", "x-powered-by": "PHP/8.2",
                        "access-control-allow-origin": " * ",
                        "x-content-type-options": "SAMEORIGIN"},
            "set_cookie_insecure": True, "error": None}})
        report = analyze_exposure(self._config(), current)
        findings = report["http"]["portal"]["findings"]
        self.assertEqual([finding["id"] for finding in findings], [
            "cors_wildcard", "exposed_server_banner", "insecure_cookie", "missing_csp",
            "missing_hsts", "missing_referrer_policy", "missing_x_content_type_options",
            "missing_x_frame_options", "x_powered_by"])
        by_id = {finding["id"]: finding for finding in findings}
        self.assertEqual(by_id["missing_hsts"]["detail"],
                         "HSTS missing on HTTPS endpoint")
        self.assertEqual(by_id["missing_hsts"]["level"], "warning")
        self.assertEqual(by_id["missing_x_content_type_options"]["level"], "info")
        self.assertIn("nginx/1.0", by_id["exposed_server_banner"]["detail"])
        levels = {finding["id"]: finding["level"] for finding in findings}
        self.assertEqual(levels["cors_wildcard"], "warning")
        self.assertEqual(levels["exposed_server_banner"], "warning")
        self.assertEqual(levels["insecure_cookie"], "warning")
        self.assertEqual(levels["missing_csp"], "warning")
        self.assertEqual(levels["x_powered_by"], "info")
        # Top-level findings carry the endpoint as target.
        self.assertTrue(all(finding["target"] == "portal"
                            for finding in report["findings"]))

    def test_clean_https_headers_no_findings(self):
        current = snap("2026-02-01T00:00:00Z", http={"portal": {
            "url": "https://portal.example.com/", "status": 200,
            "headers": GOOD_HEADERS, "set_cookie_insecure": False, "error": None}})
        report = analyze_exposure(self._config(), current)
        self.assertEqual(report["http"]["portal"]["findings"], [])

    def test_plain_http_has_no_hsts_finding(self):
        current = snap("2026-02-01T00:00:00Z", http={"portal": {
            "url": "http://portal.example.com/", "status": 200, "headers": {},
            "set_cookie_insecure": False, "error": None}})
        report = analyze_exposure(self._config("http://portal.example.com/"), current)
        ids = {finding["id"] for finding in report["http"]["portal"]["findings"]}
        self.assertNotIn("missing_hsts", ids)
        self.assertIn("missing_csp", ids)

    def test_url_falls_back_to_config(self):
        current = snap("2026-02-01T00:00:00Z", http={"portal": {
            "status": 200, "headers": {}, "set_cookie_insecure": False,
            "error": None}})
        report = analyze_exposure(self._config(), current)
        self.assertEqual(report["http"]["portal"]["url"],
                         "https://portal.example.com/")
        ids = {finding["id"] for finding in report["http"]["portal"]["findings"]}
        self.assertIn("missing_hsts", ids)

    def test_http_error_row_has_no_header_findings(self):
        # A failed fetch has empty headers; without the error guard the
        # analyzer would report false missing_hsts / missing_csp findings.
        current = snap("2026-02-01T00:00:00Z", http={"portal": {
            "url": "https://portal.example.com/", "status": None, "headers": {},
            "set_cookie_insecure": False, "error": "connection refused"}})
        report = analyze_exposure(self._config(), current)
        portal = report["http"]["portal"]
        self.assertEqual(portal["error"], "connection refused")
        self.assertEqual(portal["findings"], [])
        self.assertEqual([finding["target"] for finding in report["findings"]
                          if finding["target"] == "portal"], [])
        # The error is still reported and counted; findings stay empty.
        self.assertEqual(report["summary"]["errors"], 1)
        self.assertEqual(report["summary"]["findings"], 0)

    def test_header_diff_added_changed_removed(self):
        previous = snap("2026-01-01T00:00:00Z", http={"portal": {
            "url": "https://portal.example.com/", "status": 200,
            "headers": {"server": "nginx/1.0", "x-frame-options": "DENY"},
            "set_cookie_insecure": False, "error": None}})
        current = snap("2026-02-01T00:00:00Z", http={"portal": {
            "url": "https://portal.example.com/", "status": 200,
            "headers": {"server": "nginx/2.0", "referrer-policy": "no-referrer"},
            "set_cookie_insecure": False, "error": None}})
        report = analyze_exposure(self._config(), current, previous)
        changes = report["http"]["portal"]["changes"]
        self.assertEqual([change["header"] for change in changes],
                         ["referrer-policy", "server", "x-frame-options"])
        added, changed, removed = changes
        self.assertEqual((added["before"], added["after"]),
                         (None, "no-referrer"))
        self.assertEqual((changed["before"], changed["after"]),
                         ("nginx/1.0", "nginx/2.0"))
        self.assertEqual((removed["before"], removed["after"]), ("DENY", None))
        self.assertTrue(all(change["type"] == "header_change" and change["level"] == "info"
                            for change in changes))
        self.assertEqual(report["summary"]["header_changes"], 3)

    def test_header_diff_skipped_on_error_or_baseline(self):
        previous = snap("2026-01-01T00:00:00Z", http={"portal": {
            "url": "https://portal.example.com/", "status": 200,
            "headers": {"server": "nginx/1.0"}, "set_cookie_insecure": False,
            "error": None}})
        errored = snap("2026-02-01T00:00:00Z", http={"portal": {
            "url": "https://portal.example.com/", "status": None, "headers": {},
            "set_cookie_insecure": False, "error": "timeout"}})
        report = analyze_exposure(self._config(), errored, previous)
        self.assertEqual(report["http"]["portal"]["changes"], [])
        report = analyze_exposure(self._config(), errored)
        self.assertEqual(report["http"]["portal"]["changes"], [])


class TlsTests(unittest.TestCase):
    def _multi_config(self, count: int) -> dict:
        config = copy.deepcopy(CONFIG)
        config["certs"] = [{"id": f"cert{i}", "host": f"h{i}.example.com", "port": 443}
                           for i in range(count)]
        return config

    def test_statuses_and_findings(self):
        config = self._multi_config(5)
        config["certs"].append({"id": "nodays", "host": "nodays.example.com", "port": 443})
        current = snap("2026-02-01T00:00:00Z", tls={
            "cert0": tls_row(days=100, not_after=None),
            "cert1": tls_row(days=10, not_after=None),
            "cert2": tls_row(days=-5, not_after=None),
            "cert3": tls_row(days=None, error="handshake failed", not_after=None),
            "cert4": tls_row(days=30, not_after=None),
            "nodays": tls_row(days=None, not_after=None),
        })
        report = analyze_exposure(config, current)
        statuses = {cert_id: row["status"]
                    for cert_id, row in report["tls"].items()}
        self.assertEqual(statuses, {"cert0": "ok", "cert1": "expiring",
                                    "cert2": "expired", "cert3": "error",
                                    "cert4": "expiring", "nodays": "error"})
        self.assertEqual(report["summary"]["certs_ok"], 1)
        self.assertEqual(report["summary"]["certs_expiring"], 2)
        self.assertEqual(report["summary"]["certs_expired"], 1)
        self.assertEqual(report["summary"]["certs_error"], 2)
        finding_ids = [finding["id"] for finding in report["findings"]]
        self.assertIn("cert_expired", finding_ids)
        self.assertIn("cert_expiring", finding_ids)
        self.assertIn("cert_error", finding_ids)
        # Critical findings sort first.
        ranks = [{"critical": 0, "warning": 1, "info": 2}[finding["level"]]
                 for finding in report["findings"]]
        self.assertEqual(ranks, sorted(ranks))
        cert_error = next(finding for finding in report["findings"]
                          if finding["id"] == "cert_error" and finding["target"] == "cert3")
        self.assertEqual(cert_error["detail"], "handshake failed")
        nodays_error = next(finding for finding in report["findings"]
                            if finding["target"] == "nodays")
        self.assertEqual(nodays_error["detail"], "Certificate expiry unknown")

    def test_days_remaining_recomputed_from_now(self):
        now = datetime(2026, 1, 1, tzinfo=timezone.utc)
        current = snap("2026-02-01T00:00:00Z", tls={"vpn-tls": tls_row(
            days=999,
            not_after=(now + timedelta(days=10, hours=12)).strftime("%Y-%m-%dT%H:%M:%SZ"))})
        report = analyze_exposure(CONFIG, current, now=now)
        row = report["tls"]["vpn-tls"]
        self.assertEqual(row["days_remaining"], 10)
        self.assertEqual(row["status"], "expiring")
        # Unparseable/missing not_after keeps the stored value.
        current = snap("2026-02-01T00:00:00Z",
                       tls={"vpn-tls": tls_row(days=77, not_after=None)})
        report = analyze_exposure(CONFIG, current, now=now)
        self.assertEqual(report["tls"]["vpn-tls"]["days_remaining"], 77)

    def test_status_change_warning_and_info(self):
        previous = snap("2026-01-01T00:00:00Z",
                        tls={"vpn-tls": tls_row(days=100, not_after=None)})
        current = snap("2026-02-01T00:00:00Z",
                       tls={"vpn-tls": tls_row(days=10, not_after=None)})
        report = analyze_exposure(CONFIG, current, previous)
        row = report["tls"]["vpn-tls"]
        self.assertEqual(row["previous_status"], "ok")
        self.assertTrue(row["status_changed"])
        change = next(change for change in report["changes"]
                      if change["type"] == "cert_status_change")
        self.assertEqual(change["level"], "warning")
        self.assertEqual(change["target"], "vpn-tls")
        self.assertEqual(change["detail"],
                         "Certificate status changed from ok to expiring")

        previous = snap("2026-01-01T00:00:00Z",
                        tls={"vpn-tls": tls_row(days=-5, not_after=None)})
        current = snap("2026-02-01T00:00:00Z",
                       tls={"vpn-tls": tls_row(days=100, not_after=None)})
        report = analyze_exposure(CONFIG, current, previous)
        row = report["tls"]["vpn-tls"]
        self.assertEqual(row["previous_status"], "expired")
        change = next(change for change in report["changes"]
                      if change["type"] == "cert_status_change")
        self.assertEqual(change["level"], "info")


class AsnDiffTests(unittest.TestCase):
    def test_prefix_added_and_removed(self):
        previous = snap("2026-01-01T00:00:00Z", asns={"AS64512": {
            "prefixes": ["198.51.100.0/24"], "error": None}})
        current = snap("2026-02-01T00:00:00Z", asns={"AS64512": {
            "prefixes": ["198.51.100.0/24", "203.0.113.0/24"], "error": None}})
        report = analyze_exposure(CONFIG, current, previous)
        asn = report["asn"]["AS64512"]
        self.assertEqual(asn["changes"], {"added": ["203.0.113.0/24"], "removed": []})
        change = report["changes"][0]
        self.assertEqual(change["type"], "asn_change")
        self.assertEqual(change["level"], "info")
        self.assertEqual(change["detail"], "Announced prefix added: 203.0.113.0/24")

    def test_asn_error_skips_diff(self):
        previous = snap("2026-01-01T00:00:00Z", asns={"AS64512": {
            "prefixes": ["198.51.100.0/24"], "error": None}})
        current = snap("2026-02-01T00:00:00Z", asns={"AS64512": {
            "prefixes": [], "error": "whois failed"}})
        report = analyze_exposure(CONFIG, current, previous)
        self.assertEqual(report["asn"]["AS64512"]["changes"],
                         {"added": [], "removed": []})
        self.assertEqual(report["changes"], [])


class OrderingAndStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        (self.root / "feeds").mkdir(parents=True, exist_ok=True)
        (self.root / "feeds" / "exposure.json").write_text(
            json.dumps({key: value for key, value in CONFIG.items()
                        if key != "configured"}),
            encoding="utf-8")

    def test_change_type_ordering(self):
        previous = snap("2026-01-01T00:00:00Z",
                        dns={"example.com": {"a": ["203.0.113.1"], "aaaa": [],
                                             "ptr": {}, "error": None}},
                        ct={"example.com": {"entries": [ct_entry("e1")], "error": None}},
                        http={"portal": {"url": "https://portal.example.com/",
                                         "status": 200, "headers": {"server": "nginx/1.0"},
                                         "set_cookie_insecure": False, "error": None}},
                        tls={"vpn-tls": tls_row(days=100)},
                        asns={"AS64512": {"prefixes": ["198.51.100.0/24"],
                                          "error": None}})
        current = snap("2026-02-01T00:00:00Z",
                       dns={"example.com": {"a": ["203.0.113.2"], "aaaa": [],
                                            "ptr": {}, "error": None}},
                       ct={"example.com": {"entries": [ct_entry("e1"),
                                                       ct_entry("e2")], "error": None}},
                       http={"portal": {"url": "https://portal.example.com/",
                                        "status": 200,
                                        "headers": {"server": "nginx/2.0"},
                                        "set_cookie_insecure": False, "error": None}},
                       tls={"vpn-tls": tls_row(days=10, not_after=None)},
                       asns={"AS64512": {"prefixes": ["203.0.113.0/24"],
                                         "error": None}})
        report = analyze_exposure(CONFIG, current, previous)
        types = [change["type"] for change in report["changes"]]
        self.assertEqual(list(dict.fromkeys(types)),
                         ["dns_change", "ct_new", "header_change", "asn_change",
                          "cert_status_change"])

    def test_inputs_are_not_mutated(self):
        previous = snap("2026-01-01T00:00:00Z", dns={"example.com": {
            "a": ["203.0.113.1"], "aaaa": [], "ptr": {}, "error": None}})
        current = snap("2026-02-01T00:00:00Z", dns={"example.com": {
            "a": ["203.0.113.2"], "aaaa": [], "ptr": {}, "error": None}})
        before_current = copy.deepcopy(current)
        before_previous = copy.deepcopy(previous)
        analyze_exposure(CONFIG, current, previous)
        self.assertEqual(current, before_current)
        self.assertEqual(previous, before_previous)

    def test_determinism(self):
        current = snap("2026-02-01T00:00:00Z",
                       tls={"vpn-tls": tls_row(days=10, not_after=None)})
        first = json.dumps(analyze_exposure(CONFIG, current), sort_keys=True)
        second = json.dumps(analyze_exposure(CONFIG, current), sort_keys=True)
        self.assertEqual(first, second)

    def test_exposure_report_reads_stored_snapshots(self):
        old = snap("2026-01-01T00:00:00Z", dns={"example.com": {
            "a": ["203.0.113.1"], "aaaa": [], "ptr": {}, "error": None}},
            tls={"vpn-tls": tls_row(days=100, not_after=None)})
        new = snap("2026-02-01T00:00:00Z", dns={"example.com": {
            "a": ["203.0.113.2"], "aaaa": [], "ptr": {}, "error": None}},
            tls={"vpn-tls": tls_row(days=10, not_after=None)})
        save_snapshot(self.root, old)
        save_snapshot(self.root, new)
        report = exposure_report(self.root, now="2026-02-02T00:00:00Z")
        self.assertEqual(report["snapshot_at"], "2026-02-01T00:00:00Z")
        self.assertEqual(report["generated_at"], "2026-02-02T00:00:00Z")
        self.assertEqual(report["dns"]["example.com"]["changes"]["a"],
                         {"added": ["203.0.113.2"], "removed": ["203.0.113.1"]})
        self.assertEqual(report["tls"]["vpn-tls"]["status"], "expiring")

    def test_exposure_report_without_snapshots(self):
        report = exposure_report(self.root)
        self.assertEqual(report["dns"], {})
        self.assertEqual(report["snapshot_id"], "")
        self.assertTrue(report["configured"])

    def test_metrics_helper(self):
        current = snap("2026-02-01T00:00:00Z",
                       tls={"vpn-tls": tls_row(days=10, not_after=None)})
        report = analyze_exposure(CONFIG, current)
        metrics = _metrics(report["dns"], report["ct"], report["http"], report["tls"],
                           report["asn"], report["changes"], report["findings"])
        self.assertEqual(metrics["certs_expiring"], 1)
        self.assertEqual(metrics["changes"], report["summary"]["changes"])


if __name__ == "__main__":
    unittest.main()