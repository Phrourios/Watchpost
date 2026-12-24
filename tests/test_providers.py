"""API provider tests for watchpost.providers (offline, fake fetchers)."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

from watchpost.enrich import EnrichError
from watchpost.providers import (
    fetch_greynoise,
    fetch_hibp,
    fetch_shodan,
    load_provider_cache,
    provider_status,
    providers_report,
    run_providers,
    subjects_from_config,
)

PROVIDERS_TOOL = Path(__file__).resolve().parent.parent / "tools" / "enrich.py"

ENV = {
    "WATCHPOST_SHODAN_KEY": "shodan-key-123",
    "WATCHPOST_GREYNOISE_KEY": "",
    "WATCHPOST_HIBP_KEY": "hibp-key-456",
}

SHODAN_BODY = json.dumps({
    "org": "AS12345 Example ISP",
    "hostnames": ["example.com", "www.example.com"],
    "country_name": "United States",
    "last_update": "2026-12-20T00:00:00.000000Z",
    "data": [{"port": 22}, {"port": 443}, {"port": 22}],
    "vulns": {"CVE-2021-44228": {"!": "CVE-2021-44228"}},
}).encode()

GREYNOISE_BODY = json.dumps({
    "noise": True, "riot": False, "classification": "cloud",
    "name": "AWS EC2", "last_seen": "2026-12-22", "ip": "192.0.2.1",
}).encode()

HIBP_BODY = json.dumps({
    "alice@example.com": ["example", "collection1"],
    "bob@example.com": ["example"],
}).encode()


def routing_fetch(routes: dict):
    """Fetch callable that routes by URL substring; records headers."""
    calls: list[dict] = []

    def fetch(url, headers=None, timeout=None, cap=None):
        calls.append({"url": url, "headers": dict(headers or {})})
        for needle, answer in routes.items():
            if needle in url:
                return answer
        return 404, b"{}"

    fetch.calls = calls
    return fetch


class ProviderStatusTests(unittest.TestCase):
    def test_status_reports_key_presence_not_values(self):
        status = provider_status(ENV)
        self.assertTrue(status["shodan"]["configured"])
        self.assertFalse(status["greynoise"]["configured"])
        self.assertTrue(status["hibp"]["configured"])
        self.assertEqual(status["shodan"]["key_env"], "WATCHPOST_SHODAN_KEY")
        self.assertNotIn("shodan-key-123", json.dumps(status))


class FetcherTests(unittest.TestCase):
    def test_shodan_ok(self):
        fetch = routing_fetch({"api.shodan.io": (200, SHODAN_BODY)})
        status, facts, detail = fetch_shodan("192.0.2.1", "key", fetch=fetch)
        self.assertEqual(status, "ok")
        self.assertEqual(facts["org"], "AS12345 Example ISP")
        self.assertEqual(facts["ports"], [22, 443])
        self.assertEqual(facts["vuln_cves"], ["CVE-2021-44228"])
        self.assertIn("key", fetch.calls[0]["url"])

    def test_shodan_bad_key(self):
        fetch = routing_fetch({"api.shodan.io": (401, b"{}")})
        status, facts, detail = fetch_shodan("192.0.2.1", "key", fetch=fetch)
        self.assertEqual(status, "bad_key")
        self.assertIsNone(facts)

    def test_shodan_not_found(self):
        fetch = routing_fetch({"api.shodan.io": (404, b"{}")})
        status, _, _ = fetch_shodan("192.0.2.1", "key", fetch=fetch)
        self.assertEqual(status, "not_found")

    def test_greynoise_ok(self):
        fetch = routing_fetch({"api.greynoise.io": (200, GREYNOISE_BODY)})
        status, facts, _ = fetch_greynoise("192.0.2.1", None, fetch=fetch)
        self.assertEqual(status, "ok")
        self.assertTrue(facts["observed"])
        self.assertEqual(facts["classification"], "cloud")

    def test_greynoise_not_observed(self):
        fetch = routing_fetch({"api.greynoise.io": (404, b"{}")})
        status, facts, _ = fetch_greynoise("192.0.2.1", None, fetch=fetch)
        self.assertEqual(status, "not_found")
        self.assertFalse(facts["observed"])

    def test_hibp_ok(self):
        fetch = routing_fetch({"haveibeenpwned": (200, HIBP_BODY)})
        status, facts, _ = fetch_hibp("example.com", "key", fetch=fetch)
        self.assertEqual(status, "ok")
        self.assertEqual(facts["breached_aliases"], 2)
        self.assertEqual(facts["breaches"], ["collection1", "example"])

    def test_hibp_sends_key_header(self):
        fetch = routing_fetch({"haveibeenpwned": (200, HIBP_BODY)})
        fetch_hibp("example.com", "hibp-key-456", fetch=fetch)
        self.assertEqual(fetch.calls[0]["headers"]["hibp-api-key"], "hibp-key-456")

    def test_hibp_unavailable(self):
        fetch = routing_fetch({"haveibeenpwned": (403, b"{}")})
        status, _, _ = fetch_hibp("example.com", "key", fetch=fetch)
        self.assertEqual(status, "unavailable")

    def test_invalid_subject_rejected(self):
        with self.assertRaises(ValueError):
            fetch_shodan("not-an-ip", "key", fetch=routing_fetch({}))
        with self.assertRaises(ValueError):
            fetch_hibp("http://example.com", "key", fetch=routing_fetch({}))


class RunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_run_caches_results_and_never_stores_keys(self):
        fetch = routing_fetch({
            "api.shodan.io": (200, SHODAN_BODY),
            "api.greynoise.io": (200, GREYNOISE_BODY),
            "haveibeenpwned": (200, HIBP_BODY),
        })
        result = run_providers(self.root, ips=["192.0.2.1"], domains=["example.com"],
                               env=ENV, fetch=fetch, now="2026-12-23T22:00:00Z")
        self.assertEqual(result["summary"]["ok"], 3)
        cache_text = (self.root / "data" / "enrich" / "assets.json").read_text(
            encoding="utf-8")
        self.assertIn("192.0.2.1", cache_text)
        self.assertNotIn("shodan-key-123", cache_text)
        self.assertNotIn("hibp-key-456", cache_text)
        statuses = {row["provider"]: row["status"] for row in result["results"]}
        self.assertEqual(statuses, {"shodan": "ok", "greynoise": "ok", "hibp": "ok"})

    def test_missing_key_records_no_key_without_fetching(self):
        fetch = routing_fetch({})
        env = {"WATCHPOST_SHODAN_KEY": "", "WATCHPOST_HIBP_KEY": ""}
        result = run_providers(self.root, ips=["192.0.2.1"], env=env, fetch=fetch,
                               providers=["shodan", "hibp"],
                               now="2026-12-23T22:00:00Z")
        shodan = [row for row in result["results"] if row["provider"] == "shodan"]
        self.assertEqual(shodan[0]["status"], "no_key")
        self.assertEqual(fetch.calls, [])

    def test_greynoise_runs_without_key(self):
        fetch = routing_fetch({"api.greynoise.io": (200, GREYNOISE_BODY)})
        env = {"WATCHPOST_SHODAN_KEY": "", "WATCHPOST_HIBP_KEY": ""}
        result = run_providers(self.root, ips=["192.0.2.1"], env=env, fetch=fetch,
                               providers=["greynoise"], now="2026-12-23T22:00:00Z")
        self.assertEqual(result["summary"]["ok"], 1)

    def test_provider_error_does_not_abort_run(self):
        fetch = routing_fetch({
            "api.shodan.io": (200, SHODAN_BODY),
            "api.greynoise.io": (429, b"{}"),
        })
        result = run_providers(self.root, ips=["192.0.2.1"], env=ENV, fetch=fetch,
                               now="2026-12-23T22:00:00Z")
        statuses = {row["provider"]: row["status"] for row in result["results"]}
        self.assertEqual(statuses["shodan"], "ok")
        self.assertEqual(statuses["greynoise"], "rate_limited")
        self.assertEqual(result["summary"]["errors"], 0)

    def test_subject_cap(self):
        fetch = routing_fetch({})
        env = {"WATCHPOST_SHODAN_KEY": "k"}
        ips = [f"192.0.2.{i}" for i in range(1, 40)]
        result = run_providers(self.root, ips=ips, env=env, fetch=fetch,
                               providers=["shodan"], max_subjects=5,
                               now="2026-12-23T22:00:00Z")
        self.assertEqual(result["summary"]["subjects"], 5)

    def test_invalid_subject_raises(self):
        with self.assertRaises(EnrichError):
            run_providers(self.root, ips=["nope"], env=ENV,
                          fetch=routing_fetch({}))

    def test_unknown_provider_raises(self):
        with self.assertRaises(EnrichError):
            run_providers(self.root, ips=["192.0.2.1"], providers=["nope"],
                          env=ENV, fetch=routing_fetch({}))

    def test_cache_normalizes_missing_fields(self):
        path = self.root / "data" / "enrich" / "assets.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({
            "192.0.2.1": {"shodan": {"facts": {"org": "AS1 Example"}}},
            "192.0.2.2": {"greynoise": None, "hibp": {"status": "ok",
                                                       "facts": {}, "detail": "",
                                                       "fetched_at": "2026-12-23T22:00:00Z"}},
        }), encoding="utf-8")
        cache = load_provider_cache(self.root)
        shodan = cache["192.0.2.1"]["shodan"]
        self.assertEqual(shodan["status"], "error")
        self.assertEqual(shodan["fetched_at"], "")
        self.assertEqual(shodan["detail"], "")
        self.assertNotIn("greynoise", cache["192.0.2.2"])

    def test_report_marks_stale_records(self):
        fetch = routing_fetch({"api.greynoise.io": (200, GREYNOISE_BODY)})
        run_providers(self.root, ips=["192.0.2.1"], env=ENV, fetch=fetch,
                      providers=["greynoise"], now="2026-12-23T22:00:00Z")
        report = providers_report(self.root, env=ENV, now="2026-12-25T22:00:00Z")
        self.assertTrue(report["results"][0]["stale"])
        report2 = providers_report(self.root, env=ENV, now="2026-12-23T23:00:00Z")
        self.assertFalse(report2["results"][0]["stale"])

    def test_report_is_deterministic(self):
        first = providers_report(self.root, env=ENV, now="2026-12-23T22:00:00Z")
        second = providers_report(self.root, env=ENV, now="2026-12-23T22:00:00Z")
        self.assertEqual(json.dumps(first, sort_keys=True),
                         json.dumps(second, sort_keys=True))


class SubjectsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_subjects_from_exposure_config(self):
        path = self.root / "feeds" / "exposure.json"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps({"ips": ["192.0.2.1"],
                                    "domains": ["example.com"]}),
                        encoding="utf-8")
        ips, domains = subjects_from_config(self.root)
        self.assertEqual(ips, ["192.0.2.1"])
        self.assertEqual(domains, ["example.com"])

    def test_missing_config_returns_empty(self):
        self.assertEqual(subjects_from_config(self.root), ([], []))


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        spec = importlib.util.spec_from_file_location("watchpost_tools_enrich_providers",
                                                      PROVIDERS_TOOL)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)

    def test_providers_run_with_injected_fetch(self):
        original = self.tool.run_providers
        fetch = routing_fetch({"api.greynoise.io": (200, GREYNOISE_BODY)})

        def fake_run(root, **kwargs):
            kwargs.pop("now", None)
            return original(root, fetch=fetch,
                            env={"WATCHPOST_GREYNOISE_KEY": ""},
                            now="2026-12-23T22:00:00Z", **kwargs)

        self.tool.run_providers = fake_run
        self.addCleanup(setattr, self.tool, "run_providers", original)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.tool.main(["providers", "--root", str(self.root),
                                   "--ip", "192.0.2.1", "--provider", "greynoise"])
        self.assertEqual(code, 0)
        self.assertIn("ok=1", out.getvalue())


if __name__ == "__main__":
    unittest.main()