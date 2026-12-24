"""EPSS and Exploit-DB enrichment tests (offline, fake fetchers)."""
from __future__ import annotations

import contextlib
import gzip
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path

from watchpost.enrich import (
    EnrichError,
    build_exploit_index,
    collect_cves,
    enrich_report,
    enrich_run,
    fetch_epss,
    import_bulk_epss,
    load_epss_store,
    load_exploit_index,
    parse_bulk_epss,
    parse_epss_payload,
    parse_exploit_csv,
)

ENRICH_TOOL = Path(__file__).resolve().parent.parent / "tools" / "enrich.py"

EPSS_PAYLOAD = {
    "status": "OK",
    "data": [{"cve": "CVE-2021-44228", "epss": "0.99999", "percentile": "0.99999",
              "date": "2026-12-23"}],
}

BULK_CSV = (
    "#model_version:v2026.06.15,score_date:2026-12-23T12:00:20Z\n"
    "cve,epss,percentile\n"
    "CVE-2021-44228,0.99999,0.99999\n"
    "CVE-2014-0160,0.95,0.98\n"
    "CVE-2020-9999,0.10,0.20\n"
)

EDB_CSV = (
    "id,file,description,date_published,author,type,platform,port,date_added,"
    "date_updated,verified,codes,tags,aliases,screenshot_url,application_url,source_url\n"
    "50592,1.txt,Log4j RCE exploit,2021-12-10,author1,webapps,Java,,2021-12-10,"
    "2021-12-10,1,CVE-2021-44228,,,,\n"
    "50593,2.txt,Log4j unverified exploit,2021-12-11,author2,webapps,Java,,2021-12-11,"
    "2021-12-11,0,CVE-2021-44228,,,,\n"
    "12345,3.txt,Unrelated exploit,2020-01-01,author3,local,Linux,,2020-01-01,"
    "2020-01-01,1,CVE-2010-99999,,,,\n"
)


def fake_fetch(status: int, body: bytes, responses: dict | None = None):
    """Return a fetch callable; ``responses`` maps URL substrings to (status, body)."""
    calls: list[str] = []

    def fetch(url, headers=None, timeout=None, cap=None):
        calls.append(url)
        for needle, answer in (responses or {}).items():
            if needle in url:
                return answer
        return status, body

    fetch.calls = calls
    return fetch


class CollectCvesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_no_store_returns_empty(self):
        self.assertEqual(collect_cves(self.root), [])

    def test_events_supply_cves(self):
        events = [
            {"id": "CVE-2021-44228", "entities": []},
            {"id": "EVT-2", "entities": ["asset-1", "cve-2014-0160"]},
            {"id": "EVT-3", "entities": ["not-a-cve"]},
        ]
        path = self.root / "data" / "events.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text("".join(json.dumps(row) + "\n" for row in events),
                        encoding="utf-8")
        self.assertEqual(collect_cves(self.root),
                         ["CVE-2014-0160", "CVE-2021-44228"])


class EpssTests(unittest.TestCase):
    def test_parse_valid_payload(self):
        parsed = parse_epss_payload(EPSS_PAYLOAD, "CVE-2021-44228")
        self.assertIsNotNone(parsed)
        self.assertAlmostEqual(parsed["score"], 0.99999)
        self.assertEqual(parsed["date"], "2026-12-23")

    def test_parse_payload_without_score(self):
        self.assertIsNone(parse_epss_payload({"status": "OK", "data": []},
                                             "CVE-2021-44228"))
        self.assertIsNone(parse_epss_payload({"status": "ERROR"}, "CVE-2021-44228"))

    def test_fetch_epss_success(self):
        fetch = fake_fetch(200, json.dumps(EPSS_PAYLOAD).encode())
        entry = fetch_epss("CVE-2021-44228", fetch=fetch,
                           now="2026-12-23T22:00:00Z")
        self.assertIsNotNone(entry)
        self.assertEqual(entry["fetched_at"], "2026-12-23T22:00:00Z")

    def test_fetch_epss_404_returns_none(self):
        fetch = fake_fetch(404, b"{}")
        self.assertIsNone(fetch_epss("CVE-2021-44228", fetch=fetch))

    def test_fetch_epss_rejects_bad_cve(self):
        with self.assertRaises(EnrichError):
            fetch_epss("not-a-cve", fetch=fake_fetch(200, b"{}"))


class BulkTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_parse_bulk_filters_to_requested_cves(self):
        body = gzip.compress(BULK_CSV.encode())
        parsed = parse_bulk_epss(body, {"CVE-2021-44228", "CVE-2014-0160"})
        self.assertEqual(parsed["model_version"], "v2026.06.15")
        # The comment header splits across CSV fields; both must be read.
        self.assertEqual(parsed["score_date"], "2026-12-23T12:00:20Z")
        self.assertEqual(sorted(parsed["entries"]),
                         ["CVE-2014-0160", "CVE-2021-44228"])

    def test_import_bulk_writes_store(self):
        body = gzip.compress(BULK_CSV.encode())
        fetch = fake_fetch(200, body)
        summary = import_bulk_epss(self.root, ["CVE-2021-44228"], fetch=fetch,
                                   now="2026-12-23T22:00:00Z")
        self.assertEqual(summary["updated"], 1)
        stored = load_epss_store(self.root)
        entry = stored["entries"]["CVE-2021-44228"]
        self.assertAlmostEqual(entry["score"], 0.99999)
        self.assertEqual(entry["fetched_at"], "2026-12-23T22:00:00Z")
        self.assertEqual(stored["model_version"], "v2026.06.15")
        self.assertEqual(stored["score_date"], "2026-12-23T12:00:20Z")
        self.assertEqual(entry["date"], "2026-12-23")

    def test_import_bulk_bad_payload_raises(self):
        fetch = fake_fetch(200, b"not gzip")
        with self.assertRaises(EnrichError):
            import_bulk_epss(self.root, ["CVE-2021-44228"], fetch=fetch)


class ExploitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_parse_filters_and_sorts(self):
        by_cve, rows = parse_exploit_csv(EDB_CSV, {"CVE-2021-44228"})
        self.assertEqual(rows, 3)
        entries = by_cve["CVE-2021-44228"]
        self.assertEqual(len(entries), 2)
        self.assertTrue(entries[0]["verified"])
        self.assertFalse(entries[1]["verified"])

    def test_build_index_writes_store(self):
        fetch = fake_fetch(200, EDB_CSV.encode())
        summary = build_exploit_index(self.root, ["CVE-2021-44228"], fetch=fetch,
                                      now="2026-12-23T22:00:00Z")
        self.assertEqual(summary["indexed_cves"], 1)
        self.assertEqual(summary["indexed_exploits"], 2)
        index = load_exploit_index(self.root)
        self.assertEqual(len(index["by_cve"]["CVE-2021-44228"]), 2)
        self.assertEqual(index["built_at"], "2026-12-23T22:00:00Z")

    def test_index_survives_corrupt_store(self):
        path = self.root / "data" / "enrich" / "exploits.json"
        path.parent.mkdir(parents=True)
        path.write_text("{not json", encoding="utf-8")
        self.assertEqual(load_exploit_index(self.root)["by_cve"], {})


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def _seed(self):
        events = [{"id": "CVE-2021-44228", "entities": []}]
        path = self.root / "data" / "events.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(events[0]) + "\n", encoding="utf-8")
        import_bulk_epss(self.root, ["CVE-2021-44228"],
                         fetch=fake_fetch(200, gzip.compress(BULK_CSV.encode())),
                         now="2026-12-23T22:00:00Z")
        build_exploit_index(self.root, ["CVE-2021-44228"],
                            fetch=fake_fetch(200, EDB_CSV.encode()),
                            now="2026-12-23T22:00:00Z")

    def test_empty_root_report(self):
        report = enrich_report(self.root, now="2026-12-23T22:00:00Z")
        self.assertEqual(report["summary"]["tracked"], 0)
        self.assertEqual(report["entries"], [])

    def test_report_lists_epss_and_exploits(self):
        self._seed()
        report = enrich_report(self.root, now="2026-12-23T22:00:00Z")
        entry = report["entries"][0]
        self.assertEqual(entry["cve"], "CVE-2021-44228")
        self.assertAlmostEqual(entry["epss"]["score"], 0.99999)
        self.assertFalse(entry["epss_stale"])
        self.assertEqual(entry["exploits"]["count"], 2)
        self.assertEqual(entry["exploits"]["verified_count"], 1)
        self.assertFalse(entry["index_stale"])

    def test_stale_flags_after_ttl(self):
        self._seed()
        # 40 days later: past the 7-day EPSS TTL and the 30-day exploit TTL.
        report = enrich_report(self.root, now="2027-02-01T22:00:00Z")
        entry = report["entries"][0]
        self.assertTrue(entry["epss_stale"])
        self.assertTrue(entry["index_stale"])
        self.assertTrue(report["summary"]["index_stale"])

    def test_epss_stale_before_exploit_index(self):
        self._seed()
        # 10 days later: past the EPSS TTL but inside the exploit TTL.
        report = enrich_report(self.root, now="2027-01-02T22:00:00Z")
        entry = report["entries"][0]
        self.assertTrue(entry["epss_stale"])
        self.assertFalse(entry["index_stale"])

    def test_report_is_deterministic(self):
        self._seed()
        first = enrich_report(self.root, now="2026-12-23T22:00:00Z")
        second = enrich_report(self.root, now="2026-12-23T22:00:00Z")
        self.assertEqual(json.dumps(first, sort_keys=True),
                         json.dumps(second, sort_keys=True))


class RunTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_enrich_run_bulk_and_exploits(self):
        events = [{"id": "CVE-2021-44228", "entities": []}]
        path = self.root / "data" / "events.jsonl"
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(events[0]) + "\n", encoding="utf-8")
        fetch = fake_fetch(200, b"", responses={
            "epss.cyentia.com": (200, gzip.compress(BULK_CSV.encode())),
            "files_exploits.csv": (200, EDB_CSV.encode()),
        })
        result = enrich_run(self.root, bulk=True, exploits=True, fetch=fetch,
                            now="2026-12-23T22:00:00Z")
        self.assertEqual(result["epss"]["updated"], 1)
        self.assertEqual(result["exploits"]["indexed_cves"], 1)
        self.assertEqual(len(fetch.calls), 2)

    def test_enrich_run_per_cve_epss(self):
        fetch = fake_fetch(200, json.dumps(EPSS_PAYLOAD).encode())
        result = enrich_run(self.root, cves=["CVE-2021-44228"], bulk=False,
                            exploits=False, fetch=fetch,
                            now="2026-12-23T22:00:00Z")
        self.assertEqual(result["epss"]["updated"], 1)
        stored = load_epss_store(self.root)
        self.assertIn("CVE-2021-44228", stored["entries"])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        spec = importlib.util.spec_from_file_location("watchpost_tools_enrich",
                                                      ENRICH_TOOL)
        self.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.tool)

    def _run(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = self.tool.main(argv)
        return code, out.getvalue()

    def test_status_json_on_empty_root(self):
        code, text = self._run(["status", "--root", str(self.root), "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(text)
        self.assertEqual(payload["enrich"]["summary"]["tracked"], 0)
        self.assertEqual(payload["providers"]["summary"]["subjects"], 0)

    def test_providers_status_shows_key_state(self):
        import os
        old = {name: os.environ.pop(name, None) for name in
               ("WATCHPOST_SHODAN_KEY", "WATCHPOST_GREYNOISE_KEY", "WATCHPOST_HIBP_KEY")}
        self.addCleanup(lambda: [os.environ.pop(k, None) for k in
                                 ("WATCHPOST_SHODAN_KEY", "WATCHPOST_GREYNOISE_KEY",
                                  "WATCHPOST_HIBP_KEY")])
        self.addCleanup(lambda: [os.environ.__setitem__(k, v) for k, v in old.items()
                                 if v is not None])
        code, text = self._run(["providers", "--status", "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(text)
        self.assertFalse(payload["shodan"]["configured"])
        self.assertFalse(payload["hibp"]["configured"])

    def test_providers_without_subjects_exits_two(self):
        code, _ = self._run(["providers", "--root", str(self.root)])
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()