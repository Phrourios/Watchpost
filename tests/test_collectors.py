"""Collector tests: offline fixtures and local loopback servers only."""
from __future__ import annotations

import json
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tools import collect_checks, collect_kev, collect_rss
from tools._collector import CollectorError, fetch_url

RSS_XML = """<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel><title>Example News</title><link>https://example.invalid/</link>
<item><title>First item</title><link>https://example.invalid/a</link>
<guid>demo-guid-1</guid><description>&lt;p&gt;Body &lt;b&gt;text&lt;/b&gt;&lt;/p&gt;&lt;script&gt;x&lt;/script&gt;</description>
<pubDate>Mon, 22 Dec 2026 10:00:00 GMT</pubDate><category>SEC</category></item>
<item><title>Second item</title><link>https://example.invalid/b</link><description>Plain body</description></item>
</channel></rss>"""

ATOM_XML = """<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom"><title>Atom Feed</title><link href="https://example.invalid/"/>
<entry><title>Atom entry</title><id>urn:uuid:1234</id><link rel="alternate" href="https://example.invalid/e1"/>
<summary>Atom summary</summary><updated>2026-12-22T11:00:00Z</updated><category term="OPS"/></entry></feed>"""

DTD_XML = """<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "x">]><rss version="2.0"><channel></channel></rss>"""

KEV_JSON = {"vulnerabilities": [
    {"cveID": "CVE-2026-12034", "vendorProject": "Ivanti", "product": "Secure Workspace",
     "vulnerabilityName": "Auth bypass", "dateAdded": "2026-12-20",
     "shortDescription": "Active exploitation.", "requiredAction": "Patch or disconnect."},
    {"cveID": "", "vendorProject": "Skip"},
]}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/rss.xml":
            body = RSS_XML.encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/rss+xml; charset=utf-8")
        elif self.path == "/kev.json":
            body = json.dumps(KEV_JSON).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
        elif self.path == "/huge":
            body = b"0" * 4096
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
        elif self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "/rss.xml")
            body = b""
        elif self.path == "/loop":
            self.send_response(302)
            self.send_header("Location", "/loop")
            body = b""
        elif self.path == "/error":
            self.send_response(500)
            body = b"err"
        else:
            self.send_response(404)
            body = b"no"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _TServer:
    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    @property
    def base(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class TestParse(unittest.TestCase):
    def test_rss_and_atom(self):
        items = collect_rss.parse_feed(RSS_XML, "news", "2026-12-23T00:00:00Z")
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["id"], "demo-guid-1")
        self.assertIn("Body text", items[0]["raw"]["summary"])
        self.assertNotIn("alert", items[0]["raw"]["summary"])
        self.assertEqual(items[0]["raw"]["categories"], ["SEC"])
        atom = collect_rss.parse_feed(ATOM_XML, "atom", "2026-12-23T00:00:00Z")
        self.assertEqual(len(atom), 1)
        self.assertEqual(atom[0]["raw"]["link"], "https://example.invalid/e1")
        self.assertEqual(atom[0]["raw"]["categories"], ["OPS"])

    def test_dtd_refused(self):
        with self.assertRaises(CollectorError):
            collect_rss.parse_feed(DTD_XML, "news", "2026-12-23T00:00:00Z")

    def test_kev_parse(self):
        items = collect_kev.parse_kev(KEV_JSON)
        self.assertEqual([i["id"] for i in items], ["CVE-2026-12034"])
        with self.assertRaises(CollectorError):
            collect_kev.parse_kev({"nope": []})


class TestFetch(unittest.TestCase):
    def test_fetch_limits_and_redirects(self):
        with _TServer() as srv:
            data, _ctype = fetch_url(srv.base + "/rss.xml", timeout=2)
            self.assertIn(b"Example News", data)
            with self.assertRaises(CollectorError):
                fetch_url(srv.base + "/huge", timeout=2, max_bytes=100)
            with self.assertRaises(CollectorError):
                fetch_url(srv.base + "/loop", timeout=2)
            data, _ = fetch_url(srv.base + "/redirect", timeout=2)
            self.assertIn(b"Example News", data)
            with self.assertRaises(CollectorError):
                fetch_url("file:///etc/passwd", timeout=2)
            with self.assertRaises(CollectorError):
                fetch_url("http://user:pass@127.0.0.1:1/", timeout=2)

    def test_checks_http_and_tcp(self):
        with _TServer() as srv:
            ok, ms = collect_checks.probe_http(srv.base + "/rss.xml", 2)
            self.assertTrue(ok)
            self.assertIsInstance(ms, int)
            host, port = "127.0.0.1", srv.httpd.server_address[1]
            ok, ms = collect_checks.probe_tcp(f"{host}:{port}", 2)
            self.assertTrue(ok)
            ok, ms = collect_checks.probe_tcp("127.0.0.1:1", 0.2)
            self.assertFalse(ok)
            self.assertIsNone(ms)


class TestCollectorCLI(unittest.TestCase):
    def test_rss_collector_dedup_and_health(self):
        with tempfile.TemporaryDirectory() as tmp, _TServer() as srv:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "feeds.txt").write_text(
                f"news\tSEC NEWS WIRE\trss\t{srv.base}/rss.xml\t15\n"
                f"bad\tBAD FEED\trss\t{srv.base}/error\t30\n", encoding="utf-8")
            rc = collect_rss.main(["--root", str(root), "--timeout", "2"])
            self.assertEqual(rc, 1)
            raw_lines = (root / "data" / "raw" / "rss.jsonl").read_text().splitlines()
            self.assertEqual(len(raw_lines), 2)
            rc2 = collect_rss.main(["--root", str(root), "--timeout", "2"])
            self.assertEqual(rc2, 1)
            raw_lines2 = (root / "data" / "raw" / "rss.jsonl").read_text().splitlines()
            self.assertEqual(len(raw_lines2), 2)
            health = [json.loads(l) for l in (root / "data" / "health" / "rss.jsonl").read_text().splitlines()]
            self.assertEqual(len(health), 4)
            self.assertEqual(sum(1 for h in health if not h["ok"]), 2)
            self.assertEqual({h["source"] for h in health if not h["ok"]}, {"bad"})

    def test_kev_collector(self):
        with tempfile.TemporaryDirectory() as tmp, _TServer() as srv:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "feeds.txt").write_text(
                f"kev\tCISA KEV\tkev\t{srv.base}/kev.json\t60\n", encoding="utf-8")
            rc = collect_kev.main(["--root", str(root), "--timeout", "2"])
            self.assertEqual(rc, 0)
            lines = (root / "data" / "raw" / "kev.jsonl").read_text().splitlines()
            self.assertEqual(len(lines), 1)
            rec = json.loads(lines[0])
            self.assertEqual(rec["id"], "CVE-2026-12034")
            health = (root / "data" / "health" / "kev.jsonl").read_text().splitlines()
            self.assertEqual(len(health), 1)

    def test_checks_collector_up_down(self):
        with tempfile.TemporaryDirectory() as tmp, _TServer() as srv:
            root = Path(tmp)
            (root / "feeds").mkdir()
            port = srv.httpd.server_address[1]
            (root / "feeds" / "checks.txt").write_text(
                f"web\tweb\tHTTP\t{srv.base}/rss.xml\t5\n"
                f"tcp\ttcp\tTCP\t127.0.0.1:{port}\t5\n"
                f"dead\tdead\tTCP\t127.0.0.1:1\t5\n", encoding="utf-8")
            rc = collect_checks.main(["--root", str(root), "--timeout", "0.3"])
            self.assertEqual(rc, 1)
            lines = [json.loads(l) for l in (root / "data" / "health" / "checks.jsonl").read_text().splitlines()]
            self.assertEqual(len(lines), 3)
            by = {l["source"]: l for l in lines}
            self.assertEqual(by["web"]["check"]["state"], "UP")
            self.assertEqual(by["tcp"]["check"]["state"], "UP")
            self.assertEqual(by["dead"]["check"]["state"], "DOWN")
            self.assertFalse(by["dead"]["ok"])


if __name__ == "__main__":
    unittest.main()
