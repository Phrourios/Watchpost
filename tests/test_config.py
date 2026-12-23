import tempfile
import unittest
from pathlib import Path

from watchpost.config import (
    Actor,
    Check,
    Config,
    ConfigError,
    Feed,
    Location,
    load_config,
    parse_actors,
    parse_checks,
    parse_feeds,
    parse_locations,
)


class ConfigParseTests(unittest.TestCase):
    def test_feeds_valid(self):
        text = (
            "# comment\n"
            "\n"
            "feed-one\tFeed One\trss\thttps://example.com/feed.xml\t15\n"
            "kev\tCISA KEV\tkev\thttp://example.org/kev.json\t60\n"
        )
        feeds = parse_feeds(text)
        self.assertIsInstance(feeds, tuple)
        self.assertEqual(len(feeds), 2)
        self.assertEqual(
            feeds[0], Feed("feed-one", "Feed One", "rss", "https://example.com/feed.xml", 15)
        )
        self.assertEqual(feeds[1].id, "kev")
        self.assertIsInstance(feeds[0], Feed)

    def test_feeds_errors_have_line_numbers(self):
        cases = [
            ("bad.id\tName\trss\thttps://example.com/f\t15\n", 1),
            ("ok\tName\trss\thttps://example.com/f\t15\n"
             "ok\tOther\trss\thttps://example.com/g\t15\n", 2),
            ("ok\tName\tatom\thttps://example.com/f\t15\n", 1),
            ("ok\tName\trss\tftp://example.com/f\t15\n", 1),
            ("ok\tName\trss\thttps://example.com/f\t0\n", 1),
            ("ok\tName\trss\thttps://example.com/f\t1441\n", 1),
            ("ok\tName\trss\thttps://example.com/f\tabc\n", 1),
            ("ok\tName\trss\thttps://example.com/f\n", 1),
            ("ok\t\t rss\thttps://example.com/f\t15\n", 1),
            ("OK\tName\trss\thttps://example.com/f\t15\n", 1),
        ]
        for text, line in cases:
            with self.subTest(text=text):
                with self.assertRaises(ConfigError) as ctx:
                    parse_feeds(text)
                self.assertIn(f":{line}:", str(ctx.exception))

    def test_feed_url_credentials_rejected_without_leaking(self):
        text = "ok\tName\trss\thttps://user:topsecret@example.com/f\t15\n"
        with self.assertRaises(ConfigError) as ctx:
            parse_feeds(text)
        message = str(ctx.exception)
        self.assertIn("feeds.txt:1:", message)
        self.assertNotIn("topsecret", message)
        self.assertNotIn("user:", message)

    def test_feed_url_requires_host(self):
        for url in ("https://", "http:///path", "https://@example.com/x"):
            with self.subTest(url=url):
                with self.assertRaises(ConfigError):
                    parse_feeds(f"ok\tName\trss\t{url}\t15\n")

    def test_feeds_accept_129_6_and_trims_fields(self):
        text = "  ok  \t  Name With Spaces  \trss\thttps://example.com/f\t 30 \n"
        feeds = parse_feeds(text)
        self.assertEqual(feeds[0].id, "ok")
        self.assertEqual(feeds[0].name, "Name With Spaces")
        self.assertEqual(feeds[0].interval_min, 30)

    def test_checks_valid(self):
        text = (
            "web\tWeb Site\tHTTP\thttps://example.com/\t5\n"
            "tls\tTLS\tHTTPS\thttps://example.com:8443/\t10\n"
            "ssh\tSSH Host\tTCP\texample.com:22\t15\n"
            "v6\tIPv6\tTCP\t[::1]:443\t20\n"
        )
        checks = parse_checks(text)
        self.assertEqual(len(checks), 4)
        self.assertEqual(checks[0], Check("web", "Web Site", "HTTP", "https://example.com/", 5))
        self.assertEqual(checks[2].probe, "TCP")
        self.assertEqual(checks[3].target, "[::1]:443")

    def test_checks_errors(self):
        cases = [
            ("dup\tA\tHTTP\thttps://example.com/\t5\ndup\tB\tTCP\texample.com:22\t5\n", 2),
            ("bad id\tA\tHTTP\thttps://example.com/\t5\n", 1),
            ("web\tA\tUDP\thttps://example.com/\t5\n", 1),
            ("web\tA\thttp\thttps://example.com/\t5\n", 1),
            ("web\tA\tHTTP\tftp://example.com/\t5\n", 1),
            ("web\tA\tHTTP\texample.com:80\t5\n", 1),
            ("web\tA\tHTTP\thttps://user:pass@example.com/\t5\n", 1),
            ("web\tA\tHTTP\thttps://example.com:0/\t5\n", 1),
            ("ssh\tA\tTCP\texample.com\t5\n", 1),
            ("ssh\tA\tTCP\texample.com:0\t5\n", 1),
            ("ssh\tA\tTCP\texample.com:65536\t5\n", 1),
            ("ssh\tA\tTCP\texample.com:abc\t5\n", 1),
            ("ssh\tA\tTCP\thttp://example.com:22\t5\n", 1),
            ("ssh\tA\tTCP\t:22\t5\n", 1),
            ("ssh\tA\tTCP\texample.com:22\t1441\n", 1),
            ("ssh\tA\tTCP\texample.com:22\n", 1),
        ]
        for text, line in cases:
            with self.subTest(text=text):
                with self.assertRaises(ConfigError) as ctx:
                    parse_checks(text)
                self.assertIn(f"checks.txt:{line}:", str(ctx.exception))

    def test_actors_valid(self):
        text = (
            "# actors\n"
            "Alice\tAnalyst\tCVE-2024-1, CVE-2024-2\transomware, apt\n"
            "bob\t\t\t\n"
        )
        actors = parse_actors(text)
        self.assertEqual(len(actors), 2)
        self.assertEqual(actors[0], Actor("Alice", "Analyst", ("CVE-2024-1", "CVE-2024-2"), ("ransomware", "apt")))
        self.assertEqual(actors[1], Actor("bob", "", (), ()))
        self.assertIsInstance(actors[0].cves, tuple)
        self.assertIsInstance(actors[0].tags, tuple)

    def test_actors_errors(self):
        cases = [
            "\tRole\t\t\n",
            "Alice\tA\t\t\nAlice\tB\t\t\n",
            "alice\tA\t\t\nALICE\tB\t\t\n",
            "Alice\tA\tCVE\n",
            "Alice\tA\tCVE\tx\textra\n",
        ]
        for text in cases:
            with self.subTest(text=text):
                with self.assertRaises(ConfigError) as ctx:
                    parse_actors(text)
                self.assertIn("actors.tsv:", str(ctx.exception))

    def test_locations_valid_and_empty(self):
        self.assertEqual(parse_locations("# only comments\n\n"), ())
        locations = parse_locations(
            "den\tDenver, CO\t39.7392\t-104.9903\n"
            "eq\tEquator\t0\t180\n"
            "sp\tSouth\t-90\t-180\n"
        )
        self.assertEqual(len(locations), 3)
        self.assertEqual(locations[0], Location("den", "Denver, CO", 39.7392, -104.9903))
        self.assertEqual(locations[2].lat, -90.0)
        self.assertEqual(locations[2].lon, -180.0)

    def test_locations_errors(self):
        cases = [
            "den\tDenver\t91\t0\n",
            "den\tDenver\t-91\t0\n",
            "den\tDenver\t0\t181\n",
            "den\tDenver\t0\t-181\n",
            "den\tDenver\tnan\t0\n",
            "den\tDenver\t0\tinf\n",
            "den\tDenver\tx\t0\n",
            "Bad\tDenver\t0\t0\n",
            "den\tDenver\t0\t0\nden\tAgain\t1\t1\n",
            "den\tDenver\t0\n",
            "\tDenver\t0\t0\n",
        ]
        for text in cases:
            with self.subTest(text=text):
                with self.assertRaises(ConfigError) as ctx:
                    parse_locations(text)
                self.assertIn("locations.tsv:", str(ctx.exception))


class LoadConfigTests(unittest.TestCase):
    def _write_tree(self, root, locations=True):
        feeds = root / "feeds"
        feeds.mkdir(parents=True, exist_ok=True)
        (feeds / "feeds.txt").write_text(
            "news\tNews Feed\trss\thttps://example.com/rss\t15\n", encoding="utf-8"
        )
        (feeds / "checks.txt").write_text(
            "site\tSite\tHTTP\thttps://example.com/\t5\n", encoding="utf-8"
        )
        (feeds / "actors.tsv").write_text(
            "alice\tAnalyst\tCVE-2024-1\tnews\n", encoding="utf-8"
        )
        if locations:
            (feeds / "locations.tsv").write_text(
                "den\tDenver\t39.7\t-105.0\n", encoding="utf-8"
            )

    def test_load_config_full(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_tree(root)
            cfg = load_config(root)
            self.assertIsInstance(cfg, Config)
            self.assertEqual(len(cfg.feeds), 1)
            self.assertEqual(len(cfg.checks), 1)
            self.assertEqual(len(cfg.actors), 1)
            self.assertEqual(len(cfg.locations), 1)
            self.assertIsInstance(cfg.feeds, tuple)
            with self.assertRaises(Exception):
                cfg.feeds = ()

    def test_load_config_locations_optional(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_tree(root, locations=False)
            cfg = load_config(root)
            self.assertEqual(cfg.locations, ())

    def test_load_config_missing_required_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ConfigError) as ctx:
                load_config(root)
            self.assertIn("feeds/feeds.txt", str(ctx.exception))
            (root / "feeds").mkdir()
            (root / "feeds" / "feeds.txt").write_text("", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(root)
            self.assertIn("feeds/checks.txt", str(ctx.exception))
            (root / "feeds" / "checks.txt").write_text("", encoding="utf-8")
            with self.assertRaises(ConfigError) as ctx:
                load_config(root)
            self.assertIn("feeds/actors.tsv", str(ctx.exception))

    def test_load_config_line_numbered_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_tree(root)
            (root / "feeds" / "feeds.txt").write_text(
                "# header\nnews\tNews\trss\thttps://example.com/rss\t15\n"
                "dup\tOther\trss\tftp://bad.example/x\t15\n",
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError) as ctx:
                load_config(root)
            self.assertIn("feeds/feeds.txt:3:", str(ctx.exception))

    def test_load_config_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "feeds.txt").write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(ConfigError):
                load_config(root)


if __name__ == "__main__":
    unittest.main()
