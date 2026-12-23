import re
import unittest
from datetime import date, datetime, timedelta, timezone

from watchpost.normalize import html_to_text, normalize_record, rss_id
from watchpost.schema import (
    SchemaError,
    clean_text,
    normalize_ts,
    validate_event,
)
from watchpost.scoring import hot_score

_MISSING = object()


def make_event(**overrides):
    event = {
        "id": "evt-1",
        "ts": "2024-01-02T03:04:05Z",
        "source": "feed-1",
        "domain": "cyber",
        "category": "news",
        "title": "Title",
        "body": "Body",
        "tags": ["a", "b"],
        "entities": ["CVE-2024-0001"],
        "ll": None,
        "hot": 10,
        "confidence": 0.5,
        "priv": False,
        "prov": {
            "collector": "rss",
            "run_id": "run-1",
            "fetched_at": "2024-01-02T03:05:00Z",
            "raw_ref": "raw/1",
        },
    }
    for key, value in overrides.items():
        if value is _MISSING:
            event.pop(key, None)
        else:
            event[key] = value
    return event


class CleanTextTests(unittest.TestCase):
    def test_trims_caps_and_removes_controls(self):
        self.assertEqual(clean_text("  hello  ", 100), "hello")
        self.assertEqual(clean_text("a\x00b\x07c\x1fd", 100), "abcd")
        self.assertEqual(clean_text("a\nb\tc", 100), "abc")
        self.assertEqual(clean_text("abcdef", 3), "abc")
        self.assertEqual(clean_text(None, 10), "")
        self.assertEqual(clean_text("  ", 10), "")
        self.assertEqual(clean_text(123, 10), "123")

    def test_c1_controls_removed(self):
        self.assertEqual(clean_text("a\x7fb\x85c", 100), "abc")


class NormalizeTsTests(unittest.TestCase):
    def test_utc_and_offsets(self):
        self.assertEqual(normalize_ts("2024-01-02T03:04:05Z"), "2024-01-02T03:04:05Z")
        self.assertEqual(normalize_ts("2024-01-02T05:04:05+02:00"), "2024-01-02T03:04:05Z")
        self.assertEqual(normalize_ts("2024-01-01T22:04:05-05:00"), "2024-01-02T03:04:05Z")
        self.assertEqual(normalize_ts("2024-01-02T03:04:05"), "2024-01-02T03:04:05Z")
        self.assertEqual(normalize_ts("2024-01-02 03:04:05"), "2024-01-02T03:04:05Z")
        self.assertEqual(normalize_ts("2024-01-02T03:04:05.987Z"), "2024-01-02T03:04:05Z")

    def test_date_only_and_objects(self):
        self.assertEqual(normalize_ts("2024-01-02"), "2024-01-02T00:00:00Z")
        self.assertEqual(normalize_ts(date(2024, 1, 2)), "2024-01-02T00:00:00Z")
        aware = datetime(2024, 1, 2, 5, 0, 0, tzinfo=timezone(timedelta(hours=2)))
        self.assertEqual(normalize_ts(aware), "2024-01-02T03:00:00Z")
        naive = datetime(2024, 1, 2, 3, 0, 0)
        self.assertEqual(normalize_ts(naive), "2024-01-02T03:00:00Z")

    def test_rfc2822_fallback(self):
        self.assertEqual(
            normalize_ts("Mon, 01 Jan 2024 12:00:00 GMT"), "2024-01-01T12:00:00Z"
        )

    def test_default_and_errors(self):
        self.assertEqual(
            normalize_ts(None, default="2024-01-02T00:00:00Z"), "2024-01-02T00:00:00Z"
        )
        self.assertEqual(
            normalize_ts("   ", default="2024-01-02"), "2024-01-02T00:00:00Z"
        )
        for bad in (None, "", "not-a-date", "2024-02-30", 12345, True):
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    normalize_ts(bad)


class ValidateEventTests(unittest.TestCase):
    def test_valid_event_returns_fresh_normalized_dict(self):
        source = make_event()
        result = validate_event(source)
        self.assertEqual(result["id"], "evt-1")
        self.assertEqual(result["ts"], "2024-01-02T03:04:05Z")
        self.assertEqual(result["source"], "feed-1")
        self.assertEqual(result["domain"], "cyber")
        self.assertEqual(result["category"], "news")
        self.assertEqual(result["title"], "Title")
        self.assertEqual(result["body"], "Body")
        self.assertEqual(result["tags"], ["a", "b"])
        self.assertEqual(result["entities"], ["CVE-2024-0001"])
        self.assertIsNone(result["ll"])
        self.assertEqual(result["hot"], 10)
        self.assertEqual(result["confidence"], 0.5)
        self.assertIs(result["priv"], False)
        self.assertEqual(
            result["prov"],
            {
                "collector": "rss",
                "run_id": "run-1",
                "fetched_at": "2024-01-02T03:05:00Z",
                "raw_ref": "raw/1",
            },
        )
        self.assertEqual(
            set(result),
            {
                "id",
                "ts",
                "source",
                "domain",
                "category",
                "title",
                "body",
                "tags",
                "entities",
                "ll",
                "hot",
                "confidence",
                "priv",
                "prov",
            },
        )
        source["tags"].append("mutated")
        source["prov"]["run_id"] = "changed"
        self.assertNotIn("mutated", result["tags"])
        self.assertEqual(result["prov"]["run_id"], "run-1")

    def test_unknown_fields_dropped(self):
        result = validate_event(make_event(extra="ignored"))
        self.assertNotIn("extra", result)

    def test_defaults(self):
        event = make_event(
            priv=_MISSING,
            hot=_MISSING,
            body=_MISSING,
            tags=_MISSING,
            entities=_MISSING,
            ll=_MISSING,
        )
        result = validate_event(event)
        self.assertIs(result["priv"], True)
        self.assertEqual(result["body"], "")
        self.assertEqual(result["tags"], [])
        self.assertEqual(result["entities"], [])
        self.assertIsNone(result["ll"])
        self.assertEqual(result["hot"], hot_score("news", "Title", "Body", ()))

    def test_priv_fail_closed(self):
        self.assertIs(validate_event(make_event(priv=_MISSING))["priv"], True)
        self.assertIs(validate_event(make_event(priv=None))["priv"], True)
        self.assertIs(validate_event(make_event(priv=True))["priv"], True)
        self.assertIs(validate_event(make_event(priv=False))["priv"], False)
        for bad in ("false", 0, 1, []):
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(priv=bad))

    def test_required_fields(self):
        for field in ("id", "ts", "source", "domain", "category", "title", "confidence", "prov"):
            with self.subTest(field=field):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(**{field: _MISSING}))
        with self.assertRaises(SchemaError):
            validate_event("not a dict")

    def test_domain_and_category_bounds(self):
        self.assertEqual(validate_event(make_event(domain="geo"))["domain"], "geo")
        self.assertEqual(validate_event(make_event(domain="net"))["domain"], "net")
        self.assertEqual(validate_event(make_event(domain="sensor"))["domain"], "sensor")
        for bad in ("Cyber", "unknown", "", 1):
            with self.subTest(domain=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(domain=bad))
        self.assertEqual(validate_event(make_event(category="vuln"))["category"], "vuln")
        for bad in ("", "  ", 5):
            with self.subTest(category=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(category=bad))

    def test_title_and_body_cleanup_and_caps(self):
        result = validate_event(make_event(title="  A\x00B\x07  ", body="  x\x01y  "))
        self.assertEqual(result["title"], "AB")
        self.assertEqual(result["body"], "xy")
        long_title = "t" * 500
        long_body = "b" * 5000
        result = validate_event(make_event(title=long_title, body=long_body))
        self.assertEqual(len(result["title"]), 300)
        self.assertEqual(len(result["body"]), 4000)
        with self.assertRaises(SchemaError):
            validate_event(make_event(title=""))
        with self.assertRaises(SchemaError):
            validate_event(make_event(title=123))
        with self.assertRaises(SchemaError):
            validate_event(make_event(body=123))
        self.assertEqual(validate_event(make_event(body=None))["body"], "")

    def test_tags_and_entities(self):
        result = validate_event(
            make_event(tags=[" a ", "", "b\x00"], entities=["  E1  ", "E2"])
        )
        self.assertEqual(result["tags"], ["a", "b"])
        self.assertEqual(result["entities"], ["E1", "E2"])
        many_tags = [f"t{i}" for i in range(100)]
        result = validate_event(make_event(tags=many_tags))
        self.assertLessEqual(len(result["tags"]), 32)
        self.assertEqual(result["tags"][0], "t0")
        long_tag = "x" * 200
        result = validate_event(make_event(tags=[long_tag]))
        self.assertLessEqual(len(result["tags"][0]), 64)
        many_entities = [f"e{i}" for i in range(200)]
        result = validate_event(make_event(entities=many_entities))
        self.assertLessEqual(len(result["entities"]), 64)
        for bad in ("not-a-list", [1], [None], 5):
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(tags=bad))
        for bad in ("not-a-list", [1]):
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(entities=bad))

    def test_coordinates(self):
        result = validate_event(make_event(ll=[90, 180]))
        self.assertEqual(result["ll"], [90.0, 180.0])
        result = validate_event(make_event(ll=[-90, -180]))
        self.assertEqual(result["ll"], [-90.0, -180.0])
        result = validate_event(make_event(ll=[39.7392, -104.9903]))
        self.assertEqual(result["ll"], [39.7392, -104.9903])
        self.assertIsNone(validate_event(make_event(ll=None))["ll"])
        bad_values = [
            [90.1, 0],
            [-90.1, 0],
            [0, 180.1],
            [0, -180.1],
            [float("nan"), 0],
            [0, float("inf")],
            [1],
            [1, 2, 3],
            "1,2",
            [True, 0],
            ["1", "2"],
        ]
        for bad in bad_values:
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(ll=bad))

    def test_confidence(self):
        self.assertEqual(validate_event(make_event(confidence=0))["confidence"], 0.0)
        self.assertEqual(validate_event(make_event(confidence=1))["confidence"], 1.0)
        for bad in (-0.01, 1.01, "0.5", True, float("nan"), float("inf")):
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(confidence=bad))

    def test_hot(self):
        self.assertEqual(validate_event(make_event(hot=0))["hot"], 0)
        self.assertEqual(validate_event(make_event(hot=100))["hot"], 100)
        for bad in (-1, 101, "50", True, float("nan")):
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(hot=bad))
        computed = validate_event(make_event(hot=None))
        self.assertEqual(computed["hot"], hot_score("news", "Title", "Body", ["a", "b"]))

    def test_allowed_sources(self):
        self.assertEqual(validate_event(make_event(), allowed_sources={"feed-1"})["source"], "feed-1")
        self.assertEqual(validate_event(make_event(), allowed_sources=["feed-1"])["source"], "feed-1")
        with self.assertRaises(SchemaError):
            validate_event(make_event(), allowed_sources={"other"})
        with self.assertRaises(SchemaError):
            validate_event(make_event(), allowed_sources=set())

    def test_prov_validation(self):
        result = validate_event(
            make_event(
                prov={
                    "collector": "kev",
                    "run_id": "r2",
                    "fetched_at": "2024-01-02",
                    "raw_ref": "raw/2",
                }
            )
        )
        self.assertEqual(result["prov"]["fetched_at"], "2024-01-02T00:00:00Z")
        result = validate_event(make_event(prov={"collector": "kev"}))
        self.assertEqual(result["prov"]["run_id"], "")
        self.assertEqual(result["prov"]["raw_ref"], "")
        self.assertEqual(result["prov"]["fetched_at"], "2024-01-02T03:04:05Z")
        for bad in (
            "nope",
            {},
            {"collector": ""},
            {"collector": 1},
            {"collector": "rss", "run_id": 1},
            {"collector": "rss", "raw_ref": 1},
            {"collector": "rss", "fetched_at": "bad"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(SchemaError):
                    validate_event(make_event(prov=bad))


class ScoringTests(unittest.TestCase):
    def test_deterministic_and_bounded(self):
        args = ("vuln", "Critical zero-day exploited in the wild", "Remote code execution ransomware", ["KEV", "critical"])
        first = hot_score(*args)
        self.assertIsInstance(first, int)
        self.assertEqual(first, hot_score(*args))
        self.assertGreaterEqual(first, 0)
        self.assertLessEqual(first, 100)
        maxed = hot_score(
            "vuln",
            "zero-day 0-day actively exploited exploited in the wild remote code execution rce "
            "ransomware critical exploitation breach emergency exploit malware kev outage "
            "vulnerability attack phishing cve",
            "",
            ["critical"],
        )
        self.assertEqual(maxed, 100)

    def test_keywords_raise_score_and_category_matters(self):
        base = hot_score("news", "routine update", "", ())
        critical = hot_score("news", "critical zero-day actively exploited", "", ())
        self.assertGreater(critical, base)
        self.assertGreater(hot_score("vuln", "", "", ()), hot_score("news", "", "", ()))
        self.assertGreater(
            hot_score("news", "", "", ["ransomware"]), hot_score("news", "", "", ())
        )
        self.assertEqual(hot_score("news", "source code", "", ()), hot_score("news", "plain", "", ()))


class HtmlToTextTests(unittest.TestCase):
    def test_tags_entities_scripts(self):
        self.assertEqual(html_to_text("<p>Hello <b>world</b></p>"), "Hello world")
        self.assertEqual(
            html_to_text("<p>Summary</p><script>alert(1)</script><p>text &amp; more</p>"),
            "Summary text & more",
        )
        self.assertEqual(
            html_to_text("<style>body{display:none}</style><div>Visible</div>"),
            "Visible",
        )
        self.assertEqual(html_to_text("&lt;b&gt;literal&lt;/b&gt;"), "<b>literal</b>")
        self.assertEqual(html_to_text("a<br>b"), "a b")
        self.assertEqual(html_to_text(""), "")
        self.assertEqual(html_to_text(None), "")
        self.assertEqual(html_to_text("<script>unclosed"), "")


class RssIdTests(unittest.TestCase):
    ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

    def test_stable_scoped_and_valid(self):
        first = rss_id("feed-one", guid="guid-1", link="https://example.com/a")
        self.assertEqual(first, rss_id("feed-one", guid="guid-1", link="https://example.com/a"))
        self.assertRegex(first, self.ID_RE)
        self.assertLessEqual(len(first), 32)
        self.assertNotEqual(first, rss_id("feed-two", guid="guid-1"))
        self.assertNotEqual(first, rss_id("feed-one", guid="guid-2"))
        # guid takes priority over link and title.
        self.assertEqual(first, rss_id("feed-one", guid="guid-1", link="https://other/x"))

    def test_fallback_order(self):
        by_link = rss_id("s", link="https://example.com/a", title="T", published="2024-01-01")
        self.assertEqual(by_link, rss_id("s", link="https://example.com/a", title="Other"))
        self.assertNotEqual(by_link, rss_id("s", title="T", published="2024-01-01"))
        a = rss_id("s", title="T", published="2024-01-01")
        b = rss_id("s", title="T", published="2024-01-02")
        self.assertNotEqual(a, b)
        self.assertEqual(
            rss_id("s", title="T", fetched_at="2024-01-01"),
            rss_id("s", title="T", published="2024-01-01"),
        )
        for value in (
            rss_id("s"),
            rss_id("with spaces/source", guid="g"),
            rss_id("UPPER", link="x"),
        ):
            self.assertRegex(value, self.ID_RE)


class NormalizeRecordTests(unittest.TestCase):
    def test_rss_record(self):
        record = {
            "v": 0,
            "kind": "event",
            "collector": "rss",
            "source": "feed-1",
            "id": "item-1",
            "run_id": "run-1",
            "fetched_at": "2024-01-02T00:00:00Z",
            "raw": {
                "title": "Hello World",
                "link": "https://example.com/post",
                "summary": "<p>Summary <b>text</b><script>evil()</script></p>",
                "published": "2024-01-01T12:00:00+02:00",
                "categories": ["Security", "News"],
                "feed": {"title": "Example"},
            },
        }
        result = normalize_record(record)
        self.assertEqual(result["id"], "item-1")
        self.assertEqual(result["source"], "feed-1")
        self.assertEqual(result["domain"], "cyber")
        self.assertEqual(result["category"], "news")
        self.assertEqual(result["title"], "Hello World")
        self.assertEqual(result["body"], "Summary text")
        self.assertEqual(result["ts"], "2024-01-01T10:00:00Z")
        self.assertEqual(result["tags"], ["Security", "News"])
        self.assertEqual(result["entities"], [])
        self.assertIsNone(result["ll"])
        self.assertEqual(result["confidence"], 0.6)
        self.assertIs(result["priv"], False)
        self.assertEqual(result["prov"]["collector"], "rss")
        self.assertEqual(result["prov"]["run_id"], "run-1")
        self.assertEqual(result["prov"]["fetched_at"], "2024-01-02T00:00:00Z")
        self.assertTrue(result["prov"]["raw_ref"])
        self.assertGreater(result["hot"], 0)

    def test_rss_missing_published_and_id(self):
        record = {
            "v": 0,
            "kind": "event",
            "collector": "rss",
            "source": "feed-1",
            "run_id": "run-1",
            "fetched_at": "2024-01-02T00:00:00Z",
            "raw": {
                "title": "No Date",
                "guid": "guid-42",
                "link": "https://example.com/no-date",
                "summary": "plain &amp; text",
            },
        }
        result = normalize_record(record)
        self.assertEqual(result["ts"], "2024-01-02T00:00:00Z")
        self.assertEqual(result["id"], rss_id("feed-1", guid="guid-42"))
        self.assertEqual(result["body"], "plain & text")
        self.assertEqual(
            result["prov"]["fetched_at"], "2024-01-02T00:00:00Z"
        )

    def test_kev_record(self):
        record = {
            "v": 0,
            "kind": "event",
            "collector": "kev",
            "source": "kev",
            "id": "CVE-2024-1234",
            "run_id": "run-kev",
            "fetched_at": "2024-02-01T06:00:00Z",
            "raw": {
                "cveID": "CVE-2024-1234",
                "vendorProject": "Example Vendor",
                "product": "Example Product",
                "vulnerabilityName": "Example RCE Vulnerability",
                "dateAdded": "2024-01-15",
                "shortDescription": "A critical flaw allows remote code execution.",
                "requiredAction": "Apply updates.",
                "dueDate": "2024-02-05",
                "knownRansomwareCampaignUse": "Known",
            },
        }
        result = normalize_record(record)
        self.assertEqual(result["id"], "CVE-2024-1234")
        self.assertEqual(result["source"], "kev")
        self.assertEqual(result["domain"], "cyber")
        self.assertEqual(result["category"], "vuln")
        self.assertEqual(result["ts"], "2024-01-15T00:00:00Z")
        self.assertEqual(result["title"], "Example RCE Vulnerability")
        self.assertIn("A critical flaw allows remote code execution.", result["body"])
        self.assertIn("Apply updates.", result["body"])
        self.assertIn("CVE-2024-1234", result["entities"])
        self.assertEqual(result["tags"], ["Example Vendor", "Example Product", "KEV"])
        self.assertEqual(result["confidence"], 0.9)
        self.assertIs(result["priv"], False)
        self.assertEqual(result["prov"]["collector"], "kev")
        self.assertEqual(result["prov"]["run_id"], "run-kev")
        self.assertGreaterEqual(result["hot"], 35)

    def test_kev_missing_cve_rejected(self):
        record = {
            "collector": "kev",
            "source": "kev",
            "fetched_at": "2024-02-01T06:00:00Z",
            "raw": {"vulnerabilityName": "No CVE"},
        }
        with self.assertRaises(SchemaError):
            normalize_record(record)

    def test_already_normalized_event_passes_directly(self):
        event = make_event(priv=True)
        result = normalize_record(event)
        self.assertEqual(result["id"], "evt-1")
        self.assertIs(result["priv"], True)
        other = normalize_record(make_event(priv=_MISSING))
        self.assertIs(other["priv"], True)

    def test_raw_object_already_normalized(self):
        inner = make_event(
            id="inner-1",
            source="feed-1",
            domain="geo",
            category="scene",
            priv=True,
        )
        record = {
            "v": 0,
            "kind": "event",
            "collector": "rss",
            "source": "feed-1",
            "id": "envelope-id",
            "run_id": "r1",
            "fetched_at": "2024-01-02T03:05:00Z",
            "raw": inner,
        }
        result = normalize_record(record)
        self.assertEqual(result["id"], "inner-1")
        self.assertEqual(result["domain"], "geo")
        self.assertEqual(result["category"], "scene")
        self.assertIs(result["priv"], True)
        self.assertEqual(result["prov"]["collector"], "rss")

        # Normalized raw without prov or priv: provenance filled, priv fails closed.
        inner_min = make_event(prov=_MISSING, priv=_MISSING)
        record["raw"] = inner_min
        result = normalize_record(record)
        self.assertIs(result["priv"], True)
        self.assertEqual(result["prov"]["collector"], "rss")
        self.assertEqual(result["prov"]["run_id"], "r1")

    def test_invalid_envelopes_rejected(self):
        base = {
            "v": 0,
            "kind": "event",
            "collector": "rss",
            "source": "feed-1",
            "id": "x",
            "fetched_at": "2024-01-02T00:00:00Z",
            "raw": {"title": "T"},
        }
        with self.assertRaises(SchemaError):
            normalize_record({**base, "collector": "unknown"})
        with self.assertRaises(SchemaError):
            normalize_record({**base, "kind": "health"})
        with self.assertRaises(SchemaError):
            normalize_record({**base, "v": 1})
        with self.assertRaises(SchemaError):
            normalize_record({"kind": "event", "raw": {"title": "T"}})
        with self.assertRaises(SchemaError):
            normalize_record({"kind": "event", "collector": "rss", "raw": "not-an-object"})
        with self.assertRaises(SchemaError):
            normalize_record({"foo": "bar"})
        with self.assertRaises(SchemaError):
            normalize_record("not a dict")


if __name__ == "__main__":
    unittest.main()
