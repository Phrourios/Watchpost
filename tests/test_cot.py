"""Offline tests for CoT export, CoT import and the cot CLI."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools import cot as cot_cli
from tools import demo_data
from watchpost.aggregate import build, parse_now
from watchpost.cot import (
    COT_UNKNOWN,
    MAX_IMPORT_BYTES,
    CotError,
    CotEvent,
    CotPoint,
    board_to_cot,
    import_cot,
    parse_cot_xml,
    render_cot,
    to_raw_record,
)
from watchpost.normalize import normalize_record

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"

EVENT_XML = (
    '<?xml version="1.0" encoding="utf-8"?>\n'
    '<event version="2.0" uid="ALPHA-1" type="a-f-G-U-C" how="m-g" '
    'time="2026-12-30T12:00:00.000Z" start="2026-12-30T12:00:00.000Z" '
    'stale="2026-12-30T12:30:00.000Z">\n'
    '  <point lat="47.365590" lon="8.524997" hae="150.0" ce="10.0" le="5.0"/>\n'
    '  <detail><contact callsign="ALPHA &amp; ONE"/>'
    "<remarks>Check &lt;point&gt; &amp; report</remarks></detail>\n"
    "</event>"
)

SAMPLE_BOARD = {
    "generated_at": "2026-12-30T12:00:00Z",
    "locations": [
        {"id": "home", "name": "OPS-DENVER", "lat": 39.73, "lon": -104.98},
        {"id": "hidden", "name": "SECRET SITE", "lat": 10.0, "lon": 20.0, "priv": True},
    ],
    "items": [
        {
            "id": "evt-1",
            "src": "SEC NEWS",
            "cat": "news",
            "dom": "cyber",
            "title": 'A & <B> "quoted"',
            "ts": 1767000000000,
            "iso_ts": "2026-12-30T10:00:00Z",
            "ll": [47.365590, 8.524997],
            "priv": False,
            "classification": "OBSERVED",
            "matched_assets": ["vpn-hub"],
            "body": "SECRET BODY",
            "tags": ["x"],
            "entities": ["y"],
            "prov": {"collector": "rss"},
        },
        {
            "id": "evt-priv",
            "src": "SEC NEWS",
            "cat": "news",
            "dom": "cyber",
            "title": "PRIVATE TITLE",
            "iso_ts": "2026-12-30T10:05:00Z",
            "ll": [39.0, -105.0],
            "priv": True,
        },
        {
            "id": "evt-missing-priv",
            "src": "SEC NEWS",
            "cat": "news",
            "dom": "cyber",
            "title": "NO PRIV FLAG",
            "iso_ts": "2026-12-30T10:06:00Z",
            "ll": [39.0, -105.0],
        },
        {
            "id": "evt-no-ll",
            "src": "SEC NEWS",
            "cat": "news",
            "dom": "cyber",
            "title": "NO LOCATION",
            "iso_ts": "2026-12-30T10:07:00Z",
            "ll": None,
            "priv": False,
        },
        {
            "id": "evt-2",
            "src": "OTHER FEED",
            "cat": "scene",
            "dom": "geo",
            "title": "Geo report",
            "iso_ts": "2026-12-30T11:00:00Z",
            "ll": [-33.8678, 151.2073],
            "priv": False,
            "classification": "OBSERVED",
        },
        {
            "id": "evt-epoch",
            "src": "EPOCH FEED",
            "cat": "raw",
            "dom": "geo",
            "title": "Epoch report",
            "ts": 0,
            "ll": [0.0, 0.0],
            "priv": False,
        },
    ],
    "assets": [
        {
            "id": "vpn-hub",
            "name": 'VPN "Hub" & Edge',
            "kind": "network",
            "criticality": 5,
            "location": "home",
        },
        {
            "id": "unknown-loc",
            "name": "Nowhere",
            "kind": "server",
            "criticality": 2,
            "location": "WAN",
        },
        {
            "id": "hidden-asset",
            "name": "Secret asset",
            "kind": "server",
            "criticality": 5,
            "location": "hidden",
        },
    ],
}

EXPECTED_UIDS = [
    "watchpost:event:EPOCH FEED:evt-epoch",
    "watchpost:event:SEC NEWS:evt-1",
    "watchpost:event:OTHER FEED:evt-2",
    "watchpost:asset:vpn-hub",
]


def make_event_doc(attrs=None, point=None, points=None, details=None):
    base_attrs = {
        "version": "2.0",
        "uid": "ALPHA-1",
        "type": "a-f-G-U-C",
        "how": "m-g",
        "time": "2026-12-30T12:00:00.000Z",
        "start": "2026-12-30T12:00:00.000Z",
        "stale": "2026-12-30T12:30:00.000Z",
    }
    if attrs:
        for key, value in attrs.items():
            if value is None:
                base_attrs.pop(key, None)
            else:
                base_attrs[key] = value
    attr_text = " ".join(f'{key}="{value}"' for key, value in base_attrs.items())
    if points is None:
        base_point = {
            "lat": "47.365590",
            "lon": "8.524997",
            "hae": "150.0",
            "ce": "10.0",
            "le": "5.0",
        }
        if point:
            for key, value in point.items():
                if value is None:
                    base_point.pop(key, None)
                else:
                    base_point[key] = value
        points = [
            "<point "
            + " ".join(f'{key}="{value}"' for key, value in base_point.items())
            + "/>"
        ]
    if details is None:
        details = (
            '<detail><contact callsign="ALPHA &amp; ONE"/>'
            "<remarks>Check &lt;point&gt; &amp; report</remarks></detail>"
        )
    return f"<event {attr_text}>{''.join(points)}{details}</event>"


def run_cli(argv, stdin_bytes=None):
    out = io.StringIO()
    err = io.StringIO()
    old_stdin = None
    if stdin_bytes is not None:
        old_stdin = __import__("sys").stdin
        __import__("sys").stdin = type(
            "StdinStub", (), {"buffer": io.BytesIO(stdin_bytes)}
        )()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cot_cli.main(argv)
    finally:
        if old_stdin is not None:
            __import__("sys").stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


class ParseCotXmlTests(unittest.TestCase):
    def test_valid_event_fields(self):
        events = parse_cot_xml(EVENT_XML)
        self.assertEqual(
            events,
            [
                CotEvent(
                    uid="ALPHA-1",
                    type="a-f-G-U-C",
                    how="m-g",
                    time="2026-12-30T12:00:00Z",
                    start="2026-12-30T12:00:00Z",
                    stale="2026-12-30T12:30:00Z",
                    point=CotPoint(47.36559, 8.524997, 150.0, 10.0, 5.0),
                    callsign="ALPHA & ONE",
                    remarks="Check <point> & report",
                )
            ],
        )

    def test_wrapper_stream_declarations_and_bom(self):
        second = EVENT_XML.split("?>", 1)[1].replace("ALPHA-1", "ALPHA-2")
        first = EVENT_XML.split("?>", 1)[1]
        wrapped = parse_cot_xml("<events>" + first + second + "</events>")
        self.assertEqual([event.uid for event in wrapped], ["ALPHA-1", "ALPHA-2"])
        stream = (
            '\ufeff<?xml version="1.0"?>'
            + first
            + '\n<?xml version="1.0" encoding="utf-8"?>\n'
            + second
            + "\n"
        )
        parsed_stream = parse_cot_xml(stream.encode("utf-8"))
        self.assertEqual([event.uid for event in parsed_stream], ["ALPHA-1", "ALPHA-2"])

    def test_missing_detail_and_sentinel_point(self):
        doc = make_event_doc(
            attrs={"uid": "u-1"},
            point={"hae": "9999999.0", "ce": "9999999.0", "le": "9999999.0"},
            details="",
        )
        event = parse_cot_xml(doc)[0]
        self.assertEqual(event.callsign, "")
        self.assertEqual(event.remarks, "")
        self.assertEqual(event.point, CotPoint(47.36559, 8.524997, 9999999.0, 9999999.0, 9999999.0))

    def test_validation_errors(self):
        cases = [
            ("missing uid", make_event_doc(attrs={"uid": None}), "uid"),
            ("missing how", make_event_doc(attrs={"how": None}), "how"),
            ("bad version", make_event_doc(attrs={"version": "1.1"}), "version"),
            ("bad type", make_event_doc(attrs={"type": "bad type"}), "type"),
            ("bad how", make_event_doc(attrs={"how": "gps"}), "how"),
            ("long uid", make_event_doc(attrs={"uid": "u" * 129}), "uid"),
            ("bad time", make_event_doc(attrs={"time": "yesterday"}), "time"),
            ("date only", make_event_doc(attrs={"time": "2026-12-30"}), "time"),
            (
                "stale equal",
                make_event_doc(
                    attrs={"stale": "2026-12-30T12:00:00.000Z"}
                ),
                "stale must be later than start",
            ),
            (
                "stale before",
                make_event_doc(attrs={"stale": "2026-12-30T11:59:59.000Z"}),
                "stale must be later than start",
            ),
            ("no point", make_event_doc(points=[]), "point"),
            ("two points", make_event_doc(points=["<point lat='0' lon='0' hae='0' ce='0' le='0'/>"] * 2), "point"),
            ("point lat missing", make_event_doc(point={"lat": None}), "lat"),
            ("point lon out of range", make_event_doc(point={"lon": "181"}), "longitude"),
            ("point lat out of range", make_event_doc(point={"lat": "91"}), "latitude"),
            ("point hae nan", make_event_doc(point={"hae": "nan"}), "hae"),
            ("point ce negative", make_event_doc(point={"ce": "-1"}), "ce"),
            ("point le negative", make_event_doc(point={"le": "-0.5"}), "le"),
            ("two details", make_event_doc(details="<detail/><detail/>"), "detail"),
        ]
        for name, doc, needle in cases:
            with self.subTest(name=name):
                with self.assertRaises(CotError) as caught:
                    parse_cot_xml(doc)
                self.assertIn(needle, str(caught.exception))

    def test_malformed_and_unsafe_xml(self):
        second_bad = make_event_doc(attrs={"uid": None})
        good = make_event_doc()
        with self.assertRaises(CotError) as caught:
            parse_cot_xml("<events>" + good + second_bad + "</events>")
        self.assertIn("event 2:", str(caught.exception))
        for bad in (
            "",
            "   ",
            "not xml",
            "<event",
            "<foo/>",
            "<events><foo/></events>",
            '<!DOCTYPE foo [<!ENTITY x "y">]><event/>',
            '<!ENTITY x "y">',
            b"\xff\xfe",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(CotError):
                    parse_cot_xml(bad)

    def test_size_and_event_count_guards(self):
        with self.assertRaises(CotError) as caught:
            parse_cot_xml(EVENT_XML, max_bytes=20)
        self.assertIn("exceeds 20 bytes", str(caught.exception))
        minimal = (
            '<event version="2.0" uid="u" type="a-f-G" how="m-g" '
            'time="2026-12-30T12:00:00Z" start="2026-12-30T12:00:00Z" '
            'stale="2026-12-30T12:01:00Z">'
            '<point lat="0" lon="0" hae="0" ce="0" le="0"/></event>'
        )
        with self.assertRaises(CotError) as caught:
            parse_cot_xml("<events>" + minimal * 10001 + "</events>", max_bytes=10_000_000)
        self.assertIn("too many CoT events", str(caught.exception))


class RawRecordTests(unittest.TestCase):
    def test_to_raw_record_literal(self):
        event = parse_cot_xml(EVENT_XML)[0]
        record = to_raw_record(
            event, source="cot", run_id="run-1", fetched_at="2026-12-30T12:05:00Z"
        )
        self.assertEqual(
            record,
            {
                "v": 0,
                "kind": "event",
                "collector": "cot",
                "source": "cot",
                "id": "cot-5a34059f00e1a1ad",
                "run_id": "run-1",
                "fetched_at": "2026-12-30T12:05:00Z",
                "raw": {
                    "id": "cot-5a34059f00e1a1ad",
                    "source": "cot",
                    "ts": "2026-12-30T12:00:00Z",
                    "domain": "geo",
                    "category": "scene",
                    "title": "ALPHA & ONE",
                    "body": "Check <point> & report",
                    "tags": ["cot", "a-f-G-U-C"],
                    "entities": ["ALPHA-1"],
                    "ll": [47.36559, 8.524997],
                    "confidence": 0.5,
                    "priv": True,
                },
            },
        )

    def test_normalizes_to_event_with_cot_provenance(self):
        event = parse_cot_xml(EVENT_XML)[0]
        record = to_raw_record(
            event, source="cot", run_id="run-1", fetched_at="2026-12-30T12:05:00Z"
        )
        normalized = normalize_record(record)
        self.assertEqual(
            normalized,
            {
                "id": "cot-5a34059f00e1a1ad",
                "ts": "2026-12-30T12:00:00Z",
                "source": "cot",
                "domain": "geo",
                "category": "scene",
                "title": "ALPHA & ONE",
                "body": "Check <point> & report",
                "tags": ["cot", "a-f-G-U-C"],
                "entities": ["ALPHA-1"],
                "ll": [47.36559, 8.524997],
                "hot": 20,
                "confidence": 0.5,
                "priv": True,
                "prov": {
                    "collector": "cot",
                    "run_id": "run-1",
                    "fetched_at": "2026-12-30T12:05:00Z",
                    "raw_ref": "cot:cot:cot-5a34059f00e1a1ad",
                },
            },
        )

    def test_title_falls_back_to_uid(self):
        doc = make_event_doc(attrs={"uid": "u-1"}, details="")
        event = parse_cot_xml(doc)[0]
        record = to_raw_record(
            event, source="cot", run_id="run-1", fetched_at="2026-12-30T12:05:00Z"
        )
        self.assertEqual(record["raw"]["title"], "u-1")
        self.assertEqual(record["raw"]["body"], "")

    def test_time_normalized_and_id_changes_with_time(self):
        first = parse_cot_xml(EVENT_XML)[0]
        second = parse_cot_xml(
            EVENT_XML.replace(
                "2026-12-30T12:00:00.000Z", "2026-12-30T12:00:01.000Z"
            )
        )[0]
        first_record = to_raw_record(
            first, run_id="r", fetched_at="2026-12-30T12:05:00Z"
        )
        second_record = to_raw_record(
            second, run_id="r", fetched_at="2026-12-30T12:05:00Z"
        )
        self.assertNotEqual(first_record["id"], second_record["id"])
        self.assertEqual(first_record["id"], to_raw_record(
            first, run_id="r2", fetched_at="2026-12-31T00:00:00Z"
        )["id"])

    def test_bad_provenance_rejected(self):
        event = parse_cot_xml(EVENT_XML)[0]
        for kwargs in (
            {"source": "", "run_id": "r", "fetched_at": "2026-12-30T12:05:00Z"},
            {"source": "cot", "run_id": "", "fetched_at": "2026-12-30T12:05:00Z"},
            {"source": "cot", "run_id": "r", "fetched_at": "bad"},
            {"source": "cot", "run_id": "r" * 129, "fetched_at": "2026-12-30T12:05:00Z"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(CotError):
                    to_raw_record(event, **kwargs)


class ImportCotTests(unittest.TestCase):
    def test_import_writes_records_and_dedupes(self):
        second = EVENT_XML.split("?>", 1)[1].replace("ALPHA-1", "ALPHA-2")
        first = EVENT_XML.split("?>", 1)[1]
        data = (first + "\n" + second).encode("utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            result = import_cot(
                root,
                data,
                source="cot",
                run_id="run-1",
                fetched_at="2026-12-30T12:05:00Z",
            )
            self.assertEqual(result["events"], 2)
            self.assertEqual(result["added"], 2)
            self.assertEqual(result["duplicates"], 0)
            raw_path = root / "data" / "raw" / "cot.jsonl"
            lines = [json.loads(line) for line in raw_path.read_text().splitlines()]
            self.assertEqual(lines, result["records"])
            self.assertEqual([row["raw"]["entities"] for row in lines], [["ALPHA-1"], ["ALPHA-2"]])
            self.assertTrue(all(row["collector"] == "cot" for row in lines))
            self.assertTrue(all(row["raw"]["priv"] is True for row in lines))
            again = import_cot(
                root,
                data,
                source="cot",
                run_id="run-2",
                fetched_at="2026-12-30T12:06:00Z",
            )
            self.assertEqual(again["events"], 2)
            self.assertEqual(again["added"], 0)
            self.assertEqual(again["duplicates"], 2)
            self.assertEqual(len(raw_path.read_text().splitlines()), 2)
            third = import_cot(
                root,
                make_event_doc(attrs={"uid": "ALPHA-3"}),
                source="cot",
                run_id="run-3",
                fetched_at="2026-12-30T12:07:00Z",
            )
            self.assertEqual(third["added"], 1)
            self.assertEqual(len(raw_path.read_text().splitlines()), 3)

    def test_import_validation_failure_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(CotError):
                import_cot(
                    root,
                    "<event>broken",
                    source="cot",
                    run_id="run-1",
                    fetched_at="2026-12-30T12:05:00Z",
                )
            with self.assertRaises(CotError):
                import_cot(
                    root,
                    EVENT_XML,
                    source="cot",
                    run_id="run-1",
                    fetched_at="not-a-date",
                )
            with self.assertRaises(CotError):
                import_cot(
                    root,
                    EVENT_XML,
                    source="cot",
                    run_id="",
                    fetched_at="2026-12-30T12:05:00Z",
                )
            self.assertFalse((root / "data" / "raw" / "cot.jsonl").exists())

    def test_import_max_bytes_argument(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(CotError):
                import_cot(
                    Path(tmp),
                    EVENT_XML,
                    source="cot",
                    run_id="run-1",
                    fetched_at="2026-12-30T12:05:00Z",
                    max_bytes=10,
                )


class BoardExportTests(unittest.TestCase):
    def test_export_mapping_order_and_privacy(self):
        lines = board_to_cot(SAMPLE_BOARD)
        self.assertEqual(len(lines), 4)
        roots = [ET.fromstring(line) for line in lines]
        self.assertEqual([root.get("uid") for root in roots], EXPECTED_UIDS)
        combined = "\n".join(lines)
        for hidden in (
            "PRIVATE TITLE",
            "NO PRIV FLAG",
            "NO LOCATION",
            "SECRET BODY",
            "SECRET SITE",
            "Secret asset",
            "evt-priv",
            "evt-missing-priv",
            "evt-no-ll",
            "unknown-loc",
        ):
            with self.subTest(hidden=hidden):
                self.assertNotIn(hidden, combined)

        item = roots[1]
        self.assertEqual(item.get("version"), "2.0")
        self.assertEqual(item.get("type"), "a-u-G")
        self.assertEqual(item.get("how"), "m-r")
        self.assertEqual(item.get("time"), "2026-12-30T10:00:00.000Z")
        self.assertEqual(item.get("start"), "2026-12-30T10:00:00.000Z")
        self.assertEqual(item.get("stale"), "2026-12-31T10:00:00.000Z")
        point = item.find("point")
        self.assertEqual(point.get("lat"), "47.365590")
        self.assertEqual(point.get("lon"), "8.524997")
        self.assertEqual(point.get("hae"), COT_UNKNOWN)
        self.assertEqual(point.get("ce"), COT_UNKNOWN)
        self.assertEqual(point.get("le"), COT_UNKNOWN)
        contact = item.find("detail/contact")
        self.assertEqual(contact.get("callsign"), "evt-1")
        remarks = item.find("detail/remarks")
        self.assertEqual(
            remarks.text,
            'OBSERVED event_id=evt-1 source=SEC NEWS domain=cyber category=news '
            'title=A & <B> "quoted" CORRELATED assets=vpn-hub',
        )
        self.assertIn("&amp;", combined)
        self.assertIn("&lt;B&gt;", combined)

        epoch = roots[0]
        self.assertEqual(epoch.get("time"), "1970-01-01T00:00:00.000Z")
        self.assertEqual(epoch.get("stale"), "1970-01-02T00:00:00.000Z")
        self.assertEqual(epoch.find("point").get("lat"), "0.000000")

        asset = roots[3]
        self.assertEqual(asset.get("type"), "a-f-G")
        self.assertEqual(asset.get("how"), "h-e")
        self.assertEqual(asset.get("time"), "2026-12-30T12:00:00.000Z")
        self.assertEqual(asset.get("stale"), "2026-12-31T12:00:00.000Z")
        self.assertEqual(asset.find("point").get("lat"), "39.730000")
        self.assertEqual(asset.find("point").get("lon"), "-104.980000")
        self.assertEqual(asset.find("detail/contact").get("callsign"), 'VPN "Hub" & Edge')
        self.assertEqual(
            asset.find("detail/remarks").text,
            'OBSERVED asset_id=vpn-hub name=VPN "Hub" & Edge kind=network '
            "criticality=5 location=home",
        )
        self.assertIn("callsign=\"VPN &quot;Hub&quot; &amp; Edge\"", combined)

    def test_export_is_deterministic_after_reordering(self):
        reordered = copy.deepcopy(SAMPLE_BOARD)
        reordered["items"] = list(reversed(reordered["items"]))
        reordered["assets"] = list(reversed(reordered["assets"]))
        self.assertEqual(board_to_cot(reordered), board_to_cot(SAMPLE_BOARD))

    def test_export_filters_and_kinds(self):
        geo_items = board_to_cot(
            SAMPLE_BOARD, include_assets=False, domains=["geo"]
        )
        self.assertEqual(
            [ET.fromstring(line).get("uid") for line in geo_items],
            [
                "watchpost:event:EPOCH FEED:evt-epoch",
                "watchpost:event:OTHER FEED:evt-2",
            ],
        )
        scene_items = board_to_cot(
            SAMPLE_BOARD, include_assets=False, categories=["scene"]
        )
        self.assertEqual(
            [ET.fromstring(line).get("uid") for line in scene_items],
            ["watchpost:event:OTHER FEED:evt-2"],
        )
        assets_only = board_to_cot(SAMPLE_BOARD, include_items=False)
        self.assertEqual(
            [ET.fromstring(line).get("uid") for line in assets_only],
            ["watchpost:asset:vpn-hub"],
        )

    def test_export_errors(self):
        with self.assertRaises(CotError):
            board_to_cot(SAMPLE_BOARD, domains=["space"])
        with self.assertRaises(CotError):
            board_to_cot({"items": "not a list", "generated_at": NOW})
        with self.assertRaises(CotError):
            board_to_cot("not a board")
        with tempfile.TemporaryDirectory() as tmp:
            events = board_to_cot(
                {
                    "generated_at": NOW,
                    "locations": [{"id": "home", "lat": 10.0, "lon": 20.0}],
                    "items": [],
                    "assets": [{"id": "a", "name": "A", "location": "home"}],
                },
                include_items=False,
            )
            self.assertEqual(len(events), 1)
        with self.assertRaises(CotError):
            board_to_cot(
                {
                    "locations": [{"id": "home", "lat": 10.0, "lon": 20.0}],
                    "items": [],
                    "assets": [{"id": "a", "name": "A", "location": "home"}],
                }
            )

    def test_render_cot(self):
        lines = ["<event/>", "<event/>"]
        self.assertEqual(render_cot(lines), "<event/>\n<event/>\n")
        self.assertEqual(render_cot([]), "")


class CotCliTests(unittest.TestCase):
    def _board_root(self, tmp: Path) -> Path:
        root = Path(tmp)
        (root / "data").mkdir()
        (root / "data" / "board.json").write_text(
            json.dumps(SAMPLE_BOARD), encoding="utf-8"
        )
        return root

    def test_export_stdout_file_and_filters(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._board_root(Path(tmp))
            code, out, err = run_cli(["export", "--root", str(root)])
            self.assertEqual(code, 0)
            self.assertEqual(err, "")
            self.assertEqual(
                [ET.fromstring(line).get("uid") for line in out.splitlines()],
                EXPECTED_UIDS,
            )
            out_path = root / "out.xml"
            code, out2, err2 = run_cli(
                ["export", "--root", str(root), "--out", str(out_path)]
            )
            self.assertEqual(code, 0)
            self.assertEqual(err2, "")
            self.assertEqual(out2, "")
            self.assertEqual(out_path.read_text(encoding="utf-8"), out)
            code, filtered, err3 = run_cli(
                [
                    "export",
                    "--root",
                    str(root),
                    "--kind",
                    "items",
                    "--domain",
                    "geo",
                ]
            )
            self.assertEqual(code, 0)
            self.assertEqual(err3, "")
            self.assertEqual(
                [ET.fromstring(line).get("uid") for line in filtered.splitlines()],
                [
                    "watchpost:event:EPOCH FEED:evt-epoch",
                    "watchpost:event:OTHER FEED:evt-2",
                ],
            )

    def test_export_clean_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code, _out, err = run_cli(["export", "--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn("cot: error: board file not found", err)
            (root / "data").mkdir()
            (root / "data" / "board.json").write_text("{broken", encoding="utf-8")
            code, _out, err = run_cli(["export", "--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn("board file is not valid JSON", err)
            (root / "data" / "board.json").write_text(
                json.dumps(SAMPLE_BOARD), encoding="utf-8"
            )
            code, _out, err = run_cli(
                ["export", "--root", str(root), "--domain", "space"]
            )
            self.assertEqual(code, 1)
            self.assertIn("unknown domain: space", err)

    def _import_root(self, tmp: Path) -> Path:
        root = Path(tmp)
        feeds = root / "feeds"
        feeds.mkdir()
        (feeds / "feeds.txt").write_text(
            "cot\tCOT INGEST\trss\thttps://example.invalid/cot.xml\t60\n",
            encoding="utf-8",
        )
        return root

    def test_import_file_and_health(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._import_root(Path(tmp))
            input_path = root / "events.xml"
            input_path.write_text(EVENT_XML, encoding="utf-8")
            code, out, err = run_cli(
                [
                    "import",
                    "--root",
                    str(root),
                    "--input",
                    str(input_path),
                    "--source",
                    "cot",
                    "--run-id",
                    "run-1",
                    "--fetched-at",
                    "2026-12-30T12:05:00Z",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            self.assertEqual(out, "cot: events=1 new=1 duplicate=0\n")
            raw = (
                (root / "data" / "raw" / "cot.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            )
            self.assertEqual(len(raw), 1)
            record = json.loads(raw[0])
            self.assertEqual(record["collector"], "cot")
            self.assertEqual(record["run_id"], "run-1")
            self.assertEqual(record["id"], "cot-5a34059f00e1a1ad")
            health = [
                json.loads(line)
                for line in (root / "data" / "health" / "cot.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(len(health), 1)
            line = health[0]
            self.assertEqual(
                {key: line[key] for key in line if key != "duration_ms"},
                {
                    "v": 0,
                    "kind": "health",
                    "collector": "cot",
                    "source": "cot",
                    "run_id": "run-1",
                    "fetched_at": "2026-12-30T12:05:00Z",
                    "ok": True,
                    "result": "ok",
                    "interval_min": 60,
                    "check": None,
                },
            )
            self.assertIsInstance(line["duration_ms"], int)
            self.assertGreaterEqual(line["duration_ms"], 0)
            code, out, err = run_cli(
                [
                    "import",
                    "--root",
                    str(root),
                    "--input",
                    str(input_path),
                    "--source",
                    "cot",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "cot: events=1 new=0 duplicate=1\n")

    def test_import_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._import_root(Path(tmp))
            code, out, err = run_cli(
                [
                    "import",
                    "--root",
                    str(root),
                    "--input",
                    "-",
                    "--source",
                    "cot",
                    "--run-id",
                    "run-stdin",
                ],
                stdin_bytes=EVENT_XML.encode("utf-8"),
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "cot: events=1 new=1 duplicate=0\n")
            raw = (
                root / "data" / "raw" / "cot.jsonl"
            ).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(raw), 1)

    def test_import_clean_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._import_root(Path(tmp))
            code, _out, err = run_cli(
                ["import", "--root", str(root), "--input", str(root / "missing.xml")]
            )
            self.assertEqual(code, 1)
            self.assertIn("cot: error: input file not found", err)
            bad = root / "bad.xml"
            bad.write_text("<event>broken", encoding="utf-8")
            code, _out, err = run_cli(
                ["import", "--root", str(root), "--input", str(bad)]
            )
            self.assertEqual(code, 1)
            self.assertIn("malformed CoT XML", err)
            good = root / "good.xml"
            good.write_text(EVENT_XML, encoding="utf-8")
            code, _out, err = run_cli(
                [
                    "import",
                    "--root",
                    str(root),
                    "--input",
                    str(good),
                    "--source",
                    "other",
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("source 'other' is not a feed id in feeds/feeds.txt", err)
            code, _out, err = run_cli(
                [
                    "import",
                    "--root",
                    str(root),
                    "--input",
                    str(good),
                    "--fetched-at",
                    "bad",
                ]
            )
            self.assertEqual(code, 1)
            self.assertIn("invalid fetched_at timestamp", err)
            huge = root / "huge.xml"
            huge.write_bytes(b"x" * (MAX_IMPORT_BYTES + 1))
            code, _out, err = run_cli(
                ["import", "--root", str(root), "--input", str(huge)]
            )
            self.assertEqual(code, 1)
            self.assertIn(f"exceeds {MAX_IMPORT_BYTES} bytes", err)
            self.assertFalse((root / "data" / "raw" / "cot.jsonl").exists())

    def test_import_without_feed_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_path = root / "events.xml"
            input_path.write_text(EVENT_XML, encoding="utf-8")
            code, out, err = run_cli(
                [
                    "import",
                    "--root",
                    str(root),
                    "--input",
                    str(input_path),
                    "--source",
                    "cot",
                    "--run-id",
                    "run-1",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "cot: events=1 new=1 duplicate=0\n")
            self.assertTrue((root / "data" / "raw" / "cot.jsonl").exists())


class EndToEndTests(unittest.TestCase):
    def test_demo_export_import_build_and_wall_privacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            summary = build(root, now=NOW)
            self.assertGreater(summary["items"], 0)
            board = json.loads((root / "data" / "board.json").read_text())
            exported = board_to_cot(board)
            self.assertEqual(len(exported), 3)
            self.assertIn(
                "cot\tCOT INGEST\trss\thttps://example.invalid/cot.xml\t60",
                (root / "feeds" / "feeds.txt").read_text(encoding="utf-8"))
            export_path = root / "out.xml"
            export_path.write_text(render_cot(exported), encoding="utf-8")
            code, out, err = run_cli(
                [
                    "import",
                    "--root",
                    str(root),
                    "--input",
                    str(export_path),
                    "--source",
                    "cot",
                    "--run-id",
                    "run-1",
                    "--fetched-at",
                    "2026-12-23T12:00:00Z",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out, "cot: events=3 new=3 duplicate=0\n")

            summary = build(root, now=NOW)
            self.assertEqual(summary["rejected"], 0)
            board2 = json.loads((root / "data" / "board.json").read_text())
            imported = [
                item for item in board2["items"] if item["prov"].get("collector") == "cot"
            ]
            self.assertEqual(len(imported), 3)
            expected_entities = {
                "watchpost:event:UNDERGROUND BOARD:demo-board-1",
                "watchpost:event:UNDERGROUND BOARD:demo-board-2",
                "watchpost:event:SEC NEWS WIRE:demo-news-sensor",
            }
            self.assertEqual(
                sorted(item["entities"][0] for item in imported),
                sorted(expected_entities),
            )
            for item in imported:
                self.assertEqual(item["dom"], "geo")
                self.assertEqual(item["cat"], "scene")
                self.assertIs(item["priv"], True)
                self.assertEqual(item["prov"]["collector"], "cot")
                self.assertEqual(item["prov"]["run_id"], "run-1")
                self.assertEqual(item["prov"]["fetched_at"], "2026-12-23T12:00:00Z")
                self.assertEqual(
                    item["prov"]["raw_ref"], f"cot:cot:{item['id']}"
                )
                self.assertEqual(item["confidence"], 0.5)
            feed = next(row for row in board2["feeds"] if row["id"] == "cot")
            self.assertEqual(feed["name"], "COT INGEST")
            self.assertEqual(feed["health"], "ok")
            self.assertEqual(feed["new24"], 3)
            wall_text = (root / "data" / "wall.json").read_text()
            self.assertNotIn("watchpost:event:", wall_text)
            self.assertNotIn("cot-c1f3f93a9ebb8d03", wall_text)
            self.assertNotIn("OBSERVED event_id=", wall_text)

            # Exported events are public source items; imported copies are private.
            board3 = json.loads((root / "data" / "board.json").read_text())
            exported_again = board_to_cot(board3)
            self.assertEqual(
                [ET.fromstring(line).get("uid") for line in exported_again],
                [
                    "watchpost:event:SEC NEWS WIRE:demo-news-sensor",
                    "watchpost:event:UNDERGROUND BOARD:demo-board-2",
                    "watchpost:event:UNDERGROUND BOARD:demo-board-1",
                ],
            )


if __name__ == "__main__":
    unittest.main()
