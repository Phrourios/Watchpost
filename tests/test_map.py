"""Offline tests for the Watchpost offline map renderer and map CLI."""

from __future__ import annotations

import contextlib
import copy
import io
import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools import map as map_cli
from watchpost.geo import encode_plus_code, latlon_to_mgrs, latlon_to_utm
from watchpost.mapview import (
    MapError,
    NO_ACCURACY_CLAIM,
    map_summary,
    render_map_html,
    render_map_svg,
)

SVG_NS = "{http://www.w3.org/2000/svg}"
PLOT_RADIUS_PX = 236.0

FIXTURE_BOARD = {
    "generated_at": "2026-12-30T12:00:00Z",
    "node": "POST-01",
    "build": 7,
    "locations": [
        {"id": "home", "name": "OPS-DENVER", "lat": 39.73, "lon": -104.98},
        {"id": "relay", "name": "NODE-BOULDER", "lat": 40.015, "lon": -105.27},
        {
            "id": "hidden",
            "name": "SECRET SITE",
            "lat": 38.0,
            "lon": -103.0,
            "priv": True,
        },
    ],
    "items": [
        {
            "id": "vuln-1",
            "src": "VULN WIRE",
            "cat": "vuln",
            "title": "CVE item",
            "iso_ts": "2026-12-30T10:00:00Z",
            "ll": [39.74, -104.96],
            "priv": False,
        },
        {
            "id": "news-1",
            "src": "NEWS WIRE",
            "cat": "news",
            "title": 'News <script>alert(2)</script> & "quote"',
            "ts": 1767000000000,
            "ll": [39.72, -105.00],
            "priv": False,
        },
        {
            "id": "scene-1",
            "src": "SCENE",
            "cat": "scene",
            "title": "Smoke",
            "iso_ts": "2026-12-30T11:00:00Z",
            "ll": [39.75, -104.90],
            "priv": False,
        },
        {
            "id": "raw-1",
            "src": "RAW",
            "cat": "raw",
            "title": "Raw",
            "iso_ts": "2026-12-30T09:00:00Z",
            "ll": [39.735, -104.975],
            "priv": False,
        },
        {
            "id": "far-1",
            "src": "FAR",
            "cat": "vuln",
            "title": "Far item",
            "iso_ts": "2026-12-30T08:00:00Z",
            "ll": [39.0, -104.0],
            "priv": False,
        },
        {
            "id": "private-sentinel",
            "src": "https://private.invalid/secret-src",
            "cat": "news",
            "title": "<script>alert(1)</script>",
            "iso_ts": "2026-12-30T10:05:00Z",
            "ll": [39.731234, -104.981234],
            "priv": True,
        },
        {
            "id": "missing-priv",
            "src": "MISSING",
            "cat": "news",
            "title": "NO_PRIV_SENTINEL",
            "iso_ts": "2026-12-30T10:06:00Z",
            "ll": [39.73, -104.98],
        },
        {
            "id": "no-ll",
            "src": "NOLOC",
            "cat": "raw",
            "title": "No location",
            "iso_ts": "2026-12-30T10:07:00Z",
            "ll": None,
            "priv": False,
        },
    ],
    "assets": [
        {
            "id": "asset-home",
            "name": "Edge Gateway",
            "kind": "network",
            "criticality": 5,
            "location": "home",
        },
        {
            "id": "asset-name",
            "name": "Relay Node",
            "kind": "server",
            "criticality": 3,
            "location": "NODE-BOULDER",
        },
        {
            "id": "asset-id",
            "name": "Relay Bridge",
            "kind": "network",
            "criticality": 3,
            "location": "relay",
        },
        {
            "id": "asset-wan",
            "name": "WAN Router",
            "kind": "network",
            "criticality": 4,
            "location": "WAN",
        },
        {
            "id": "asset-priv",
            "name": "HIDDEN ASSET SENTINEL",
            "kind": "server",
            "criticality": 5,
            "location": "home",
            "priv": True,
        },
    ],
}

SECRET_STRINGS = (
    "alert(1)",
    "private-sentinel",
    "private.invalid",
    "secret-src",
    "NO_PRIV_SENTINEL",
    "missing-priv",
    "SECRET SITE",
    "HIDDEN ASSET SENTINEL",
    "asset-priv",
    "39.731234",
    "-104.981234",
)


def fresh_board():
    return copy.deepcopy(FIXTURE_BOARD)


def run_cli(argv):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = map_cli.main(argv)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def write_board(root, board=None, rel="data/board.json"):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = fresh_board() if board is None else board
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def by_class(root, tag, cls):
    return [
        el
        for el in root.iter(SVG_NS + tag)
        if el.get("class") == cls
    ]


def footer_lines(root):
    group = by_class(root, "g", "footer")[0]
    return [
        child.text or ""
        for child in group
        if child.tag == SVG_NS + "text"
    ]


def marker_title(marker):
    title = marker.find(SVG_NS + "title")
    return title.text if title is not None else ""


class SvgRenderTests(unittest.TestCase):
    def assert_no_script_elements(self, root):
        for el in root.iter():
            local = el.tag.rsplit("}", 1)[-1].lower()
            self.assertNotEqual(local, "script")

    def test_svg_structure_rings_grid_and_counts(self):
        svg = render_map_svg(fresh_board())
        self.assertTrue(svg.startswith('<?xml version="1.0" encoding="UTF-8"?>\n'))
        root = ET.fromstring(svg)
        self.assertEqual(root.tag, SVG_NS + "svg")
        self.assertEqual(root.get("viewBox"), "0 0 960 680")
        self.assertEqual(root.get("width"), "960")
        self.assertEqual(root.get("height"), "680")
        self.assertEqual(root.get("role"), "img")
        self.assertIn(
            "Watchpost offline map, center 39.730000, -104.980000",
            root.find(SVG_NS + "title").text,
        )

        footer = "\n".join(footer_lines(root))
        self.assertIn("CENTER 39.730000, -104.980000  [OPS-DENVER (home)]", footer)
        self.assertIn(
            "SHOWN ITEMS 4 ASSETS 1 LOCATIONS 1  OUTSIDE VIEW 4  PRIVATE EXCLUDED 2",
            footer,
        )
        self.assertIn("CLIPPED ITEMS 1 ASSETS 2 LOCATIONS 1", footer)
        self.assertIn("GENERATED 2026-12-30T12:00:00Z  NODE POST-01  BUILD 7", footer)
        self.assertIn(NO_ACCURACY_CLAIM, footer)

        utm = latlon_to_utm(39.73, -104.98)
        self.assertIn(
            f"UTM {utm.zone}{utm.hemisphere} {utm.easting:.0f}E {utm.northing:.0f}N",
            footer,
        )
        self.assertIn("MGRS " + latlon_to_mgrs(39.73, -104.98), footer)
        self.assertIn("PLUS CODE " + encode_plus_code(39.73, -104.98), footer)

        rings = by_class(root, "circle", "ring")
        self.assertEqual(len(rings), 3)
        for ring, radius in zip(rings, (5.0, 10.0, 25.0)):
            expected_r = radius * PLOT_RADIUS_PX / 28.75
            self.assertAlmostEqual(float(ring.get("r")), expected_r, delta=0.02)
            self.assertEqual(float(ring.get("cx")), 360.0)
            self.assertEqual(float(ring.get("cy")), 310.0)
        labels = [el.text for el in by_class(root, "text", "ring-label")]
        self.assertEqual(labels, ["5 km", "10 km", "25 km"])

        north = by_class(root, "g", "north-arrow")
        self.assertEqual(len(north), 1)
        self.assertEqual(
            [el.text for el in north[0] if el.tag == SVG_NS + "text"], ["N"]
        )
        self.assertIsNotNone(north[0].find(SVG_NS + "polygon"))

        scale = by_class(root, "g", "scale-bar")
        self.assertEqual(len(scale), 1)
        scale_text = [
            el.text for el in scale[0] if el.tag == SVG_NS + "text"
        ]
        self.assertEqual(scale_text, ["10 km"])
        scale_line = next(
            el for el in scale[0] if el.tag == SVG_NS + "line"
        )
        span = float(scale_line.get("x2")) - float(scale_line.get("x1"))
        self.assertAlmostEqual(span, 10.0 * PLOT_RADIUS_PX / 28.75, delta=0.02)

        center = by_class(root, "g", "center-marker")
        self.assertEqual(len(center), 1)
        center_circle = center[0].find(SVG_NS + "circle")
        self.assertEqual(float(center_circle.get("cx")), 360.0)
        self.assertEqual(float(center_circle.get("cy")), 310.0)

        self.assertEqual(len(by_class(root, "g", "marker-location")), 0)
        self.assertEqual(len(by_class(root, "g", "marker-asset")), 1)
        items = by_class(root, "g", "marker-item")
        self.assertEqual(
            [marker.get("data-cat") for marker in items],
            ["news", "raw", "vuln", "scene"],
        )

        legend = by_class(root, "g", "legend")[0]
        legend_text = [
            el.text or "" for el in legend if el.tag == SVG_NS + "text"
        ]
        for expected in (
            "LEGEND",
            "CENTER",
            "RANGE RING (KM)",
            "LOCATION",
            "ASSET",
            "ITEM NEWS",
            "ITEM VULN",
            "ITEM SCENE",
            "ITEM RAW",
            "5 km",
            "10 km",
            "25 km",
            "EXTENT 28.75 km",
            "PRIVATE ITEMS EXCLUDED",
            "NO ACCURACY CLAIM",
        ):
            self.assertIn(expected, legend_text)
        legend_polygon = legend.find(SVG_NS + "polygon")
        self.assertEqual(legend_polygon.get("fill"), "#3ff0a8")

    def test_private_items_locations_and_assets_never_leak(self):
        svg = render_map_svg(fresh_board())
        for forbidden in SECRET_STRINGS:
            self.assertNotIn(forbidden, svg)

    def test_hostile_public_title_is_escaped_and_inert(self):
        svg = render_map_svg(fresh_board())
        self.assertNotIn("<script", svg.lower())
        root = ET.fromstring(svg)
        self.assert_no_script_elements(root)
        news = next(
            marker
            for marker in by_class(root, "g", "marker-item")
            if marker.get("data-cat") == "news"
        )
        self.assertEqual(
            marker_title(news),
            'NEWS News <script>alert(2)</script> & "quote" (news-1)',
        )
        self.assertIn(
            'News &lt;script&gt;alert(2)&lt;/script&gt; &amp; "quote"', svg
        )

    def test_deterministic_across_runs_and_input_order(self):
        svg = render_map_svg(fresh_board())
        self.assertEqual(render_map_svg(fresh_board()), svg)
        shuffled = fresh_board()
        for key in ("locations", "items", "assets"):
            shuffled[key].reverse()
        self.assertEqual(render_map_svg(shuffled), svg)
        labels = [
            marker_title(marker)
            for marker in by_class(ET.fromstring(svg), "g", "marker-item")
        ]
        self.assertEqual(
            labels,
            [
                'NEWS News <script>alert(2)</script> & "quote" (news-1)',
                "RAW Raw (raw-1)",
                "VULN CVE item (vuln-1)",
                "SCENE Smoke (scene-1)",
            ],
        )

    def test_max_radius_expands_extent_and_rings_shrink(self):
        default = map_summary(fresh_board())
        expanded = map_summary(fresh_board(), max_radius_km=60)
        self.assertEqual(default["extent_km"], 28.75)
        self.assertEqual(expanded["extent_km"], 60.0)
        self.assertEqual(expanded["items"], 4)
        self.assertEqual(expanded["assets"], 3)
        self.assertEqual(expanded["locations"], 2)
        self.assertEqual(expanded["clipped"], 1)
        self.assertEqual(expanded["clipped_items"], 1)
        self.assertEqual(expanded["clipped_assets"], 0)
        self.assertEqual(expanded["clipped_locations"], 0)

        svg = render_map_svg(fresh_board(), max_radius_km=60)
        root = ET.fromstring(svg)
        r5 = by_class(root, "circle", "ring")[0]
        self.assertAlmostEqual(float(r5.get("r")), 5.0 * PLOT_RADIUS_PX / 60.0, delta=0.02)
        self.assertIn("OUTSIDE VIEW 1", "\n".join(footer_lines(root)))
        self.assertEqual(len(by_class(root, "g", "marker-location")), 1)
        self.assertEqual(len(by_class(root, "g", "marker-asset")), 3)

        tight = map_summary(fresh_board(), max_radius_km=25)
        self.assertEqual(tight["extent_km"], 25.0)
        svg_tight = render_map_svg(fresh_board(), max_radius_km=25)
        root_tight = ET.fromstring(svg_tight)
        outer = by_class(root_tight, "circle", "ring")[-1]
        self.assertAlmostEqual(float(outer.get("r")), PLOT_RADIUS_PX, delta=0.02)

    def test_radii_are_normalized_sorted_and_unique(self):
        self.assertEqual(
            map_summary(fresh_board(), radii_km=(25, 5, 10, 5))["radii"],
            [5.0, 10.0, 25.0],
        )
        self.assertEqual(
            render_map_svg(fresh_board(), radii_km=(25, 5, 10, 5)),
            render_map_svg(fresh_board()),
        )
        single = map_summary(fresh_board(), radii_km=(5,))
        self.assertEqual(single["radii"], [5.0])
        self.assertEqual(single["extent_km"], 5.75)
        self.assertEqual(single["items"], 3)
        self.assertEqual(single["clipped_items"], 2)
        root = ET.fromstring(render_map_svg(fresh_board(), radii_km=(5,)))
        self.assertEqual(len(by_class(root, "circle", "ring")), 1)
        self.assertEqual(
            [el.text for el in by_class(root, "text", "ring-label")], ["5 km"]
        )

    def test_center_resolution_by_id_name_and_custom(self):
        default = map_summary(fresh_board())
        self.assertEqual(default["center"], {"lat": 39.73, "lon": -104.98})
        self.assertEqual(default["center_label"], "OPS-DENVER (home)")

        by_id = map_summary(fresh_board(), location_id="home")
        self.assertEqual(by_id["center"], default["center"])
        self.assertEqual(by_id["items"], 4)

        by_name = map_summary(fresh_board(), location_id="OPS-DENVER")
        self.assertEqual(by_name["center"], default["center"])

        relay = map_summary(fresh_board(), location_id="relay")
        self.assertEqual(relay["center"], {"lat": 40.015, "lon": -105.27})
        self.assertEqual(relay["center_label"], "NODE-BOULDER (relay)")
        self.assertEqual(relay["items"], 0)
        self.assertEqual(relay["assets"], 2)
        self.assertEqual(relay["locations"], 1)
        self.assertEqual(relay["clipped"], 7)
        self.assertEqual(relay["clipped_items"], 5)
        self.assertEqual(relay["clipped_assets"], 1)
        self.assertEqual(relay["clipped_locations"], 1)
        self.assertEqual(relay["private_skipped"], 2)

        relay_name = map_summary(fresh_board(), location_id="NODE-BOULDER")
        self.assertEqual(relay_name["center"], relay["center"])

        custom = map_summary(fresh_board(), center=(39.73, -104.98))
        self.assertEqual(custom["center"], {"lat": 39.73, "lon": -104.98})
        self.assertEqual(custom["center_label"], "CUSTOM")
        self.assertEqual(custom["items"], 4)
        custom_svg = render_map_svg(fresh_board(), center=[39.73, -104.98])
        self.assertIn(
            "CENTER 39.730000, -104.980000  [CUSTOM]",
            "\n".join(footer_lines(ET.fromstring(custom_svg))),
        )

    def test_center_outside_utm_coverage_reports_na(self):
        svg = render_map_svg({"locations": []}, center=(85.0, 0.0))
        root = ET.fromstring(svg)
        footer = "\n".join(footer_lines(root))
        self.assertIn("UTM n/a (latitude outside -80 to 84)", footer)
        self.assertIn("MGRS n/a (latitude outside -80 to 84)", footer)
        self.assertIn("PLUS CODE " + encode_plus_code(85.0, 0.0), footer)
        self.assertIn("OUTSIDE VIEW 0", footer)

    def test_svg_has_no_external_refs_or_scripts(self):
        svg = render_map_svg(fresh_board())
        self.assertEqual(svg.count("http://"), 1)
        self.assertNotIn("https://", svg)
        lowered = svg.lower()
        for forbidden in (
            "<script",
            "<link",
            "<img",
            "<image",
            "<foreignobject",
            "href=",
            "src=",
            "@import",
            "url(",
            "javascript:",
        ):
            self.assertNotIn(forbidden, lowered)


class ValidationTests(unittest.TestCase):
    def test_board_validation(self):
        with self.assertRaises(MapError) as ctx:
            render_map_svg(None)
        self.assertIn("board must be a JSON object", str(ctx.exception))
        with self.assertRaises(MapError):
            render_map_svg([])
        for bad in (
            {"locations": {}},
            {"locations": [], "items": {}},
            {"locations": [], "assets": {}},
            {},
            {"locations": [{"id": "a", "name": "A", "lat": "x", "lon": 0}]},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(MapError):
                    render_map_svg(bad)
        with self.assertRaises(MapError) as ctx:
            render_map_svg({"locations": []})
        self.assertIn("no locations", str(ctx.exception))

    def test_radii_validation(self):
        for bad in (
            (),
            None,
            (0,),
            (-5,),
            (501,),
            (float("nan"),),
            (float("inf"),),
            (True,),
            ("5",),
            (5, None),
            "5,10",
            {"5": 1},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(MapError):
                    render_map_svg(fresh_board(), radii_km=bad)
        with self.assertRaises(MapError) as ctx:
            render_map_svg(fresh_board(), radii_km=(0,))
        self.assertEqual(str(ctx.exception), "radii must be between 1 and 500 km")

    def test_max_radius_validation(self):
        for bad in (
            0,
            -5,
            501,
            20,
            float("nan"),
            float("inf"),
            True,
            "60",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(MapError):
                    render_map_svg(fresh_board(), max_radius_km=bad)
        with self.assertRaises(MapError) as ctx:
            render_map_svg(fresh_board(), max_radius_km=20)
        self.assertEqual(
            str(ctx.exception),
            "max_radius_km must cover the largest ring radius",
        )

    def test_center_and_location_errors(self):
        cases = [
            ("location_id", "nope", "unknown location: nope"),
            ("location_id", 123, "location_id must be a non-empty string"),
            ("location_id", "", "location_id must be a non-empty string"),
            ("center", (91, 0), "latitude must be between -90 and 90"),
            ("center", (0, 181), "longitude must be between -180 and 180"),
            ("center", (float("nan"), 0), "latitude must be finite"),
            ("center", (39.73,), "center must be a (lat, lon) pair"),
            ("center", "39.73,-104.98", "center must be a (lat, lon) pair"),
        ]
        for kind, value, message in cases:
            with self.subTest(kind=kind, value=value):
                kwargs = {kind: value}
                with self.assertRaises(MapError) as ctx:
                    render_map_svg(fresh_board(), **kwargs)
                self.assertEqual(str(ctx.exception), message)
        with self.assertRaises(MapError) as ctx:
            render_map_svg(
                fresh_board(), center=(39.73, -104.98), location_id="home"
            )
        self.assertIn("mutually exclusive", str(ctx.exception))

    def test_ambiguous_location_name_and_id_precedence(self):
        board = fresh_board()
        board["locations"].append(
            {"id": "home2", "name": "OPS-DENVER", "lat": 39.74, "lon": -104.97}
        )
        with self.assertRaises(MapError) as ctx:
            render_map_svg(board, location_id="OPS-DENVER")
        self.assertEqual(str(ctx.exception), "ambiguous location name: OPS-DENVER")

        board = fresh_board()
        board["locations"] = [
            {"id": "dup", "name": "First", "lat": 39.73, "lon": -104.98},
            {"id": "other", "name": "dup", "lat": 40.015, "lon": -105.27},
        ]
        summary = map_summary(board, location_id="dup")
        self.assertEqual(summary["center"], {"lat": 39.73, "lon": -104.98})

    def test_invalid_location_and_marker_rows_are_skipped(self):
        board = fresh_board()
        board["locations"].append(
            {"id": "badloc", "name": "Bad", "lat": 95.0, "lon": 0.0}
        )
        board["locations"].append("not-a-mapping")
        board["items"].extend(
            [
                {
                    "id": "bad-ll",
                    "cat": "news",
                    "title": "Bad",
                    "ll": [100, 0],
                    "priv": False,
                },
                {
                    "id": "short-ll",
                    "cat": "news",
                    "title": "Short",
                    "ll": [39.7],
                    "priv": False,
                },
                "not-a-mapping",
            ]
        )
        board["assets"].extend(
            [
                {"id": "bad-asset", "name": "x", "location": "NOWHERE"},
                "not-a-mapping",
            ]
        )
        summary = map_summary(board)
        self.assertEqual(summary["center"], {"lat": 39.73, "lon": -104.98})
        self.assertEqual(
            (summary["items"], summary["assets"], summary["locations"]),
            (4, 1, 1),
        )
        with self.assertRaises(MapError) as ctx:
            render_map_svg(board, location_id="badloc")
        self.assertEqual(
            str(ctx.exception), "location has invalid coordinates: badloc"
        )


class HtmlRenderTests(unittest.TestCase):
    def test_standalone_html_is_offline_with_no_external_refs(self):
        html = render_map_html(fresh_board())
        self.assertTrue(html.startswith("<!DOCTYPE html>\n"))
        self.assertIn(
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            html,
        )
        self.assertIn("<style>", html)
        self.assertIn("</style>", html)
        self.assertIn("<h1>Watchpost offline map</h1>", html)
        self.assertIn(
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 680"', html
        )
        self.assertEqual(html.count("http://"), 1)
        self.assertNotIn("https://", html)
        lowered = html.lower()
        for forbidden in (
            "<script",
            "<link",
            "<img",
            "<iframe",
            "<object",
            "src=",
            "href=",
            "@import",
            "url(",
            "javascript:",
        ):
            self.assertNotIn(forbidden, lowered)

    def test_html_escapes_board_text_and_hides_private_data(self):
        html = render_map_html(fresh_board())
        for forbidden in SECRET_STRINGS:
            self.assertNotIn(forbidden, html)
        self.assertIn("&lt;script&gt;alert(2)&lt;/script&gt;", html)
        self.assertNotIn("<script>alert(2)", html)
        self.assertIn(
            "Shown: 4 items, 1 assets, 1 locations. Outside view: 4. "
            "Private excluded: 2.",
            html,
        )
        self.assertIn("Asset: green diamond", html)
        self.assertIn("Range ring:", html)
        self.assertIn(NO_ACCURACY_CLAIM + ".", html)

        board = fresh_board()
        board["locations"][0]["name"] = 'Ops & "Den" <site>'
        hostile = render_map_html(board)
        self.assertIn("&lt;site&gt;", hostile)
        self.assertNotIn("<site>", hostile)
        self.assertIn("Ops &amp;", hostile)

    def test_html_follows_center_and_extent_options(self):
        html = render_map_html(
            fresh_board(), location_id="NODE-BOULDER", max_radius_km=60
        )
        self.assertIn("NODE-BOULDER (relay)", html)
        self.assertIn(
            "Shown: 4 items, 3 assets, 2 locations. Outside view: 1. "
            "Private excluded: 2.",
            html,
        )
        custom = render_map_html(fresh_board(), center=(39.73, -104.98))
        self.assertIn("CUSTOM", custom)
        self.assertIn("Center CUSTOM at 39.730000, -104.980000.", custom)


class MapCliTests(unittest.TestCase):
    def test_build_writes_svg_and_html_by_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)

            svg_path = root / "map.svg"
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", str(svg_path)]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            svg_data = svg_path.read_text(encoding="utf-8")
            self.assertEqual(svg_data, render_map_svg(fresh_board()))
            expected = (
                f"map: out={svg_path} format=svg center=39.730000,-104.980000 "
                "radii=5,10,25 items=4 assets=1 locations=1 clipped=4 private=2 "
                f"bytes={len(svg_data.encode('utf-8'))}\n"
            )
            self.assertEqual(out, expected)

            html_path = root / "map.html"
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", str(html_path)]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            html_data = html_path.read_text(encoding="utf-8")
            self.assertEqual(html_data, render_map_html(fresh_board()))
            self.assertTrue(out.startswith(f"map: out={html_path} format=html "))
            self.assertIn(f"bytes={len(html_data.encode('utf-8'))}\n", out)

            htm_path = root / "alt.htm"
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", str(htm_path)]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(htm_path.read_text(encoding="utf-8"), html_data)

            radii_svg = root / "radii.svg"
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    str(radii_svg),
                    "--radii",
                    "10,5,10",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertIn("radii=5,10 ", out)

    def test_stdout_defaults_to_svg_and_html_with_format(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            code, out, err = run_cli(["build", "--root", str(root)])
            self.assertEqual(code, 0, err)
            self.assertEqual(out, render_map_svg(fresh_board()))
            self.assertTrue(err.startswith("map: out=- format=svg "))
            self.assertIn("bytes=", err)

            code, out, err = run_cli(
                ["build", "--root", str(root), "--format", "html"]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(out, render_map_html(fresh_board()))
            self.assertTrue(err.startswith("map: out=- format=html "))

    def test_format_override_and_unknown_extension_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            out_path = root / "map.html"
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    str(out_path),
                    "--format",
                    "svg",
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(
                out_path.read_text(encoding="utf-8"), render_map_svg(fresh_board())
            )
            self.assertTrue(out.startswith(f"map: out={out_path} format=svg "))

            bad_path = root / "map.txt"
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", str(bad_path)]
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertEqual(
                err,
                f"map: error: cannot infer output format for {bad_path}; "
                "use --format svg or --format html\n",
            )
            self.assertFalse(bad_path.exists())

    def test_json_summary_is_exact(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            out_path = root / "map.svg"
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", str(out_path), "--json"]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(err, "")
            self.assertEqual(len(out.splitlines()), 1)
            data = out_path.read_text(encoding="utf-8")
            self.assertEqual(
                json.loads(out),
                {
                    "out": str(out_path),
                    "format": "svg",
                    "center": {"lat": 39.73, "lon": -104.98},
                    "radii": [5.0, 10.0, 25.0],
                    "extent_km": 28.75,
                    "items": 4,
                    "assets": 1,
                    "locations": 1,
                    "clipped": 4,
                    "clipped_items": 1,
                    "clipped_assets": 2,
                    "clipped_locations": 1,
                    "private_skipped": 2,
                    "bytes": len(data.encode("utf-8")),
                },
            )
            code, out, err = run_cli(
                ["build", "--root", str(root), "--json"]
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, render_map_svg(fresh_board()))
            self.assertEqual(json.loads(err)["out"], "-")

    def test_location_and_center_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    "-",
                    "--location",
                    "OPS-DENVER",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(err)
            self.assertEqual(summary["center"], {"lat": 39.73, "lon": -104.98})
            self.assertEqual(
                (
                    summary["items"],
                    summary["assets"],
                    summary["locations"],
                    summary["clipped"],
                ),
                (4, 1, 1, 4),
            )
            self.assertIn("CENTER 39.730000, -104.980000  [OPS-DENVER (home)]", out)

            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    "-",
                    "--location",
                    "relay",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(err)
            self.assertEqual(summary["center"], {"lat": 40.015, "lon": -105.27})
            self.assertEqual(
                (
                    summary["items"],
                    summary["assets"],
                    summary["locations"],
                    summary["clipped"],
                ),
                (0, 2, 1, 7),
            )
            self.assertIn("NODE-BOULDER (relay)", out)

            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    "-",
                    "--center",
                    "39.73,-104.98",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(err)
            self.assertEqual(summary["center"], {"lat": 39.73, "lon": -104.98})
            self.assertEqual(summary["items"], 4)
            self.assertIn("CENTER 39.730000, -104.980000  [CUSTOM]", out)

    def test_radii_and_max_radius_options(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    "-",
                    "--radii",
                    " 10, 5, 10 ",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(err)
            self.assertEqual(summary["radii"], [5.0, 10.0])
            self.assertEqual(summary["extent_km"], 11.5)
            self.assertEqual(summary["items"], 4)

            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--max-radius-km",
                    "60",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            summary = json.loads(err)
            self.assertEqual(summary["extent_km"], 60.0)
            self.assertEqual(
                (
                    summary["items"],
                    summary["assets"],
                    summary["locations"],
                    summary["clipped"],
                ),
                (4, 3, 2, 1),
            )
            self.assertEqual(
                (
                    summary["clipped_items"],
                    summary["clipped_assets"],
                    summary["clipped_locations"],
                ),
                (1, 0, 0),
            )

    def test_cli_errors_exit_1_with_map_prefix(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            cases = [
                (["--location", "missing"], "map: error: unknown location: missing\n"),
                (["--center", "abc"], "map: error: center must be LAT,LON\n"),
                (["--center", "39.73"], "map: error: center must be LAT,LON\n"),
                (
                    ["--center", "39.73,x"],
                    "map: error: center must be LAT,LON with numbers\n",
                ),
                (
                    ["--center", "91,0"],
                    "map: error: latitude must be between -90 and 90\n",
                ),
                (
                    ["--center", "nan,0"],
                    "map: error: latitude must be finite\n",
                ),
                (
                    ["--radii", "0"],
                    "map: error: radii must be between 1 and 500 km\n",
                ),
                (["--radii", "5,x"], "map: error: invalid radius: x\n"),
                (
                    ["--radii", "5,,10"],
                    "map: error: radii must be a comma separated list of km values\n",
                ),
                (
                    ["--max-radius-km", "20"],
                    "map: error: max_radius_km must cover the largest ring radius\n",
                ),
                (
                    ["--max-radius-km", "501"],
                    "map: error: max_radius_km must be greater than 0 and at most 500 km\n",
                ),
            ]
            for extra, expected in cases:
                with self.subTest(extra=extra):
                    code, out, err = run_cli(
                        ["build", "--root", str(root), "--out", "-"] + extra
                    )
                    self.assertEqual(code, 1)
                    self.assertEqual(out, "")
                    self.assertEqual(err, expected)

    def test_cli_usage_errors_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--location",
                    "home",
                    "--center",
                    "39.73,-104.98",
                ]
            )
            self.assertEqual(code, 2)
            self.assertEqual(out, "")
            self.assertIn("usage:", err)

            code, out, err = run_cli([])
            self.assertEqual(code, 2)
            self.assertIn("usage:", err)

            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    "-",
                    "--max-radius-km",
                    "abc",
                ]
            )
            self.assertEqual(code, 2)

            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", "-", "--location"]
            )
            self.assertEqual(code, 2)

    def test_board_loading_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            board_path = root / "data" / "board.json"
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", "-"]
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertEqual(
                err, f"map: error: board file not found: {board_path}\n"
            )

            board_path.parent.mkdir(parents=True, exist_ok=True)
            board_path.write_text("{not json", encoding="utf-8")
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", "-"]
            )
            self.assertEqual(code, 1)
            self.assertTrue(
                err.startswith(
                    f"map: error: board file is not valid JSON: {board_path}: "
                )
            )

            board_path.write_text("[]", encoding="utf-8")
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", "-"]
            )
            self.assertEqual(code, 1)
            self.assertEqual(
                err, "map: error: board file must contain a JSON object\n"
            )

            board_path.unlink()
            board_path.mkdir()
            code, out, err = run_cli(
                ["build", "--root", str(root), "--out", "-"]
            )
            self.assertEqual(code, 1)
            self.assertEqual(
                err, f"map: error: board path is a directory: {board_path}\n"
            )

    def test_board_paths_and_atomic_nested_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            custom = write_board(root, rel="configs/alt-board.json")
            out_path = root / "nested" / "deeper" / "map.svg"
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--board",
                    "configs/alt-board.json",
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(
                out_path.read_text(encoding="utf-8"), render_map_svg(fresh_board())
            )
            self.assertEqual(
                sorted(path.name for path in out_path.parent.iterdir()),
                ["map.svg"],
            )
            out_path.unlink()
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--board",
                    str(custom),
                    "--out",
                    str(out_path),
                ]
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(
                out_path.read_text(encoding="utf-8"), render_map_svg(fresh_board())
            )

    def test_write_failure_is_clean_error_and_leaves_no_temp_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            out_dir = root / "outdir"
            out_dir.mkdir()
            code, out, err = run_cli(
                [
                    "build",
                    "--root",
                    str(root),
                    "--out",
                    str(out_dir),
                    "--format",
                    "svg",
                ]
            )
            self.assertEqual(code, 1)
            self.assertEqual(out, "")
            self.assertEqual(
                err, f"map: error: cannot write output file: {out_dir}\n"
            )
            leftovers = [
                path.name for path in root.iterdir() if path.name.startswith(".")
            ]
            self.assertEqual(leftovers, [])

    def test_cli_outputs_do_not_leak_private_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_board(root)
            for name in ("map.svg", "map.html"):
                out_path = root / name
                code, out, err = run_cli(
                    ["build", "--root", str(root), "--out", str(out_path)]
                )
                self.assertEqual(code, 0, err)
                data = out_path.read_text(encoding="utf-8")
                for forbidden in SECRET_STRINGS:
                    self.assertNotIn(forbidden, data)


if __name__ == "__main__":
    unittest.main()
