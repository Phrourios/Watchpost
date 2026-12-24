"""Offline tests for the Living Asset Graph inventory layer and importer."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

from tools import import_inventory
from watchpost.inventory import (
    ASSET_HEADER,
    ASSET_HEADER_EXTENDED,
    ASSET_KINDS,
    DEPENDENCY_HEADER,
    EDGE_KINDS,
    Asset,
    Dependency,
    Inventory,
    InventoryError,
    load_inventory,
    parse_assets_csv,
    parse_dependencies_csv,
    serialize_assets_csv,
    serialize_dependencies_csv,
    validate_inventory,
)

REPO = Path(__file__).resolve().parent.parent
ASSET_HEADER_LINE = ",".join(ASSET_HEADER)
ASSET_HEADER_EXTENDED_LINE = ",".join(ASSET_HEADER_EXTENDED)
DEPENDENCY_HEADER_LINE = ",".join(DEPENDENCY_HEADER)


def asset_row(
    ident="a",
    name="Asset A",
    kind="server",
    criticality="3",
    owner="",
    location="",
    software="",
    indicators="",
    tags="",
    cves="",
    source="manual",
):
    return ",".join(
        [
            ident,
            name,
            kind,
            str(criticality),
            owner,
            location,
            software,
            indicators,
            tags,
            cves,
            source,
        ]
    ) + "\n"


def extended_asset_row(
    ident="a",
    name="Asset A",
    kind="server",
    criticality="3",
    owner="",
    location="",
    software="",
    packages="",
    cpes="",
    indicators="",
    tags="",
    cves="",
    asns="",
    source="manual",
):
    return ",".join(
        [
            ident,
            name,
            kind,
            str(criticality),
            owner,
            location,
            software,
            packages,
            cpes,
            indicators,
            tags,
            cves,
            asns,
            source,
        ]
    ) + "\n"


def dep_row(
    from_id="a",
    to_id="b",
    kind="depends_on",
    reason="",
    source="manual",
):
    return ",".join([from_id, to_id, kind, reason, source]) + "\n"


def make_inventory(assets, edges=()):
    asset_map = {}
    for spec in assets:
        if isinstance(spec, Asset):
            asset_map[spec.id] = spec
        else:
            ident, criticality = spec
            asset_map[ident] = Asset(ident, ident.upper(), "server", criticality)
    dependencies = []
    for edge in edges:
        if isinstance(edge, Dependency):
            dependencies.append(edge)
        else:
            dependencies.append(Dependency(*edge))
    return Inventory(asset_map, tuple(dependencies))


class ParseAssetsCsvTests(unittest.TestCase):
    def test_valid_assets_parse(self):
        text = (
            "\ufeff# comment before header\n\n"
            + ASSET_HEADER_LINE
            + "\n"
            + 'edge-01,"Edge, Gateway",network,5,NetOps,HQ,'
            "Edge OS 4.2|OpenSSH 9.6,https://example.invalid|alt,edge|perimeter,"
            "cve-2026-11002,import\n"
            + "# comment between rows\n"
            + "\n"
            + asset_row(ident="app", name="App", kind="application", criticality="3", source="")
        )
        assets = parse_assets_csv(text, "assets.csv")
        self.assertIsInstance(assets, dict)
        self.assertEqual(sorted(assets), ["app", "edge-01"])
        edge = assets["edge-01"]
        self.assertEqual(edge.id, "edge-01")
        self.assertEqual(edge.name, "Edge, Gateway")
        self.assertEqual(edge.kind, "network")
        self.assertEqual(edge.criticality, 5)
        self.assertEqual(edge.owner, "NetOps")
        self.assertEqual(edge.location, "HQ")
        self.assertEqual(edge.software, ("Edge OS 4.2", "OpenSSH 9.6"))
        self.assertEqual(edge.indicators, ("https://example.invalid", "alt"))
        self.assertEqual(edge.tags, ("edge", "perimeter"))
        self.assertEqual(edge.cves, ("CVE-2026-11002",))
        self.assertEqual(edge.source, "import")
        self.assertIsInstance(edge.software, tuple)
        app = assets["app"]
        self.assertEqual(app.software, ())
        self.assertEqual(app.cves, ())
        self.assertEqual(app.source, "manual")

    def test_assets_header_and_row_errors_have_line_numbers(self):
        cases = [
            ("id,name\n", 1, "header"),
            (ASSET_HEADER_LINE + "\n" + "only,three,fields\n", 2, "columns"),
            (ASSET_HEADER_LINE + "\n" + asset_row(ident="Bad"), 2, "asset id"),
            (ASSET_HEADER_LINE + "\n" + asset_row(ident="a" * 65), 2, "asset id"),
            (ASSET_HEADER_LINE + "\n" + asset_row(ident="a") + asset_row(ident="a"), 3, "duplicate"),
            (ASSET_HEADER_LINE + "\n" + asset_row(name=""), 2, "name"),
            (ASSET_HEADER_LINE + "\n" + asset_row(name="n" * 121), 2, "name"),
            (ASSET_HEADER_LINE + "\n" + asset_row(kind="router"), 2, "kind"),
            (ASSET_HEADER_LINE + "\n" + asset_row(criticality="0"), 2, "criticality"),
            (ASSET_HEADER_LINE + "\n" + asset_row(criticality="6"), 2, "criticality"),
            (ASSET_HEADER_LINE + "\n" + asset_row(criticality="abc"), 2, "criticality"),
            (ASSET_HEADER_LINE + "\n" + asset_row(criticality="3.0"), 2, "criticality"),
            (ASSET_HEADER_LINE + "\n" + asset_row(owner="o" * 121), 2, "owner"),
            (ASSET_HEADER_LINE + "\n" + asset_row(location="l" * 121), 2, "location"),
            (
                ASSET_HEADER_LINE + "\n" + asset_row(software="|".join(["s"] * 33)),
                2,
                "software",
            ),
            (
                ASSET_HEADER_LINE + "\n" + asset_row(indicators="i" * 121),
                2,
                "indicators",
            ),
            (ASSET_HEADER_LINE + "\n" + asset_row(tags="t" * 121), 2, "tags"),
            (ASSET_HEADER_LINE + "\n" + asset_row(cves="CVE-2026-123"), 2, "CVE"),
            (ASSET_HEADER_LINE + "\n" + asset_row(cves="CVE-26-1234"), 2, "CVE"),
            (ASSET_HEADER_LINE + "\n" + asset_row(cves="NOTACVE"), 2, "CVE"),
            (ASSET_HEADER_LINE + "\n" + asset_row(source="s" * 65), 2, "source"),
        ]
        for text, line, fragment in cases:
            with self.subTest(line=line, fragment=fragment, text=text[-60:]):
                with self.assertRaises(InventoryError) as ctx:
                    parse_assets_csv(text, "custom.csv")
                message = str(ctx.exception)
                self.assertIn(f"custom.csv:{line}:", message)
                self.assertIn(fragment, message)

    def test_comments_and_blank_lines_shift_line_numbers(self):
        text = (
            ASSET_HEADER_LINE
            + "\n# comment\n\n"
            + asset_row(ident="a")
            + asset_row(ident="a", name="Other")
        )
        with self.assertRaises(InventoryError) as ctx:
            parse_assets_csv(text, "assets.csv")
        self.assertIn("assets.csv:5:", str(ctx.exception))

    def test_empty_assets_file_returns_empty_dict(self):
        self.assertEqual(parse_assets_csv("# only comments\n\n", "assets.csv"), {})
        self.assertEqual(parse_assets_csv("", "assets.csv"), {})


class ExtendedAssetsCsvTests(unittest.TestCase):
    def test_extended_header_parses_new_columns(self):
        text = (
            ASSET_HEADER_EXTENDED_LINE
            + "\n"
            + extended_asset_row(
                ident="web-01",
                packages="nginx|openssl",
                cpes="cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",
                indicators="10.0.0.5",
                tags="web",
                cves="cve-2026-1234",
                asns="as64512|64513",
            )
        )
        assets = parse_assets_csv(text)
        self.assertEqual(len(assets), 1)
        asset = assets["web-01"]
        self.assertEqual(asset.packages, ("nginx", "openssl"))
        self.assertEqual(asset.cpes, ("cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*",))
        self.assertEqual(asset.asns, ("AS64512", "AS64513"))
        self.assertEqual(asset.cves, ("CVE-2026-1234",))

    def test_legacy_header_leaves_new_columns_empty(self):
        text = ASSET_HEADER_LINE + "\n" + asset_row(ident="old-01")
        assets = parse_assets_csv(text)
        asset = assets["old-01"]
        self.assertEqual(asset.packages, ())
        self.assertEqual(asset.cpes, ())
        self.assertEqual(asset.asns, ())

    def test_optional_columns_may_be_reordered(self):
        header = "id,name,kind,criticality,asns,source,cpes,packages,owner,location,software,indicators,tags,cves"
        row = "a,Asset A,server,3,AS64512,manual,cpe:/a:x:y:1,pkg1,o,l,sw,ind,tag,CVE-2026-1234"
        assets = parse_assets_csv(header + "\n" + row + "\n")
        asset = assets["a"]
        self.assertEqual(asset.asns, ("AS64512",))
        self.assertEqual(asset.cpes, ("cpe:/a:x:y:1",))
        self.assertEqual(asset.packages, ("pkg1",))

    def test_header_validation(self):
        bad_headers = (
            # duplicate column
            ASSET_HEADER_EXTENDED_LINE.replace(",tags,", ",tags,tags,"),
            # unknown column
            ASSET_HEADER_EXTENDED_LINE + ",extra",
            # missing core column
            ASSET_HEADER_EXTENDED_LINE.replace("criticality,", ""),
        )
        for header in bad_headers:
            with self.subTest(header=header[:60]):
                with self.assertRaises(InventoryError) as ctx:
                    parse_assets_csv(header + "\n" + extended_asset_row())
                self.assertIn("assets header", str(ctx.exception))

    def test_row_width_must_match_header(self):
        with self.assertRaises(InventoryError) as ctx:
            parse_assets_csv(
                ASSET_HEADER_EXTENDED_LINE + "\n" + asset_row(ident="a")
            )
        self.assertIn("expected 14 columns, got 11", str(ctx.exception))

    def test_cpe_validation(self):
        bad_cpes = (
            "notacpe",
            "cpe:2.2:a:x:y:1",
            "cpe:/" + "a" * 252,
            "|".join(["cpe:/a:x:y"] * 33),
        )
        for cpes in bad_cpes:
            with self.subTest(cpes=cpes[:40]):
                with self.assertRaises(InventoryError):
                    parse_assets_csv(
                        ASSET_HEADER_EXTENDED_LINE
                        + "\n"
                        + extended_asset_row(ident="a", cpes=cpes)
                    )

    def test_cpe_case_and_forms_accepted(self):
        for cpes in ("CPE:/a:x:y:1", "cpe:2.3:a:x:y:1", "cpe:2.3:A:X:Y:1"):
            with self.subTest(cpes=cpes):
                assets = parse_assets_csv(
                    ASSET_HEADER_EXTENDED_LINE
                    + "\n"
                    + extended_asset_row(ident="a", cpes=cpes)
                )
                self.assertEqual(assets["a"].cpes, (cpes,))

    def test_asn_validation(self):
        invalid = ("AS", "AS12345678901", "ASN123", "AS12a45")
        for asns in invalid:
            with self.subTest(asns=asns):
                with self.assertRaises(InventoryError):
                    parse_assets_csv(
                        ASSET_HEADER_EXTENDED_LINE
                        + "\n"
                        + extended_asset_row(ident="a", asns=asns)
                    )
        for raw, expected in (("64512", "AS64512"), ("as64512", "AS64512"),
                              ("AS00123", "AS00123")):
            with self.subTest(raw=raw):
                assets = parse_assets_csv(
                    ASSET_HEADER_EXTENDED_LINE
                    + "\n"
                    + extended_asset_row(ident="a", asns=raw)
                )
                self.assertEqual(assets["a"].asns, (expected,))

    def test_packages_validation(self):
        with self.assertRaises(InventoryError):
            parse_assets_csv(
                ASSET_HEADER_EXTENDED_LINE
                + "\n"
                + extended_asset_row(ident="a", packages="p" * 121)
            )
        with self.assertRaises(InventoryError):
            parse_assets_csv(
                ASSET_HEADER_EXTENDED_LINE
                + "\n"
                + extended_asset_row(ident="a", packages="|".join(["pkg"] * 33))
            )

    def test_round_trip_keeps_new_columns(self):
        assets = (
            Asset(
                "rt-01",
                "Round Trip",
                "server",
                4,
                packages=("openssl",),
                cpes=("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",),
                asns=("AS64512",),
            ),
        )
        text = serialize_assets_csv(assets)
        self.assertTrue(text.startswith(ASSET_HEADER_EXTENDED_LINE + "\n"))
        self.assertEqual(parse_assets_csv(text), {"rt-01": assets[0]})


class ParseDependenciesCsvTests(unittest.TestCase):
    def test_valid_dependencies_parse(self):
        text = (
            DEPENDENCY_HEADER_LINE
            + "\n# comment\n\n"
            + 'a,b,depends_on,"Uses the database, primary",\n'
            + dep_row(from_id="a", to_id="b", kind="runs_on", reason="Other edge", source="seed")
            + dep_row(from_id="c", to_id="a", kind="managed_by", reason="Managed", source="ops")
        )
        edges = parse_dependencies_csv(text, "deps.csv", asset_ids={"a", "b", "c"})
        self.assertIsInstance(edges, tuple)
        self.assertEqual(len(edges), 3)
        self.assertEqual(
            edges[0],
            Dependency("a", "b", "depends_on", "Uses the database, primary", "manual"),
        )
        self.assertEqual(edges[1].kind, "runs_on")
        self.assertEqual(edges[2], Dependency("c", "a", "managed_by", "Managed", "ops"))
        self.assertEqual(parse_dependencies_csv("", "deps.csv"), ())

    def test_unknown_endpoints_allowed_without_asset_ids(self):
        edges = parse_dependencies_csv(
            DEPENDENCY_HEADER_LINE + "\n" + dep_row(from_id="x", to_id="y"),
            "deps.csv",
        )
        self.assertEqual(len(edges), 1)

    def test_dependency_errors_have_line_numbers(self):
        header = DEPENDENCY_HEADER_LINE + "\n"
        cases = [
            ("from,to\n", 1, "header", {"a", "b"}),
            (header + "a,b,depends_on\n", 2, "columns", {"a", "b"}),
            (header + dep_row(from_id="Bad", to_id="b"), 2, "from asset id", {"a", "b"}),
            (header + dep_row(from_id="a", to_id="Bad"), 2, "to asset id", {"a", "b"}),
            (header + dep_row(from_id="a", to_id="a"), 2, "self", {"a", "b"}),
            (header + dep_row(from_id="z", to_id="b"), 2, "unknown", {"a", "b"}),
            (header + dep_row(from_id="a", to_id="z"), 2, "unknown", {"a", "b"}),
            (header + dep_row(kind="uses"), 2, "kind", {"a", "b"}),
            (header + dep_row(reason="r" * 241), 2, "reason", {"a", "b"}),
            (header + dep_row(source="s" * 65), 2, "source", {"a", "b"}),
            (
                header + dep_row() + dep_row(reason="changed"),
                3,
                "duplicate",
                {"a", "b"},
            ),
        ]
        for text, line, fragment, asset_ids in cases:
            with self.subTest(line=line, fragment=fragment):
                with self.assertRaises(InventoryError) as ctx:
                    parse_dependencies_csv(text, "deps.csv", asset_ids=asset_ids)
                message = str(ctx.exception)
                self.assertIn(f"deps.csv:{line}:", message)
                self.assertIn(fragment, message)

    def test_comment_lines_shift_dependency_error_line(self):
        text = (
            DEPENDENCY_HEADER_LINE
            + "\n# note\n\n"
            + dep_row()
            + dep_row(reason="again")
        )
        with self.assertRaises(InventoryError) as ctx:
            parse_dependencies_csv(text, "dependencies.csv", asset_ids={"a", "b"})
        self.assertIn("dependencies.csv:5:", str(ctx.exception))


class LoadInventoryTests(unittest.TestCase):
    def test_missing_files_return_empty_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            inv = load_inventory(Path(tmp))
            self.assertEqual(inv.assets, {})
            self.assertEqual(inv.edges, ())

    def test_missing_assets_with_empty_dependencies_is_empty(self):
        for content in ("", "# comment\n", DEPENDENCY_HEADER_LINE + "\n"):
            with self.subTest(content=content):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / "feeds").mkdir()
                    (root / "feeds" / "dependencies.csv").write_text(content, encoding="utf-8")
                    inv = load_inventory(root)
                    self.assertEqual(inv.assets, {})
                    self.assertEqual(inv.edges, ())

    def test_missing_assets_with_nonempty_dependencies_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "dependencies.csv").write_text(
                DEPENDENCY_HEADER_LINE + "\n" + dep_row(), encoding="utf-8"
            )
            with self.assertRaises(InventoryError) as ctx:
                load_inventory(root)
            self.assertIn("feeds/assets.csv", str(ctx.exception))

    def test_assets_without_dependencies_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "assets.csv").write_text(
                ASSET_HEADER_LINE + "\n" + asset_row(ident="a"), encoding="utf-8"
            )
            inv = load_inventory(root)
            self.assertEqual(list(inv.assets), ["a"])
            self.assertEqual(inv.edges, ())

    def test_both_files_load_and_validate_merged_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "assets.csv").write_text(
                ASSET_HEADER_LINE
                + "\n"
                + asset_row(ident="a", name="Alpha")
                + asset_row(ident="b", name="Beta", kind="service"),
                encoding="utf-8",
            )
            (feeds / "dependencies.csv").write_text(
                DEPENDENCY_HEADER_LINE + "\n" + dep_row(from_id="a", to_id="b", reason="uses"),
                encoding="utf-8",
            )
            inv = load_inventory(root)
            self.assertEqual(sorted(inv.assets), ["a", "b"])
            self.assertEqual(len(inv.edges), 1)
            self.assertEqual(inv.edges[0].reason, "uses")

    def test_load_inventory_reports_line_numbered_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "assets.csv").write_text(
                ASSET_HEADER_LINE + "\n" + asset_row(kind="bogus"),
                encoding="utf-8",
            )
            with self.assertRaises(InventoryError) as ctx:
                load_inventory(root)
            self.assertIn("feeds/assets.csv:2:", str(ctx.exception))

            (feeds / "assets.csv").write_text(
                ASSET_HEADER_LINE + "\n" + asset_row(ident="a"),
                encoding="utf-8",
            )
            (feeds / "dependencies.csv").write_text(
                DEPENDENCY_HEADER_LINE + "\n" + dep_row(from_id="a", to_id="missing"),
                encoding="utf-8",
            )
            with self.assertRaises(InventoryError) as ctx:
                load_inventory(root)
            self.assertIn("feeds/dependencies.csv:2:", str(ctx.exception))

    def test_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "assets.csv").write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(InventoryError):
                load_inventory(root)


class GraphMethodTests(unittest.TestCase):
    def test_constants_and_dataclass_defaults(self):
        self.assertEqual(
            ASSET_KINDS,
            (
                "server",
                "network",
                "service",
                "cloud",
                "endpoint",
                "application",
                "facility",
                "vendor",
                "other",
            ),
        )
        self.assertEqual(
            EDGE_KINDS,
            (
                "depends_on",
                "runs_on",
                "hosted_on",
                "connects_via",
                "powered_by",
                "supplied_by",
                "managed_by",
            ),
        )
        asset = Asset("a", "A", "server", 3)
        self.assertEqual(asset.owner, "")
        self.assertEqual(asset.location, "")
        self.assertEqual(asset.software, ())
        self.assertEqual(asset.indicators, ())
        self.assertEqual(asset.tags, ())
        self.assertEqual(asset.cves, ())
        self.assertEqual(asset.source, "manual")
        edge = Dependency("a", "b")
        self.assertEqual(edge.kind, "depends_on")
        self.assertEqual(edge.reason, "")
        self.assertEqual(edge.source, "manual")
        with self.assertRaises(FrozenInstanceError):
            asset.name = "Other"
        with self.assertRaises(FrozenInstanceError):
            edge.kind = "runs_on"

    def test_dependencies_and_dependents_ordering(self):
        inv = make_inventory(
            [("s", 3), ("a", 2), ("z", 2), ("y", 1), ("b", 4)],
            [("s", "z"), ("s", "a"), ("a", "y"), ("z", "b")],
        )
        self.assertEqual(inv.dependencies("s"), ["a", "z"])
        self.assertEqual(inv.dependencies("s", transitive=True), ["a", "z", "b", "y"])
        self.assertEqual(inv.dependents("b"), ["z"])
        self.assertEqual(inv.dependents("b", transitive=True), ["z", "s"])
        self.assertEqual(inv.dependents("y"), ["a"])
        self.assertEqual(inv.dependents("y", transitive=True), ["a", "s"])
        self.assertEqual(inv.dependencies("s", transitive=False), ["a", "z"])
        self.assertEqual(inv.dependencies("b"), [])
        self.assertEqual(inv.dependents("s"), [])
        self.assertEqual(inv.dependencies("unknown"), [])
        self.assertEqual(inv.dependencies("unknown", transitive=True), [])
        self.assertEqual(inv.dependents("unknown"), [])
        self.assertEqual(inv.dependents("unknown", transitive=True), [])
        self.assertEqual(inv.asset("a").name, "A")
        self.assertIsNone(inv.asset("unknown"))

    def test_dependencies_cycle_excludes_start(self):
        inv = make_inventory([("a", 1), ("b", 2)], [("a", "b"), ("b", "a")])
        self.assertEqual(inv.dependencies("a", transitive=True), ["b"])
        self.assertEqual(inv.dependents("a", transitive=True), ["b"])

    def test_impact_paths_sorting_and_criticality(self):
        inv = make_inventory(
            [("a", 1), ("b", 4), ("c", 2), ("d", 5), ("e", 1)],
            [
                ("b", "a"),
                ("c", "a"),
                ("d", "b"),
                ("d", "c"),
                ("e", "d"),
            ],
        )
        result = inv.impact("a")
        self.assertEqual(
            result,
            [
                {"asset_id": "b", "depth": 1, "path": ["a", "b"], "criticality": 4},
                {"asset_id": "c", "depth": 1, "path": ["a", "c"], "criticality": 2},
                {"asset_id": "d", "depth": 2, "path": ["a", "b", "d"], "criticality": 5},
                {"asset_id": "e", "depth": 3, "path": ["a", "b", "d", "e"], "criticality": 1},
            ],
        )
        self.assertEqual(
            inv.impact("c"),
            [
                {"asset_id": "d", "depth": 1, "path": ["c", "d"], "criticality": 5},
                {"asset_id": "e", "depth": 2, "path": ["c", "d", "e"], "criticality": 1},
            ],
        )
        self.assertEqual(inv.impact("e"), [])
        self.assertEqual(inv.impact("unknown"), [])
        self.assertEqual(inv.impact("d"), [
            {"asset_id": "e", "depth": 1, "path": ["d", "e"], "criticality": 1}
        ])

    def test_impact_excludes_failed_asset_in_cycle(self):
        inv = make_inventory([("a", 2), ("b", 3)], [("a", "b"), ("b", "a")])
        self.assertEqual(
            inv.impact("a"),
            [{"asset_id": "b", "depth": 1, "path": ["a", "b"], "criticality": 3}],
        )

    def test_cycles_deterministic_and_rotated_to_smallest(self):
        inv = make_inventory(
            [("a", 1), ("b", 1), ("c", 1), ("d", 1)],
            [
                ("c", "a"),
                ("a", "b"),
                ("b", "c"),
                ("b", "d"),
                ("d", "b"),
                ("c", "b"),
                ("z", "a"),
            ],
        )
        self.assertEqual(
            inv.cycles(),
            [["a", "b", "c"], ["b", "c"], ["b", "d"]],
        )
        self.assertEqual(inv.cycles(), inv.cycles())
        acyclic = make_inventory([("a", 1), ("b", 1)], [("a", "b")])
        self.assertEqual(acyclic.cycles(), [])
        self_loop = Inventory({}, (Dependency("d", "d"),))
        self.assertEqual(self_loop.cycles(), [["d"]])

    def test_single_points_of_failure(self):
        inv = make_inventory(
            [
                ("f1", 3),
                ("x", 1),
                ("y", 2),
                ("f2", 3),
                ("z", 4),
                ("f3", 3),
                ("w", 3),
                ("f4", 3),
                ("p", 5),
                ("q", 1),
                ("leaf", 5),
            ],
            [
                ("x", "f1"),
                ("y", "f1"),
                ("z", "f2"),
                ("w", "f3"),
                ("p", "f4"),
                ("q", "f4"),
            ],
        )
        expected = [
            {
                "asset_id": "f1",
                "impacted": 2,
                "max_criticality": 2,
                "reason": "failure impacts 2 assets",
            },
            {
                "asset_id": "f4",
                "impacted": 2,
                "max_criticality": 5,
                "reason": "failure impacts 2 assets, including criticality 5",
            },
            {
                "asset_id": "f2",
                "impacted": 1,
                "max_criticality": 4,
                "reason": "failure impacts a criticality 4 asset",
            },
        ]
        self.assertEqual(inv.single_points_of_failure(), expected)
        self.assertEqual(inv.single_points_of_failure(), expected)

    def test_methods_are_deterministic_and_do_not_mutate(self):
        inv = make_inventory(
            [("a", 1), ("b", 2), ("c", 3)],
            [("a", "b"), ("b", "c")],
        )
        assets_before = dict(inv.assets)
        edges_before = inv.edges
        first = (
            inv.dependencies("a", True),
            inv.dependents("c", True),
            inv.impact("c"),
            inv.single_points_of_failure(),
            inv.cycles(),
        )
        second = (
            inv.dependencies("a", True),
            inv.dependents("c", True),
            inv.impact("c"),
            inv.single_points_of_failure(),
            inv.cycles(),
        )
        self.assertEqual(first, second)
        self.assertEqual(inv.assets, assets_before)
        self.assertEqual(inv.edges, edges_before)


class ValidateInventoryTests(unittest.TestCase):
    def test_valid_inventory_passes(self):
        inv = make_inventory([("a", 3), ("b", 4)], [("a", "b")])
        self.assertIs(validate_inventory(inv), inv)

    def test_invalid_inventory_raises(self):
        with self.assertRaises(InventoryError):
            validate_inventory(
                make_inventory([("a", 3)], [("a", "missing")])
            )
        with self.assertRaises(InventoryError):
            validate_inventory(
                make_inventory([("a", 3), ("b", 4)], [("a", "b"), ("a", "b")])
            )
        bad = Inventory({"a": Asset("a", "A", "server", 9)}, ())
        with self.assertRaises(InventoryError):
            validate_inventory(bad)
        mismatch = Inventory({"x": Asset("y", "A", "server", 3)}, ())
        with self.assertRaises(InventoryError):
            validate_inventory(mismatch)


class SerializationTests(unittest.TestCase):
    def test_round_trip_canonical_csv(self):
        inv = make_inventory(
            [
                Asset(
                    "edge-01",
                    "Edge, Gateway",
                    "network",
                    5,
                    owner="NetOps",
                    location="HQ",
                    software=("Edge OS 4.2", "OpenSSH 9.6"),
                    indicators=("https://example.invalid",),
                    tags=("edge", "perimeter"),
                    cves=("CVE-2026-11002",),
                    source="seed",
                ),
                Asset("app", "App", "application", 3),
            ],
            [
                Dependency("edge-01", "app", "depends_on", "Uses, mainly", "seed"),
            ],
        )
        assets_text = serialize_assets_csv(inv.assets)
        deps_text = serialize_dependencies_csv(inv.edges)
        # The serializer always writes the canonical extended header; legacy
        # files with the 11-column header still parse.
        self.assertTrue(assets_text.startswith(ASSET_HEADER_EXTENDED_LINE + "\n"))
        self.assertTrue(deps_text.startswith(DEPENDENCY_HEADER_LINE + "\n"))
        parsed_assets = parse_assets_csv(assets_text)
        parsed_edges = parse_dependencies_csv(deps_text, asset_ids=set(parsed_assets))
        self.assertEqual(parsed_assets, inv.assets)
        self.assertEqual(parsed_edges, inv.edges)


class SeedFeedsTests(unittest.TestCase):
    def test_repository_feeds_load_and_cover_demo_assets(self):
        inv = load_inventory(REPO)
        for asset_id in ("edge-gw-01", "build-01", "mail-relay", "vpn-hub"):
            self.assertIn(asset_id, inv.assets)
        self.assertEqual(inv.asset("vpn-hub").software, ("Ivanti Secure Workspace 22.7",))
        self.assertIn("CVE-2026-12034", inv.asset("vpn-hub").cves)
        self.assertEqual(inv.asset("edge-gw-01").software, ("Edge Appliance 4.2",))
        self.assertIn("CVE-2026-11002", inv.asset("edge-gw-01").cves)
        self.assertEqual(inv.asset("build-01").software, ("Debian 12", "OpenSSH 9.6"))
        self.assertEqual(inv.asset("mail-relay").software, ("Postfix 3.9",))
        kinds = {asset.kind for asset in inv.assets.values()}
        self.assertTrue({"application", "cloud", "service", "facility", "vendor"} <= kinds)
        self.assertTrue(8 <= len(inv.edges) <= 12)
        for asset in inv.assets.values():
            for indicator in asset.indicators:
                self.assertIn("example.invalid", indicator)
        edge_keys = {(edge.from_id, edge.to_id, edge.kind) for edge in inv.edges}
        for expected in (
            ("vpn-hub", "office-fiber", "depends_on"),
            ("edge-gw-01", "office-fiber", "depends_on"),
            ("forgejo", "internal-db", "depends_on"),
            ("forgejo", "vpn-hub", "depends_on"),
            ("internal-db", "build-01", "runs_on"),
            ("internal-db", "office-fiber", "depends_on"),
            ("mail-relay", "office-fiber", "depends_on"),
            ("build-01", "office-power", "powered_by"),
            ("office-fiber", "isp-upstream", "depends_on"),
        ):
            self.assertIn(expected, edge_keys)
        self.assertIn("vpn-hub", inv.dependents("office-fiber"))
        self.assertIn("forgejo", inv.dependents("vpn-hub"))
        impacted = {item["asset_id"]: item for item in inv.impact("office-fiber")}
        self.assertIn("vpn-hub", impacted)
        self.assertEqual(impacted["vpn-hub"]["depth"], 1)
        self.assertIn("forgejo", impacted)
        self.assertIn("internal-app", impacted)
        self.assertNotIn("build-01", impacted)
        self.assertEqual(impacted["forgejo"]["path"][0], "office-fiber")
        self.assertEqual(impacted["forgejo"]["path"][-1], "forgejo")
        self.assertEqual(
            impacted["forgejo"]["path"], ["office-fiber", "internal-db", "forgejo"]
        )
        power_impact = {item["asset_id"]: item for item in inv.impact("office-power")}
        self.assertIn("build-01", power_impact)
        self.assertIn("internal-db", power_impact)
        self.assertEqual(power_impact["build-01"]["path"], ["office-power", "build-01"])
        self.assertEqual(
            power_impact["internal-db"]["path"],
            ["office-power", "build-01", "internal-db"],
        )


class ImporterTests(unittest.TestCase):
    def _write_json(self, path, obj):
        path.write_text(json.dumps(obj), encoding="utf-8")

    def test_json_merge_and_idempotent_rerun(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            source_path = Path(tmp) / "seed.json"
            self._write_json(
                source_path,
                {
                    "assets": [
                        {
                            "id": "alpha",
                            "name": "Alpha",
                            "kind": "server",
                            "criticality": 4,
                            "owner": "Ops",
                            "location": "Rack 1",
                            "software": ["App 1", "Lib 2"],
                            "indicators": "https://a.example.invalid|https://b.example.invalid",
                            "tags": "core|prod",
                            "cves": "cve-2026-1234",
                        },
                        {
                            "id": "beta",
                            "name": "Beta",
                            "kind": "service",
                            "criticality": "2",
                            "software": "One,Two",
                        },
                    ],
                    "dependencies": [
                        {
                            "from": "alpha",
                            "to": "beta",
                            "kind": "depends_on",
                            "reason": "Calls beta",
                        },
                        {
                            "from_id": "alpha",
                            "to_id": "beta",
                            "kind": "runs_on",
                            "reason": "Runs on beta",
                        },
                    ],
                },
            )
            summary = import_inventory.run_import(source_path, root=root)
            self.assertEqual(summary["mode"], "merge")
            self.assertFalse(summary["dry_run"])
            self.assertEqual(
                (summary["assets"]["added"], summary["assets"]["skipped"], summary["assets"]["total"]),
                (2, 0, 2),
            )
            self.assertEqual(
                (
                    summary["dependencies"]["added"],
                    summary["dependencies"]["skipped"],
                    summary["dependencies"]["total"],
                ),
                (2, 0, 2),
            )
            self.assertEqual(
                summary["wrote"], ["feeds/assets.csv", "feeds/dependencies.csv"]
            )
            inv = load_inventory(root)
            alpha = inv.asset("alpha")
            self.assertEqual(alpha.software, ("App 1", "Lib 2"))
            self.assertEqual(alpha.indicators, ("https://a.example.invalid", "https://b.example.invalid"))
            self.assertEqual(alpha.tags, ("core", "prod"))
            self.assertEqual(alpha.cves, ("CVE-2026-1234",))
            self.assertEqual(alpha.source, "import:seed.json")
            self.assertEqual(inv.asset("beta").software, ("One", "Two"))
            self.assertEqual(inv.asset("beta").criticality, 2)
            self.assertEqual(inv.asset("beta").source, "import:seed.json")
            self.assertEqual(len(inv.edges), 2)
            self.assertTrue(all(edge.source == "import:seed.json" for edge in inv.edges))
            assets_text = (root / "feeds" / "assets.csv").read_text(encoding="utf-8")
            deps_text = (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8")
            self.assertTrue(assets_text.startswith(ASSET_HEADER_EXTENDED_LINE + "\n"))
            self.assertTrue(deps_text.startswith(DEPENDENCY_HEADER_LINE + "\n"))

            second = import_inventory.run_import(source_path, root=root)
            self.assertEqual(second["assets"]["added"], 0)
            self.assertEqual(second["assets"]["skipped"], 2)
            self.assertEqual(second["assets"]["total"], 2)
            self.assertEqual(second["dependencies"]["added"], 0)
            self.assertEqual(second["dependencies"]["skipped"], 2)
            self.assertEqual(
                (root / "feeds" / "assets.csv").read_text(encoding="utf-8"), assets_text
            )
            self.assertEqual(
                (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8"), deps_text
            )

    def test_source_override_applies_to_missing_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            source_path = Path(tmp) / "inv.json"
            self._write_json(
                source_path,
                {
                    "assets": [
                        {"id": "a", "name": "A", "kind": "server", "criticality": 1},
                        {
                            "id": "b",
                            "name": "B",
                            "kind": "server",
                            "criticality": 1,
                            "source": "explicit",
                        },
                    ]
                },
            )
            import_inventory.run_import(source_path, root=root, source="custom-label")
            inv = load_inventory(root)
            self.assertEqual(inv.asset("a").source, "custom-label")
            self.assertEqual(inv.asset("b").source, "explicit")

    def test_json_merge_conflicts_do_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            first = Path(tmp) / "first.json"
            self._write_json(
                first,
                {
                    "assets": [
                        {"id": "a", "name": "A", "kind": "server", "criticality": 2},
                        {"id": "b", "name": "B", "kind": "server", "criticality": 2},
                    ],
                    "dependencies": [
                        {"from": "a", "to": "b", "reason": "original"}
                    ],
                },
            )
            import_inventory.run_import(first, root=root)
            assets_before = (root / "feeds" / "assets.csv").read_text(encoding="utf-8")
            deps_before = (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8")

            asset_conflict = Path(tmp) / "asset_conflict.json"
            self._write_json(
                asset_conflict,
                {
                    "assets": [
                        {"id": "a", "name": "Changed", "kind": "server", "criticality": 2}
                    ]
                },
            )
            with self.assertRaises(InventoryError) as ctx:
                import_inventory.run_import(asset_conflict, root=root)
            self.assertIn("conflict", str(ctx.exception))
            self.assertIn("a", str(ctx.exception))
            self.assertEqual(
                (root / "feeds" / "assets.csv").read_text(encoding="utf-8"), assets_before
            )

            dep_conflict = Path(tmp) / "dep_conflict.json"
            self._write_json(
                dep_conflict,
                {
                    "dependencies": [
                        {"from": "a", "to": "b", "reason": "changed"}
                    ]
                },
            )
            with self.assertRaises(InventoryError) as ctx:
                import_inventory.run_import(dep_conflict, root=root)
            self.assertIn("conflict", str(ctx.exception))
            self.assertEqual(
                (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8"),
                deps_before,
            )

            identical_dep = Path(tmp) / "identical_dep.json"
            self._write_json(
                identical_dep,
                {
                    "dependencies": [
                        {
                            "from": "a",
                            "to": "b",
                            "reason": "original",
                            "source": "import:first.json",
                        }
                    ]
                },
            )
            summary = import_inventory.run_import(identical_dep, root=root)
            self.assertEqual(summary["dependencies"]["skipped"], 1)
            self.assertEqual(summary["dependencies"]["added"], 0)

    def test_replace_and_final_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            first = Path(tmp) / "first.json"
            self._write_json(
                first,
                {
                    "assets": [
                        {"id": "a", "name": "A", "kind": "server", "criticality": 2},
                        {"id": "b", "name": "B", "kind": "server", "criticality": 2},
                    ],
                    "dependencies": [{"from": "a", "to": "b", "reason": "old"}],
                },
            )
            import_inventory.run_import(first, root=root)

            replacement = Path(tmp) / "replacement.json"
            self._write_json(
                replacement,
                {
                    "assets": [
                        {"id": "c", "name": "C", "kind": "application", "criticality": 4},
                        {"id": "d", "name": "D", "kind": "service", "criticality": 5},
                    ],
                    "dependencies": [
                        {"from": "c", "to": "d", "kind": "depends_on", "reason": "new"}
                    ],
                },
            )
            summary = import_inventory.run_import(replacement, root=root, replace=True)
            self.assertEqual(summary["mode"], "replace")
            self.assertEqual(summary["assets"]["replaced"], 2)
            self.assertEqual(summary["assets"]["total"], 2)
            self.assertEqual(summary["dependencies"]["replaced"], 1)
            self.assertEqual(summary["dependencies"]["total"], 1)
            inv = load_inventory(root)
            self.assertEqual(sorted(inv.assets), ["c", "d"])
            self.assertEqual(
                [(edge.from_id, edge.to_id, edge.reason) for edge in inv.edges],
                [("c", "d", "new")],
            )

            assets_only = Path(tmp) / "assets_only.json"
            self._write_json(
                assets_only,
                {
                    "assets": [
                        {"id": "x", "name": "X", "kind": "server", "criticality": 1},
                        {"id": "y", "name": "Y", "kind": "server", "criticality": 1},
                    ]
                },
            )
            before_assets = (root / "feeds" / "assets.csv").read_text(encoding="utf-8")
            before_deps = (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8")
            with self.assertRaises(InventoryError) as ctx:
                import_inventory.run_import(
                    assets_only, root=root, replace=True
                )
            self.assertIn("unknown asset id", str(ctx.exception))
            self.assertEqual(
                (root / "feeds" / "assets.csv").read_text(encoding="utf-8"), before_assets
            )
            self.assertEqual(
                (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8"),
                before_deps,
            )

    def test_dry_run_does_not_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            source_path = Path(tmp) / "inv.json"
            self._write_json(
                source_path,
                {
                    "assets": [
                        {"id": "a", "name": "A", "kind": "server", "criticality": 3}
                    ]
                },
            )
            summary = import_inventory.run_import(source_path, root=root, dry_run=True)
            self.assertTrue(summary["dry_run"])
            self.assertEqual(summary["assets"]["added"], 1)
            self.assertEqual(summary["assets"]["total"], 1)
            self.assertEqual(summary["wrote"], [])
            self.assertFalse((root / "feeds" / "assets.csv").exists())
            self.assertFalse((root / "feeds" / "dependencies.csv").exists())

            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = import_inventory.main(
                    ["--input", str(source_path), "--root", str(root), "--dry-run"]
                )
            self.assertEqual(code, 0)
            self.assertIn("dry-run", buffer.getvalue())
            self.assertFalse((root / "feeds" / "assets.csv").exists())

    def test_csv_inputs_assets_and_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            assets_path = Path(tmp) / "in_assets.csv"
            assets_path.write_text(
                ASSET_HEADER_LINE
                + "\n"
                + asset_row(
                    ident="a", name="Alpha", kind="server", criticality="4", source=""
                )
                + asset_row(
                    ident="b",
                    name="Beta",
                    kind="service",
                    criticality="5",
                    source="csv-source",
                ),
                encoding="utf-8",
            )
            summary = import_inventory.run_import(assets_path, root=root)
            self.assertEqual(summary["assets"]["added"], 2)
            self.assertEqual(summary["dependencies"]["total"], 0)
            inv = load_inventory(root)
            self.assertEqual(sorted(inv.assets), ["a", "b"])
            self.assertEqual(inv.asset("a").source, "import:in_assets.csv")
            self.assertEqual(inv.asset("b").source, "csv-source")
            self.assertEqual(inv.edges, ())

            deps_path = Path(tmp) / "in_dependencies.csv"
            deps_path.write_text(
                DEPENDENCY_HEADER_LINE
                + "\n"
                + 'a,b,depends_on,"Uses the service, primary",\n',
                encoding="utf-8",
            )
            summary = import_inventory.run_import(deps_path, root=root)
            self.assertEqual(summary["dependencies"]["added"], 1)
            self.assertEqual(summary["assets"]["total"], 2)
            self.assertEqual(summary["assets"]["added"], 0)
            inv = load_inventory(root)
            self.assertEqual(len(inv.edges), 1)
            edge = inv.edges[0]
            self.assertEqual(
                (edge.from_id, edge.to_id, edge.reason, edge.source),
                ("a", "b", "Uses the service, primary", "import:in_dependencies.csv"),
            )

            unknown_header = Path(tmp) / "bad.csv"
            unknown_header.write_text("a,b,c\n1,2,3\n", encoding="utf-8")
            with self.assertRaises(InventoryError) as ctx:
                import_inventory.run_import(unknown_header, root=root)
            self.assertIn("header", str(ctx.exception))

            bad_deps = Path(tmp) / "bad_deps.csv"
            bad_deps.write_text(
                DEPENDENCY_HEADER_LINE + "\n" + dep_row(from_id="a", to_id="missing"),
                encoding="utf-8",
            )
            before = (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8")
            with self.assertRaises(InventoryError) as ctx:
                import_inventory.run_import(bad_deps, root=root)
            self.assertIn("unknown asset id", str(ctx.exception))
            self.assertEqual(
                (root / "feeds" / "dependencies.csv").read_text(encoding="utf-8"), before
            )

    def test_json_validation_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            bad = Path(tmp) / "bad.json"
            bad.write_text("not json", encoding="utf-8")
            with self.assertRaises(InventoryError):
                import_inventory.run_import(bad, root=root)

            self._write_json(
                bad,
                {
                    "assets": [
                        {
                            "id": "a",
                            "name": "A",
                            "kind": "server",
                            "criticality": 3,
                            "cves": "CVE-2026-12",
                        }
                    ]
                },
            )
            with self.assertRaises(InventoryError):
                import_inventory.run_import(bad, root=root)

            self._write_json(
                bad,
                {
                    "assets": [
                        {"id": "a", "name": "A", "kind": "server", "criticality": 3}
                    ],
                    "dependencies": [{"from": "a", "to": "missing"}],
                },
            )
            with self.assertRaises(InventoryError) as ctx:
                import_inventory.run_import(bad, root=root)
            self.assertIn("unknown asset id", str(ctx.exception))
            self.assertFalse((root / "feeds" / "assets.csv").exists())

    def test_cli_subprocess_on_temp_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            root = tmp_path / "root"
            root.mkdir()
            input_path = tmp_path / "cli.json"
            self._write_json(
                input_path,
                {
                    "assets": [
                        {"id": "cli-a", "name": "CLI A", "kind": "server", "criticality": 3}
                    ],
                    "dependencies": [],
                },
            )
            script = str(REPO / "tools" / "import_inventory.py")
            dry = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--input",
                    str(input_path),
                    "--root",
                    str(root),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                cwd=tmp,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertIn("dry-run", dry.stdout)
            self.assertIn("assets", dry.stdout)
            self.assertFalse((root / "feeds" / "assets.csv").exists())

            real = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--input",
                    str(input_path),
                    "--root",
                    str(root),
                    "--source",
                    "cli-source",
                ],
                capture_output=True,
                text=True,
                cwd=tmp,
            )
            self.assertEqual(real.returncode, 0, real.stderr)
            self.assertIn("import_inventory", real.stdout)
            self.assertIn("assets", real.stdout)
            self.assertIn("dependencies", real.stdout)
            inv = load_inventory(root)
            self.assertEqual(inv.asset("cli-a").source, "cli-source")
            self.assertTrue((root / "feeds" / "assets.csv").exists())
            self.assertTrue((root / "feeds" / "dependencies.csv").exists())

            conflict = tmp_path / "conflict.json"
            self._write_json(
                conflict,
                {
                    "assets": [
                        {"id": "cli-a", "name": "Changed", "kind": "server", "criticality": 3}
                    ]
                },
            )
            failed = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--input",
                    str(conflict),
                    "--root",
                    str(root),
                ],
                capture_output=True,
                text=True,
                cwd=tmp,
            )
            self.assertEqual(failed.returncode, 1)
            self.assertIn("error", failed.stderr)
            self.assertIn("conflict", failed.stderr)
            self.assertEqual(load_inventory(root).asset("cli-a").name, "CLI A")

            missing = subprocess.run(
                [
                    sys.executable,
                    script,
                    "--input",
                    str(tmp_path / "missing.json"),
                    "--root",
                    str(root),
                ],
                capture_output=True,
                text=True,
                cwd=tmp,
            )
            self.assertEqual(missing.returncode, 1)
            self.assertIn("error", missing.stderr)


if __name__ == "__main__":
    unittest.main()
