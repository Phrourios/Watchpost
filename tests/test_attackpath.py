"""Offline tests for modeled attack paths and the access edge feed."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace

from watchpost.attackpath import (
    ACCESS_HEADER,
    ASSUMPTIONS,
    AccessEdge,
    AttackPathError,
    TECHNIQUE_RE,
    attack_paths,
    entry_ids_from_correlations,
    load_access,
    parse_access_csv,
)
from watchpost.inventory import Asset, Inventory, load_inventory

REPO = Path(__file__).resolve().parent.parent
HEADER_LINE = ",".join(ACCESS_HEADER)
ROW_KEYS = [
    "entry",
    "target",
    "path",
    "techniques",
    "depth",
    "target_criticality",
    "classification",
    "assumptions",
]


def access_row(from_id="a", to_id="b", technique="T1190", reason="", source="manual"):
    return ",".join([from_id, to_id, technique, reason, source]) + "\n"


def make_inventory(assets):
    asset_map = {}
    for spec in assets:
        if isinstance(spec, Asset):
            asset_map[spec.id] = spec
        else:
            asset_id, criticality = spec
            asset_map[asset_id] = Asset(asset_id, asset_id.upper(), "server", criticality)
    return Inventory(asset_map, ())


def expected_row(entry, target, path, techniques, criticality):
    return {
        "entry": entry,
        "target": target,
        "path": list(path),
        "techniques": list(techniques),
        "depth": len(path) - 1,
        "target_criticality": criticality,
        "classification": "SIMULATED",
        "assumptions": list(ASSUMPTIONS),
    }


class ParseAccessCsvTests(unittest.TestCase):
    def test_constants_and_dataclass_defaults(self):
        self.assertEqual(
            ACCESS_HEADER, ("from", "to", "technique", "reason", "source")
        )
        edge = AccessEdge("a", "b", "T1190")
        self.assertEqual(edge.from_id, "a")
        self.assertEqual(edge.to_id, "b")
        self.assertEqual(edge.technique, "T1190")
        self.assertEqual(edge.reason, "")
        self.assertEqual(edge.source, "manual")
        with self.assertRaises(FrozenInstanceError):
            edge.technique = "T1078"

    def test_valid_access_csv_parse(self):
        text = (
            "\ufeff# modeled movement feed\n\n"
            + HEADER_LINE
            + "\n"
            + 'edge-01,app,T1190,"Exploit the portal, public edge",\n'
            + "# comment between rows\n\n"
            + "app,db,T1078.002,Reuse a valid account,seed\n"
            + 'db,host,T1021.004,"Say ""hello"", then SSH",ops\n'
        )
        edges = parse_access_csv(text, "access.csv", asset_ids={"edge-01", "app", "db", "host"})
        self.assertIsInstance(edges, tuple)
        self.assertEqual(len(edges), 3)
        self.assertEqual(
            edges[0],
            AccessEdge("edge-01", "app", "T1190", "Exploit the portal, public edge", "manual"),
        )
        self.assertEqual(
            edges[1],
            AccessEdge("app", "db", "T1078.002", "Reuse a valid account", "seed"),
        )
        self.assertEqual(
            edges[2],
            AccessEdge("db", "host", "T1021.004", 'Say "hello", then SSH', "ops"),
        )

    def test_empty_and_comment_only_files_return_empty_tuple(self):
        self.assertEqual(parse_access_csv("", "access.csv"), ())
        self.assertEqual(parse_access_csv("# only comments\n\n", "access.csv"), ())
        self.assertEqual(parse_access_csv("\ufeff\n# comment\n", "access.csv"), ())

    def test_header_errors_have_line_numbers(self):
        cases = [
            ("from,to,technique,reason\n", 1),
            ("From,to,technique,reason,source\n", 1),
            ("from,to,technique,source,reason\n", 1),
            ("from,to,technique,reason,source,extra\n", 1),
            ("\n# comment\nwrong,header\n", 3),
        ]
        for text, line in cases:
            with self.subTest(line=line, text=text):
                with self.assertRaises(AttackPathError) as ctx:
                    parse_access_csv(text, "custom.csv")
                message = str(ctx.exception)
                self.assertIn(f"custom.csv:{line}:", message)
                self.assertIn("header", message)

    def test_valid_technique_forms(self):
        valid = ["T1190", "T1078.004", "T1000.001", "T9999.999"]
        for technique in valid:
            with self.subTest(technique=technique):
                text = HEADER_LINE + "\n" + access_row(technique=technique)
                edges = parse_access_csv(text, "access.csv", asset_ids={"a", "b"})
                self.assertEqual(edges[0].technique, technique)
                self.assertRegex(technique, TECHNIQUE_RE)

    def test_invalid_techniques_raise_line_numbered_errors(self):
        invalid = [
            "t1190",
            "T119",
            "T11900",
            "T1190.01",
            "T1190.0001",
            "T1190.abc",
            "T1234.",
            "T1234..567",
            "1190",
            "",
        ]
        for technique in invalid:
            with self.subTest(technique=technique):
                text = HEADER_LINE + "\n" + access_row(technique=technique)
                with self.assertRaises(AttackPathError) as ctx:
                    parse_access_csv(text, "access.csv", asset_ids={"a", "b"})
                self.assertIn("access.csv:2:", str(ctx.exception))
                self.assertIn("technique", str(ctx.exception))

    def test_row_errors_have_line_numbers(self):
        header = HEADER_LINE + "\n"
        ids = {"a", "b"}
        cases = [
            (header + "a,b,T1190,ok\n", 2, "columns", ids),
            (header + "a,b,T1190,ok,seed,extra\n", 2, "columns", ids),
            (header + "Bad,b,T1190,ok,seed\n", 2, "from asset id", ids),
            (header + "-a,b,T1190,ok,seed\n", 2, "from asset id", ids),
            (header + "a" * 65 + ",b,T1190,ok,seed\n", 2, "from asset id", ids),
            (header + "a,Bad,T1190,ok,seed\n", 2, "to asset id", ids),
            (header + "a,a,T1190,ok,seed\n", 2, "self", ids),
            (header + "x,b,T1190,ok,seed\n", 2, "unknown", ids),
            (header + "a,z,T1190,ok,seed\n", 2, "unknown", ids),
            (header + access_row(reason="r" * 241), 2, "reason", ids),
            (header + access_row(source="s" * 65), 2, "source", ids),
            (
                header + access_row() + access_row(reason="different reason"),
                3,
                "duplicate",
                ids,
            ),
        ]
        for text, line, fragment, asset_ids in cases:
            with self.subTest(line=line, fragment=fragment, text=text[-60:]):
                with self.assertRaises(AttackPathError) as ctx:
                    parse_access_csv(text, "access.csv", asset_ids=asset_ids)
                message = str(ctx.exception)
                self.assertIn(f"access.csv:{line}:", message)
                self.assertIn(fragment, message)

    def test_comments_and_blank_lines_shift_error_line_numbers(self):
        text = (
            HEADER_LINE
            + "\n# comment\n\n"
            + access_row()
            + access_row(reason="again")
        )
        with self.assertRaises(AttackPathError) as ctx:
            parse_access_csv(text, "access.csv", asset_ids={"a", "b"})
        self.assertIn("access.csv:5:", str(ctx.exception))

    def test_unknown_endpoints_allowed_without_asset_ids(self):
        edges = parse_access_csv(
            HEADER_LINE + "\n" + access_row(from_id="x", to_id="y"),
            "access.csv",
        )
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0].from_id, "x")

    def test_duplicate_endpoints_with_different_technique_allowed(self):
        text = (
            HEADER_LINE
            + "\n"
            + access_row(technique="T1190")
            + access_row(technique="T1078", reason="other technique")
        )
        edges = parse_access_csv(text, "access.csv", asset_ids={"a", "b"})
        self.assertEqual([e.technique for e in edges], ["T1190", "T1078"])

    def test_blank_source_defaults_to_manual(self):
        edges = parse_access_csv(
            HEADER_LINE + "\n" + access_row(source=""),
            "access.csv",
            asset_ids={"a", "b"},
        )
        self.assertEqual(edges[0].source, "manual")


class LoadAccessTests(unittest.TestCase):
    def test_missing_file_returns_empty_tuple(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(load_access(root), ())
            self.assertEqual(load_access(root, asset_ids={"a"}), ())
            (root / "feeds").mkdir()
            self.assertEqual(load_access(root), ())

    def test_comments_only_file_returns_empty_tuple(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "feeds").mkdir(parents=True)
            (root / "feeds" / "access.csv").write_text("# comment\n\n", encoding="utf-8")
            self.assertEqual(load_access(root), ())

    def test_load_access_reads_and_validates_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "access.csv").write_text(
                HEADER_LINE
                + "\n"
                + access_row(from_id="a", to_id="b", source="")
                + access_row(from_id="b", to_id="c", technique="T1078", source="seed"),
                encoding="utf-8",
            )
            edges = load_access(root, asset_ids={"a", "b", "c"})
            self.assertEqual(len(edges), 2)
            self.assertEqual(edges[0], AccessEdge("a", "b", "T1190", "", "manual"))
            self.assertEqual(edges[1].source, "seed")

    def test_load_access_reports_file_and_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "access.csv").write_text(
                HEADER_LINE + "\n" + access_row(from_id="a", to_id="missing"),
                encoding="utf-8",
            )
            with self.assertRaises(AttackPathError) as ctx:
                load_access(root, asset_ids={"a", "b"})
            message = str(ctx.exception)
            self.assertIn("feeds/access.csv:2:", message)
            self.assertIn("unknown", message)

    def test_load_access_invalid_utf8_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "access.csv").write_bytes(b"\xff\xfe\x00")
            with self.assertRaises(AttackPathError) as ctx:
                load_access(root)
            self.assertIn("feeds/access.csv", str(ctx.exception))
            self.assertIn("UTF-8", str(ctx.exception))


class AttackPathTests(unittest.TestCase):
    def test_exact_row_shape_values_and_entry_exclusion(self):
        inv = make_inventory([("a", 5), ("b", 2), ("c", 5), ("d", 4)])
        edges = [
            AccessEdge("a", "b", "T1190"),
            AccessEdge("b", "c", "T1021.004"),
            AccessEdge("a", "d", "T1078"),
        ]
        rows = attack_paths(edges, inv, ["a"])
        self.assertEqual(
            rows,
            [
                expected_row("a", "d", ["a", "d"], ["T1078"], 4),
                expected_row(
                    "a", "c", ["a", "b", "c"], ["T1190", "T1021.004"], 5
                ),
            ],
        )
        for row in rows:
            self.assertEqual(list(row.keys()), ROW_KEYS)
            self.assertEqual(row["classification"], "SIMULATED")
            self.assertEqual(row["assumptions"], list(ASSUMPTIONS))
            self.assertIsInstance(row["path"], list)
            self.assertIsInstance(row["techniques"], list)
            self.assertEqual(len(row["techniques"]), len(row["path"]) - 1)
            self.assertEqual(row["depth"], len(row["path"]) - 1)
            self.assertNotEqual(row["entry"], row["target"])
        json.dumps(rows)

    def test_default_targets_are_criticality_four_or_higher(self):
        inv = make_inventory([("a", 1), ("t3", 3), ("t4", 4), ("t5", 5), ("t1", 1)])
        edges = [
            AccessEdge("a", "t3", "T1190"),
            AccessEdge("a", "t4", "T1190"),
            AccessEdge("a", "t5", "T1078"),
            AccessEdge("a", "t1", "T1078"),
        ]
        rows = attack_paths(edges, inv, ["a"])
        self.assertEqual(
            rows,
            [
                expected_row("a", "t4", ["a", "t4"], ["T1190"], 4),
                expected_row("a", "t5", ["a", "t5"], ["T1078"], 5),
            ],
        )

    def test_cycles_are_excluded_simple_paths_only(self):
        inv = make_inventory([("a", 1), ("b", 2), ("c", 5)])
        edges = [
            AccessEdge("a", "b", "T1190"),
            AccessEdge("b", "a", "T1078"),
            AccessEdge("b", "c", "T1078"),
            AccessEdge("c", "b", "T1021.004"),
        ]
        rows = attack_paths(edges, inv, ["a", "b", "c"])
        self.assertEqual(
            rows,
            [
                expected_row("b", "c", ["b", "c"], ["T1078"], 5),
                expected_row("a", "c", ["a", "b", "c"], ["T1190", "T1078"], 5),
            ],
        )
        for row in rows:
            self.assertEqual(len(set(row["path"])), len(row["path"]))

    def test_entry_is_never_its_own_target(self):
        inv = make_inventory([("a", 5), ("b", 1)])
        edges = [
            AccessEdge("a", "b", "T1190"),
            AccessEdge("b", "a", "T1078"),
        ]
        rows = attack_paths(edges, inv, ["a", "b"])
        self.assertEqual(
            rows,
            [expected_row("b", "a", ["b", "a"], ["T1078"], 5)],
        )
        self.assertFalse(any(row["entry"] == row["target"] for row in rows))

    def test_max_depth_limits_paths(self):
        inv = make_inventory([("a", 1), ("b", 2), ("c", 5)])
        edges = [AccessEdge("a", "b", "T1190"), AccessEdge("b", "c", "T1078")]
        self.assertEqual(attack_paths(edges, inv, ["a"], max_depth=1), [])
        self.assertEqual(
            attack_paths(edges, inv, ["a"], max_depth=2),
            [expected_row("a", "c", ["a", "b", "c"], ["T1190", "T1078"], 5)],
        )
        self.assertEqual(
            attack_paths(edges, inv, ["a"], max_depth=12),
            [expected_row("a", "c", ["a", "b", "c"], ["T1190", "T1078"], 5)],
        )

    def test_invalid_arguments_raise(self):
        inv = make_inventory([("a", 1), ("b", 5)])
        edges = [AccessEdge("a", "b", "T1190")]
        for bad in (0, 13, -1, "3", 2.0, True, False, None):
            with self.subTest(max_depth=bad):
                with self.assertRaises(AttackPathError):
                    attack_paths(edges, inv, ["a"], max_depth=bad)
        for bad in (0, 201, -1, "5", 1.5, True, False, None):
            with self.subTest(limit=bad):
                with self.assertRaises(AttackPathError):
                    attack_paths(edges, inv, ["a"], limit=bad)
        self.assertTrue(issubclass(AttackPathError, ValueError))

    def test_multiple_entries_targets_sorting_limit_and_entries_hygiene(self):
        inv = make_inventory([("e1", 1), ("e2", 1), ("m", 2), ("t1", 4), ("t2", 5)])
        edges = [
            AccessEdge("e1", "t2", "T1190"),
            AccessEdge("e1", "t2", "T1078"),
            AccessEdge("e1", "m", "T1078"),
            AccessEdge("e2", "t1", "T1190"),
            AccessEdge("m", "t1", "T1021.004"),
        ]
        full = [
            expected_row("e1", "t2", ["e1", "t2"], ["T1078"], 5),
            expected_row("e1", "t2", ["e1", "t2"], ["T1190"], 5),
            expected_row("e2", "t1", ["e2", "t1"], ["T1190"], 4),
            expected_row(
                "e1",
                "t1",
                ["e1", "m", "t1"],
                ["T1078", "T1021.004"],
                4,
            ),
        ]
        entries = ["e2", "e1", "e1", "", "  ", "missing", None, 7]
        self.assertEqual(attack_paths(edges, inv, entries, limit=50), full)
        for count in range(1, len(full) + 1):
            with self.subTest(limit=count):
                self.assertEqual(attack_paths(edges, inv, entries, limit=count), full[:count])
        self.assertEqual(
            attack_paths(edges, inv, reversed(entries), limit=50), full
        )
        self.assertEqual(attack_paths(edges, inv, (x for x in ["e1", "e2"])), full)

    def test_malformed_edges_are_skipped(self):
        inv = make_inventory([("a", 1), ("b", 5)])
        bad_edges = [
            None,
            "a->b",
            42,
            SimpleNamespace(from_id="a", to_id="b", technique="T1190"),
            AccessEdge("a", "missing", "T1190"),
            AccessEdge("z", "b", "T1190"),
            AccessEdge("a", "a", "T1190"),
            AccessEdge("a", "b", "bad"),
            AccessEdge("a", "b", "t1190"),
            AccessEdge("a", "b", "T1190", reason=None),
            AccessEdge("a", "b", "T1190", source=None),
            AccessEdge(None, "b", "T1190"),
        ]
        self.assertEqual(attack_paths(bad_edges, inv, ["a"]), [])
        rows = attack_paths(bad_edges + [AccessEdge("a", "b", "T1190")], inv, ["a"])
        self.assertEqual(rows, [expected_row("a", "b", ["a", "b"], ["T1190"], 5)])
        for bad in (None, "bad", 12, {"a": "b"}):
            with self.subTest(edges=bad):
                self.assertEqual(attack_paths(bad, inv, ["a"]), [])

    def test_malformed_inventory_and_asset_records_are_skipped(self):
        valid_inv = make_inventory([("a", 1), ("b", 5)])
        edges = [AccessEdge("a", "b", "T1190")]
        for bad in (
            None,
            "bad",
            5,
            object(),
            SimpleNamespace(assets=None),
            SimpleNamespace(assets=["a", "b"]),
            {"assets": []},
        ):
            with self.subTest(inventory=bad):
                self.assertEqual(attack_paths(edges, bad, ["a"]), [])

        weird_inv = SimpleNamespace(
            assets={
                "a": Asset("a", "A", "server", 1),
                "b": Asset("b", "B", "server", 5),
                "bad-id": None,
                "Bad": Asset("Bad", "Bad", "server", 5),
                "bool": SimpleNamespace(criticality=True),
                "str": SimpleNamespace(criticality="5"),
                "zero": SimpleNamespace(criticality=0),
                "six": SimpleNamespace(criticality=6),
                "none": None,
                12: Asset("12", "X", "server", 5),
            }
        )
        weird_edges = edges + [
            AccessEdge("a", "bad-id", "T1190"),
            AccessEdge("a", "Bad", "T1190"),
            AccessEdge("a", "bool", "T1190"),
            AccessEdge("a", "str", "T1190"),
            AccessEdge("a", "zero", "T1190"),
            AccessEdge("a", "six", "T1190"),
            AccessEdge("a", "none", "T1190"),
        ]
        self.assertEqual(
            attack_paths(weird_edges, weird_inv, ["a", "Bad", "zero"]),
            [expected_row("a", "b", ["a", "b"], ["T1190"], 5)],
        )

    def test_raising_or_missing_asset_method_falls_back_safely(self):
        class RaisingInventory:
            def __init__(self):
                self.assets = {
                    "a": SimpleNamespace(id="a", criticality=1),
                    "b": SimpleNamespace(id="b", criticality=5),
                }

            def asset(self, asset_id):
                raise RuntimeError("boom")

        class NoneInventory:
            def __init__(self):
                self.assets = {
                    "a": SimpleNamespace(id="a", criticality=1),
                    "b": SimpleNamespace(id="b", criticality=5),
                }

            def asset(self, asset_id):
                return None

        edges = [AccessEdge("a", "b", "T1190")]
        expected = [expected_row("a", "b", ["a", "b"], ["T1190"], 5)]
        self.assertEqual(attack_paths(edges, RaisingInventory(), ["a"]), expected)
        self.assertEqual(attack_paths(edges, NoneInventory(), ["a"]), expected)

    def test_malformed_and_empty_entries_are_skipped(self):
        inv = make_inventory([("a", 1), ("b", 5)])
        edges = [AccessEdge("a", "b", "T1190")]
        for bad in (None, "a", 5, object(), {"a": 1}):
            with self.subTest(entry_ids=bad):
                self.assertEqual(attack_paths(edges, inv, bad), [])
        rows = attack_paths(
            edges,
            inv,
            ["a", 5, "", "  ", None, "missing", {"x": 1}],
        )
        self.assertEqual(rows, [expected_row("a", "b", ["a", "b"], ["T1190"], 5)])
        self.assertEqual(attack_paths(edges, inv, []), [])
        self.assertEqual(attack_paths([], inv, ["a"]), [])
        no_targets = make_inventory([("a", 1), ("b", 2)])
        self.assertEqual(attack_paths(edges, no_targets, ["a"]), [])


class CorrelationEntryHelperTests(unittest.TestCase):
    def test_sorted_unique_asset_ids_from_mapping_records(self):
        correlations = [
            {"asset_id": "b", "event_id": "e1"},
            {"asset_id": "a"},
            {"asset_id": "b"},
            {"asset_id": ""},
            {"asset_id": "   "},
            {"asset_id": 5},
            {"asset_id": None},
            {},
            None,
            "a",
            {"asset_id": " c "},
        ]
        self.assertEqual(entry_ids_from_correlations(correlations), ["a", "b", "c"])
        self.assertEqual(
            entry_ids_from_correlations((x for x in [{"asset_id": "z"}, {"asset_id": "a"}])),
            ["a", "z"],
        )

    def test_malformed_correlations_return_empty_list(self):
        for bad in (None, "bad", 42, {"asset_id": "a"}):
            with self.subTest(correlations=bad):
                self.assertEqual(entry_ids_from_correlations(bad), [])


class SeedAccessFeedTests(unittest.TestCase):
    def test_repository_access_feed_uses_existing_assets_and_reaches_targets(self):
        raw = (REPO / "feeds" / "access.csv").read_text(encoding="utf-8")
        self.assertEqual(raw.splitlines()[0], HEADER_LINE)
        inv = load_inventory(REPO)
        edges = load_access(REPO, asset_ids=set(inv.assets))
        self.assertTrue(6 <= len(edges) <= 9)
        pairs = set()
        for edge in edges:
            self.assertIn(edge.from_id, inv.assets)
            self.assertIn(edge.to_id, inv.assets)
            self.assertNotEqual(edge.from_id, edge.to_id)
            self.assertRegex(edge.technique, TECHNIQUE_RE)
            self.assertEqual(edge.source, "seed")
            pairs.add((edge.from_id, edge.to_id))
        for expected in (
            ("edge-gw-01", "vpn-hub"),
            ("edge-gw-01", "internal-app"),
            ("vpn-hub", "forgejo"),
            ("forgejo", "internal-db"),
            ("forgejo", "build-01"),
            ("internal-app", "internal-db"),
            ("internal-db", "build-01"),
            ("build-01", "internal-db"),
            ("build-01", "mail-relay"),
        ):
            self.assertIn(expected, pairs)

        entries = ["edge-gw-01", "vpn-hub"]
        rows = attack_paths(edges, inv, entries, max_depth=6, limit=200)
        self.assertTrue(rows)
        self.assertEqual(
            rows,
            sorted(
                rows,
                key=lambda r: (r["depth"], tuple(r["path"]), tuple(r["techniques"])),
            ),
        )
        triples = set()
        for row in rows:
            self.assertEqual(list(row.keys()), ROW_KEYS)
            self.assertEqual(row["classification"], "SIMULATED")
            self.assertEqual(row["depth"], len(row["path"]) - 1)
            self.assertEqual(len(row["techniques"]), row["depth"])
            self.assertEqual(row["path"][0], row["entry"])
            self.assertEqual(row["path"][-1], row["target"])
            self.assertEqual(len(set(row["path"])), len(row["path"]))
            self.assertTrue(all(asset_id in inv.assets for asset_id in row["path"]))
            self.assertIn(row["entry"], entries)
            self.assertGreaterEqual(row["target_criticality"], 4)
            self.assertEqual(row["target_criticality"], inv.asset(row["target"]).criticality)
            self.assertNotEqual(row["entry"], row["target"])
            triples.add((row["entry"], row["target"], tuple(row["path"])))
        self.assertIn(("vpn-hub", "forgejo", ("vpn-hub", "forgejo")), triples)
        self.assertIn(
            ("vpn-hub", "internal-db", ("vpn-hub", "forgejo", "internal-db")),
            triples,
        )
        self.assertIn(
            ("vpn-hub", "build-01", ("vpn-hub", "forgejo", "build-01")), triples
        )
        self.assertIn(
            (
                "vpn-hub",
                "build-01",
                ("vpn-hub", "forgejo", "internal-db", "build-01"),
            ),
            triples,
        )
        self.assertIn(
            ("edge-gw-01", "internal-app", ("edge-gw-01", "internal-app")),
            triples,
        )
        self.assertIn(
            (
                "edge-gw-01",
                "internal-db",
                ("edge-gw-01", "internal-app", "internal-db"),
            ),
            triples,
        )
        self.assertIn(
            (
                "edge-gw-01",
                "forgejo",
                ("edge-gw-01", "vpn-hub", "forgejo"),
            ),
            triples,
        )
        self.assertTrue(any(row["target"] == "build-01" for row in rows))
        self.assertNotIn("mail-relay", {row["target"] for row in rows})

        build_rows = attack_paths(edges, inv, ["build-01"], max_depth=6, limit=200)
        self.assertIn(
            expected_row("build-01", "internal-db", ["build-01", "internal-db"], ["T1021.004"], 5),
            build_rows,
        )
        self.assertEqual(attack_paths(edges, inv, entries, max_depth=6, limit=1), rows[:1])


if __name__ == "__main__":
    unittest.main()
