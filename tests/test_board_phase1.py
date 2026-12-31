"""Board wiring tests for PIR, Footprint and CoT payloads."""
from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools import demo_data
from watchpost.aggregate import build, parse_now
from watchpost.cot import board_cot_payload, board_to_cot
from watchpost.footprint import FOOTPRINT_API, FOOTPRINT_CAVEAT, FootprintError
from watchpost.pir import PIR_CAVEAT, PirError, pir_report

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"
PRINCIPAL_HEADER = (
    "id,kind,role,name,compartments,emails,phones,handles,domains,"
    "identifiers,accounts,devices,locations,nameservers,consent,"
    "consent_source,declared_at,source"
)
PIR_CAVEAT_TEXT = (
    "Deterministic rule evaluation of stored Watchpost data. "
    "No accuracy or probability claim."
)


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


def write_text(root: Path, rel: str, text: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_json(root: Path, rel: str, obj) -> None:
    write_text(root, rel, json.dumps(obj, indent=2) + "\n")


def health_line(collector, source, fetched_at, *, ok=True, result="ok",
                interval=15, check=None):
    return {
        "v": 0,
        "kind": "health",
        "collector": collector,
        "source": source,
        "run_id": "r1",
        "fetched_at": fetched_at,
        "ok": ok,
        "result": result,
        "duration_ms": 1,
        "interval_min": interval,
        "check": check,
    }


def write_jsonl(root: Path, rel: str, rows) -> None:
    write_text(root, rel, "".join(json.dumps(row) + "\n" for row in rows))


def minimal_root(tmp: str) -> Path:
    root = Path(tmp)
    copy_web(root)
    write_text(
        root,
        "feeds/feeds.txt",
        "news\tSEC NEWS WIRE\trss\thttps://example.invalid/sec-news.xml\t15\n",
    )
    write_text(
        root,
        "feeds/checks.txt",
        "edge-gw-01\tedge-gw-01\tTCP\tedge-gw-01.invalid:22\t5\n",
    )
    write_text(root, "feeds/actors.tsv", "")
    return root


def test_pir_config() -> dict:
    return {
        "version": 1,
        "name": "Board wiring test",
        "window_min": 1440,
        "elevation": {"window_min": 60},
        "silence": {
            "stale_factor": 2,
            "exposure_stale_min": 120,
            "verify_stale_min": 60,
        },
        "pirs": [{
            "id": "PIR-1",
            "priority": 1,
            "title": "Current board check",
            "question": "Do current items and services trip?",
            "sirs": [{
                "id": "SIR-1",
                "title": "Items and services",
                "question": "Does either indicator trip?",
                "indicators": [
                    {
                        "id": "IND-EVENT",
                        "domain": "cyber",
                        "title": "Matching cyber event",
                        "kind": "event_match",
                        "requires": ["news"],
                        "domains": ["cyber"],
                        "window_min": 1440,
                    },
                    {
                        "id": "IND-SERVICE",
                        "domain": "net",
                        "title": "Declared service down",
                        "kind": "service_down",
                        "requires": ["edge-gw-01"],
                        "services": ["edge-gw-01"],
                    },
                ],
            }],
        }],
    }


def previous_board() -> dict:
    return {
        "schema": 0,
        "generated_at": "2026-12-23T00:00:00Z",
        "node": "TEST",
        "build": 1,
        "items": [],
        "feeds": [],
        "services": [{
            "name": "edge-gw-01",
            "probe": "TCP:22",
            "ms": 5,
            "state": "UP",
            "lat": [5],
        }],
        "exposure": {"configured": False},
        "verify": {"configured": False},
    }


def principals_row(fields) -> str:
    assert len(fields) == 18, len(fields)
    return ",".join(fields)


class PirBoardTests(unittest.TestCase):
    def test_missing_pirs_gives_present_false_empty_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = minimal_root(tmp)
            build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            expected = {
                "present": False,
                "api": "watchpost-pir/1",
                "checked_at": NOW,
                "board_generated_at": NOW,
                "summary": {
                    "pirs": 0,
                    "yes": 0,
                    "no": 0,
                    "unknown": 0,
                    "indicators": 0,
                    "indicators_yes": 0,
                    "indicators_no": 0,
                    "indicators_unknown": 0,
                    "elevations": 0,
                    "alerts": 0,
                    "disagreements": 0,
                },
                "pirs": [],
                "elevations": [],
                "alerts": [],
                "disagreements": [],
                "caveat": PIR_CAVEAT_TEXT,
            }
            self.assertEqual(board["pir"], expected)
            self.assertEqual(PIR_CAVEAT, PIR_CAVEAT_TEXT)

    def test_invalid_pirs_fails_build_with_pir_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = minimal_root(tmp)
            write_text(root, "feeds/pirs.json", "{not json")
            with self.assertRaises(PirError) as ctx:
                build(root, now=NOW)
            self.assertIn("feeds/pirs.json: invalid JSON", str(ctx.exception))
            self.assertFalse((root / "data" / "board.json").exists())

    def test_pir_build_reads_current_board_not_previous_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = minimal_root(tmp)
            write_json(root, "feeds/pirs.json", test_pir_config())
            write_json(root, "data/board.json", previous_board())
            write_jsonl(root, "data/health/rss.jsonl", [
                health_line("rss", "news", NOW, interval=15),
            ])
            write_jsonl(root, "data/health/checks.jsonl", [
                health_line(
                    "checks", "edge-gw-01", NOW, ok=False, result="down",
                    interval=5,
                    check={"probe": "TCP", "state": "DOWN", "ms": None},
                ),
            ])
            write_jsonl(root, "data/raw/rss.jsonl", [{
                "v": 0,
                "kind": "event",
                "collector": "rss",
                "source": "news",
                "id": "cur-1",
                "run_id": "r1",
                "fetched_at": NOW,
                "raw": {
                    "title": "Current build event",
                    "link": "https://example.invalid/cur-1",
                    "summary": "Event body",
                    "published": "2026-12-23T11:55:00Z",
                    "categories": ["CYBER"],
                    "feed": {
                        "title": "SEC NEWS WIRE",
                        "link": "https://example.invalid/",
                    },
                },
            }])
            build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            pir = board["pir"]
            self.assertIs(pir["present"], True)
            self.assertEqual(pir["checked_at"], NOW)
            self.assertEqual(pir["board_generated_at"], NOW)
            self.assertEqual(len(pir["pirs"]), 1)
            result = pir["pirs"][0]
            self.assertEqual(result["status"], "YES")
            indicators = {
                row["id"]: row
                for sir in result["sirs"]
                for row in sir["indicators"]
            }
            self.assertEqual(indicators["IND-EVENT"]["status"], "YES")
            self.assertEqual(indicators["IND-EVENT"]["evidence"][0]["id"], "cur-1")
            self.assertEqual(indicators["IND-SERVICE"]["status"], "YES")
            self.assertEqual(
                indicators["IND-SERVICE"]["evidence"][0]["id"], "edge-gw-01")
            self.assertEqual(pir["summary"]["pirs"], 1)
            self.assertEqual(pir["summary"]["yes"], 1)

    def test_pir_report_validates_passed_board(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = minimal_root(tmp)
            write_json(root, "feeds/pirs.json", test_pir_config())
            base = {
                "items": [],
                "feeds": [],
                "services": [],
                "exposure": {},
                "verify": {},
                "generated_at": NOW,
            }
            bad_cases = [
                ("not object", "nope", "board: must be a JSON object"),
                ("items type", {**base, "items": {}}, "board: items must be a list"),
                ("services missing", {k: v for k, v in base.items() if k != "services"},
                 "board: services must be a list"),
                ("exposure type", {**base, "exposure": []},
                 "board: exposure must be an object"),
                ("generated_at", {**base, "generated_at": "bad"},
                 "board: generated_at must be a timestamp"),
            ]
            for name, board, message in bad_cases:
                with self.subTest(name=name):
                    with self.assertRaises(PirError) as ctx:
                        pir_report(root, now=NOW, board=board)
                    self.assertEqual(str(ctx.exception), message)


class FootprintBoardTests(unittest.TestCase):
    def test_footprint_payload_has_bridges_and_lenses_without_graph(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = minimal_root(tmp)
            row = principals_row([
                "self", "self", "owner", "Example Self", "home|exec",
                "", "", "home:shared-handle|exec:shared-handle",
                "", "", "", "", "", "",
                "granted", "test-declaration", "2026-12-30", "test",
            ])
            write_text(
                root, "feeds/principals.csv",
                PRINCIPAL_HEADER + "\n" + row + "\n")
            build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            fp = board["footprint"]
            self.assertEqual(set(fp), {
                "present", "api", "generated_at", "caveat", "summary",
                "shareable", "principals", "bridges", "lenses",
            })
            self.assertIs(fp["present"], True)
            self.assertEqual(fp["api"], FOOTPRINT_API)
            self.assertEqual(fp["generated_at"], NOW)
            self.assertEqual(fp["caveat"], FOOTPRINT_CAVEAT)
            self.assertEqual(len(fp["principals"]), 1)
            principal = fp["principals"][0]
            self.assertEqual(principal["id"], "self")
            self.assertEqual(principal["name"], "Example Self")
            self.assertEqual(principal["compartments"], ["exec", "home"])
            self.assertEqual(set(principal), {
                "id", "kind", "role", "name", "compartments", "consent",
                "consent_source", "declared_at", "source", "declaration_counts",
            })
            self.assertNotIn("shared-handle", json.dumps(fp["principals"]))
            self.assertEqual(len(fp["bridges"]), 1)
            bridge = fp["bridges"][0]
            self.assertTrue(bridge["id"].startswith("BR-"))
            self.assertEqual(bridge["subtype"], "handle")
            self.assertEqual(bridge["value"], "shared-handle")
            self.assertEqual(bridge["compartments"], ["exec", "home"])
            self.assertEqual(bridge["principals"], ["self"])
            self.assertEqual(bridge["label"], "CORRELATED")
            self.assertEqual(
                bridge["basis"],
                "Shared handle declared in compartments exec, home")
            self.assertEqual(len(bridge["evidence"]), 2)
            for item in bridge["evidence"]:
                self.assertTrue({
                    "edge_id", "compartment", "principal", "source",
                    "source_ref", "observed_at",
                } <= set(item))
            self.assertEqual(len(fp["lenses"]), 5)
            lens_by_id = {lens["id"]: lens for lens in fp["lenses"]}
            self.assertEqual(set(lens_by_id), {
                "opportunistic_doxxer", "commercial_broker_adint",
                "legal_custodianship", "foreign_intelligence",
                "executive_opsec",
            })
            for lens in fp["lenses"]:
                self.assertIsInstance(lens["observations"], list)
                self.assertEqual(
                    lens["observation_count"], len(lens["observations"]))
            doxxer = lens_by_id["opportunistic_doxxer"]
            self.assertEqual(doxxer["observation_count"], 1)
            self.assertEqual(
                doxxer["observations"][0]["title"], "Reused public handle")
            self.assertNotIn("graph", fp)
            self.assertNotIn("mobile", fp)
            self.assertNotIn("purchases", fp)
            text = json.dumps(fp)
            self.assertNotIn('"graph"', text)
            self.assertNotIn('"attributes"', text)
            self.assertIsInstance(fp["summary"]["nodes"], int)
            self.assertIsInstance(fp["summary"]["edges"], int)
            self.assertEqual(fp["summary"]["principals"], 1)
            self.assertEqual(fp["summary"]["bridges"], 1)

    def test_missing_principals_gives_present_false_empty_structures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = minimal_root(tmp)
            build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            fp = board["footprint"]
            self.assertEqual(set(fp), {
                "present", "api", "generated_at", "caveat", "summary",
                "shareable", "principals", "bridges", "lenses",
            })
            self.assertIs(fp["present"], False)
            self.assertEqual(fp["api"], FOOTPRINT_API)
            self.assertEqual(fp["generated_at"], NOW)
            self.assertEqual(fp["caveat"], FOOTPRINT_CAVEAT)
            self.assertEqual(fp["principals"], [])
            self.assertEqual(fp["bridges"], [])
            self.assertEqual(len(fp["lenses"]), 5)
            for lens in fp["lenses"]:
                self.assertEqual(lens["observation_count"], 0)
                self.assertEqual(lens["observations"], [])
            self.assertEqual(fp["summary"]["principals"], 0)
            self.assertEqual(fp["summary"]["nodes"], 0)
            self.assertEqual(fp["summary"]["edges"], 0)
            self.assertEqual(fp["summary"]["lens_observations"], 0)
            self.assertEqual(
                fp["shareable"]["api"], "watchpost-footprint-shareable/1")
            self.assertEqual(fp["shareable"]["generated_at"], NOW)

    def test_invalid_principals_raises_footprint_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = minimal_root(tmp)
            row = principals_row([
                "self", "self", "owner", "Example Self", "home",
                "", "", "", "", "", "", "", "", "",
                "denied", "test-declaration", "2026-12-30", "test",
            ])
            write_text(
                root, "feeds/principals.csv",
                PRINCIPAL_HEADER + "\n" + row + "\n")
            with self.assertRaises(FootprintError) as ctx:
                build(root, now=NOW)
            self.assertIn("feeds/principals.csv:2:", str(ctx.exception))
            self.assertIn("consent must be granted", str(ctx.exception))
            self.assertFalse((root / "data" / "board.json").exists())


class CotBoardTests(unittest.TestCase):
    def _sample_board(self):
        return {
            "generated_at": "2026-12-30T12:00:00Z",
            "feeds": [{"id": "cot"}, {"id": "news"}],
            "locations": [
                {"id": "home", "name": "HOME", "lat": 39.73, "lon": -104.98},
                {"id": "hidden", "name": "HIDDEN", "lat": 10.0,
                 "lon": 20.0, "priv": True},
            ],
            "items": [
                {
                    "id": "e1", "src": "NEWS", "dom": "cyber", "cat": "news",
                    "title": "Alpha", "iso_ts": "2026-12-30T10:00:00Z",
                    "ll": [40.0, -74.0], "priv": False,
                    "classification": "OBSERVED",
                },
                {
                    "id": "e2", "src": "NEWS", "dom": "geo", "cat": "scene",
                    "title": "Beta", "iso_ts": "2026-12-30T09:00:00Z",
                    "ll": [39.73, -104.98], "priv": False,
                    "classification": "INFERRED",
                },
                {
                    "id": "private-true", "src": "NEWS", "dom": "cyber",
                    "cat": "news", "title": "PRIVATE-TITLE-SENTINEL",
                    "iso_ts": "2026-12-30T09:30:00Z",
                    "ll": [40.0, -74.0], "priv": True,
                    "classification": "OBSERVED",
                },
                {
                    "id": "private-missing", "src": "NEWS", "dom": "cyber",
                    "cat": "news", "title": "MISSING-PRIV-SENTINEL",
                    "iso_ts": "2026-12-30T09:31:00Z",
                    "ll": [40.0, -74.0], "classification": "OBSERVED",
                },
                {
                    "id": "no-coords", "src": "NEWS", "dom": "cyber",
                    "cat": "news", "title": "No coords",
                    "iso_ts": "2026-12-30T09:32:00Z", "ll": None,
                    "priv": False, "classification": "OBSERVED",
                },
                {
                    "id": "bad-coords", "src": "NEWS", "dom": "cyber",
                    "cat": "news", "title": "Bad coords",
                    "iso_ts": "2026-12-30T09:33:00Z", "ll": [999, 999],
                    "priv": False, "classification": "OBSERVED",
                },
                {
                    "id": "bad-time", "src": "NEWS", "dom": "cyber",
                    "cat": "news", "title": "Bad time",
                    "iso_ts": "not-a-time", "ts": None,
                    "ll": [40.0, -74.0], "priv": False,
                    "classification": "OBSERVED",
                },
            ],
            "assets": [
                {
                    "id": "vpn-hub", "name": "VPN Hub", "kind": "network",
                    "criticality": 5, "location": "home",
                },
                {
                    "id": "no-loc", "name": "No location", "kind": "server",
                    "criticality": 2, "location": "WAN",
                },
                {
                    "id": "hidden-asset", "name": "Hidden location",
                    "kind": "server", "criticality": 3, "location": "hidden",
                },
                {
                    "id": "private-asset", "name": "Private asset",
                    "kind": "server", "criticality": 4, "location": "home",
                    "priv": True,
                },
            ],
        }

    def test_board_cot_payload_counts_and_exclusions_match_export(self):
        board = self._sample_board()
        payload = board_cot_payload(board, imported_records=4)
        self.assertEqual(set(payload), {
            "present", "api", "generated_at", "exportable_items",
            "exportable_assets", "private_items_skipped",
            "items_without_coords", "assets_without_location",
            "imported_records", "source_configured", "source_id",
            "assets", "public_items", "caveat",
        })
        self.assertIs(payload["present"], True)
        self.assertEqual(payload["api"], "watchpost-cot/1")
        self.assertEqual(payload["generated_at"], "2026-12-30T12:00:00Z")
        self.assertEqual(payload["exportable_items"], 2)
        self.assertEqual(payload["exportable_assets"], 1)
        self.assertEqual(payload["private_items_skipped"], 2)
        self.assertEqual(payload["items_without_coords"], 2)
        self.assertEqual(payload["assets_without_location"], 2)
        self.assertEqual(payload["imported_records"], 4)
        self.assertIs(payload["source_configured"], True)
        self.assertEqual(payload["source_id"], "cot")
        self.assertIsInstance(payload["caveat"], str)
        self.assertTrue(payload["caveat"])
        self.assertEqual(payload["public_items"], [
            {
                "uid": "watchpost:event:NEWS:e2",
                "id": "e2",
                "src": "NEWS",
                "dom": "geo",
                "cat": "scene",
                "title": "Beta",
                "time": "2026-12-30T09:00:00.000Z",
                "lat": 39.73,
                "lon": -104.98,
                "classification": "INFERRED",
            },
            {
                "uid": "watchpost:event:NEWS:e1",
                "id": "e1",
                "src": "NEWS",
                "dom": "cyber",
                "cat": "news",
                "title": "Alpha",
                "time": "2026-12-30T10:00:00.000Z",
                "lat": 40.0,
                "lon": -74.0,
                "classification": "OBSERVED",
            },
        ])
        self.assertEqual(payload["assets"], [{
            "uid": "watchpost:asset:vpn-hub",
            "asset_id": "vpn-hub",
            "name": "VPN Hub",
            "kind": "network",
            "criticality": 5,
            "location": "home",
            "lat": 39.73,
            "lon": -104.98,
        }])
        exported = board_to_cot(board)
        self.assertEqual(len(exported), 3)
        self.assertEqual(
            [ET.fromstring(line).get("uid") for line in exported],
            [row["uid"] for row in payload["public_items"]]
            + [row["uid"] for row in payload["assets"]],
        )
        payload_text = json.dumps(payload)
        self.assertNotIn("PRIVATE-TITLE-SENTINEL", payload_text)
        self.assertNotIn("MISSING-PRIV-SENTINEL", payload_text)
        self.assertNotIn("private-true", json.dumps(payload["public_items"]))
        self.assertNotIn("private-missing", json.dumps(payload["public_items"]))

    def test_build_boards_cot_imported_records_and_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW), seed=1)
            write_text(
                root,
                "data/raw/cot.jsonl",
                json.dumps({"collector": "cot", "detail": "COT-PRIVATE-SENTINEL"})
                + "\n"
                + "{bad json\n"
                + "[1, 2, 3]\n"
                + json.dumps({"collector": "cot", "id": "second"}) + "\n",
            )
            build(root, now=NOW)
            board = json.loads((root / "data" / "board.json").read_text())
            cot = board["cot"]
            self.assertIs(cot["present"], True)
            self.assertEqual(cot["api"], "watchpost-cot/1")
            self.assertEqual(cot["generated_at"], NOW)
            self.assertIs(cot["source_configured"], True)
            self.assertEqual(cot["source_id"], "cot")
            self.assertEqual(cot["imported_records"], 2)
            exported = board_to_cot(board)
            self.assertEqual(
                cot["exportable_items"] + cot["exportable_assets"], len(exported))
            exported_uids = [ET.fromstring(line).get("uid") for line in exported]
            self.assertEqual(
                exported_uids,
                [row["uid"] for row in cot["public_items"]]
                + [row["uid"] for row in cot["assets"]],
            )
            self.assertEqual(cot["exportable_items"], 3)
            expected_private = sum(
                1 for item in board["items"] if item.get("priv") is not False)
            self.assertEqual(cot["private_items_skipped"], expected_private)
            self.assertTrue(cot["public_items"])
            for row in cot["public_items"]:
                self.assertEqual(set(row), {
                    "uid", "id", "src", "dom", "cat", "title", "time",
                    "lat", "lon", "classification",
                })
            for row in cot["assets"]:
                self.assertEqual(set(row), {
                    "uid", "asset_id", "name", "kind", "criticality",
                    "location", "lat", "lon",
                })
            self.assertNotIn("COT-PRIVATE-SENTINEL", json.dumps(cot))


class WallAndDemoBoardTests(unittest.TestCase):
    def _demo_root(self, tmp: str):
        root = Path(tmp)
        copy_web(root)
        demo_data.generate(root, parse_now(NOW), seed=1)
        build(root, now=NOW)
        board = json.loads((root / "data" / "board.json").read_text())
        return root, board

    def test_wall_omits_pir_footprint_and_cot(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, board = self._demo_root(tmp)
            wall_text = (root / "data" / "wall.json").read_text()
            wall = json.loads(wall_text)
            wall_html = (root / "web" / "wall.html").read_text()
            self.assertEqual(set(wall), {
                "schema", "wall", "generated_at", "node", "build", "items",
                "feeds", "service_summary", "hist",
            })
            for key in ("pir", "footprint", "cot"):
                self.assertIn(key, board)
                self.assertNotIn(f'"{key}"', wall_text)
                self.assertNotIn(f'"{key}":', wall_html)
            for key in (
                "exportable_items", "exportable_assets",
                "private_items_skipped", "public_items", "source_configured",
                "shareable", "lenses", "bridges", "principals",
            ):
                self.assertNotIn(f'"{key}"', wall_text)
                self.assertNotIn(f'"{key}":', wall_html)
            for text in (wall_text, wall_html):
                self.assertNotIn("Deterministic rule evaluation", text)
                self.assertNotIn("Example Self", text)
                self.assertNotIn("watchpost:event:", text)
                self.assertNotIn("watchpost:asset:", text)

    def test_demo_build_has_pir_footprint_and_cot_seeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, board = self._demo_root(tmp)
            pir = board["pir"]
            self.assertIs(pir["present"], True)
            self.assertEqual(pir["api"], "watchpost-pir/1")
            self.assertGreater(pir["summary"]["pirs"], 0)
            self.assertGreater(pir["summary"]["indicators"], 0)
            self.assertTrue(pir["pirs"])
            self.assertEqual(len(pir["pirs"]), 5)
            self.assertFalse(any(
                alert["source"] == "cot" for alert in pir["alerts"]))
            fp = board["footprint"]
            self.assertIs(fp["present"], True)
            self.assertEqual(fp["api"], FOOTPRINT_API)
            self.assertEqual(len(fp["principals"]), 3)
            self.assertEqual(fp["summary"]["principals"], 3)
            self.assertIn(
                "Example Self",
                [row["name"] for row in fp["principals"]])
            cot = board["cot"]
            self.assertIs(cot["present"], True)
            self.assertIs(cot["source_configured"], True)
            feed = next(row for row in board["feeds"] if row["id"] == "cot")
            self.assertEqual(feed["health"], "ok")
            self.assertEqual(feed["ageMin"], 0)
            cot_row = (
                "cot\tCOT INGEST\trss\thttps://example.invalid/cot.xml\t60"
            )
            for path in (
                REPO / "feeds" / "feeds.txt",
                root / "feeds" / "feeds.txt",
            ):
                self.assertIn(cot_row, path.read_text(encoding="utf-8"))
            for name in (
                "pirs.json", "admiralty.csv", "principals.csv",
                "rtb_catalog.csv", "mcc_rules.csv",
            ):
                self.assertEqual(
                    (root / "feeds" / name).read_text(encoding="utf-8"),
                    (REPO / "feeds" / name).read_text(encoding="utf-8"),
                    name,
                )
            health = [
                json.loads(line)
                for line in (root / "data" / "health" / "cot.jsonl")
                .read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(len(health), 1)
            self.assertEqual(health[0]["collector"], "cot")
            self.assertEqual(health[0]["source"], "cot")
            self.assertEqual(health[0]["interval_min"], 60)
            self.assertIs(health[0]["ok"], True)
            self.assertEqual(health[0]["fetched_at"], NOW)


if __name__ == "__main__":
    unittest.main()
