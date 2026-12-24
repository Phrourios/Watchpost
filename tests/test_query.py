"""Pure tests for watchpost/query.py: search, asset reports, hits listing."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from watchpost.query import (
    QueryError,
    asset_report,
    list_hits,
    load_board,
    search_board,
)


def make_board() -> dict:
    return {
        "generated_at": "2026-12-23T12:00:00Z",
        "node": "POST-01",
        "build": 3,
        "assets": [
            {
                "id": "edge-gw-01", "name": "Edge Gateway 01", "kind": "network",
                "criticality": 5, "owner": "NetOps", "location": "HQ Edge",
                "software": ["Edge Appliance 4.2"], "packages": [],
                "cpes": ["cpe:2.3:a:edge_vendor:edge_appliance:*:*"],
                "asns": ["AS64512"], "indicators": ["edge-gw-01.example.invalid"],
                "tags": ["edge", "perimeter"], "cves": ["CVE-2026-11002"],
                "source": "seed", "dependencies": [], "dependents": [],
                "impact": [
                    {"asset_id": "internal-db", "name": "Internal Database",
                     "criticality": 5, "depth": 2,
                     "path": ["edge-gw-01", "internal-db"], "via": []},
                ],
                "correlations": [],
            },
            {
                "id": "internal-db", "name": "Internal Database", "kind": "service",
                "criticality": 5, "owner": "Platform", "location": "HQ Rack A",
                "software": ["PostgreSQL 16"], "packages": ["postgresql"],
                "cpes": [], "asns": [], "indicators": ["db.example.invalid"],
                "tags": ["database"], "cves": [], "source": "seed",
                "dependencies": [], "dependents": [], "impact": [],
                "correlations": [],
            },
        ],
        "items": [],
        "correlations": [],
        "hits": [
            {
                "id": "CVE-2026-11002", "title": "Edge appliance auth bypass",
                "ts": "2026-12-22T12:00:00Z", "source": "CISA KEV",
                "category": "vuln", "hot": 43, "tags": ["EDGE"],
                "entities": ["CVE-2026-11002"], "matched_count": 1,
                "is_kev": True,
                "matches": [
                    {"asset_id": "edge-gw-01", "name": "Edge Gateway 01",
                     "kind": "network", "criticality": 5, "owner": "NetOps",
                     "location": "HQ Edge", "tags": ["edge"],
                     "rule": "cve_explicit", "confidence": 0.98,
                     "evidence": "CVE-2026-11002 in body", "impact_count": 0},
                ],
                "blast_radius": {
                    "affected_count": 1, "critical_affected": 1, "max_depth": 2,
                    "impacted": [
                        {"asset_id": "internal-db", "name": "Internal Database",
                         "criticality": 5, "depth": 2,
                         "path": ["edge-gw-01", "internal-db"], "via": []},
                    ],
                },
                "headline": "KEV matches Edge Gateway 01",
            },
            {
                "id": "news-2", "title": "Database credentials for sale",
                "ts": "2026-12-22T18:00:00Z", "source": "board",
                "category": "news", "hot": 70, "tags": [], "entities": [],
                "matched_count": 2, "is_kev": False,
                "matches": [
                    {"asset_id": "internal-db", "name": "Internal Database",
                     "kind": "service", "criticality": 5, "owner": "Platform",
                     "location": "HQ Rack A", "tags": ["database"],
                     "rule": "indicator_match", "confidence": 0.8,
                     "evidence": "db.example.invalid in body", "impact_count": 0},
                    {"asset_id": "edge-gw-01", "name": "Edge Gateway 01",
                     "kind": "network", "criticality": 5, "owner": "NetOps",
                     "location": "HQ Edge", "tags": ["edge"],
                     "rule": "indicator_match", "confidence": 0.8,
                     "evidence": "edge-gw-01.example.invalid in body",
                     "impact_count": 0},
                ],
                "blast_radius": {
                    "affected_count": 0, "critical_affected": 0, "max_depth": 0,
                    "impacted": [],
                },
                "headline": "Credentials mention the database",
            },
        ],
        "hit_summary": {
            "total": 2, "kev": 1, "matched_assets": 2, "critical_assets": 2,
            "affected_assets": 1, "top_event_id": "CVE-2026-11002",
            "top_title": "Edge appliance auth bypass",
        },
        "attack_paths": [
            {"entry": "edge-gw-01", "target": "internal-db",
             "path": ["edge-gw-01", "internal-db"], "techniques": ["T1078"],
             "depth": 1, "target_criticality": 5,
             "classification": "SIMULATED", "assumptions": []},
        ],
        "asset_summary": {"spofs": ["edge-gw-01", "other-spof"]},
    }


class TestSearchBoard(unittest.TestCase):
    def setUp(self):
        self.board = make_board()

    def test_basic_search_envelope(self):
        result = search_board(self.board, "auth bypass")
        self.assertEqual(result["api"], "watchpost-query/1")
        self.assertEqual(result["generated_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(result["node"], "POST-01")
        self.assertEqual(result["build"], 3)
        self.assertEqual(result["query"], "auth bypass")
        self.assertEqual(result["tokens"], ["auth", "bypass"])
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["limit"], 20)
        self.assertEqual(len(result["results"]), 1)
        hit = result["results"][0]
        self.assertEqual(hit["id"], "CVE-2026-11002")
        self.assertTrue(hit["is_kev"])
        self.assertEqual(hit["matches"][0]["asset_id"], "edge-gw-01")
        self.assertEqual(hit["blast_radius"]["critical_affected"], 1)
        self.assertEqual(hit["blast_radius"]["impacted"][0]["asset_id"],
                         "internal-db")
        # Trimmed shape: no extra payload fields leak.
        self.assertNotIn("entities", hit)
        self.assertNotIn("impact_count", hit["matches"][0])
        self.assertNotIn("via", hit["blast_radius"]["impacted"][0])

    def test_stopwords_ignored(self):
        result = search_board(self.board, "match the edge assets with kev hits")
        self.assertEqual(result["tokens"], ["edge", "kev"])
        self.assertEqual(result["total"], 1)

    def test_no_searchable_terms(self):
        with self.assertRaises(QueryError):
            search_board(self.board, "match the new")

    def test_quoted_phrase_exact_substring(self):
        self.assertEqual(search_board(self.board, '"auth bypass"')["total"], 1)
        self.assertEqual(search_board(self.board, '"auth database"')["total"], 0)

    def test_unbalanced_quote_falls_back(self):
        result = search_board(self.board, 'gateway "kev')
        self.assertEqual(result["tokens"], ["gateway", "kev"])
        self.assertEqual(result["total"], 1)

    def test_bad_queries(self):
        for bad in ("", "   ", "x" * 201, None, 5):
            with self.assertRaises(QueryError):
                search_board(self.board, bad)
        with self.assertRaises(QueryError):
            search_board(self.board, " ".join(f"tok{i}" for i in range(17)))

    def test_limit_validation(self):
        for bad in (0, 201, -1, True, "abc", 2.5):
            with self.assertRaises(QueryError):
                search_board(self.board, "edge", limit=bad)
        result = search_board(self.board, "database", limit=1)
        self.assertEqual(result["limit"], 1)
        self.assertEqual(len(result["results"]), 1)
        self.assertGreaterEqual(result["total"], 1)

    def test_ranking_kev_first_then_counts(self):
        board = make_board()
        board["hits"] = [
            {"id": "a-low", "title": "edge low", "is_kev": False,
             "matched_count": 1, "hot": 10, "matches": [],
             "blast_radius": {"affected_count": 0, "critical_affected": 0,
                              "max_depth": 0, "impacted": []}},
            {"id": "b-mid", "title": "edge mid", "is_kev": False,
             "matched_count": 3, "hot": 10, "matches": [],
             "blast_radius": {"affected_count": 0, "critical_affected": 0,
                              "max_depth": 0, "impacted": []}},
            {"id": "c-kev", "title": "edge kev", "is_kev": True,
             "matched_count": 1, "hot": 10, "matches": [],
             "blast_radius": {"affected_count": 0, "critical_affected": 0,
                              "max_depth": 0, "impacted": []}},
        ]
        result = search_board(board, "edge")
        self.assertEqual([row["id"] for row in result["results"]],
                         ["c-kev", "b-mid", "a-low"])

    def test_searches_asset_record_fields(self):
        # Matched and impacted asset board records (packages, cpes, asns,
        # indicators, software) join the haystack.
        self.assertEqual(search_board(self.board, "postgresql 16")["total"], 2)
        self.assertEqual(search_board(self.board, "as64512")["total"], 2)
        self.assertEqual(search_board(self.board, "edge_vendor")["total"], 2)

    def test_searches_match_row_fields(self):
        self.assertEqual(search_board(self.board, "cve_explicit")["total"], 1)
        self.assertEqual(search_board(self.board, "netops")["total"], 2)
        self.assertEqual(search_board(self.board, "hq rack a")["total"], 1)

    def test_missing_hits_derives_from_items(self):
        board = {
            "assets": [],
            "items": [
                {"id": "evt-1", "title": "edge event", "iso_ts": "2026-12-22T00:00:00Z",
                 "source": "test", "category": "news", "matched_assets": ["edge-gw-01"]},
                {"id": "evt-2", "title": "unrelated", "matched_assets": []},
            ],
            "correlations": [],
        }
        result = search_board(board, "edge")
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["results"][0]["id"], "evt-1")

    def test_missing_hits_derives_from_correlations(self):
        board = {
            "assets": [],
            "items": [{"id": "evt-1", "title": "edge event"}],
            "correlations": [{"event_id": "evt-1", "asset_id": "edge-gw-01"}],
        }
        result = search_board(board, "edge-gw-01")
        self.assertEqual(result["total"], 1)

    def test_malformed_board_and_hits_skipped(self):
        with self.assertRaises(QueryError):
            search_board([], "edge")
        with self.assertRaises(QueryError):
            search_board("board", "edge")
        board = make_board()
        board["hits"] = [None, "x", {"no_id": 1}, *board["hits"]]
        self.assertEqual(search_board(board, "auth bypass")["total"], 1)

    def test_empty_board(self):
        result = search_board({"hits": []}, "edge")
        self.assertEqual(result["total"], 0)
        self.assertEqual(result["results"], [])


class TestAssetReport(unittest.TestCase):
    def setUp(self):
        self.board = make_board()

    def test_report_shape(self):
        report = asset_report(self.board, "edge-gw-01")
        self.assertEqual(report["api"], "watchpost-asset/1")
        self.assertEqual(report["generated_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(report["node"], "POST-01")
        self.assertEqual(report["build"], 3)
        self.assertEqual(report["asset"]["id"], "edge-gw-01")
        self.assertEqual(report["asset"]["packages"], [])
        self.assertIn("cpe:2.3:a:edge_vendor:edge_appliance:*:*",
                      report["asset"]["cpes"])
        self.assertEqual(report["asset"]["asns"], ["AS64512"])

    def test_blast_included_without_flag(self):
        for flag in (False, True):
            report = asset_report(self.board, "edge-gw-01", blast=flag)
            blast = report["blast"]
            self.assertEqual(blast["affected_count"], 1)
            self.assertEqual(blast["critical_affected"], 1)
            self.assertEqual(blast["max_depth"], 2)
            self.assertEqual(blast["spofs"], ["edge-gw-01"])
            self.assertEqual(blast["impacted"][0]["asset_id"], "internal-db")
            self.assertEqual(blast["impacted"][0]["path"],
                             ["edge-gw-01", "internal-db"])

    def test_hits_and_attack_paths(self):
        report = asset_report(self.board, "edge-gw-01")
        # news-2 also indicator-matches edge-gw-01, so both hits are listed.
        self.assertEqual([row["id"] for row in report["hits"]],
                         ["CVE-2026-11002", "news-2"])
        self.assertEqual(report["hits"][0]["rule"], "cve_explicit")
        self.assertTrue(report["hits"][0]["is_kev"])
        self.assertEqual(len(report["attack_paths"]), 1)
        self.assertEqual(report["attack_paths"][0]["techniques"], ["T1078"])
        other = asset_report(self.board, "internal-db")
        self.assertEqual(other["attack_paths"][0]["path"],
                         ["edge-gw-01", "internal-db"])

    def test_unknown_and_invalid_ids(self):
        with self.assertRaises(QueryError) as ctx:
            asset_report(self.board, "nope")
        self.assertIn("asset not found: nope", str(ctx.exception))
        for bad in ("EDGE", "a/b", "", "..", "x" * 65, None, 5, "-lead"):
            with self.assertRaises(QueryError):
                asset_report(self.board, bad)

    def test_board_not_dict(self):
        with self.assertRaises(QueryError):
            asset_report([], "edge-gw-01")

    def test_defensive_missing_sections(self):
        report = asset_report({"assets": [
            {"id": "solo", "name": "Solo", "criticality": 1}]}, "solo")
        self.assertEqual(report["blast"]["affected_count"], 0)
        self.assertEqual(report["blast"]["spofs"], [])
        self.assertEqual(report["hits"], [])
        self.assertEqual(report["attack_paths"], [])


class TestListHits(unittest.TestCase):
    def setUp(self):
        self.board = make_board()

    def test_envelope_and_summary(self):
        result = list_hits(self.board)
        self.assertEqual(result["api"], "watchpost-hits/1")
        self.assertEqual(result["generated_at"], "2026-12-23T12:00:00Z")
        self.assertEqual(result["node"], "POST-01")
        self.assertEqual(result["build"], 3)
        self.assertEqual(result["summary"]["kev"], 1)
        self.assertEqual(len(result["results"]), 2)
        self.assertNotIn("entities", result["results"][0])

    def test_kev_filter(self):
        result = list_hits(self.board, kev_only=True)
        self.assertTrue(all(row["is_kev"] for row in result["results"]))
        self.assertEqual(len(result["results"]), 1)

    def test_limit(self):
        result = list_hits(self.board, limit=1)
        self.assertEqual(len(result["results"]), 1)
        for bad in (0, 201, True, "x"):
            with self.assertRaises(QueryError):
                list_hits(self.board, limit=bad)

    def test_summary_computed_without_hit_summary(self):
        board = make_board()
        del board["hit_summary"]
        result = list_hits(board)
        self.assertEqual(result["summary"]["total"], 2)
        self.assertEqual(result["summary"]["kev"], 1)
        self.assertEqual(result["summary"]["matched_assets"], 2)
        self.assertEqual(result["summary"]["critical_assets"], 2)


class TestLoadBoard(unittest.TestCase):
    def test_load_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data").mkdir()
            board = make_board()
            (root / "data" / "board.json").write_text(json.dumps(board))
            loaded = load_board(root)
            self.assertEqual(loaded["node"], "POST-01")
            # No writes.
            self.assertEqual(sorted(p.name for p in (root / "data").iterdir()),
                             ["board.json"])

    def test_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(QueryError):
                load_board(tmp)

    def test_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data").mkdir()
            (root / "data" / "board.json").write_text("{not json")
            with self.assertRaises(QueryError):
                load_board(root)
            (root / "data" / "board.json").write_text("[1, 2]")
            with self.assertRaises(QueryError):
                load_board(root)


if __name__ == "__main__":
    unittest.main()