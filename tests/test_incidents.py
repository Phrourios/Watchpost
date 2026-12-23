"""Compound incident grouping tests."""
from __future__ import annotations

import unittest

from watchpost.incidents import ASSUMPTIONS, compound_incidents, summary


def assessment(event_id, ts, matched=(), impacted=None, **extra):
    data = {
        "event_id": event_id,
        "title": "Event " + event_id,
        "ts": ts,
        "hot": 70,
        "category": "vuln",
        "source": "kev",
        "classification": "SIMULATED",
        "matched_assets": list(matched),
        "impacted": list(impacted or []),
        "max_depth": 1,
        "spofs": ["office-fiber"],
    }
    data.update(extra)
    return data


class TestIncidents(unittest.TestCase):
    def test_overlap_within_window_becomes_one_incident(self):
        rows = [
            assessment("e1", "2026-12-23T10:00:00Z", ["vpn-hub"], [
                {"asset_id": "forgejo", "depth": 1, "path": ["vpn-hub", "forgejo"], "criticality": 4},
            ]),
            assessment("e2", "2026-12-23T11:00:00Z", ["build-01"], [
                {"asset_id": "internal-db", "depth": 1, "path": ["build-01", "internal-db"], "criticality": 5},
                {"asset_id": "forgejo", "depth": 2, "path": ["build-01", "internal-db", "forgejo"], "criticality": 4},
            ]),
        ]
        incidents = compound_incidents(rows, window_hours=24)
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertTrue(inc["id"].startswith("INC-"))
        self.assertEqual(inc["classification"], "INFERRED")
        self.assertEqual(inc["event_ids"], ["e1", "e2"])
        self.assertEqual([e["event_id"] for e in inc["events"]], ["e1", "e2"])
        self.assertEqual(inc["shared_assets"], ["forgejo"])
        self.assertEqual(inc["affected_assets"], ["build-01", "forgejo", "internal-db", "vpn-hub"])
        self.assertEqual(inc["impacted_assets"], ["forgejo", "internal-db"])
        self.assertEqual(inc["critical_impacted"], 2)
        self.assertEqual(inc["max_depth"], 1)
        self.assertEqual(inc["spofs"], ["office-fiber"])
        self.assertEqual(inc["window_hours"], 24)
        self.assertEqual(inc["assumptions"], list(ASSUMPTIONS))
        self.assertEqual(inc["basis"], [{"a": "e1", "b": "e2", "shared_assets": ["forgejo"]}])
        self.assertEqual(set(inc["events"][0]), {
            "event_id", "title", "ts", "hot", "category", "source", "matched_assets", "impacted_assets",
        })

    def test_outside_window_and_disjoint_assets_do_not_group(self):
        rows = [
            assessment("e1", "2026-12-23T00:00:00Z", ["vpn-hub"], [
                {"asset_id": "forgejo", "depth": 1, "path": ["vpn-hub", "forgejo"], "criticality": 4},
            ]),
            assessment("e2", "2026-12-23T23:00:00Z", ["vpn-hub"], []),
            assessment("e3", "2026-12-23T01:00:00Z", ["build-01"], []),
        ]
        self.assertEqual(compound_incidents(rows, window_hours=12), [])
        # e1 and e2 overlap within 24h; e3 is disjoint
        incidents = compound_incidents(rows, window_hours=24)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["event_ids"], ["e1", "e2"])

    def test_chain_connects_transitively_and_basis_lists_pairs(self):
        rows = [
            assessment("a", "2026-12-23T01:00:00Z", ["a1"], [{"asset_id": "shared1", "depth": 1, "criticality": 2}]),
            assessment("b", "2026-12-23T02:00:00Z", ["shared1"], [{"asset_id": "shared2", "depth": 1, "criticality": 3}]),
            assessment("c", "2026-12-23T03:00:00Z", ["shared2"], []),
        ]
        incidents = compound_incidents(rows, window_hours=3)
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["event_ids"], ["a", "b", "c"])
        self.assertEqual([(p["a"], p["b"]) for p in inc["basis"]], [("a", "b"), ("b", "c")])
        self.assertEqual(inc["shared_assets"], ["shared1", "shared2"])

    def test_sorting_unknown_and_malformed_inputs(self):
        rows = [
            assessment("e1", "2026-12-23T10:00:00Z", ["vpn-hub"], [
                {"asset_id": "forgejo", "depth": 1, "criticality": 4},
                {"asset_id": "internal-db", "depth": 2, "criticality": 5},
            ], max_depth=2),
            assessment("e2", "2026-12-23T10:30:00Z", ["build-01"], [
                {"asset_id": "forgejo", "depth": 1, "criticality": 4},
            ]),
            assessment("e3", "2026-12-23T11:00:00Z", ["edge-gw-01"], [
                {"asset_id": "internal-db", "depth": 1, "criticality": 5},
            ]),
            {"event_id": "no-ts", "matched_assets": ["vpn-hub"]},
            {"event_id": "no-assets", "ts": "2026-12-23T10:00:00Z"},
            "bad",
        ]
        incidents = compound_incidents(rows, window_hours=2)
        self.assertEqual(len(incidents), 1)
        inc = incidents[0]
        self.assertEqual(inc["event_ids"], ["e1", "e2", "e3"])
        self.assertEqual(inc["critical_impacted"], 2)
        self.assertEqual(summary(incidents), {
            "count": 1, "events": 3, "affected_assets": 5, "max_depth": 2,
        })
        self.assertEqual(compound_incidents("bad"), [])
        self.assertEqual(summary("bad"), {"count": 0, "events": 0, "affected_assets": 0, "max_depth": 0})

    def test_window_validation(self):
        for bad in (0, -1, 1000, "24", True, None):
            with self.assertRaises(ValueError):
                compound_incidents([], window_hours=bad)


if __name__ == "__main__":
    unittest.main()
