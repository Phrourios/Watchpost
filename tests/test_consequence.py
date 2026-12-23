"""Consequence engine tests with a small deterministic dependency model."""
from __future__ import annotations

import unittest
from types import SimpleNamespace

from watchpost.consequence import ASSUMPTIONS, assess, summary


class FakeInventory:
    """Small fixed model: db <- app <- portal, plus backup <- app."""

    def __init__(self):
        self.assets = {
            "db": SimpleNamespace(id="db", name="db", criticality=5),
            "app": SimpleNamespace(id="app", name="app", criticality=4),
            "portal": SimpleNamespace(id="portal", name="portal", criticality=5),
            "backup": SimpleNamespace(id="backup", name="backup", criticality=3),
            "isolated": SimpleNamespace(id="isolated", name="isolated", criticality=2),
        }
        self._impact = {
            "db": [
                {"asset_id": "app", "depth": 1, "path": ["db", "app"], "criticality": 4},
                {"asset_id": "portal", "depth": 2, "path": ["db", "app", "portal"], "criticality": 5},
                {"asset_id": "backup", "depth": 2, "path": ["db", "app", "backup"], "criticality": 3},
            ],
            "portal": [],
            "app": [],
            "isolated": [],
        }

    def asset(self, asset_id):
        return self.assets.get(asset_id)

    def impact(self, asset_id):
        return list(self._impact.get(asset_id, []))

    def single_points_of_failure(self):
        return [{"asset_id": "db", "impacted": 3, "max_criticality": 5, "reason": "test"}]


def event(eid, **extra):
    data = {
        "id": eid,
        "title": "CVE-2026-0001 exploit",
        "ts": "2026-12-23T10:00:00Z",
        "category": "vuln",
        "source": "kev",
        "hot": 88,
    }
    data.update(extra)
    return data


def corr(asset_id, event_id, rule="cve_explicit", confidence=0.95):
    return {
        "asset_id": asset_id,
        "event_id": event_id,
        "rule": rule,
        "classification": "CORRELATED",
        "confidence": confidence,
        "evidence": "matched",
        "title": "t",
        "ts": "2026-12-23T10:00:00Z",
        "hot": 88,
        "category": "vuln",
        "source": "kev",
        "prov": {},
    }


class TestConsequence(unittest.TestCase):
    def test_impact_assessment_is_simulated_with_paths_and_assumptions(self):
        inv = FakeInventory()
        rows = assess(inv, [event("e1")], [corr("db", "e1")])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["classification"], "SIMULATED")
        self.assertEqual(row["matched_assets"], ["db"])
        self.assertEqual([r["asset_id"] for r in row["impacted"]], ["app", "portal", "backup"])
        self.assertEqual(row["impacted"][0]["path"], ["db", "app"])
        self.assertEqual(row["affected_count"], 4)
        self.assertEqual(row["max_depth"], 2)
        self.assertEqual(row["critical_affected"], 2)
        self.assertEqual(row["spofs"], ["db"])
        self.assertEqual(row["assumptions"], list(ASSUMPTIONS))
        self.assertEqual(row["confidence"], 0.95)
        self.assertEqual(row["title"], "CVE-2026-0001 exploit")
        self.assertEqual(row["evidence"][0]["asset_id"], "db")

    def test_merges_paths_across_multiple_matched_assets(self):
        inv = FakeInventory()
        inv._impact["portal"] = [
            {"asset_id": "app", "depth": 1, "path": ["portal", "app"], "criticality": 4},
            {"asset_id": "db", "depth": 2, "path": ["portal", "app", "db"], "criticality": 5},
        ]
        rows = assess(inv, [event("e1")], [corr("db", "e1"), corr("portal", "e1", confidence=0.8)])
        row = rows[0]
        app = next(r for r in row["impacted"] if r["asset_id"] == "app")
        self.assertEqual(app["depth"], 1)
        self.assertEqual(sorted(app["via"]), ["db", "portal"])
        # db is directly matched, so it is not listed as its own downstream impact
        self.assertNotIn("db", [r["asset_id"] for r in row["impacted"]])
        self.assertEqual(row["matched_assets"], ["db", "portal"])
        self.assertEqual(row["confidence"], 0.95)

    def test_unknown_assets_and_bad_input_are_ignored(self):
        inv = FakeInventory()
        self.assertEqual(assess(inv, [event("e1")], [corr("nope", "e1")]), [])
        self.assertEqual(assess(inv, "bad", "bad"), [])
        self.assertEqual(assess(inv, [event("e1")], ["bad", {"asset_id": "db"}]), [])

    def test_sorting_and_summary(self):
        inv = FakeInventory()
        events = [event("e1"), event("e2", title="Other", hot=10)]
        correlations = [corr("isolated", "e2"), corr("db", "e1")]
        rows = assess(inv, events, correlations)
        self.assertEqual([r["event_id"] for r in rows], ["e1", "e2"])
        s = summary(rows)
        self.assertEqual(s["events"], 2)
        self.assertEqual(s["matched_assets"], 2)
        self.assertEqual(s["assets_affected"], 5)
        self.assertEqual(s["max_depth"], 2)
        self.assertEqual(s["spofs"], ["db"])
        self.assertEqual(summary("bad")["events"], 0)

    def test_event_without_text_fields_still_assesses(self):
        inv = FakeInventory()
        rows = assess(inv, [{"id": "e1"}], [corr("db", "e1")])
        self.assertEqual(rows[0]["title"], "")
        self.assertEqual(rows[0]["hot"], 0)


if __name__ == "__main__":
    unittest.main()
