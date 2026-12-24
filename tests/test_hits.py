"""Tests for the hits payload builder."""

from __future__ import annotations

import unittest

from watchpost.hits import build_hits
from watchpost.inventory import Asset, Dependency, Inventory


def make_asset(asset_id, criticality=3, tags=(), **overrides):
    fields = {
        "id": asset_id,
        "name": asset_id.upper(),
        "kind": "server",
        "criticality": criticality,
        "owner": "ops",
        "location": "lab",
        "tags": tuple(tags),
    }
    fields.update(overrides)
    return Asset(**fields)


def make_inventory(assets, edges=()):
    asset_map = {}
    for asset in assets:
        asset_map[asset.id] = asset
    return Inventory(asset_map, tuple(edges))


def make_event(event_id, **overrides):
    event = {
        "id": event_id,
        "title": f"Event {event_id}",
        "ts": "2026-12-23T10:00:00Z",
        "category": "news",
        "source": "feed-a",
        "hot": 42,
        "tags": [],
        "entities": [],
    }
    event.update(overrides)
    return event


def make_correlation(event_id, asset_id, rule="cve_explicit", confidence=0.95,
                     evidence="Matched asset CVE CVE-2026-1234"):
    return {
        "event_id": event_id,
        "asset_id": asset_id,
        "rule": rule,
        "confidence": confidence,
        "evidence": evidence,
    }


def make_assessment(event_id, affected, impacted=(), critical=0, max_depth=0,
                    spofs=()):
    return {
        "event_id": event_id,
        "affected_count": affected,
        "critical_affected": critical,
        "max_depth": max_depth,
        "impacted": list(impacted),
        "spofs": list(spofs),
    }


class BuildHitsTests(unittest.TestCase):
    def setUp(self):
        self.inventory = make_inventory(
            [
                make_asset("web-01", criticality=4, tags=("web",)),
                make_asset("db-01", criticality=5, tags=("database",)),
                make_asset("fw-01", criticality=5, tags=("edge",)),
            ],
            # web-01 depends on db-01, so db-01 has one dependent.
            [Dependency("web-01", "db-01", "depends_on", "App data", "seed")],
        )

    def test_no_correlations_gives_empty_payload(self):
        hits, summary = build_hits(
            [make_event("evt-1")], [], [], self.inventory
        )
        self.assertEqual(hits, [])
        self.assertEqual(summary["total"], 0)
        self.assertEqual(summary["top_event_id"], "")
        self.assertEqual(summary["top_title"], "")

    def test_only_correlated_events_become_hits(self):
        hits, summary = build_hits(
            [make_event("evt-1"), make_event("evt-2")],
            [make_correlation("evt-1", "web-01")],
            [],
            self.inventory,
        )
        self.assertEqual([hit["id"] for hit in hits], ["evt-1"])
        self.assertEqual(summary["total"], 1)
        self.assertEqual(summary["matched_assets"], 1)

    def test_match_rows_carry_asset_and_rule_detail(self):
        hits, _ = build_hits(
            [make_event("evt-1")],
            [make_correlation("evt-1", "web-01", rule="package_match",
                              confidence=0.75, evidence='Matched package "nginx"')],
            [],
            self.inventory,
        )
        match = hits[0]["matches"][0]
        self.assertEqual(match["asset_id"], "web-01")
        self.assertEqual(match["name"], "WEB-01")
        self.assertEqual(match["criticality"], 4)
        self.assertEqual(match["tags"], ["web"])
        self.assertEqual(match["rule"], "package_match")
        self.assertEqual(match["confidence"], 0.75)
        self.assertEqual(match["evidence"], 'Matched package "nginx"')
        # web-01 has no dependents, so the impact count is zero.
        self.assertEqual(match["impact_count"], 0)

    def test_matches_sorted_by_confidence_then_asset_id(self):
        hits, _ = build_hits(
            [make_event("evt-1")],
            [
                make_correlation("evt-1", "db-01", rule="asn_match", confidence=0.85),
                make_correlation("evt-1", "web-01", rule="package_match", confidence=0.75),
                make_correlation("evt-1", "fw-01", rule="cve_explicit", confidence=0.95),
            ],
            [],
            self.inventory,
        )
        self.assertEqual(
            [(m["asset_id"], m["confidence"]) for m in hits[0]["matches"]],
            [("fw-01", 0.95), ("db-01", 0.85), ("web-01", 0.75)],
        )

    def test_duplicate_correlations_keep_highest_confidence(self):
        hits, _ = build_hits(
            [make_event("evt-1")],
            [
                make_correlation("evt-1", "web-01", rule="host_tag_match", confidence=0.60),
                make_correlation("evt-1", "web-01", rule="cve_explicit", confidence=0.95),
            ],
            [],
            self.inventory,
        )
        self.assertEqual(len(hits[0]["matches"]), 1)
        self.assertEqual(hits[0]["matches"][0]["rule"], "cve_explicit")
        self.assertEqual(hits[0]["matched_count"], 1)

    def test_kev_detection_variants(self):
        events = [
            make_event("evt-source", source="kev", category="vuln"),
            make_event("evt-tag", category="vuln", tags=["KEV"]),
            make_event("evt-plain", category="news", tags=["KEV"]),
            make_event("evt-vuln-no-tag", category="vuln", tags=["openssl"]),
        ]
        correlations = [
            make_correlation(event["id"], "web-01") for event in events
        ]
        hits, summary = build_hits(events, correlations, [], self.inventory)
        flags = {hit["id"]: hit["is_kev"] for hit in hits}
        self.assertEqual(flags["evt-source"], True)
        self.assertEqual(flags["evt-tag"], True)
        self.assertEqual(flags["evt-plain"], False)
        self.assertEqual(flags["evt-vuln-no-tag"], False)
        self.assertEqual(summary["kev"], 2)

    def test_blast_radius_reuses_assessment_without_double_counting(self):
        hits, summary = build_hits(
            [make_event("evt-1", hot=80)],
            [
                make_correlation("evt-1", "web-01"),
                make_correlation("evt-1", "db-01"),
            ],
            [
                make_assessment(
                    "evt-1",
                    affected=4,
                    critical=1,
                    max_depth=2,
                    impacted=[
                        {
                            "asset_id": "fw-01",
                            "depth": 1,
                            "criticality": 5,
                            "path": ["web-01", "db-01", "fw-01"],
                            "via": ["depends_on"],
                        },
                        {
                            "asset_id": "mail-01",
                            "depth": 2,
                            "criticality": 2,
                            "path": ["db-01", "mail-01"],
                            "via": ["depends_on"],
                        },
                    ],
                    spofs=["fw-01"],
                )
            ],
            self.inventory,
        )
        blast = hits[0]["blast_radius"]
        self.assertEqual(blast["affected_count"], 4)
        self.assertEqual(blast["critical_affected"], 1)
        self.assertEqual(blast["max_depth"], 2)
        self.assertEqual(blast["spofs"], ["fw-01"])
        impacted_ids = [row["asset_id"] for row in blast["impacted"]]
        self.assertEqual(impacted_ids, ["fw-01", "mail-01"])
        self.assertNotIn("web-01", impacted_ids)
        self.assertNotIn("db-01", impacted_ids)
        self.assertEqual(blast["impacted"][0]["path"], ["web-01", "db-01", "fw-01"])
        self.assertEqual(blast["impacted"][0]["via"], ["depends_on"])
        # Summary counts matched and impacted assets once each.
        self.assertEqual(summary["affected_assets"], 4)
        self.assertEqual(summary["matched_assets"], 2)
        self.assertEqual(summary["critical_assets"], 3)  # web-01, db-01, fw-01

    def test_missing_assessment_falls_back_to_matched_set(self):
        hits, summary = build_hits(
            [make_event("evt-1")],
            [make_correlation("evt-1", "db-01")],
            [],
            self.inventory,
        )
        blast = hits[0]["blast_radius"]
        self.assertEqual(blast["affected_count"], 1)
        self.assertEqual(blast["critical_affected"], 1)
        self.assertEqual(blast["max_depth"], 0)
        self.assertEqual(blast["impacted"], [])
        self.assertEqual(blast["spofs"], [])
        self.assertEqual(summary["affected_assets"], 1)
        self.assertEqual(summary["critical_assets"], 1)

    def test_headline_text(self):
        hits, _ = build_hits(
            [make_event("evt-1", category="vuln", tags=["kev"], source="kev")],
            [make_correlation("evt-1", "web-01")],
            [make_assessment("evt-1", affected=3, critical=2, max_depth=1)],
            self.inventory,
        )
        self.assertEqual(
            hits[0]["headline"],
            "KEV event matches 1 asset; blast radius reaches 3 assets (2 critical)",
        )

    def test_headline_for_plain_single_match(self):
        hits, _ = build_hits(
            [make_event("evt-1")],
            [make_correlation("evt-1", "web-01")],
            [],
            self.inventory,
        )
        self.assertEqual(hits[0]["headline"], "Event matches 1 asset")

    def test_ordering_kev_first_then_impact_then_hot_then_id(self):
        events = [
            make_event("evt-plain", hot=90),
            make_event("evt-kev-b", category="vuln", source="kev", hot=10),
            make_event("evt-kev-a", category="vuln", source="kev", hot=10),
            make_event("evt-big", hot=10),
        ]
        correlations = [
            make_correlation(event["id"], "web-01") for event in events
        ]
        assessments = [
            make_assessment("evt-plain", affected=2, critical=0),
            make_assessment("evt-kev-b", affected=1, critical=0),
            make_assessment("evt-kev-a", affected=1, critical=0),
            make_assessment("evt-big", affected=5, critical=0),
        ]
        hits, summary = build_hits(events, correlations, assessments, self.inventory)
        self.assertEqual(
            [hit["id"] for hit in hits],
            ["evt-kev-a", "evt-kev-b", "evt-big", "evt-plain"],
        )
        self.assertEqual(summary["top_event_id"], "evt-kev-a")
        self.assertEqual(summary["top_title"], "Event evt-kev-a")

    def test_impact_count_reflects_dependents(self):
        hits, _ = build_hits(
            [make_event("evt-1")],
            [make_correlation("evt-1", "db-01")],
            [],
            self.inventory,
        )
        # db-01 is depended on by web-01, so one asset is impacted.
        self.assertEqual(hits[0]["matches"][0]["impact_count"], 1)

    def test_malformed_rows_are_skipped(self):
        hits, summary = build_hits(
            [make_event("evt-1"), "not-a-mapping", {"id": ""}],
            [
                make_correlation("evt-1", "web-01"),
                make_correlation("evt-1", ""),
                {"event_id": "evt-1"},
                "junk",
            ],
            [make_assessment("evt-1", affected=1), {"event_id": "evt-1"}, "junk"],
            self.inventory,
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["matched_count"], 1)
        self.assertEqual(summary["total"], 1)

    def test_events_without_id_are_ignored_for_headline_fields(self):
        hits, _ = build_hits(
            [{"title": "No id", "category": "news"}],
            [make_correlation("evt-1", "web-01")],
            [],
            self.inventory,
        )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["title"], "")
        self.assertEqual(hits[0]["tags"], [])


if __name__ == "__main__":
    unittest.main()