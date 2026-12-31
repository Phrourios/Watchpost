"""Offline deterministic tests for PACE failover semantics."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from watchpost.aggregate import build
from watchpost.inventory import (
    DEPENDENCY_HEADER,
    DEPENDENCY_HEADER_EXTENDED,
    Asset,
    Dependency,
    Inventory,
    InventoryError,
    load_inventory,
    parse_dependencies_csv,
    serialize_dependencies_csv,
    validate_inventory,
)
from watchpost.pace import PACE_ASSUMPTIONS, PACE_LABEL
from watchpost.recovery import ASSUMPTIONS as RECOVERY_ASSUMPTIONS
from watchpost.recovery import RestoreTime, recovery_plan
from watchpost.whatif import (
    ASSUMPTIONS,
    evaluate_scenario,
    parse_scenario,
    simulate,
)

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"


def make_inventory(assets, edges=()):
    asset_map = {}
    for spec in assets:
        if isinstance(spec, Asset):
            asset_map[spec.id] = spec
        else:
            ident, criticality = spec
            asset_map[ident] = Asset(ident, ident.upper(), "server", criticality)
    dependencies = []
    for item in edges:
        if isinstance(item, Dependency):
            dependencies.append(item)
        else:
            dependencies.append(Dependency(*item))
    return validate_inventory(Inventory(asset_map, tuple(dependencies)))


def edge(from_id, to_id, kind="connects_via", group="", tier="", switch=0, hours=None):
    return Dependency(
        from_id,
        to_id,
        kind,
        "",
        "seed",
        group,
        tier,
        switch,
        None if hours is None else Decimal(str(hours)),
    )


def make_scenario(inventory, failures, interventions=(), duration_min=720):
    return parse_scenario(
        {
            "id": "pace-test",
            "name": "PACE test",
            "failures": list(failures),
            "interventions": list(interventions),
            "duration_min": duration_min,
        },
        inventory,
    )


def wan_inventory():
    return make_inventory(
        [("app", 4), ("fiber", 5), ("backup", 4), ("dep1", 3)],
        [
            edge("app", "fiber", "connects_via", "app-wan", "P", 5),
            edge("app", "backup", "connects_via", "app-wan", "A", 5),
            edge("dep1", "app", "depends_on"),
        ],
    )


def endurance_inventory():
    return make_inventory(
        [("rack", 4), ("grid", 5), ("ups", 4)],
        [
            edge("rack", "grid", "powered_by", "rack-power", "P", 5),
            edge("rack", "ups", "powered_by", "rack-power", "A", 5, "8"),
        ],
    )


class PaceCsvTests(unittest.TestCase):
    def test_legacy_dependencies_load_unchanged(self):
        text = (
            ",".join(DEPENDENCY_HEADER)
            + "\n"
            + "a,b,depends_on,Uses b,seed\n"
            + "b,c,powered_by,Power c,ops\n"
        )
        edges = parse_dependencies_csv(text, "feeds/dependencies.csv")
        self.assertEqual(
            edges,
            (
                Dependency("a", "b", "depends_on", "Uses b", "seed"),
                Dependency("b", "c", "powered_by", "Power c", "ops"),
            ),
        )
        for item in edges:
            self.assertEqual(item.pace_group, "")
            self.assertEqual(item.pace_tier, "")
            self.assertEqual(item.switchover_min, 0)
            self.assertIsNone(item.endurance_hours)
        clean_text = serialize_dependencies_csv(edges)
        self.assertTrue(
            clean_text.startswith(",".join(DEPENDENCY_HEADER) + "\n")
        )
        self.assertNotIn("pace_group", clean_text)

    def test_extended_header_parses_by_name_and_optional_subset(self):
        header = (
            "pace_tier,source,endurance_hours,to,reason,pace_group,from,kind,"
            "switchover_min"
        )
        text = (
            header
            + "\n"
            + "P,seed,,ups,Primary feed,rack-power,rack,powered_by,5\n"
            + "A,ops,8,gen,Backup generator,rack-power,rack,powered_by,5\n"
        )
        edges = parse_dependencies_csv(text, "deps.csv")
        self.assertEqual(edges[0], Dependency("rack", "ups", "powered_by", "Primary feed", "seed", "rack-power", "P", 5, None))
        self.assertEqual(edges[1].endurance_hours, Decimal("8"))
        self.assertEqual(edges[1].endurance_hours * 60, 480)
        self.assertEqual(edges[1].pace_tier, "A")
        subset = (
            "from,to,kind,reason,source,pace_group,pace_tier\n"
            "a,b,depends_on,,,g,P\n"
        )
        parsed = parse_dependencies_csv(subset, "deps.csv")
        self.assertEqual(parsed[0].switchover_min, 0)
        self.assertIsNone(parsed[0].endurance_hours)
        plain_with_columns = (
            ",".join(DEPENDENCY_HEADER_EXTENDED)
            + "\n"
            + "a,b,depends_on,,seed,,,0,\n"
        )
        parsed_plain = parse_dependencies_csv(plain_with_columns, "deps.csv")
        self.assertEqual(parsed_plain[0], Dependency("a", "b", "depends_on", "", "seed"))

    def test_round_trip_and_group_model(self):
        edges = (
            edge("rack", "grid", "powered_by", "rack-power", "P", 5),
            edge("rack", "ups", "powered_by", "rack-power", "A", 5, "8"),
            edge("rack", "gen", "powered_by", "rack-power", "C", 5, "72.5"),
            edge("rack", "last", "powered_by", "rack-power", "E", 5),
            edge("app", "p", "connects_via", "app-wan", "P", 0),
            Dependency("app", "db", "depends_on", "plain", "seed"),
        )
        text = serialize_dependencies_csv(edges)
        self.assertTrue(text.startswith(",".join(DEPENDENCY_HEADER_EXTENDED) + "\n"))
        parsed = parse_dependencies_csv(
            text, "deps.csv", asset_ids={"rack", "grid", "ups", "gen", "last", "app", "p", "db"}
        )
        self.assertEqual(parsed, tuple(sorted(edges, key=lambda e: (e.from_id, e.to_id, e.kind))))
        inventory = make_inventory(
            [("rack", 4), ("grid", 5), ("ups", 4), ("gen", 4), ("last", 4), ("app", 4), ("p", 5), ("db", 3)],
            edges,
        )
        self.assertTrue(inventory.has_pace())
        groups = inventory.pace_groups()
        self.assertEqual([g.name for g in groups], ["app-wan", "rack-power"])
        rack = groups[1]
        self.assertEqual(rack.consumer, "rack")
        self.assertEqual(rack.kind, "powered_by")
        self.assertEqual(rack.switchover_min, 5)
        self.assertEqual([t.tier for t in rack.tiers], ["P", "A", "C", "E"])
        self.assertEqual([t.endurance_min for t in rack.tiers], [None, 480, 4350, None])
        self.assertEqual(rack.tiers[2].endurance_hours, Decimal("72.5"))

    def test_header_and_validation_errors_have_file_and_line(self):
        header = ",".join(DEPENDENCY_HEADER_EXTENDED) + "\n"
        cases = [
            ("duplicate header", "from,to,kind,reason,source,pace_group,pace_group\n", 1, "duplicate"),
            ("unknown header", "from,to,kind,reason,source,extra\n", 1, "unknown"),
            ("missing core", "from,to,kind,reason\n", 1, "missing"),
            ("width", header + "a,b,depends_on\n", 2, "columns"),
            ("no group", header + "a,b,depends_on,,seed,,P,0,\n", 2, "pace_group"),
            ("no tier", header + "a,b,depends_on,,seed,g,,0,\n", 2, "pace_tier"),
            ("switch only", header + "a,b,depends_on,,seed,,,5,\n", 2, "PACE edge"),
            ("endurance only", header + "a,b,depends_on,,seed,,,0,8\n", 2, "PACE edge"),
            ("bad group", header + "a,b,depends_on,,seed,Bad,P,0,\n", 2, "pace group"),
            ("bad tier", header + "a,b,depends_on,,seed,g,p,0,\n", 2, "pace tier"),
            ("bad tier x", header + "a,b,depends_on,,seed,g,X,0,\n", 2, "pace tier"),
            ("negative switch", header + "a,b,depends_on,,seed,g,P,-1,\n", 2, "switchover_min"),
            ("decimal switch", header + "a,b,depends_on,,seed,g,P,5.0,\n", 2, "switchover_min"),
            ("text switch", header + "a,b,depends_on,,seed,g,P,abc,\n", 2, "switchover_min"),
            ("zero endurance", header + "a,b,depends_on,,seed,g,P,0,0\n", 2, "endurance_hours"),
            ("negative endurance", header + "a,b,depends_on,,seed,g,P,0,-2\n", 2, "endurance_hours"),
            ("text endurance", header + "a,b,depends_on,,seed,g,P,0,abc\n", 2, "endurance_hours"),
            ("exponent endurance", header + "a,b,depends_on,,seed,g,P,0,1e2\n", 2, "endurance_hours"),
            ("fractional minute", header + "a,b,depends_on,,seed,g,P,0,0.01\n", 2, "endurance_hours"),
            (
                "duplicate tier",
                header
                + "a,b,depends_on,,seed,g,P,0,\n"
                + "a,c,depends_on,,seed,g,P,0,\n",
                3,
                "duplicate tier",
            ),
            (
                "different consumer",
                header
                + "a,b,depends_on,,seed,g,P,5,\n"
                + "x,y,depends_on,,seed,g,A,5,\n",
                3,
                "inconsistent pace group",
            ),
            (
                "different kind",
                header
                + "a,b,depends_on,,seed,g,P,5,\n"
                + "a,c,powered_by,,seed,g,A,5,\n",
                3,
                "inconsistent pace group",
            ),
            (
                "different switchover",
                header
                + "a,b,depends_on,,seed,g,P,5,\n"
                + "a,c,depends_on,,seed,g,A,6,\n",
                3,
                "inconsistent pace group",
            ),
            (
                "missing primary",
                header
                + "a,b,depends_on,,seed,g,A,0,\n",
                2,
                "missing primary",
            ),
            (
                "duplicate edge",
                header
                + "a,b,depends_on,,seed,g,P,0,\n"
                + "a,b,depends_on,again,seed,g,A,0,\n",
                3,
                "duplicate dependency",
            ),
        ]
        for label, text, line, fragment in cases:
            with self.subTest(label=label):
                with self.assertRaises(InventoryError) as ctx:
                    parse_dependencies_csv(text, "feeds/dependencies.csv")
                message = str(ctx.exception)
                self.assertIn(f"feeds/dependencies.csv:{line}:", message)
                self.assertIn(fragment, message)

    def test_comments_shift_line_and_load_inventory_validates_groups(self):
        text = (
            ",".join(DEPENDENCY_HEADER_EXTENDED)
            + "\n# note\n\n"
            + "a,b,depends_on,,seed,g,P,5,\n"
            + "a,c,depends_on,,seed,g,A,5,\n"
            + "a,d,depends_on,,seed,g,A,5,\n"
        )
        with self.assertRaises(InventoryError) as ctx:
            parse_dependencies_csv(text, "dependencies.csv", asset_ids={"a", "b", "c", "d"})
        self.assertIn("dependencies.csv:6:", str(ctx.exception))
        self.assertIn("duplicate tier", str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "assets.csv").write_text(
                "id,name,kind,criticality,owner,location,software,indicators,tags,cves,source\n"
                "a,A,server,4,,,,,,,manual\n"
                "b,B,server,4,,,,,,,manual\n",
                encoding="utf-8",
            )
            (feeds / "dependencies.csv").write_text(
                ",".join(DEPENDENCY_HEADER_EXTENDED)
                + "\na,b,depends_on,,seed,g,P,0,\n",
                encoding="utf-8",
            )
            inventory = load_inventory(root)
            self.assertTrue(inventory.has_pace())
            self.assertEqual(inventory.pace_groups()[0].tiers[0].provider, "b")
            (feeds / "dependencies.csv").write_text(
                ",".join(DEPENDENCY_HEADER_EXTENDED)
                + "\na,b,depends_on,,seed,g,A,0,\n",
                encoding="utf-8",
            )
            with self.assertRaises(InventoryError) as ctx:
                load_inventory(root)
            self.assertIn("feeds/dependencies.csv:2:", str(ctx.exception))
            self.assertIn("missing primary", str(ctx.exception))

    def test_programmatic_inventory_validation_rejects_bad_groups(self):
        assets = {
            "a": Asset("a", "A", "server", 4),
            "b": Asset("b", "B", "server", 4),
            "c": Asset("c", "C", "server", 4),
        }
        with self.assertRaises(InventoryError) as ctx:
            validate_inventory(
                Inventory(
                    assets,
                    (Dependency("a", "b", "depends_on", "", "seed", "g", "A", 0, None),),
                )
            )
        self.assertIn("missing primary", str(ctx.exception))
        duplicate = (
            Dependency("a", "b", "depends_on", "", "seed", "g", "P", 0, None),
            Dependency("a", "c", "depends_on", "", "seed", "g", "P", 0, None),
        )
        with self.assertRaises(InventoryError) as ctx:
            validate_inventory(Inventory(assets, duplicate))
        self.assertIn("duplicate tier", str(ctx.exception))
        mismatched = (
            Dependency("a", "b", "depends_on", "", "seed", "g", "P", 0, None),
            Dependency("a", "c", "depends_on", "", "seed", "g", "A", 1, None),
        )
        with self.assertRaises(InventoryError):
            validate_inventory(Inventory(assets, mismatched))


class PaceWhatIfTests(unittest.TestCase):
    def test_no_pace_inventory_keeps_existing_keys_and_assumptions(self):
        inventory = make_inventory(
            [("f", 5), ("a", 4)], [("a", "f")]
        )
        result = simulate(inventory, ["f"])
        self.assertEqual(
            set(result),
            {
                "failed",
                "prevented",
                "protected",
                "impacted",
                "affected",
                "affected_count",
                "impacted_count",
                "critical_affected",
                "max_depth",
                "spofs",
                "classification",
            },
        )
        scenario = make_scenario(inventory, ["f"])
        evaluated = evaluate_scenario(inventory, scenario)
        self.assertEqual(evaluated["assumptions"], list(ASSUMPTIONS))
        plan = recovery_plan(inventory, scenario, {"f": RestoreTime("f", 30)})
        self.assertNotIn("pace", plan["baseline"])
        for row in plan["baseline"]["assets"]:
            self.assertNotIn("down_intervals", row)

    def test_failover_on_primary_failure_with_switchover_gap(self):
        inventory = wan_inventory()
        result = simulate(inventory, ["fiber"], horizon_min=720)
        self.assertEqual(
            set(result),
            {
                "failed",
                "prevented",
                "protected",
                "impacted",
                "affected",
                "affected_count",
                "impacted_count",
                "critical_affected",
                "max_depth",
                "spofs",
                "classification",
                "pace",
            },
        )
        self.assertEqual(result["failed"], ["fiber"])
        self.assertEqual(result["affected"], ["app", "dep1", "fiber"])
        self.assertEqual(result["affected_count"], 3)
        self.assertEqual(result["impacted_count"], 2)
        self.assertEqual(result["critical_affected"], 2)
        self.assertEqual(result["max_depth"], 2)
        self.assertEqual(result["spofs"], ["fiber"])
        self.assertEqual(
            result["impacted"],
            [
                {
                    "asset_id": "app",
                    "depth": 1,
                    "path": ["fiber", "app"],
                    "criticality": 4,
                    "via": ["fiber"],
                },
                {
                    "asset_id": "dep1",
                    "depth": 2,
                    "path": ["fiber", "app", "dep1"],
                    "criticality": 3,
                    "via": ["fiber"],
                },
            ],
        )
        pace = result["pace"]
        self.assertEqual(pace["classification"], "SIMULATED")
        self.assertEqual(pace["label"], PACE_LABEL)
        self.assertEqual(pace["horizon_min"], 720)
        self.assertEqual(pace["assumptions"], list(PACE_ASSUMPTIONS))
        self.assertEqual(pace["affected_consumers"], ["app"])
        self.assertEqual(pace["failed_consumers"], [])
        group = pace["groups"][0]
        self.assertEqual(group["group"], "app-wan")
        self.assertEqual(group["consumer"], "app")
        self.assertEqual(group["kind"], "connects_via")
        self.assertEqual(group["switchover_min"], 5)
        self.assertEqual(
            group["tiers"],
            [
                {"tier": "P", "provider": "fiber", "endurance_hours": None, "endurance_min": None},
                {"tier": "A", "provider": "backup", "endurance_hours": None, "endurance_min": None},
            ],
        )
        self.assertEqual(
            group["timeline"],
            [
                {
                    "tier": "P",
                    "provider": "fiber",
                    "activated_min": 0,
                    "ended_min": 0,
                    "end_reason": "provider_failed",
                    "exhausted_at_min": None,
                },
                {
                    "tier": "A",
                    "provider": "backup",
                    "activated_min": 5,
                    "ended_min": 720,
                    "end_reason": "horizon",
                    "exhausted_at_min": None,
                },
            ],
        )
        self.assertEqual(group["consumer_down"], [{"start_min": 0, "end_min": 5}])
        self.assertIsNone(group["failure_min"])
        self.assertEqual(
            group["switchover_gaps"],
            [
                {
                    "from_tier": "P",
                    "to_tier": "A",
                    "start_min": 0,
                    "end_min": 5,
                    "gap_min": 5,
                }
            ],
        )
        self.assertEqual(group["total_switchover_gap_min"], 5)
        self.assertEqual(group["downtime_min"], 5)

    def test_zero_switchover_with_healthy_alternate_has_no_downtime(self):
        inventory = make_inventory(
            [("app", 4), ("p", 5), ("a", 4), ("dep", 3)],
            [
                edge("app", "p", "connects_via", "g", "P", 0),
                edge("app", "a", "connects_via", "g", "A", 0),
                edge("dep", "app", "depends_on"),
            ],
        )
        result = simulate(inventory, ["p"], horizon_min=720)
        self.assertEqual(result["affected"], ["p"])
        self.assertEqual(result["impacted"], [])
        self.assertEqual(result["pace"]["affected_consumers"], [])
        group = result["pace"]["groups"][0]
        self.assertEqual(group["consumer_down"], [])
        self.assertEqual(group["downtime_min"], 0)
        self.assertEqual(group["total_switchover_gap_min"], 0)
        self.assertEqual(
            [(row["tier"], row["activated_min"], row["ended_min"], row["end_reason"]) for row in group["timeline"]],
            [("P", 0, 0, "provider_failed"), ("A", 0, 720, "horizon")],
        )

    def test_endurance_exhaustion_ups_eight_hours_in_72_hour_cut(self):
        inventory = endurance_inventory()
        result = simulate(inventory, ["grid"], horizon_min=4320)
        self.assertEqual(result["affected"], ["grid", "rack"])
        self.assertEqual(result["affected_count"], 2)
        self.assertEqual(result["critical_affected"], 2)
        group = result["pace"]["groups"][0]
        self.assertEqual(
            group["tiers"],
            [
                {"tier": "P", "provider": "grid", "endurance_hours": None, "endurance_min": None},
                {"tier": "A", "provider": "ups", "endurance_hours": 8, "endurance_min": 480},
            ],
        )
        self.assertEqual(
            group["timeline"],
            [
                {
                    "tier": "P",
                    "provider": "grid",
                    "activated_min": 0,
                    "ended_min": 0,
                    "end_reason": "provider_failed",
                    "exhausted_at_min": None,
                },
                {
                    "tier": "A",
                    "provider": "ups",
                    "activated_min": 5,
                    "ended_min": 485,
                    "end_reason": "endurance_exhausted",
                    "exhausted_at_min": 485,
                },
            ],
        )
        self.assertEqual(
            group["consumer_down"],
            [
                {"start_min": 0, "end_min": 5},
                {"start_min": 485, "end_min": None},
            ],
        )
        self.assertEqual(group["failure_min"], 485)
        self.assertEqual(group["total_switchover_gap_min"], 5)
        self.assertEqual(group["downtime_min"], 3840)
        self.assertEqual(result["pace"]["affected_consumers"], ["rack"])
        self.assertEqual(result["pace"]["failed_consumers"], ["rack"])

    def test_endurance_exhaustion_moves_to_next_tier_after_switchover(self):
        inventory = make_inventory(
            [("rack", 4), ("grid", 5), ("ups", 4), ("gen", 4)],
            [
                edge("rack", "grid", "powered_by", "rack-power", "P", 5),
                edge("rack", "ups", "powered_by", "rack-power", "A", 5, "8"),
                edge("rack", "gen", "powered_by", "rack-power", "C", 5),
            ],
        )
        result = simulate(inventory, ["grid"], horizon_min=4320)
        group = result["pace"]["groups"][0]
        self.assertEqual(
            [(row["tier"], row["activated_min"], row["ended_min"], row["end_reason"]) for row in group["timeline"]],
            [
                ("P", 0, 0, "provider_failed"),
                ("A", 5, 485, "endurance_exhausted"),
                ("C", 490, 4320, "horizon"),
            ],
        )
        self.assertEqual(
            group["consumer_down"],
            [
                {"start_min": 0, "end_min": 5},
                {"start_min": 485, "end_min": 490},
            ],
        )
        self.assertIsNone(group["failure_min"])
        self.assertEqual(group["downtime_min"], 10)

    def test_all_tiers_fail(self):
        inventory = make_inventory(
            [("app", 4), ("p", 5), ("a", 4)],
            [
                edge("app", "p", "connects_via", "g", "P", 0),
                edge("app", "a", "connects_via", "g", "A", 0),
            ],
        )
        result = simulate(inventory, ["p", "a"], horizon_min=720)
        self.assertEqual(result["affected"], ["a", "app", "p"])
        group = result["pace"]["groups"][0]
        self.assertEqual(
            group["timeline"],
            [
                {
                    "tier": "P",
                    "provider": "p",
                    "activated_min": 0,
                    "ended_min": 0,
                    "end_reason": "provider_failed",
                    "exhausted_at_min": None,
                }
            ],
        )
        self.assertEqual(group["consumer_down"], [{"start_min": 0, "end_min": None}])
        self.assertEqual(group["failure_min"], 0)
        self.assertEqual(group["switchover_gaps"], [])
        self.assertEqual(group["total_switchover_gap_min"], 0)
        self.assertEqual(group["downtime_min"], 720)
        self.assertEqual(result["pace"]["failed_consumers"], ["app"])

    def test_unhealthy_alternate_is_skipped(self):
        inventory = make_inventory(
            [("app", 4), ("p", 5), ("a", 4), ("c", 4)],
            [
                edge("app", "p", "connects_via", "g", "P", 5),
                edge("app", "a", "connects_via", "g", "A", 5),
                edge("app", "c", "connects_via", "g", "C", 5),
            ],
        )
        result = simulate(inventory, ["p", "a"], horizon_min=720)
        group = result["pace"]["groups"][0]
        self.assertEqual(
            [(row["tier"], row["activated_min"], row["ended_min"], row["end_reason"]) for row in group["timeline"]],
            [("P", 0, 0, "provider_failed"), ("C", 5, 720, "horizon")],
        )
        self.assertEqual(
            group["switchover_gaps"],
            [
                {
                    "from_tier": "P",
                    "to_tier": "C",
                    "start_min": 0,
                    "end_min": 5,
                    "gap_min": 5,
                }
            ],
        )
        self.assertEqual(group["consumer_down"], [{"start_min": 0, "end_min": 5}])

    def test_multiple_pace_groups_on_one_consumer(self):
        inventory = make_inventory(
            [("app", 4), ("grid", 5), ("ups", 4), ("fiber", 5), ("backup", 4)],
            [
                edge("app", "grid", "powered_by", "app-power", "P", 0),
                edge("app", "ups", "powered_by", "app-power", "A", 0, "1"),
                edge("app", "fiber", "connects_via", "app-wan", "P", 5),
                edge("app", "backup", "connects_via", "app-wan", "A", 5),
            ],
        )
        result = simulate(inventory, ["grid"], horizon_min=120)
        self.assertEqual(result["affected"], ["app", "grid"])
        self.assertEqual(result["pace"]["affected_consumers"], ["app"])
        self.assertEqual(result["pace"]["failed_consumers"], ["app"])
        groups = {group["group"]: group for group in result["pace"]["groups"]}
        self.assertEqual(list(groups), ["app-power", "app-wan"])
        self.assertEqual(
            groups["app-power"]["consumer_down"],
            [{"start_min": 60, "end_min": None}],
        )
        self.assertEqual(groups["app-power"]["failure_min"], 60)
        self.assertEqual(groups["app-power"]["downtime_min"], 60)
        self.assertEqual(groups["app-wan"]["consumer_down"], [])
        self.assertEqual(groups["app-wan"]["downtime_min"], 0)

    def test_protect_and_prevent_with_pace(self):
        inventory = wan_inventory()
        protected = simulate(inventory, ["fiber"], protect=["app"], horizon_min=720)
        self.assertEqual(protected["affected"], ["fiber"])
        self.assertEqual(protected["protected"], ["app"])
        self.assertEqual(protected["pace"]["affected_consumers"], [])
        self.assertEqual(protected["pace"]["groups"][0]["consumer_down"], [])
        prevented = simulate(inventory, ["fiber"], prevent=["fiber"], horizon_min=720)
        self.assertEqual(prevented["failed"], [])
        self.assertEqual(prevented["prevented"], ["fiber"])
        self.assertEqual(prevented["affected"], [])
        self.assertEqual(prevented["pace"]["affected_consumers"], [])

    def test_cycles_are_safe_and_deterministic(self):
        inventory = make_inventory(
            [("a", 4), ("b", 4), ("c", 4)],
            [
                edge("a", "b", "connects_via", "g-a", "P", 5),
                edge("a", "c", "connects_via", "g-a", "A", 5),
                edge("b", "a", "depends_on"),
            ],
        )
        first = simulate(inventory, ["b"], horizon_min=720)
        second = simulate(inventory, ["b"], horizon_min=720)
        self.assertEqual(
            json.dumps(first, sort_keys=True),
            json.dumps(second, sort_keys=True),
        )
        self.assertEqual(first["affected"], ["a", "b"])
        group = first["pace"]["groups"][0]
        self.assertEqual(group["consumer_down"], [{"start_min": 0, "end_min": 5}])
        self.assertEqual(
            [(row["tier"], row["activated_min"], row["ended_min"], row["end_reason"]) for row in group["timeline"]],
            [("P", 0, 0, "provider_failed"), ("A", 5, 720, "horizon")],
        )
        chained = make_inventory(
            [("a", 4), ("b", 4), ("c", 4)],
            [
                edge("a", "b", "connects_via", "g-a", "P", 5),
                edge("a", "c", "connects_via", "g-a", "A", 5),
                edge("b", "a", "connects_via", "g-b", "P", 5),
                edge("b", "c", "connects_via", "g-b", "A", 5),
            ],
        )
        chained_first = simulate(chained, ["c"], horizon_min=720)
        chained_second = simulate(chained, ["c"], horizon_min=720)
        self.assertEqual(
            json.dumps(chained_first, sort_keys=True),
            json.dumps(chained_second, sort_keys=True),
        )
        self.assertEqual(chained_first["affected"], ["c"])
        self.assertEqual(chained_first["pace"]["affected_consumers"], [])

    def test_scenario_assumptions_and_best_include_pace(self):
        inventory = wan_inventory()
        scenario = make_scenario(
            inventory,
            ["fiber"],
            [
                {
                    "id": "protect-app",
                    "name": "Protect app",
                    "type": "protect",
                    "assets": ["app"],
                },
                {
                    "id": "protect-backup",
                    "name": "Protect backup",
                    "type": "protect",
                    "assets": ["backup"],
                },
            ],
            duration_min=240,
        )
        result = evaluate_scenario(inventory, scenario)
        self.assertEqual(
            result["assumptions"],
            list(ASSUMPTIONS) + list(PACE_ASSUMPTIONS),
        )
        self.assertEqual(result["baseline"]["pace"]["horizon_min"], 240)
        rows = {row["id"]: row for row in result["interventions"]}
        self.assertEqual(rows["protect-app"]["result"]["affected"], ["fiber"])
        self.assertEqual(
            rows["protect-app"]["reduction"],
            {"affected": 2, "critical": 1},
        )
        self.assertEqual(
            rows["protect-backup"]["result"]["affected"], ["app", "dep1", "fiber"]
        )
        self.assertEqual(rows["protect-backup"]["reduction"], {"affected": 0, "critical": 0})
        self.assertEqual(result["best_intervention"], "protect-app")


class PaceRecoveryTests(unittest.TestCase):
    def test_recovery_switchover_gap_and_provider_restore_no_failback(self):
        inventory = wan_inventory()
        scenario = make_scenario(inventory, ["fiber"], duration_min=720)
        plan = recovery_plan(inventory, scenario, {"fiber": RestoreTime("fiber", 120)})
        self.assertEqual(
            plan["assumptions"],
            list(RECOVERY_ASSUMPTIONS) + list(PACE_ASSUMPTIONS),
        )
        baseline = plan["baseline"]
        self.assertEqual(
            set(baseline),
            {
                "affected",
                "failed",
                "assets",
                "timeline",
                "downtime_minutes",
                "critical_downtime_minutes",
                "asset_hours",
                "critical_asset_hours",
                "first_recovery_min",
                "full_recovery_min",
                "unrecovered",
                "unknown_recovery",
                "classification",
                "pace",
            },
        )
        self.assertEqual(baseline["affected"], ["app", "dep1", "fiber"])
        self.assertEqual(baseline["failed"], ["fiber"])
        rows = {row["asset_id"]: row for row in baseline["assets"]}
        self.assertEqual(
            rows["app"],
            {
                "asset_id": "app",
                "direct_failed": False,
                "criticality": 4,
                "recovered_at_min": 5,
                "status": "recovered",
                "downtime_min": 5,
                "critical": True,
                "down_intervals": [{"start_min": 0, "end_min": 5}],
            },
        )
        self.assertEqual(
            rows["dep1"]["down_intervals"], [{"start_min": 0, "end_min": 5}]
        )
        self.assertEqual(
            rows["fiber"]["down_intervals"], [{"start_min": 0, "end_min": 120}]
        )
        self.assertEqual(rows["fiber"]["recovered_at_min"], 120)
        self.assertEqual(
            [point["minute"] for point in baseline["timeline"]],
            [0, 5, 120, 720],
        )
        self.assertEqual(baseline["timeline"][0]["down"], ["app", "dep1", "fiber"])
        self.assertEqual(baseline["timeline"][0]["down_count"], 3)
        self.assertEqual(baseline["timeline"][1]["down"], ["fiber"])
        self.assertEqual(baseline["timeline"][2]["down"], [])
        self.assertEqual(baseline["downtime_minutes"], 130)
        self.assertEqual(baseline["critical_downtime_minutes"], 125)
        self.assertEqual(baseline["asset_hours"], 2.17)
        self.assertEqual(baseline["critical_asset_hours"], 2.08)
        self.assertEqual(baseline["first_recovery_min"], 5)
        self.assertEqual(baseline["full_recovery_min"], 120)
        self.assertEqual(baseline["unrecovered"], [])
        self.assertEqual(baseline["unknown_recovery"], [])
        group = baseline["pace"]["groups"][0]
        self.assertEqual(
            [(row["tier"], row["activated_min"], row["ended_min"]) for row in group["timeline"]],
            [("P", 0, 0), ("A", 5, 720)],
        )

    def test_provider_restore_inside_switchover_cancels_switch(self):
        inventory = make_inventory(
            [("app", 4), ("p", 5), ("a", 4)],
            [
                edge("app", "p", "connects_via", "app-wan", "P", 10),
                edge("app", "a", "connects_via", "app-wan", "A", 10),
            ],
        )
        scenario = make_scenario(inventory, ["p"], duration_min=240)
        early = recovery_plan(inventory, scenario, {"p": RestoreTime("p", 4)})
        group = early["baseline"]["pace"]["groups"][0]
        self.assertEqual(
            group["timeline"],
            [
                {
                    "tier": "P",
                    "provider": "p",
                    "activated_min": 0,
                    "ended_min": 0,
                    "end_reason": "provider_failed",
                    "exhausted_at_min": None,
                },
                {
                    "tier": "P",
                    "provider": "p",
                    "activated_min": 4,
                    "ended_min": 240,
                    "end_reason": "horizon",
                    "exhausted_at_min": None,
                },
            ],
        )
        self.assertEqual(group["consumer_down"], [{"start_min": 0, "end_min": 4}])
        self.assertEqual(group["switchover_gaps"], [])
        rows = {row["asset_id"]: row for row in early["baseline"]["assets"]}
        self.assertEqual(rows["app"]["recovered_at_min"], 4)
        self.assertEqual(rows["p"]["recovered_at_min"], 4)

        late = recovery_plan(inventory, scenario, {"p": RestoreTime("p", 120)})
        late_group = late["baseline"]["pace"]["groups"][0]
        self.assertEqual(
            [(row["tier"], row["activated_min"], row["ended_min"], row["end_reason"]) for row in late_group["timeline"]],
            [("P", 0, 0, "provider_failed"), ("A", 10, 240, "horizon")],
        )
        self.assertEqual(late_group["consumer_down"], [{"start_min": 0, "end_min": 10}])
        self.assertEqual(late_group["total_switchover_gap_min"], 10)
        late_rows = {row["asset_id"]: row for row in late["baseline"]["assets"]}
        self.assertEqual(late_rows["app"]["recovered_at_min"], 10)
        self.assertEqual(late_rows["p"]["recovered_at_min"], 120)

    def test_recovery_unknown_and_after_horizon_statuses(self):
        inventory = make_inventory(
            [("app", 4), ("p", 5)],
            [edge("app", "p", "connects_via", "app-wan", "P", 5)],
        )
        scenario = make_scenario(inventory, ["p"], duration_min=240)
        unknown = recovery_plan(inventory, scenario, {})
        rows = {row["asset_id"]: row for row in unknown["baseline"]["assets"]}
        self.assertEqual(rows["p"]["status"], "unknown")
        self.assertIsNone(rows["p"]["recovered_at_min"])
        self.assertEqual(
            rows["p"]["down_intervals"], [{"start_min": 0, "end_min": None}]
        )
        self.assertEqual(rows["app"]["status"], "unknown")
        self.assertIsNone(rows["app"]["recovered_at_min"])
        self.assertEqual(unknown["baseline"]["unrecovered"], ["app", "p"])
        self.assertEqual(unknown["baseline"]["unknown_recovery"], ["app", "p"])
        after = recovery_plan(inventory, scenario, {"p": RestoreTime("p", 999)})
        after_rows = {row["asset_id"]: row for row in after["baseline"]["assets"]}
        self.assertEqual(after_rows["p"]["status"], "after_horizon")
        self.assertEqual(after_rows["p"]["recovered_at_min"], 999)
        self.assertEqual(after_rows["p"]["downtime_min"], 240)
        self.assertEqual(after_rows["app"]["status"], "after_horizon")
        self.assertEqual(after_rows["app"]["recovered_at_min"], 999)
        self.assertEqual(after_rows["app"]["downtime_min"], 240)

    def test_recovery_crew_and_cost_use_pace_intervals(self):
        inventory = make_inventory(
            [("app", 4), ("p", 5), ("a", 4)],
            [
                edge("app", "p", "connects_via", "app-wan", "P", 5),
                edge("app", "a", "connects_via", "app-wan", "A", 5),
            ],
        )
        scenario = make_scenario(inventory, ["p"], duration_min=240)
        plan = recovery_plan(
            inventory,
            scenario,
            {"p": RestoreTime("p", 20)},
            crews=1,
        )
        crew_baseline = plan["crew_schedule"]["baseline"]
        self.assertIn("pace", crew_baseline)
        rows = {row["asset_id"]: row for row in crew_baseline["assets"]}
        self.assertEqual(rows["p"]["crew"], 1)
        self.assertEqual(rows["p"]["start_min"], 0)
        self.assertEqual(rows["p"]["end_min"], 20)
        self.assertEqual(rows["app"]["crew"], None)
        self.assertEqual(rows["app"]["recovered_at_min"], 5)
        self.assertEqual(
            rows["app"]["down_intervals"], [{"start_min": 0, "end_min": 5}]
        )
        self.assertEqual(crew_baseline["downtime_minutes"], 25)
        self.assertEqual(crew_baseline["critical_downtime_minutes"], 25)

    def test_repeat_run_determinism_whatif_and_recovery(self):
        inventory = endurance_inventory()
        scenario = make_scenario(inventory, ["grid"], duration_min=4320)
        evaluated_first = evaluate_scenario(inventory, scenario)
        evaluated_second = evaluate_scenario(inventory, scenario)
        self.assertEqual(
            json.dumps(evaluated_first, sort_keys=True),
            json.dumps(evaluated_second, sort_keys=True),
        )
        plan_first = recovery_plan(
            inventory, scenario, {"grid": RestoreTime("grid", 600)}, crews=2
        )
        plan_second = recovery_plan(
            inventory, scenario, {"grid": RestoreTime("grid", 600)}, crews=2
        )
        self.assertEqual(
            json.dumps(plan_first, sort_keys=True),
            json.dumps(plan_second, sort_keys=True),
        )


class PaceCliTests(unittest.TestCase):
    def make_root(self, tmp, dependencies_text=None):
        root = Path(tmp)
        feeds = root / "feeds"
        scenarios = feeds / "scenarios"
        scenarios.mkdir(parents=True)
        (feeds / "assets.csv").write_text(
            "id,name,kind,criticality,owner,location,software,indicators,tags,cves,source\n"
            "app,App,application,4,,,,,,,manual\n"
            "fiber,Primary Fiber,network,5,,,,,,,manual\n"
            "backup,Backup Link,network,4,,,,,,,manual\n"
            "dep1,Dep One,server,3,,,,,,,manual\n",
            encoding="utf-8",
        )
        if dependencies_text is None:
            dependencies_text = (
                ",".join(DEPENDENCY_HEADER_EXTENDED)
                + "\n"
                + "app,fiber,connects_via,Primary WAN,seed,app-wan,P,5,\n"
                + "app,backup,connects_via,Backup WAN,seed,app-wan,A,5,\n"
                + "dep1,app,depends_on,Uses app,seed,,,0,\n"
            )
        (feeds / "dependencies.csv").write_text(dependencies_text, encoding="utf-8")
        (feeds / "recovery.csv").write_text(
            "asset_id,restore_min,reason,source\n"
            "fiber,120,Repair fiber,seed\n"
            "backup,240,Repair backup,seed\n"
            "app,360,Restore app,seed\n"
            "dep1,480,Restore dep,seed\n",
            encoding="utf-8",
        )
        (scenarios / "wan-cut.json").write_text(
            json.dumps(
                {
                    "id": "wan-cut",
                    "name": "WAN cut",
                    "failures": ["fiber"],
                    "duration_min": 720,
                    "interventions": [
                        {
                            "id": "protect-app",
                            "name": "Protect app",
                            "type": "protect",
                            "assets": ["app"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        return root

    def run_tool(self, tool, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / tool), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
            timeout=30,
        )

    def test_whatif_and_recovery_json_and_text_include_pace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.make_root(tmp)
            scenario = root / "feeds" / "scenarios" / "wan-cut.json"
            whatif_json = self.run_tool(
                "whatif.py", "--root", str(root), "--scenario", str(scenario), "--json"
            )
            self.assertEqual(whatif_json.returncode, 0, whatif_json.stderr)
            payload = json.loads(whatif_json.stdout)
            self.assertEqual(
                payload["baseline"]["pace"]["groups"][0]["consumer_down"],
                [{"start_min": 0, "end_min": 5}],
            )
            self.assertEqual(payload["baseline"]["pace"]["horizon_min"], 720)
            whatif_text = self.run_tool(
                "whatif.py", "--root", str(root), "--scenario", str(scenario)
            )
            self.assertEqual(whatif_text.returncode, 0, whatif_text.stderr)
            self.assertIn("pace:", whatif_text.stdout)
            self.assertIn("P@fiber:0-0 provider_failed", whatif_text.stdout)
            self.assertIn("A@backup:5-720 horizon", whatif_text.stdout)
            self.assertIn("gap=5m", whatif_text.stdout)

            recovery_json = self.run_tool(
                "recovery.py",
                "--root",
                str(root),
                "--scenario",
                str(scenario),
                "--json",
            )
            self.assertEqual(recovery_json.returncode, 0, recovery_json.stderr)
            plan = json.loads(recovery_json.stdout)
            self.assertEqual(
                plan["baseline"]["assets"][0]["down_intervals"],
                [{"start_min": 0, "end_min": 5}],
            )
            self.assertEqual(
                plan["baseline"]["pace"]["groups"][0]["group"], "app-wan"
            )
            recovery_text = self.run_tool(
                "recovery.py", "--root", str(root), "--scenario", str(scenario)
            )
            self.assertEqual(recovery_text.returncode, 0, recovery_text.stderr)
            self.assertIn("pace:", recovery_text.stdout)
            self.assertIn("A@backup:5-720 horizon", recovery_text.stdout)

    def test_clean_errors_name_file_and_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = (
                ",".join(DEPENDENCY_HEADER_EXTENDED)
                + "\n"
                + "app,fiber,connects_via,Primary,seed,app-wan,P,5,\n"
                + "app,backup,connects_via,Backup,seed,app-wan,X,5,\n"
            )
            root = self.make_root(tmp, bad)
            scenario = root / "feeds" / "scenarios" / "wan-cut.json"
            for tool, prefix in (("whatif.py", "whatif: error:"), ("recovery.py", "recovery: error:")):
                result = self.run_tool(
                    tool, "--root", str(root), "--scenario", str(scenario)
                )
                self.assertEqual(result.returncode, 1)
                self.assertIn(prefix, result.stderr)
                self.assertIn("feeds/dependencies.csv:3:", result.stderr)
                self.assertIn("pace tier", result.stderr)
                self.assertNotIn("Traceback", result.stderr)


class PaceBoardTests(unittest.TestCase):
    def test_board_has_pace_and_wall_omits_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            web = root / "web"
            web.mkdir(parents=True)
            for name in ("shell.html", "app.css", "app.js"):
                shutil.copyfile(REPO / "web" / name, web / name)
            feeds = root / "feeds"
            scenarios = feeds / "scenarios"
            scenarios.mkdir(parents=True)
            (feeds / "feeds.txt").write_text(
                "news\tSEC NEWS WIRE\trss\thttps://example.invalid/f.xml\t15\n",
                encoding="utf-8",
            )
            (feeds / "checks.txt").write_text(
                "web\tweb\tHTTP\thttps://example.invalid/\t5\n",
                encoding="utf-8",
            )
            (feeds / "actors.tsv").write_text("", encoding="utf-8")
            (feeds / "assets.csv").write_text(
                "id,name,kind,criticality,owner,location,software,indicators,tags,cves,source\n"
                "pace-app,App,application,4,,,,,,,manual\n"
                "pace-fiber,Primary Fiber,network,5,,,,,,,manual\n"
                "pace-backup,Backup Link,network,4,,,,,,,manual\n"
                "pace-dep,Dep One,server,3,,,,,,,manual\n",
                encoding="utf-8",
            )
            (feeds / "dependencies.csv").write_text(
                ",".join(DEPENDENCY_HEADER_EXTENDED)
                + "\n"
                + "pace-app,pace-fiber,connects_via,Primary WAN,seed,pace-wan,P,5,\n"
                + "pace-app,pace-backup,connects_via,Backup WAN,seed,pace-wan,A,5,\n"
                + "pace-dep,pace-app,depends_on,Uses app,seed,,,0,\n",
                encoding="utf-8",
            )
            (scenarios / "wan-cut.json").write_text(
                json.dumps(
                    {
                        "id": "wan-cut",
                        "name": "WAN cut",
                        "failures": ["pace-fiber"],
                        "duration_min": 720,
                        "interventions": [
                            {
                                "id": "protect-app",
                                "name": "Protect app",
                                "type": "protect",
                                "assets": ["pace-app"],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            build(root, now=NOW)
            board = json.loads(
                (root / "data" / "board.json").read_text(encoding="utf-8")
            )
            wall_text = (root / "data" / "wall.json").read_text(encoding="utf-8")
            wall_html = (root / "web" / "wall.html").read_text(encoding="utf-8")
            wall = json.loads(wall_text)
            self.assertEqual(len(board["scenarios"]), 1)
            scenario = board["scenarios"][0]
            self.assertEqual(
                scenario["baseline"]["pace"]["groups"][0]["timeline"][1]["tier"], "A"
            )
            self.assertEqual(
                scenario["recovery"]["baseline"]["pace"]["groups"][0][
                    "consumer_down"
                ],
                [{"start_min": 0, "end_min": 5}],
            )
            self.assertEqual(
                set(wall),
                {
                    "schema",
                    "wall",
                    "generated_at",
                    "node",
                    "build",
                    "items",
                    "feeds",
                    "service_summary",
                    "hist",
                },
            )
            for text in (wall_text, wall_html):
                for key in (
                    "pace",
                    "groups",
                    "consumer_down",
                    "switchover_gaps",
                    "down_intervals",
                    "switchover_min",
                    "endurance_hours",
                    "failure_min",
                ):
                    self.assertNotIn(f'"{key}"', text, key)
                for asset_id in ("pace-app", "pace-fiber", "pace-backup", "pace-dep", "pace-wan"):
                    self.assertNotIn(asset_id, text)


if __name__ == "__main__":
    unittest.main()
