"""Offline behavior tests for Footprint What-If scenarios, evaluation and CLI."""
from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.footprint import VALUE_FIELDS, FootprintError, build_report
from watchpost.footprint_whatif import (
    BRIDGE_SUBTYPES,
    MAX_ACTIONS,
    MAX_ASSUMPTIONS,
    MAX_ASSUMPTION_LEN,
    MAX_TITLE_LEN,
    SCENARIO_DIR,
    WHATIF_API,
    WHATIF_CAVEAT,
    build_whatif_report,
    evaluate_scenario,
    list_scenarios,
    load_scenarios,
    parse_scenario_text,
    validate_whatif,
)

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-30T12:00:00Z"
HEADER = (
    "id,kind,role,name,compartments,emails,phones,handles,domains,"
    "identifiers,accounts,devices,locations,nameservers,consent,"
    "consent_source,declared_at,source"
)
MOBILE_STORE = "data/footprint/mobile_privacy.ndjson"
PURCHASE_STORE = "data/footprint/purchases.csv"

PHONE_ID = "BR-011ce8e849"
DEVICE_ID = "BR-1c78ecdd6d"
NAMESERVER_ID = "BR-3662ae10ec"
HANDLE_ID = "BR-f2c94d5bca"
DOMAIN_ID = "BR-fb5dbae838"

BASELINE_LENSES = {
    "opportunistic_doxxer": 5,
    "commercial_broker_adint": 5,
    "legal_custodianship": 7,
    "foreign_intelligence": 6,
    "executive_opsec": 7,
}


def principal_line(
    ident="self",
    kind="self",
    role="owner",
    name="Example Self",
    compartments="home",
    emails="",
    phones="",
    handles="",
    domains="",
    identifiers="",
    accounts="",
    devices="",
    locations="",
    nameservers="",
    consent="granted",
    consent_source="test-declaration",
    declared_at="2026-12-30",
    source="test",
):
    return ",".join([
        ident, kind, role, name, compartments, emails, phones, handles,
        domains, identifiers, accounts, devices, locations, nameservers,
        consent, consent_source, declared_at, source,
    ])


def principals_text(*lines):
    return HEADER + "\n" + "\n".join(lines) + "\n"


def write_file(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def catalog_text(*rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["category", "domain", "note", "source"])
    for row in rows:
        writer.writerow(row)
    return out.getvalue()


def rules_text(*rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["mcc", "label", "tags", "note", "source"])
    for row in rows:
        writer.writerow(row)
    return out.getvalue()


def purchase_csv_text(*rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["ts", "amount", "currency", "mcc", "merchant", "location",
                     "principal", "compartment", "source"])
    for row in rows:
        writer.writerow(row)
    return out.getvalue()


def mobile_line(obj) -> str:
    return json.dumps(obj, separators=(",", ":"))


def make_fixture_root(root: Path) -> Path:
    principals = principals_text(
        principal_line(
            ident="self", kind="self", role="owner", name="Example Self",
            compartments="home|exec",
            emails="home:self@home.example.invalid",
            phones="home:+15550001234",
            handles="home:sharedhandle",
            domains="exec:shared-domain.example.invalid",
            devices="home:laptop-shared",
            nameservers="home:ns1.shared-dns.example.invalid"),
        principal_line(
            ident="side-org", kind="organization", role="owner",
            name="Side Org", compartments="side-project",
            handles="side-project:sharedhandle",
            domains="side-project:shared-domain.example.invalid",
            devices="side-project:laptop-shared",
            nameservers="side-project:ns1.shared-dns.example.invalid"),
        principal_line(
            ident="exec-org", kind="organization", role="executive",
            name="Exec Org", compartments="exec-org",
            phones="exec-org:+15550001234"),
    )
    catalog = catalog_text(
        ("ad-tech", "ads.example.invalid", "ad seed", "test"),
        ("telemetry", "metrics.example.invalid", "metrics seed", "test"),
    )
    rules = rules_text(
        ("5541", "Service stations", "travel", "seed", "test"),
        ("7011", "Lodging", "travel", "seed", "test"),
        ("5912", "Drug stores", "health", "seed", "test"),
        ("5732", "Electronics stores", "security-stack", "seed", "test"),
    )
    mobile = "\n".join([
        mobile_line({"ts": "2026-12-01T08:00:00Z", "app": "com.example.social",
                     "domain": "ads.example.invalid", "contact": "background",
                     "principal": "self", "compartment": "home"}),
        mobile_line({"ts": "2026-12-01T09:00:00Z", "app": "com.example.social",
                     "domain": "ads.example.invalid", "contact": "foreground",
                     "principal": "self", "compartment": "home"}),
        mobile_line({"ts": "2026-12-02T08:00:00Z", "app": "com.example.social",
                     "domain": "ads.example.invalid", "contact": "background",
                     "principal": "self", "compartment": "home"}),
        mobile_line({"ts": "2026-12-03T08:00:00Z", "app": "com.example.health",
                     "domain": "metrics.example.invalid", "contact": "foreground",
                     "principal": "self", "compartment": "home"}),
    ]) + "\n"
    purchases = purchase_csv_text(
        ["2026-12-01T08:00:00Z", "40.00", "USD", "5541", "Example Fuel",
         "denver", "self", "home", "test"],
        ["2026-12-03T18:00:00Z", "120.50", "USD", "7011", "Example Lodge",
         "boulder", "self", "home", "test"],
        ["2027-01-01T09:00:00Z", "25.00", "USD", "5912", "Example Pharmacy",
         "denver", "self", "home", "test"],
        ["2027-01-08T09:00:00Z", "25.00", "USD", "5912", "Example Pharmacy",
         "denver", "self", "home", "test"],
        ["2027-01-15T09:00:00Z", "25.00", "USD", "5912", "Example Pharmacy",
         "denver", "self", "home", "test"],
        ["2026-12-20T09:00:00Z", "99.99", "USD", "5732",
         "Example Electronics", "denver", "self", "home", "test"],
    )
    write_file(root, "feeds/principals.csv", principals)
    write_file(root, "feeds/rtb_catalog.csv", catalog)
    write_file(root, "feeds/mcc_rules.csv", rules)
    write_file(root, MOBILE_STORE, mobile)
    write_file(root, PURCHASE_STORE, purchases)
    return root


def write_scenario(root: Path, name: str, data) -> Path:
    text = data if isinstance(data, str) else json.dumps(data)
    return write_file(root, f"{SCENARIO_DIR}/{name}", text)


def scenario_doc(ident, actions, **extra):
    doc = {
        "version": 1,
        "id": ident,
        "title": f"Scenario {ident}",
        "actions": actions,
    }
    doc.update(extra)
    return doc


class ScenarioValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_fixture_root(self.root)
        self.scenarios_dir = self.root / SCENARIO_DIR

    def _clear_scenarios(self):
        if self.scenarios_dir.exists():
            for path in sorted(self.scenarios_dir.glob("*.json")):
                path.unlink()
        else:
            self.scenarios_dir.mkdir(parents=True)

    def _assert_bad(self, text, *fragments):
        self._clear_scenarios()
        (self.scenarios_dir / "bad.json").write_text(text, encoding="utf-8")
        with self.assertRaises(FootprintError) as ctx:
            validate_whatif(self.root, now=NOW)
        message = str(ctx.exception)
        for fragment in fragments:
            self.assertIn(fragment, message)
        self.assertNotIn("Traceback", message)

    def test_canonical_bridge_subtypes_match_footprint(self):
        expected = {subtype for subtype, _normalize in VALUE_FIELDS.values()}
        self.assertEqual(set(BRIDGE_SUBTYPES), expected)
        self.assertEqual(BRIDGE_SUBTYPES, (
            "account", "device", "domain", "email", "handle",
            "identifier", "location", "nameserver", "phone"))

    def test_parse_normalizes_and_requires_exact_keys(self):
        text = json.dumps({
            "version": 1,
            "id": "test-one",
            "title": "  Trim me  ",
            "assumptions": ["  One assumption  "],
            "actions": [
                {"type": "remove_subtype", "subtype": "handle"},
                {"type": "remove_bridge", "bridge_id": HANDLE_ID},
            ],
        })
        scenario = parse_scenario_text(
            text, "feeds/footprint_scenarios/test.json", {HANDLE_ID})
        self.assertEqual(scenario, {
            "version": 1,
            "id": "test-one",
            "title": "Trim me",
            "assumptions": ["One assumption"],
            "actions": [
                {"type": "remove_subtype", "subtype": "handle"},
                {"type": "remove_bridge", "bridge_id": HANDLE_ID},
            ],
        })
        omitted = parse_scenario_text(
            json.dumps(scenario_doc(
                "no-assumptions",
                [{"type": "remove_compartment_links", "compartment": "home"}])),
            "feeds/footprint_scenarios/test.json", {HANDLE_ID})
        self.assertEqual(omitted["assumptions"], [])

    def test_missing_scenarios_directory_means_no_scenarios(self):
        self.assertFalse(self.scenarios_dir.exists())
        self.assertEqual(load_scenarios(self.root, []), [])
        self.assertEqual(validate_whatif(self.root, now=NOW), {
            "scenarios": 0,
            "actions": 0,
            "baseline_bridges": 5,
            "scenario_ids": [],
        })
        report = build_whatif_report(self.root, now=NOW)
        self.assertEqual(report["scenarios"], [])

    def test_scenario_path_must_be_directory(self):
        write_file(self.root, SCENARIO_DIR, "not a directory\n")
        with self.assertRaises(FootprintError) as ctx:
            validate_whatif(self.root, now=NOW)
        self.assertEqual(str(ctx.exception),
                         f"{SCENARIO_DIR}: not a directory")

    def test_schema_errors_name_file_and_path(self):
        prefix = f"{SCENARIO_DIR}/bad.json"
        good_actions = [{"type": "remove_subtype", "subtype": "handle"}]

        cases = [
            ("{", [f"{prefix}: invalid JSON", "line 1"]),
            ("[]", [f"{prefix}: $: scenario must be a JSON object"]),
            (json.dumps({"version": 1, "id": "a", "title": "t",
                         "actions": good_actions, "extra": True}),
             [f"{prefix}: extra: unknown key"]),
            (json.dumps({"version": 1, "id": "a", "actions": good_actions}),
             [f"{prefix}: title: missing required key"]),
            (json.dumps(scenario_doc("a", good_actions, version=2)),
             ["version: version must be 1"]),
            (json.dumps(scenario_doc("a", good_actions, version=True)),
             ["version: version must be 1"]),
            (json.dumps(scenario_doc("Bad", good_actions)),
             ["id: invalid id"]),
            (json.dumps(scenario_doc(7, good_actions)),
             ["id: id must be a string"]),
            (json.dumps(scenario_doc("a", good_actions,
                                     title="x" * (MAX_TITLE_LEN + 1))),
             [f"title: title must be 1-{MAX_TITLE_LEN} characters"]),
            (json.dumps(scenario_doc("a", good_actions, title="   ")),
             [f"title: title must be 1-{MAX_TITLE_LEN} characters"]),
            (json.dumps(scenario_doc("a", good_actions, assumptions="x")),
             ["assumptions: assumptions must be a list"]),
            (json.dumps(scenario_doc(
                "a", good_actions,
                assumptions=["ok"] * (MAX_ASSUMPTIONS + 1))),
             [f"assumptions: assumptions has more than {MAX_ASSUMPTIONS} items"]),
            (json.dumps(scenario_doc("a", good_actions, assumptions=[""])),
             [f"assumptions[0]: assumption must be 1-{MAX_ASSUMPTION_LEN} characters"]),
            (json.dumps(scenario_doc(
                "a", good_actions,
                assumptions=["x" * (MAX_ASSUMPTION_LEN + 1)])),
             [f"assumptions[0]: assumption must be 1-{MAX_ASSUMPTION_LEN} characters"]),
            (json.dumps(scenario_doc("a", good_actions, assumptions=[5])),
             ["assumptions[0]: assumption must be a string"]),
            (json.dumps(scenario_doc("a", [])),
             [f"actions: actions must have 1-{MAX_ACTIONS} items"]),
            (json.dumps(scenario_doc(
                "a", [{"type": "remove_subtype", "subtype": "handle"}]
                * (MAX_ACTIONS + 1))),
             [f"actions: actions must have 1-{MAX_ACTIONS} items"]),
            (json.dumps(scenario_doc("a", "x")),
             ["actions: actions must be a list"]),
            (json.dumps(scenario_doc("a", ["x"])),
             ["actions[0]: action must be a JSON object"]),
            (json.dumps(scenario_doc("a", [{"bridge_id": "x"}])),
             ["actions[0].type: missing required key"]),
            (json.dumps(scenario_doc("a", [{"type": 5}])),
             ["actions[0].type: type must be a string"]),
            (json.dumps(scenario_doc("a", [{"type": "delete_all"}])),
             ["actions[0].type: unknown action type: delete_all"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_subtype", "subtype": "handle",
                 "note": "x"}])),
             ["actions[0].note: unknown key"]),
            (json.dumps(scenario_doc("a", [{"type": "remove_subtype"}])),
             ["actions[0].subtype: missing required key"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_subtype", "subtype": 7}])),
             ["actions[0].subtype: subtype must be a string"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_subtype", "subtype": "passport"}])),
             ["actions[0].subtype: unknown bridge subtype: passport"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_compartment_links", "compartment": "Home!"}])),
             ["actions[0].compartment: invalid compartment id"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_compartment_links", "compartment": "a" * 33}])),
             ["actions[0].compartment: invalid compartment id"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_bridge", "bridge_id": "nope"}])),
             ["actions[0].bridge_id: bridge_id must look like "
              "BR-<10 lowercase hex characters>"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_bridge", "bridge_id": "BR-0000000000"}])),
             ["actions[0].bridge_id: unknown bridge_id: BR-0000000000"]),
            (json.dumps(scenario_doc("a", [
                {"type": "remove_bridge", "bridge_id": 5}])),
             ["actions[0].bridge_id: bridge_id must be a string"]),
        ]
        for text, fragments in cases:
            with self.subTest(fragments=fragments):
                self._assert_bad(text, prefix, *fragments)

    def test_duplicate_scenario_id_across_files_rejected(self):
        self._clear_scenarios()
        write_scenario(self.root, "a.json", scenario_doc(
            "same", [{"type": "remove_subtype", "subtype": "handle"}]))
        write_scenario(self.root, "b.json", scenario_doc(
            "same", [{"type": "remove_subtype", "subtype": "device"}]))
        with self.assertRaises(FootprintError) as ctx:
            validate_whatif(self.root, now=NOW)
        message = str(ctx.exception)
        self.assertIn(
            f"{SCENARIO_DIR}/b.json: id: duplicate scenario id: same "
            f"(also in {SCENARIO_DIR}/a.json)", message)

    def test_zero_match_actions_validate_on_any_root(self):
        self._clear_scenarios()
        write_scenario(self.root, "noop.json", scenario_doc(
            "noop",
            [{"type": "remove_subtype", "subtype": "account"},
             {"type": "remove_compartment_links", "compartment": "nowhere"}]))
        counts = validate_whatif(self.root, now=NOW)
        self.assertEqual(counts["scenarios"], 1)
        self.assertEqual(counts["actions"], 2)


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_fixture_root(self.root)
        self.baseline = build_report(self.root, now=NOW)
        self.bridge_ids = {bridge["id"] for bridge in self.baseline["bridges"]}
        self.assertEqual(self.bridge_ids, {
            PHONE_ID, DEVICE_ID, NAMESERVER_ID, HANDLE_ID, DOMAIN_ID})

    def _report_for(self, actions, ident="scenario-one", **extra):
        write_scenario(self.root, "one.json", scenario_doc(
            ident, actions, **extra))
        return build_whatif_report(self.root, now=NOW)

    def test_remove_bridge_by_id_updates_counts_and_lenses(self):
        report = self._report_for(
            [{"type": "remove_bridge", "bridge_id": HANDLE_ID}],
            assumptions=["Handles are rotated."])
        self.assertEqual(set(report), {
            "format", "generated_at", "caveat",
            "baseline_summary", "scenarios"})
        self.assertEqual(report["format"], WHATIF_API)
        self.assertEqual(report["caveat"], WHATIF_CAVEAT)
        self.assertEqual(report["generated_at"], NOW)
        self.assertEqual(report["baseline_summary"], self.baseline["summary"])
        self.assertEqual(report["baseline_summary"]["bridges"], 5)
        self.assertEqual(report["baseline_summary"]["lens_observations"], 30)
        self.assertEqual(len(report["scenarios"]), 1)
        scenario = report["scenarios"][0]
        self.assertEqual(set(scenario), {
            "id", "title", "classification", "caveat", "assumptions",
            "actions", "matched", "removed", "remaining_summary",
            "lenses", "deltas"})
        self.assertEqual(scenario["id"], "scenario-one")
        self.assertEqual(scenario["classification"], "SIMULATED")
        self.assertEqual(scenario["caveat"], WHATIF_CAVEAT)
        self.assertEqual(scenario["assumptions"], ["Handles are rotated."])
        self.assertEqual(scenario["matched"], [{
            "action": {"type": "remove_bridge", "bridge_id": HANDLE_ID},
            "matched": 1,
            "bridge_ids": [HANDLE_ID],
        }])
        self.assertEqual(scenario["removed"]["count"], 1)
        self.assertEqual(scenario["removed"]["bridge_ids"], [HANDLE_ID])
        self.assertEqual(scenario["removed"]["by_subtype"], {"handle": 1})
        self.assertEqual(len(scenario["removed"]["bridges"]), 1)
        removed_bridge = scenario["removed"]["bridges"][0]
        self.assertEqual(removed_bridge["id"], HANDLE_ID)
        self.assertEqual(removed_bridge["subtype"], "handle")
        self.assertEqual(removed_bridge["value"], "sharedhandle")
        self.assertEqual(removed_bridge["compartments"],
                         ["home", "side-project"])
        self.assertEqual(scenario["remaining_summary"], {
            "bridges": 4,
            "bridge_by_subtype": {
                "device": 1, "domain": 1, "nameserver": 1, "phone": 1},
            "lens_observations": 26,
            "lens_by_id": {
                "opportunistic_doxxer": 4,
                "commercial_broker_adint": 5,
                "legal_custodianship": 6,
                "foreign_intelligence": 5,
                "executive_opsec": 6,
            },
        })
        deltas = scenario["deltas"]
        self.assertEqual(deltas["bridge_count"],
                         {"before": 5, "after": 4, "removed": 1})
        self.assertEqual(deltas["removed_by_subtype"], {"handle": 1})
        self.assertEqual(deltas["lens_observation_count"],
                         {"before": 30, "after": 26, "removed": 4})
        self.assertEqual(deltas["lens_by_id"], {
            "before": BASELINE_LENSES,
            "after": scenario["remaining_summary"]["lens_by_id"],
        })
        self.assertEqual([bridge["id"] for bridge in deltas["remaining_bridges"]],
                         [DEVICE_ID, DOMAIN_ID, NAMESERVER_ID, PHONE_ID])
        self.assertEqual([lens["id"] for lens in scenario["lenses"]], [
            "opportunistic_doxxer", "commercial_broker_adint",
            "legal_custodianship", "foreign_intelligence", "executive_opsec"])
        for lens, base_lens in zip(scenario["lenses"], self.baseline["lenses"]):
            self.assertEqual(set(lens), {
                "id", "name", "description", "scope", "authority", "limits",
                "observation_count", "observations"})
            for field in ("name", "description", "scope", "authority", "limits"):
                self.assertEqual(lens[field], base_lens[field])
            self.assertEqual(lens["observation_count"], len(lens["observations"]))
            expected = [obs for obs in base_lens["observations"]
                        if HANDLE_ID not in obs["evidence"]]
            self.assertEqual(lens["observations"], expected)
            for obs in lens["observations"]:
                self.assertNotIn(HANDLE_ID, obs["evidence"])
        self.assertEqual(build_report(self.root, now=NOW), self.baseline)

    def test_caveat_states_simulation_boundaries(self):
        for fragment in (
                "local declaration and link arithmetic only",
                "does not remove any external value",
                "does not prove provider deletion",
                "may overstate real-world reduction",
                "no probability or accuracy claim"):
            self.assertIn(fragment, WHATIF_CAVEAT)

    def test_zero_match_actions_are_valid_noops(self):
        report = self._report_for([
            {"type": "remove_subtype", "subtype": "account"},
            {"type": "remove_compartment_links", "compartment": "nowhere"},
        ])
        scenario = report["scenarios"][0]
        self.assertEqual(scenario["matched"], [
            {"action": {"type": "remove_subtype", "subtype": "account"},
             "matched": 0, "bridge_ids": []},
            {"action": {"type": "remove_compartment_links",
                        "compartment": "nowhere"},
             "matched": 0, "bridge_ids": []},
        ])
        self.assertEqual(scenario["removed"], {
            "count": 0, "bridge_ids": [], "by_subtype": {}, "bridges": []})
        self.assertEqual(scenario["remaining_summary"], {
            "bridges": 5,
            "bridge_by_subtype": {
                "device": 1, "domain": 1, "handle": 1,
                "nameserver": 1, "phone": 1},
            "lens_observations": 30,
            "lens_by_id": BASELINE_LENSES,
        })
        self.assertEqual(scenario["deltas"]["bridge_count"],
                         {"before": 5, "after": 5, "removed": 0})
        self.assertEqual(scenario["deltas"]["removed_by_subtype"], {})
        self.assertEqual(scenario["deltas"]["lens_observation_count"],
                         {"before": 30, "after": 30, "removed": 0})
        self.assertEqual(scenario["deltas"]["remaining_bridges"],
                         self.baseline["bridges"])
        self.assertEqual(scenario["lenses"], self.baseline["lenses"])
        self.assertEqual(scenario["classification"], "SIMULATED")
        self.assertEqual(scenario["caveat"], WHATIF_CAVEAT)

    def test_actions_union_and_dedupe_removals(self):
        report = self._report_for([
            {"type": "remove_subtype", "subtype": "handle"},
            {"type": "remove_bridge", "bridge_id": HANDLE_ID},
            {"type": "remove_subtype", "subtype": "device"},
        ])
        scenario = report["scenarios"][0]
        self.assertEqual([row["matched"] for row in scenario["matched"]],
                         [1, 1, 1])
        self.assertEqual(scenario["removed"]["count"], 2)
        self.assertEqual(scenario["removed"]["bridge_ids"],
                         [DEVICE_ID, HANDLE_ID])
        self.assertEqual(scenario["removed"]["by_subtype"],
                         {"device": 1, "handle": 1})
        self.assertEqual(scenario["remaining_summary"], {
            "bridges": 3,
            "bridge_by_subtype": {"domain": 1, "nameserver": 1, "phone": 1},
            "lens_observations": 22,
            "lens_by_id": {
                "opportunistic_doxxer": 3,
                "commercial_broker_adint": 5,
                "legal_custodianship": 5,
                "foreign_intelligence": 4,
                "executive_opsec": 5,
            },
        })
        self.assertEqual(scenario["deltas"]["bridge_count"],
                         {"before": 5, "after": 3, "removed": 2})
        self.assertEqual(scenario["deltas"]["lens_observation_count"],
                         {"before": 30, "after": 22, "removed": 8})

    def test_remove_compartment_links_keeps_non_bridge_observations(self):
        report = self._report_for([
            {"type": "remove_compartment_links", "compartment": "home"}])
        scenario = report["scenarios"][0]
        self.assertEqual(scenario["matched"], [{
            "action": {"type": "remove_compartment_links",
                       "compartment": "home"},
            "matched": 4,
            "bridge_ids": [PHONE_ID, DEVICE_ID, NAMESERVER_ID, HANDLE_ID],
        }])
        self.assertEqual(scenario["removed"]["by_subtype"], {
            "device": 1, "handle": 1, "nameserver": 1, "phone": 1})
        self.assertEqual(scenario["remaining_summary"], {
            "bridges": 1,
            "bridge_by_subtype": {"domain": 1},
            "lens_observations": 13,
            "lens_by_id": {
                "opportunistic_doxxer": 1,
                "commercial_broker_adint": 5,
                "legal_custodianship": 2,
                "foreign_intelligence": 3,
                "executive_opsec": 2,
            },
        })
        self.assertEqual(
            [bridge["id"] for bridge in scenario["deltas"]["remaining_bridges"]],
            [DOMAIN_ID])
        self.assertEqual(scenario["lenses"][1], self.baseline["lenses"][1])
        commercial_obs = scenario["lenses"][1]["observations"]
        self.assertEqual(len(commercial_obs), 5)
        self.assertTrue(any(obs["rule"] == "catalog_category_contacts"
                            for obs in commercial_obs))
        foreign_obs = scenario["lenses"][3]["observations"]
        self.assertEqual(
            sorted(obs["rule"] for obs in foreign_obs),
            ["background_contact_pattern", "telemetry_location_contacts",
             "travel_window"])

    def test_remove_subtype_domain_drops_legal_and_doxxer_observations(self):
        report = self._report_for([
            {"type": "remove_subtype", "subtype": "domain"}])
        scenario = report["scenarios"][0]
        self.assertEqual(scenario["removed"]["bridge_ids"], [DOMAIN_ID])
        self.assertEqual(scenario["remaining_summary"]["lens_by_id"], {
            "opportunistic_doxxer": 4,
            "commercial_broker_adint": 5,
            "legal_custodianship": 5,
            "foreign_intelligence": 6,
            "executive_opsec": 6,
        })
        self.assertEqual(scenario["deltas"]["lens_observation_count"],
                         {"before": 30, "after": 26, "removed": 4})


class DeterminismAndPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_fixture_root(self.root)

    def test_scenarios_sorted_and_report_bytes_deterministic(self):
        write_scenario(self.root, "z.json", scenario_doc(
            "zeta", [{"type": "remove_subtype", "subtype": "device"}]))
        write_scenario(self.root, "a.json", scenario_doc(
            "alpha", [{"type": "remove_subtype", "subtype": "handle"}]))
        before = sorted(str(path.relative_to(self.root))
                        for path in self.root.rglob("*"))
        first = build_whatif_report(self.root, now=NOW)
        second = build_whatif_report(self.root, now=NOW)
        self.assertEqual(first, second)
        first_bytes = json.dumps(first, indent=2, sort_keys=True)
        second_bytes = json.dumps(second, indent=2, sort_keys=True)
        self.assertEqual(first_bytes, second_bytes)
        self.assertEqual([item["id"] for item in first["scenarios"]],
                         ["alpha", "zeta"])
        after = sorted(str(path.relative_to(self.root))
                       for path in self.root.rglob("*"))
        self.assertEqual(before, after)
        self.assertNotIn("shareable", first)
        self.assertNotIn("wall", first)
        for scenario in first["scenarios"]:
            self.assertNotIn("shareable", scenario)

    def test_evaluate_scenario_is_pure_and_keeps_baseline(self):
        baseline = build_report(self.root, now=NOW)
        baseline_copy = json.loads(json.dumps(baseline))
        scenario = parse_scenario_text(
            json.dumps(scenario_doc(
                "pure", [{"type": "remove_subtype", "subtype": "handle"}])),
            "feeds/footprint_scenarios/pure.json", {HANDLE_ID})
        result = evaluate_scenario(baseline, scenario)
        self.assertEqual(baseline, baseline_copy)
        self.assertEqual(result["classification"], "SIMULATED")
        self.assertEqual(result["deltas"]["bridge_count"]["after"], 4)
        report = build_whatif_report(self.root, now=NOW)
        self.assertEqual(report["baseline_summary"], baseline["summary"])
        self.assertEqual(baseline, baseline_copy)

    def test_cli_text_omits_raw_values_and_json_marks_simulated(self):
        write_scenario(self.root, "one.json", scenario_doc(
            "remove-device", [{"type": "remove_subtype", "subtype": "device"}]))
        run = lambda *args: subprocess.run(
            [sys.executable, str(REPO / "tools" / "footprint_whatif.py"),
             *args], capture_output=True, text=True, cwd=str(REPO))
        text_res = run("report", "--root", str(self.root), "--now", NOW)
        self.assertEqual(text_res.returncode, 0, text_res.stderr)
        self.assertIn("footprint_whatif report", text_res.stdout)
        self.assertIn("classification: SIMULATED", text_res.stdout)
        self.assertIn("scenario remove-device [SIMULATED]: Scenario remove-device",
                      text_res.stdout)
        self.assertIn("delta bridges: 5 -> 4 (removed 1)", text_res.stdout)
        self.assertIn("delta lens observations: 30 -> 26 (removed 4)",
                      text_res.stdout)
        self.assertIn("lens commercial_broker_adint: 5 -> 5", text_res.stdout)
        self.assertIn(f"caveat: {WHATIF_CAVEAT}", text_res.stdout)
        for raw in ("sharedhandle", "laptop-shared",
                    "shared-domain.example.invalid",
                    "ns1.shared-dns.example.invalid", "+15550001234"):
            self.assertNotIn(raw, text_res.stdout)
        json_res = run("report", "--root", str(self.root), "--now", NOW,
                       "--json")
        self.assertEqual(json_res.returncode, 0, json_res.stderr)
        report = json.loads(json_res.stdout)
        self.assertEqual(report["format"], WHATIF_API)
        self.assertNotIn("shareable", report)
        self.assertIn("sharedhandle", json_res.stdout)
        for scenario in report["scenarios"]:
            self.assertEqual(scenario["classification"], "SIMULATED")
            self.assertEqual(scenario["caveat"], WHATIF_CAVEAT)


class CLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        make_fixture_root(self.root)

    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / "footprint_whatif.py"),
             *args], capture_output=True, text=True, cwd=str(REPO))

    def test_validate_list_report_json_and_text(self):
        write_scenario(self.root, "one.json", scenario_doc(
            "remove-handle",
            [{"type": "remove_subtype", "subtype": "handle"}],
            assumptions=["Handles are rotated."]))
        res = self._run("validate", "--root", str(self.root), "--now", NOW,
                        "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), {
            "scenarios": 1,
            "actions": 1,
            "baseline_bridges": 5,
            "scenario_ids": ["remove-handle"],
        })
        res = self._run("validate", "--root", str(self.root))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("footprint_whatif validate", res.stdout)
        self.assertIn("scenarios: 1", res.stdout)
        self.assertIn("actions: 1", res.stdout)
        self.assertIn("baseline_bridges: 5", res.stdout)
        self.assertIn("scenario_ids: remove-handle", res.stdout)

        res = self._run("list", "--root", str(self.root), "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout), {"scenarios": [{
            "version": 1,
            "id": "remove-handle",
            "title": "Scenario remove-handle",
            "assumptions": ["Handles are rotated."],
            "actions": [{"type": "remove_subtype", "subtype": "handle"}],
        }]})
        res = self._run("list", "--root", str(self.root))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("footprint_whatif scenarios", res.stdout)
        self.assertIn("remove-handle: Scenario remove-handle (actions=1)",
                      res.stdout)

        res = self._run("report", "--root", str(self.root), "--now", NOW,
                        "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        report = json.loads(res.stdout)
        self.assertEqual(report["format"], WHATIF_API)
        self.assertEqual(report["generated_at"], NOW)
        self.assertEqual(len(report["scenarios"]), 1)
        self.assertEqual(report["baseline_summary"]["bridges"], 5)
        self.assertEqual(
            report["scenarios"][0]["deltas"]["bridge_count"],
            {"before": 5, "after": 4, "removed": 1})
        again = self._run("report", "--root", str(self.root), "--now", NOW,
                          "--json")
        self.assertEqual(res.stdout, again.stdout)

    def test_report_scenario_filter_and_unknown_id(self):
        write_scenario(self.root, "a.json", scenario_doc(
            "alpha", [{"type": "remove_subtype", "subtype": "handle"}]))
        write_scenario(self.root, "z.json", scenario_doc(
            "zeta", [{"type": "remove_subtype", "subtype": "device"}]))
        res = self._run("report", "--root", str(self.root), "--now", NOW,
                        "--scenario", "zeta", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        report = json.loads(res.stdout)
        self.assertEqual([item["id"] for item in report["scenarios"]], ["zeta"])
        self.assertEqual(
            report["scenarios"][0]["deltas"]["removed_by_subtype"],
            {"device": 1})
        res = self._run("report", "--root", str(self.root), "--now", NOW,
                        "--scenario", "missing")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stdout, "")
        self.assertEqual(res.stderr,
                         "footprint_whatif: error: unknown scenario id: missing\n")
        self.assertNotIn("Traceback", res.stderr)

    def test_missing_scenarios_directory_cli(self):
        for command in ("validate", "list", "report"):
            with self.subTest(command=command):
                res = self._run(command, "--root", str(self.root),
                                "--now", NOW)
                self.assertEqual(res.returncode, 0, res.stderr)
                if command == "report":
                    self.assertIn("scenarios: none", res.stdout)
                    self.assertIn("baseline: bridges=5", res.stdout)
                    self.assertIn("caveat:", res.stdout)
                if command == "list":
                    self.assertIn("scenarios: none", res.stdout)
                if command == "validate":
                    self.assertIn("scenarios: 0", res.stdout)

    def test_cli_errors_are_clean_lines(self):
        write_scenario(self.root, "bad.json", scenario_doc(
            "bad", [{"type": "remove_subtype", "subtype": "passport"}]))
        res = self._run("report", "--root", str(self.root), "--now", NOW)
        self.assertEqual(res.returncode, 1)
        self.assertEqual(res.stdout, "")
        self.assertEqual(
            res.stderr,
            "footprint_whatif: error: "
            f"{SCENARIO_DIR}/bad.json: actions[0].subtype: "
            "unknown bridge subtype: passport; allowed: "
            "account, device, domain, email, handle, identifier, location, "
            "nameserver, phone\n")
        self.assertNotIn("Traceback", res.stderr)

        res = self._run("report", "--root", str(self.root), "--now", "bad-time")
        self.assertEqual(res.returncode, 1)
        self.assertIn("footprint_whatif: error: now: invalid timestamp",
                      res.stderr)
        self.assertNotIn("Traceback", res.stderr)

        res = self._run("report", "--bogus")
        self.assertEqual(res.returncode, 2)
        res = self._run()
        self.assertEqual(res.returncode, 2)


class RepoSeedTests(unittest.TestCase):
    def test_repo_seed_scenarios_validate_and_report_zero_bridges(self):
        counts = validate_whatif(REPO, now=NOW)
        self.assertEqual(counts, {
            "scenarios": 2,
            "actions": 3,
            "baseline_bridges": 0,
            "scenario_ids": [
                "rotate-shared-handles", "separate-home-compartment"],
        })
        scenarios = list_scenarios(REPO, now=NOW)
        self.assertEqual(scenarios, [
            {
                "version": 1,
                "id": "rotate-shared-handles",
                "title": "Rotate shared handles and device labels",
                "assumptions": [
                    "Handles and device labels that repeat across "
                    "compartments are replaced with unique values in each "
                    "compartment.",
                ],
                "actions": [
                    {"type": "remove_subtype", "subtype": "handle"},
                    {"type": "remove_subtype", "subtype": "device"},
                ],
            },
            {
                "version": 1,
                "id": "separate-home-compartment",
                "title": "Separate shared links from the home compartment",
                "assumptions": [
                    "Values declared in the home compartment no longer "
                    "appear in any other compartment."
                ],
                "actions": [
                    {"type": "remove_compartment_links",
                     "compartment": "home"},
                ],
            },
        ])
        report = build_whatif_report(REPO, now=NOW)
        self.assertEqual(report["format"], WHATIF_API)
        self.assertEqual(report["generated_at"], NOW)
        self.assertEqual(report["baseline_summary"]["bridges"], 0)
        self.assertEqual(report["baseline_summary"]["lens_observations"], 0)
        self.assertEqual([item["id"] for item in report["scenarios"]],
                         ["rotate-shared-handles",
                          "separate-home-compartment"])
        for scenario in report["scenarios"]:
            self.assertEqual(scenario["classification"], "SIMULATED")
            self.assertEqual(scenario["caveat"], WHATIF_CAVEAT)
            self.assertEqual(scenario["removed"]["count"], 0)
            for row in scenario["matched"]:
                self.assertEqual(row["matched"], 0)
                self.assertEqual(row["bridge_ids"], [])
            self.assertEqual(scenario["remaining_summary"], {
                "bridges": 0,
                "bridge_by_subtype": {},
                "lens_observations": 0,
                "lens_by_id": {
                    "opportunistic_doxxer": 0,
                    "commercial_broker_adint": 0,
                    "legal_custodianship": 0,
                    "foreign_intelligence": 0,
                    "executive_opsec": 0,
                },
            })
            self.assertEqual(scenario["deltas"]["bridge_count"],
                             {"before": 0, "after": 0, "removed": 0})
            self.assertEqual(scenario["deltas"]["remaining_bridges"], [])

    def test_cli_repo_seed_report(self):
        res = subprocess.run(
            [sys.executable, str(REPO / "tools" / "footprint_whatif.py"),
             "report", "--root", str(REPO), "--now", NOW, "--json"],
            capture_output=True, text=True, cwd=str(REPO))
        self.assertEqual(res.returncode, 0, res.stderr)
        report = json.loads(res.stdout)
        self.assertEqual(report["format"], WHATIF_API)
        self.assertEqual(
            [item["id"] for item in report["scenarios"]],
            ["rotate-shared-handles", "separate-home-compartment"])
        text_res = subprocess.run(
            [sys.executable, str(REPO / "tools" / "footprint_whatif.py"),
             "report", "--root", str(REPO), "--now", NOW],
            capture_output=True, text=True, cwd=str(REPO))
        self.assertEqual(text_res.returncode, 0, text_res.stderr)
        self.assertIn("baseline: bridges=0", text_res.stdout)
        self.assertIn("classification: SIMULATED", text_res.stdout)
        self.assertIn("rotate-shared-handles [SIMULATED]", text_res.stdout)

    def test_new_files_have_no_em_or_en_dash(self):
        paths = [
            REPO / "watchpost" / "footprint_whatif.py",
            REPO / "tools" / "footprint_whatif.py",
            REPO / "docs" / "FOOTPRINT-WHATIF.md",
            REPO / "tests" / "test_footprint_whatif.py",
            REPO / "feeds" / "footprint_scenarios" / "rotate-shared-handles.json",
            REPO / "feeds" / "footprint_scenarios" / "separate-home-compartment.json",
        ]
        for path in paths:
            with self.subTest(path=str(path)):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("\u2014", text)
                self.assertNotIn("\u2013", text)


if __name__ == "__main__":
    unittest.main()
