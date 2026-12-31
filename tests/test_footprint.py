"""Offline behavior tests for the Footprint core, analyzers, lenses and CLI."""
from __future__ import annotations

import csv
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.footprint import (
    FOOTPRINT_API,
    LENSES,
    NODE_KINDS,
    FootprintError,
    build_graph,
    build_report,
    detect_bridges,
    evaluate_lenses,
    load_principals,
    parse_principals_csv,
    shareable_summary,
    validate_footprint,
)
from watchpost.footprint_common import CORRELATED, INFERRED, OBSERVED
from watchpost.footprint_mobile import (
    RTB_CATEGORIES,
    analyze_mobile,
    load_rtb_catalog,
    match_catalog,
    parse_mobile_ndjson,
    parse_rtb_catalog_csv,
    serialize_mobile_ndjson,
)
from watchpost.footprint_purchases import (
    MCC_TAGS,
    analyze_purchases,
    load_mcc_rules,
    parse_mcc_rules_csv,
    parse_ofx_purchases,
    parse_purchases_csv,
    parse_purchases_text,
    serialize_purchases_csv,
)

REPO = Path(__file__).resolve().parent.parent
HEADER = (
    "id,kind,role,name,compartments,emails,phones,handles,domains,"
    "identifiers,accounts,devices,locations,nameservers,consent,"
    "consent_source,declared_at,source"
)
MOBILE_STORE = "data/footprint/mobile_privacy.ndjson"
PURCHASE_STORE = "data/footprint/purchases.csv"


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


def make_root(tmp: str, principals="", catalog=None, rules=None,
              mobile=None, purchases=None) -> Path:
    root = Path(tmp)
    if principals:
        write_file(root, "feeds/principals.csv", principals)
    if catalog is not None:
        write_file(root, "feeds/rtb_catalog.csv", catalog)
    if rules is not None:
        write_file(root, "feeds/mcc_rules.csv", rules)
    if mobile is not None:
        write_file(root, MOBILE_STORE, mobile)
    if purchases is not None:
        write_file(root, PURCHASE_STORE, purchases)
    return root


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


SELF_ROW = principal_line(
    ident="self", kind="self", role="owner", name="Example Self",
    compartments="home|exec",
    emails="home:self@home.example.invalid|exec:self@work.example.invalid",
    phones="home:+15550100100|exec:+15550100101",
    handles="home:self-home|exec:self-work",
    domains="home:home.example.invalid|exec:work.example.invalid",
    identifiers="home:id-home|exec:id-work",
    accounts="home:github:home-acct|exec:github:work-acct",
    devices="home:laptop-home|exec:laptop-work",
    locations="home:denver-home|exec:denver-office",
    nameservers="home:ns1.home-dns.example.invalid|exec:ns1.work-dns.example.invalid",
)


class PrincipalValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_valid_file_normalizes_values_and_line_numbers(self):
        text = (
            "\n# comment before header\n" + HEADER + "\n"
            + SELF_ROW + "\n"
            + principal_line(
                ident="org-one", kind="organization", role="executive",
                name="Example Org", compartments="org",
                emails="org:OPS@ORG.EXAMPLE.INVALID",
                phones="org:+1 (555) 010-0300",
                handles="org:@OrgHandle",
                domains="org:ORG.EXAMPLE.INVALID.",
                identifiers="org:ID-ORG",
                accounts="org:GitHub:Org-Acct",
                devices="org:Laptop-Org",
                locations="org:Denver-Org",
                nameservers="org:NS1.ORG-DNS.EXAMPLE.INVALID",
                consent_source="org-policy")
            + "\n"
        )
        principals = parse_principals_csv(text, "feeds/principals.csv")
        self.assertEqual(sorted(principals), ["org-one", "self"])
        self_p = principals["self"]
        self.assertEqual(self_p.kind, "self")
        self.assertEqual(self_p.role, "owner")
        self.assertEqual(self_p.compartments, ("exec", "home"))
        self.assertEqual(self_p.consent, "granted")
        self.assertEqual(self_p.consent_source, "test-declaration")
        self.assertEqual(self_p.declared_at, "2026-12-30T00:00:00Z")
        self.assertEqual(self_p.source, "test")
        self.assertEqual(self_p.line, 4)
        self.assertEqual(self_p.emails[0].value, "self@home.example.invalid")
        self.assertEqual(self_p.phones[0].value, "+15550100100")
        self.assertEqual(self_p.handles[0].value, "self-home")
        self.assertEqual(self_p.domains[0].value, "home.example.invalid")
        org = principals["org-one"]
        self.assertEqual(org.compartments, ("org",))
        self.assertEqual(org.emails[0].value, "ops@org.example.invalid")
        self.assertEqual(org.phones[0].value, "+15550100300")
        self.assertEqual(org.handles[0].value, "orghandle")
        self.assertEqual(org.domains[0].value, "org.example.invalid")
        self.assertEqual(org.identifiers[0].value, "id-org")
        self.assertEqual(org.accounts[0].value, "github:org-acct")
        self.assertEqual(org.devices[0].value, "laptop-org")
        self.assertEqual(org.locations[0].value, "denver-org")
        self.assertEqual(org.nameservers[0].value, "ns1.org-dns.example.invalid")
        self.assertEqual(org.line, 5)

    def test_missing_file_returns_empty_principals(self):
        self.assertEqual(load_principals(self.tmp.name), {})

    def test_unknown_header_column_rejected(self):
        text = HEADER + ",targets\n" + SELF_ROW + "\n"
        with self.assertRaises(FootprintError) as ctx:
            parse_principals_csv(text, "feeds/principals.csv")
        message = str(ctx.exception)
        self.assertTrue(message.startswith("feeds/principals.csv:1:"), message)
        self.assertIn("invalid principals header", message)

    def test_denied_or_other_consent_is_rejected_with_line(self):
        for consent in ("denied", "pending", ""):
            text = principals_text(
                principal_line(consent=consent),
                principal_line(ident="second"),
            )
            with self.assertRaises(FootprintError) as ctx:
                parse_principals_csv(text, "feeds/principals.csv")
            message = str(ctx.exception)
            self.assertTrue(message.startswith("feeds/principals.csv:2:"), message)
            self.assertIn("consent must be granted", message)

    def test_bad_field_values_report_file_and_line(self):
        cases = [
            (principal_line(kind="other"), "kind must be self, household or organization"),
            (principal_line(role="boss"), "role must be owner, executive, family, member or staff"),
            (principal_line(emails="home:bad-email"), ": invalid email"),
            (principal_line(phones="home:123"), ": invalid phone"),
            (principal_line(handles="home:bad handle!"), ": invalid handle"),
            (principal_line(domains="home:https://x.example.invalid"), ": domain must not"),
            (principal_line(handles="no-compartment-prefix"), "item must be <compartment>:<value>"),
            (principal_line(compartments="home", handles="exec:handle"), "compartment exec not declared"),
            (principal_line(compartments="home|home"), "duplicate compartment id"),
            (principal_line(consent_source=""), "consent_source is required"),
            (principal_line(declared_at="not-a-time"), "invalid declared_at timestamp"),
        ]
        for line, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(FootprintError) as ctx:
                    parse_principals_csv(principals_text(line), "feeds/principals.csv")
                message = str(ctx.exception)
                self.assertTrue(message.startswith("feeds/principals.csv:2:"), message)
                self.assertIn(expected, message)

    def test_duplicate_principal_id_and_duplicate_item_rejected(self):
        text = principals_text(principal_line(), principal_line())
        with self.assertRaises(FootprintError) as ctx:
            parse_principals_csv(text, "feeds/principals.csv")
        self.assertIn("feeds/principals.csv:3: duplicate principal id: self",
                      str(ctx.exception))
        dup = principals_text(principal_line(handles="home:dup|home:dup"))
        with self.assertRaises(FootprintError) as ctx:
            parse_principals_csv(dup, "feeds/principals.csv")
        self.assertIn("feeds/principals.csv:2: duplicate handles value in compartment home",
                      str(ctx.exception))

    def test_row_with_wrong_column_count_rejected(self):
        text = HEADER + "\nself,self,owner\n"
        with self.assertRaises(FootprintError) as ctx:
            parse_principals_csv(text, "feeds/principals.csv")
        self.assertIn("feeds/principals.csv:2: expected 18 columns, got 3",
                      str(ctx.exception))


class ConsentBoundaryTests(unittest.TestCase):
    def test_mobile_record_must_reference_declared_principal_compartment_device(self):
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        good = {"ts": "2026-12-01T08:00:00Z", "app": "com.example.app",
                "domain": "ads.example.invalid", "contact": "background",
                "principal": "self", "compartment": "home",
                "device": "laptop-home"}
        records = parse_mobile_ndjson(mobile_line(good), "report.ndjson", principals)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].device, "laptop-home")
        self.assertEqual(records[0].line, 1)

        bad_principal = dict(good, principal="stranger")
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(mobile_line(bad_principal), "report.ndjson", principals)
        self.assertEqual(str(ctx.exception), "report.ndjson:1: undeclared principal: stranger")

        bad_compartment = dict(good, compartment="side-project")
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(mobile_line(bad_compartment), "report.ndjson", principals)
        self.assertIn("compartment side-project not declared for principal self",
                      str(ctx.exception))

        bad_device = dict(good, device="laptop-other")
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(mobile_line(bad_device), "report.ndjson", principals)
        self.assertIn("device laptop-other not declared for principal self in compartment home",
                      str(ctx.exception))

    def test_unknown_mobile_field_rejected(self):
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        record = {"ts": "2026-12-01T08:00:00Z", "app": "a", "domain": "ads.example.invalid",
                  "contact": "background", "principal": "self",
                  "compartment": "home", "target": "someone"}
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(mobile_line(record), "report.ndjson", principals)
        self.assertEqual(str(ctx.exception), "report.ndjson:1: unknown field: target")

    def test_purchase_rows_must_reference_declared_principal_and_compartment(self):
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        row = ["2026-12-01", "10.00", "USD", "5411", "Example Market", "denver",
               "stranger", "home", "manual"]
        text = purchase_csv_text(row)
        with self.assertRaises(FootprintError) as ctx:
            parse_purchases_csv(text, "statement.csv", principals)
        self.assertEqual(str(ctx.exception), "statement.csv:2: undeclared principal: stranger")
        row[6] = "self"
        row[7] = "llc"
        with self.assertRaises(FootprintError) as ctx:
            parse_purchases_csv(purchase_csv_text(row), "statement.csv", principals)
        self.assertIn("statement.csv:2: compartment llc not declared for principal self",
                      str(ctx.exception))


class GraphAndBridgeTests(unittest.TestCase):
    def _bridge_fixture(self):
        return principals_text(
            principal_line(
                ident="self", kind="self", role="owner", name="Example Self",
                compartments="home|exec",
                emails="home:self@home.example.invalid",
                phones="home:+15559990002",
                handles="home:sharedhandle|home:only-home-handle",
                domains="exec:shared-domain.example.invalid",
                identifiers="home:id-self",
                accounts="home:github:self-acct",
                devices="home:laptop-shared",
                locations="home:denver-home",
                nameservers="home:ns1.shared-dns.example.invalid"),
            principal_line(
                ident="household", kind="household", role="family",
                name="Example Household", compartments="home",
                locations="home:denver-home"),
            principal_line(
                ident="side-org", kind="organization", role="owner",
                name="Example Side Org", compartments="side-project",
                phones="side-project:+15559990002",
                handles="side-project:sharedhandle",
                domains="side-project:shared-domain.example.invalid",
                devices="side-project:laptop-shared",
                nameservers="side-project:ns1.shared-dns.example.invalid"),
        )

    def test_graph_schema_edges_labels_and_queries(self):
        principals = parse_principals_csv(
            principals_text(SELF_ROW), "feeds/principals.csv")
        graph = build_graph(principals)
        kinds = {node["kind"] for node in graph.nodes.values()}
        self.assertEqual(kinds, {
            "principal", "compartment", "identity", "account",
            "domain", "device", "location"})
        edge = graph.edges[0]
        self.assertEqual(list(edge), [
            "id", "from", "to", "kind", "label", "source", "source_ref",
            "observed_at", "principal", "reason"])
        self.assertTrue(edge["id"].startswith("EDGE-"))
        self.assertEqual(edge["label"], OBSERVED)
        self.assertEqual(edge["source"], "principals.csv")
        self.assertEqual(edge["source_ref"], "feeds/principals.csv:2")
        self.assertEqual(edge["observed_at"], "2026-12-30T00:00:00Z")
        self.assertEqual(edge["principal"], "self")
        for item in graph.edges:
            self.assertIn(item["label"], ("OBSERVED", "CORRELATED", "INFERRED", "SIMULATED"))
            self.assertTrue(item["observed_at"])
            self.assertTrue(item["source_ref"].startswith("feeds/principals.csv:"))
        self.assertEqual(graph.compartments_of("principal:self"), ["exec", "home"])
        self.assertEqual(
            graph.compartments_of("identity:handle:self-home"), ["home"])
        values = graph.compartment_values("home")
        self.assertIn("identity:handle:self-home", values)
        self.assertIn("domain:home.example.invalid", values)
        self.assertIn("location:denver-home", values)
        self.assertEqual(graph.neighbors("principal:self", via_kind="has_compartment"),
                         ["compartment:exec", "compartment:home"])
        self.assertEqual(len(graph.nodes_of_kind("identity")), 8)
        self.assertEqual(graph.edges_for(kind="holds", label=OBSERVED),
                         sorted(graph.edges_for(kind="holds", label=OBSERVED),
                                key=lambda e: (e["from"], e["kind"], e["to"],
                                               e["source_ref"], e["id"])))
        self.assertEqual(graph.to_dict()["nodes"], graph.nodes_of_kind())
        self.assertEqual(build_graph(principals).to_dict(), graph.to_dict())

    def test_true_bridges_have_match_basis_and_evidence(self):
        principals = parse_principals_csv(
            self._bridge_fixture(), "feeds/principals.csv")
        graph = build_graph(principals)
        bridges = detect_bridges(graph)
        self.assertEqual([row["subtype"] for row in bridges],
                         ["device", "domain", "handle", "nameserver", "phone"])
        by_subtype = {row["subtype"]: row for row in bridges}
        handle = by_subtype["handle"]
        self.assertEqual(handle["value"], "sharedhandle")
        self.assertEqual(handle["compartments"], ["home", "side-project"])
        self.assertEqual(handle["principals"], ["self", "side-org"])
        self.assertEqual(handle["label"], CORRELATED)
        self.assertEqual(
            handle["basis"],
            "Shared handle declared in compartments home, side-project")
        self.assertEqual(len(handle["evidence"]), 2)
        self.assertEqual(
            [item["source_ref"] for item in handle["evidence"]],
            ["feeds/principals.csv:2", "feeds/principals.csv:4"])
        self.assertEqual(
            [item["compartment"] for item in handle["evidence"]],
            ["home", "side-project"])
        for item in handle["evidence"]:
            self.assertTrue(item["edge_id"].startswith("EDGE-"))
            self.assertEqual(item["source"], "principals.csv")
        self.assertEqual(
            by_subtype["nameserver"]["basis"],
            "Shared nameserver declared in compartments home, side-project")
        self.assertEqual(
            by_subtype["domain"]["compartments"], ["exec", "side-project"])
        self.assertEqual(
            by_subtype["phone"]["compartments"], ["home", "side-project"])
        self.assertEqual(
            by_subtype["device"]["compartments"], ["home", "side-project"])
        bridge_findings = graph.findings(CORRELATED)
        self.assertEqual(len(bridge_findings), 5)
        for node in bridge_findings:
            self.assertEqual(node["attributes"]["rule"], "compartment_bridge")

    def test_false_bridges_same_compartment_and_unique_values(self):
        text = principals_text(
            principal_line(
                ident="self", kind="self", role="owner", compartments="home",
                handles="home:self-handle", locations="home:denver-home"),
            principal_line(
                ident="household", kind="household", role="family",
                compartments="home", locations="home:denver-home"),
            principal_line(
                ident="org", kind="organization", role="owner",
                compartments="org", handles="org:org-handle"),
        )
        principals = parse_principals_csv(text, "feeds/principals.csv")
        graph = build_graph(principals)
        bridges = detect_bridges(graph)
        self.assertEqual(bridges, [])
        self.assertEqual(graph.findings(), [])

    def test_same_principal_two_compartments_is_a_bridge(self):
        text = principals_text(principal_line(
            ident="self", compartments="home|exec",
            emails="home:same@example.invalid|exec:same@example.invalid"))
        principals = parse_principals_csv(text, "feeds/principals.csv")
        graph = build_graph(principals)
        bridges = detect_bridges(graph)
        self.assertEqual(len(bridges), 1)
        self.assertEqual(bridges[0]["subtype"], "email")
        self.assertEqual(bridges[0]["compartments"], ["exec", "home"])
        self.assertEqual(bridges[0]["principals"], ["self"])

    def test_findings_are_not_bridge_targets(self):
        principals = parse_principals_csv(
            self._bridge_fixture(), "feeds/principals.csv")
        mobile = {
            "configured": True,
            "source_file": MOBILE_STORE,
            "catalog_matches": [{
                "id": "MC-x", "app": "app", "domain": "ads.example.invalid",
                "category": "ad-tech", "catalog_domain": "ads.example.invalid",
                "match": "exact", "note": "n", "source": "s",
                "contact_count": 1, "background": 1, "foreground": 0,
                "windows": ["2026-12-01"], "principals": ["self"],
                "compartments": ["home"], "first_ts": "2026-12-01T08:00:00Z",
                "last_ts": "2026-12-01T08:00:00Z", "first_line": 1,
                "basis": "test", "label": CORRELATED,
            }],
            "background_repeats": [],
        }
        graph = build_graph(principals, mobile, None)
        bridges = detect_bridges(graph)
        self.assertNotIn("finding", {row["node_kind"] for row in bridges})
        self.assertEqual(len(bridges), 5)
        self.assertIn("domain:ads.example.invalid",
                      [node["id"] for node in graph.nodes_of_kind("domain")
                       if "contacted" in node["roles"]])


class CatalogTests(unittest.TestCase):
    def test_catalog_validation_errors(self):
        cases = [
            ("category,domain,note,source\nbad,ads.example.invalid,note,src\n",
             "rtb.csv:2: category must be ad-tech, location-broker or telemetry"),
            ("category,domain,note,source\nad-tech,1.2.3.4,note,src\n",
             "rtb.csv:2: domain must be a domain name, not an IP address"),
            ("category,domain,note,source\nad-tech,x.example.invalid,note,src\n"
             "ad-tech,x.example.invalid,note,src\n",
             "rtb.csv:3: duplicate catalog domain: x.example.invalid"),
            ("category,domain,note,source\nad-tech,x.example.invalid,,src\n",
             "rtb.csv:2: note must be 1-240 characters"),
            ("category,domain,note,source\nad-tech,x.example.invalid,note,\n",
             "rtb.csv:2: source must be 1-64 characters"),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(FootprintError) as ctx:
                    parse_rtb_catalog_csv(text, "rtb.csv")
                self.assertEqual(str(ctx.exception), expected)

    def test_longest_catalog_match_exact_and_subdomain(self):
        catalog = parse_rtb_catalog_csv(catalog_text(
            ("ad-tech", "ads.example.invalid", "parent", "test"),
            ("telemetry", "sub.ads.example.invalid", "child", "test"),
        ), "rtb.csv")
        exact, kind = match_catalog("sub.ads.example.invalid", catalog)
        self.assertEqual((exact.category, exact.domain, kind),
                         ("telemetry", "sub.ads.example.invalid", "exact"))
        sub, kind = match_catalog("x.sub.ads.example.invalid", catalog)
        self.assertEqual((sub.category, sub.domain, kind),
                         ("telemetry", "sub.ads.example.invalid", "subdomain"))
        parent, kind = match_catalog("ads.example.invalid", catalog)
        self.assertEqual((parent.category, parent.domain, kind),
                         ("ad-tech", "ads.example.invalid", "exact"))
        none, kind = match_catalog("other.example.invalid", catalog)
        self.assertIsNone(none)
        self.assertEqual(kind, "")

    def test_seed_catalog_is_valid_and_marked_example(self):
        entries = load_rtb_catalog(REPO)
        self.assertEqual(len(entries), 4)
        self.assertEqual({entry.category for entry in entries}, set(RTB_CATEGORIES))
        self.assertTrue(all(entry.source == "seed-example" for entry in entries))


class MobileAnalyzerTests(unittest.TestCase):
    def _fixture(self):
        catalog = parse_rtb_catalog_csv(catalog_text(
            ("ad-tech", "ads.example.invalid", "ad seed", "test"),
            ("ad-tech", "tracker.example.invalid", "tracker seed", "test"),
            ("location-broker", "geo.example.invalid", "geo seed", "test"),
            ("telemetry", "metrics.example.invalid", "metrics seed", "test"),
        ), "rtb.csv")
        lines = [
            mobile_line({"ts": "2026-12-01T08:00:00Z", "app": "com.example.social",
                         "domain": "ads.example.invalid", "contact": "background",
                         "principal": "self", "compartment": "home",
                         "device": "laptop-home"}),
            mobile_line({"ts": "2026-12-01T09:00:00Z", "app": "com.example.social",
                         "domain": "ads.example.invalid", "contact": "foreground",
                         "principal": "self", "compartment": "home",
                         "device": "laptop-home"}),
            mobile_line({"ts": "2026-12-02T08:00:00Z", "app": "com.example.social",
                         "domain": "ads.example.invalid", "contact": "background",
                         "principal": "self", "compartment": "home",
                         "device": "laptop-home"}),
            mobile_line({"ts": "2026-12-02T10:00:00Z", "app": "com.example.news",
                         "domain": "cdn.ads.example.invalid", "contact": "background",
                         "principal": "self", "compartment": "exec"}),
            mobile_line({"ts": "2026-12-02T11:00:00Z", "app": "com.example.news",
                         "domain": "tracker.example.invalid", "contact": "background",
                         "principal": "self", "compartment": "exec"}),
            mobile_line({"ts": "2026-12-03T07:00:00Z", "app": "com.example.news",
                         "domain": "tracker.example.invalid", "contact": "background",
                         "principal": "self", "compartment": "exec"}),
            mobile_line({"ts": "2026-12-03T12:00:00Z", "app": "com.example.health",
                         "domain": "metrics.example.invalid", "contact": "foreground",
                         "principal": "self", "compartment": "home"}),
        ]
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        records = parse_mobile_ndjson("\n".join(lines) + "\n", "report.ndjson", principals)
        return records, catalog

    def test_counts_by_app_domain_category_and_window(self):
        records, catalog = self._fixture()
        report = analyze_mobile(records, catalog)
        self.assertEqual(report["api"], "watchpost-footprint-mobile/1")
        self.assertTrue(report["configured"])
        self.assertEqual(report["record_count"], 7)
        self.assertEqual(report["latest_ts"], "2026-12-03T12:00:00Z")
        by_app = {row["app"]: row for row in report["by_app"]}
        self.assertEqual(by_app["com.example.social"]["total"], 3)
        self.assertEqual(by_app["com.example.social"]["background"], 2)
        self.assertEqual(by_app["com.example.social"]["foreground"], 1)
        self.assertEqual(by_app["com.example.news"]["total"], 3)
        self.assertEqual(by_app["com.example.social"]["label"], OBSERVED)
        by_category = {row["category"]: row for row in report["by_category"]}
        self.assertEqual([row["category"] for row in report["by_category"]],
                         ["ad-tech", "telemetry"])
        self.assertEqual(by_category["ad-tech"]["contact_count"], 6)
        self.assertEqual(by_category["ad-tech"]["background"], 5)
        self.assertEqual(by_category["ad-tech"]["foreground"], 1)
        self.assertEqual(by_category["ad-tech"]["domains"],
                         ["ads.example.invalid", "cdn.ads.example.invalid",
                          "tracker.example.invalid"])
        self.assertEqual(by_category["ad-tech"]["windows"],
                         ["2026-12-01", "2026-12-02", "2026-12-03"])
        self.assertEqual(by_category["ad-tech"]["label"], CORRELATED)
        self.assertEqual(by_category["telemetry"]["contact_count"], 1)
        self.assertEqual(by_category["telemetry"]["label"], CORRELATED)
        windows = {row["window"]: row for row in report["windows"]}
        self.assertEqual(windows["2026-12-01"]["total"], 2)
        self.assertEqual(windows["2026-12-01"]["background"], 1)
        self.assertEqual(windows["2026-12-02"]["total"], 3)
        self.assertEqual(windows["2026-12-03"]["total"], 2)
        self.assertEqual(report["summary"]["background_contacts"], 5)
        self.assertEqual(report["summary"]["foreground_contacts"], 2)
        self.assertEqual(report["summary"]["catalog_matches"], 4)
        self.assertEqual(report["summary"]["catalog_contact_count"], 7)
        self.assertEqual(report["summary"]["catalog_domains"], 4)
        self.assertEqual(report["summary"]["background_repeats"], 2)

    def test_catalog_matches_and_repeated_background_are_labeled(self):
        records, catalog = self._fixture()
        report = analyze_mobile(records, catalog)
        matches = {(row["app"], row["domain"]): row
                   for row in report["catalog_matches"]}
        social = matches[("com.example.social", "ads.example.invalid")]
        self.assertEqual(social["category"], "ad-tech")
        self.assertEqual(social["match"], "exact")
        self.assertEqual(social["contact_count"], 3)
        self.assertEqual(social["background"], 2)
        self.assertEqual(social["label"], CORRELATED)
        self.assertEqual(
            social["basis"],
            "ads.example.invalid matches catalog domain ads.example.invalid "
            "(exact match) in category ad-tech")
        cdn = matches[("com.example.news", "cdn.ads.example.invalid")]
        self.assertEqual(cdn["match"], "subdomain")
        self.assertEqual(cdn["catalog_domain"], "ads.example.invalid")
        repeats = {(row["app"], row["domain"]): row
                   for row in report["background_repeats"]}
        self.assertEqual(sorted(repeats), [
            ("com.example.news", "tracker.example.invalid"),
            ("com.example.social", "ads.example.invalid"),
        ])
        social_repeat = repeats[("com.example.social", "ads.example.invalid")]
        self.assertEqual(social_repeat["background_count"], 2)
        self.assertEqual(social_repeat["window_count"], 2)
        self.assertEqual(social_repeat["windows"], ["2026-12-01", "2026-12-02"])
        self.assertEqual(social_repeat["label"], INFERRED)
        self.assertEqual(social_repeat["basis"],
                         "2 background contacts in 2 UTC-day windows")
        home_row = next(row for row in report["by_compartment"]
                        if row["principal"] == "self" and row["compartment"] == "home")
        self.assertEqual(home_row["categories"], ["ad-tech", "telemetry"])
        self.assertEqual(report["caveat"],
                         "Contact counts from a local iOS App Privacy Report "
                         "export. Catalog categories are declared matches, "
                         "not proof of tracking purpose or data sale.")

    def test_background_repeat_threshold_false_cases(self):
        catalog = parse_rtb_catalog_csv(catalog_text(
            ("ad-tech", "ads.example.invalid", "ad seed", "test")), "rtb.csv")
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        lines = [
            mobile_line({"ts": "2026-12-01T08:00:00Z", "app": "a",
                         "domain": "ads.example.invalid", "contact": "background",
                         "principal": "self", "compartment": "home"}),
            mobile_line({"ts": "2026-12-01T09:00:00Z", "app": "a",
                         "domain": "ads.example.invalid", "contact": "background",
                         "principal": "self", "compartment": "home"}),
            mobile_line({"ts": "2026-12-02T08:00:00Z", "app": "a",
                         "domain": "ads.example.invalid", "contact": "foreground",
                         "principal": "self", "compartment": "home"}),
        ]
        records = parse_mobile_ndjson("\n".join(lines), "report.ndjson", principals)
        report = analyze_mobile(records, catalog)
        self.assertEqual(report["background_repeats"], [])
        self.assertEqual(report["by_category"][0]["contact_count"], 3)
        self.assertEqual(report["background_repeats"], [])

    def test_mobile_parse_errors_include_file_and_line(self):
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        good = mobile_line({"ts": "2026-12-01T08:00:00Z", "app": "a",
                            "domain": "ads.example.invalid", "contact": "background",
                            "principal": "self", "compartment": "home"})
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(good + "\n{bad json\n", "report.ndjson", principals)
        self.assertEqual(str(ctx.exception), "report.ndjson:2: malformed JSON")
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson("[1,2]\n", "report.ndjson", principals)
        self.assertEqual(str(ctx.exception), "report.ndjson:1: record must be a JSON object")
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(json.dumps({"ts": "2026-12-01T08:00:00Z"}) + "\n",
                                "report.ndjson", principals)
        self.assertEqual(str(ctx.exception), "report.ndjson:1: missing field: app")
        bad_contact = {"ts": "2026-12-01T08:00:00Z", "app": "a",
                       "domain": "ads.example.invalid", "contact": "idle",
                       "principal": "self", "compartment": "home"}
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(mobile_line(bad_contact), "report.ndjson", principals)
        self.assertEqual(str(ctx.exception),
                         "report.ndjson:1: contact must be background or foreground")
        bad_domain = dict(bad_contact, contact="background", domain="not a domain")
        with self.assertRaises(FootprintError) as ctx:
            parse_mobile_ndjson(mobile_line(bad_domain), "report.ndjson", principals)
        self.assertTrue(str(ctx.exception).startswith("report.ndjson:1: domain"))

    def test_serialize_mobile_ndjson_sorted_roundtrip(self):
        records, _catalog = self._fixture()
        text = serialize_mobile_ndjson(records)
        lines = text.splitlines()
        self.assertEqual(len(lines), 7)
        first = json.loads(lines[0])
        self.assertEqual(first["ts"], "2026-12-01T08:00:00Z")
        self.assertEqual(first["domain"], "ads.example.invalid")
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        reparsed = parse_mobile_ndjson(text, "stored.ndjson", principals)
        self.assertEqual(len(reparsed), 7)
        self.assertEqual(
            [(r.ts, r.app, r.domain, r.contact, r.principal, r.compartment, r.device)
             for r in reparsed],
            [(r.ts, r.app, r.domain, r.contact, r.principal, r.compartment, r.device)
             for r in sorted(records, key=lambda item: (
                 item.ts, item.principal, item.compartment, item.app,
                 item.domain, item.contact, item.device))])


class PurchasesAnalyzerTests(unittest.TestCase):
    def _rules(self):
        return parse_mcc_rules_csv(rules_text(
            ("5411", "Grocery stores", "household", "seed", "test"),
            ("5912", "Drug stores", "health", "seed", "test"),
            ("5541", "Service stations", "travel", "seed", "test"),
            ("7011", "Lodging", "travel", "seed", "test"),
            ("5732", "Electronics stores", "security-stack", "seed", "test"),
            ("5812", "Eating places", "dining", "seed", "test"),
        ), "mcc.csv")

    def _rows(self):
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        rows = [
            ["2026-12-01T08:00:00Z", "40.00", "USD", "5541", "Example Fuel",
             "denver", "self", "home", "test"],
            ["2026-12-03T18:00:00Z", "120.50", "USD", "7011", "Example Lodge",
             "boulder", "self", "home", "test"],
            ["2026-12-07T08:00:00Z", "30.00", "USD", "5541", "Example Fuel",
             "denver", "self", "home", "test"],
            ["2027-01-01T09:00:00Z", "25.00", "USD", "5912", "Example Pharmacy",
             "denver", "self", "home", "test"],
            ["2027-01-08T09:00:00Z", "25.00", "USD", "5912", "Example Pharmacy",
             "denver", "self", "home", "test"],
            ["2027-01-15T09:00:00Z", "25.00", "USD", "5912", "Example Pharmacy",
             "denver", "self", "home", "test"],
            ["2027-02-01T10:00:00Z", "15.00", "USD", "5411", "Example Market",
             "denver", "self", "home", "test"],
            ["2027-02-02T10:00:00Z", "15.00", "USD", "5411", "Example Market",
             "denver", "self", "home", "test"],
            ["2027-02-03T10:00:00Z", "15.00", "USD", "5411", "Example Market",
             "denver", "self", "home", "test"],
            ["2027-03-01T10:00:00Z", "30.00", "USD", "5912", "Example Clinic",
             "denver", "self", "home", "test"],
            ["2027-03-11T10:00:00Z", "30.00", "USD", "5912", "Example Clinic",
             "denver", "self", "home", "test"],
            ["2027-05-15T10:00:00Z", "30.00", "USD", "5912", "Example Clinic",
             "denver", "self", "home", "test"],
            ["2027-02-10T12:00:00Z", "99.99", "USD", "5732",
             "WPSENTINEL-MERCHANT-7f3a", "wpsentinel-place-7f3a", "self", "exec", "test"],
            ["2027-05-01T10:00:00Z", "5.00", "USD", "9999", "Unknown Shop",
             "denver", "self", "home", "test"],
        ]
        text = purchase_csv_text(*rows)
        return parse_purchases_csv(text, "purchases.csv", principals)

    def test_analyzer_rules_and_labels(self):
        rows = self._rows()
        rules = self._rules()
        report = analyze_purchases(rows, rules)
        self.assertEqual(report["api"], "watchpost-footprint-purchases/1")
        self.assertEqual(report["row_count"], 14)
        summary = report["summary"]
        self.assertEqual(summary["rows"], 14)
        self.assertEqual(summary["matched_rows"], 13)
        self.assertEqual(summary["unmatched_mcc"], 1)
        self.assertEqual(summary["travel_windows"], 1)
        self.assertEqual(summary["household_health_cadences"], 1)
        self.assertEqual(summary["security_stack_purchases"], 1)
        self.assertEqual(summary["observations"], 3)
        self.assertEqual(summary["currencies"], ["USD"])
        self.assertEqual([row["rule"] for row in report["observations"]],
                         ["travel_window", "household_health_cadence",
                          "security_stack_purchase"])
        self.assertTrue(all(row["label"] == INFERRED
                            for row in report["observations"]))
        travel = report["observations"][0]
        self.assertEqual(travel["start_ts"], "2026-12-01T08:00:00Z")
        self.assertEqual(travel["end_ts"], "2026-12-03T18:00:00Z")
        self.assertEqual(travel["days"], ["2026-12-01", "2026-12-03"])
        self.assertEqual(travel["purchase_count"], 2)
        self.assertEqual(travel["locations"], ["boulder", "denver"])
        self.assertEqual(travel["basis"],
                         "2 travel-tagged purchases across 2 UTC days with gaps at most 2 days")
        cadence = report["observations"][1]
        self.assertEqual(cadence["group"], "health")
        self.assertEqual(cadence["merchant"], "Example Pharmacy")
        self.assertEqual(cadence["date_count"], 3)
        self.assertEqual(cadence["purchase_count"], 3)
        self.assertEqual(cadence["gaps_days"], [7, 7])
        self.assertEqual(cadence["basis"],
                         "3 health purchases at one merchant on 3 UTC dates with gaps 7, 7 days")
        security = report["observations"][2]
        self.assertEqual(security["merchant"], "WPSENTINEL-MERCHANT-7f3a")
        self.assertEqual(security["mcc"], "5732")
        self.assertEqual(security["location"], "wpsentinel-place-7f3a")
        self.assertEqual(security["label"], INFERRED)
        self.assertEqual(security["basis"],
                         "MCC 5732 has tag security-stack in feeds/mcc_rules.csv")
        security_row = next(row for row in report["rows"]
                            if row["mcc"] == "5732")
        self.assertEqual(security_row["amount"], "99.99")
        self.assertEqual(security_row["merchant"], "WPSENTINEL-MERCHANT-7f3a")
        self.assertEqual(security_row["label"], OBSERVED)
        self.assertEqual(report["caveat"],
                         "Derived from local purchase records with fixed MCC "
                         "and temporal rules. No currency conversion, no "
                         "financial advice, no probability claim.")

    def test_temporal_rule_false_cases(self):
        rows = self._rows()
        rules = self._rules()
        report = analyze_purchases(rows, rules)
        rules_seen = [row["rule"] for row in report["observations"]]
        self.assertEqual(rules_seen.count("household_health_cadence"), 1)
        self.assertNotIn("Example Market", json.dumps(report["observations"]))
        self.assertNotIn("Example Clinic", json.dumps(report["observations"]))

    def test_ofx_like_parser_accepts_defined_subset(self):
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        text = (
            "OFXHEADER:100\n<OFX>\n<BANKMSGSRSV1><STMTTRNRS><STMTRS>\n"
            "<CURDEF>EUR\n<BANKTRANLIST>\n"
            "<STMTTRN>\n<TRNTYPE>DEBIT\n<DTPOSTED>20261201123000\n"
            "<TRNAMT>-12.50\n<FITID>1\n<NAME>Example Cafe\n"
            "<MCC>5812\n<LOCATION>denver\n<PRINCIPAL>self\n"
            "<COMPARTMENT>exec\n</STMTTRN>\n"
            "<STMTTRN>\n<DTPOSTED>20261202\n<TRNAMT>8.00\n<NAME>Example Shop\n"
            "<MCC>5411\n<CURRENCY>USD\n<PRINCIPAL>self\n<COMPARTMENT>home\n"
            "</STMTTRN>\n</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>\n"
        )
        rows = parse_ofx_purchases(text, "statement.ofx", principals)
        self.assertEqual(len(rows), 2)
        first, second = rows
        self.assertEqual(first.ts, "2026-12-01T12:30:00Z")
        self.assertEqual(first.amount, "-12.50")
        self.assertEqual(first.currency, "EUR")
        self.assertEqual(first.mcc, "5812")
        self.assertEqual(first.merchant, "Example Cafe")
        self.assertEqual(first.location, "denver")
        self.assertEqual(first.source, "ofx")
        second_ts = "2026-12-02T00:00:00Z"
        self.assertEqual(second.ts, second_ts)
        self.assertEqual(second.currency, "USD")
        auto = parse_purchases_text(text, "statement.ofx", principals)
        self.assertEqual(len(auto), 2)

    def test_purchase_parse_errors_include_file_and_line(self):
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        base = ["2026-12-01", "10.00", "USD", "5411", "Example Market", "denver",
                "self", "home", "test"]
        bad_cases = [
            (base[:1] + ["10,00"] + base[2:], "statement.csv:2: invalid amount; use a plain decimal string without symbols"),
            (base[:2] + ["usd1"] + base[3:], "statement.csv:2: currency must be a 3-letter code"),
            (base[:3] + ["54"] + base[4:], "statement.csv:2: mcc must be 4 digits"),
            (base[:4] + [""] + base[5:], "statement.csv:2: merchant is required"),
            (base[:5] + ["not a slug"] + base[6:], "statement.csv:2: invalid location id"),
        ]
        for row, expected in bad_cases:
            with self.subTest(expected=expected):
                with self.assertRaises(FootprintError) as ctx:
                    parse_purchases_csv(purchase_csv_text(row), "statement.csv", principals)
                self.assertEqual(str(ctx.exception), expected)
        with self.assertRaises(FootprintError) as ctx:
            parse_purchases_csv("ts,amount\n", "statement.csv", principals)
        self.assertEqual(str(ctx.exception),
                         "statement.csv:1: invalid purchases header; expected "
                         "ts,amount,currency,mcc,merchant,location,principal,"
                         "compartment,source")
        with self.assertRaises(FootprintError) as ctx:
            parse_ofx_purchases("<STMTTRN><TRNAMT>1</STMTTRN>", "bad.ofx", principals)
        self.assertTrue(str(ctx.exception).startswith("bad.ofx:1: missing OFX tag: DTPOSTED"),
                        str(ctx.exception))
        with self.assertRaises(FootprintError) as ctx:
            parse_ofx_purchases("<STMTTRN>broken", "bad.ofx", principals)
        self.assertEqual(str(ctx.exception), "bad.ofx:1: malformed OFX transaction block")
        no_currency = (
            "<STMTTRN>\n<DTPOSTED>20261201\n<TRNAMT>1.00\n<NAME>Shop\n"
            "<MCC>5411\n<PRINCIPAL>self\n<COMPARTMENT>home\n</STMTTRN>"
        )
        with self.assertRaises(FootprintError) as ctx:
            parse_ofx_purchases(no_currency, "bad.ofx", principals)
        self.assertIn("bad.ofx:1: missing OFX currency", str(ctx.exception))
        bad_date = no_currency.replace("20261201", "2026X101").replace(
            "<COMPARTMENT>home", "<CURRENCY>USD\n<COMPARTMENT>home")
        with self.assertRaises(FootprintError) as ctx:
            parse_ofx_purchases(bad_date, "bad.ofx", principals)
        self.assertEqual(str(ctx.exception),
                         "bad.ofx:2: invalid DTPOSTED; use YYYYMMDD or YYYYMMDDHHMMSS")

    def test_mcc_rules_validation_and_seed(self):
        cases = [
            ("mcc,label,tags,note,source\n54,Grocery,household,note,src\n",
             "mcc.csv:2: mcc must be 4 digits"),
            ("mcc,label,tags,note,source\n5411,Grocery,household,note,src\n"
             "5411,Grocery,household,note,src\n",
             "mcc.csv:3: duplicate mcc: 5411"),
            ("mcc,label,tags,note,source\n5411,Grocery,madeup,note,src\n",
             "mcc.csv:2: invalid mcc tag: madeup"),
            ("mcc,label,tags,note,source\n5411,Grocery,,note,src\n",
             "mcc.csv:2: tags must not be empty"),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(FootprintError) as ctx:
                    parse_mcc_rules_csv(text, "mcc.csv")
                self.assertEqual(str(ctx.exception), expected)
        rules = load_mcc_rules(REPO)
        self.assertEqual(len(rules), 7)
        self.assertTrue(all(rule.source == "seed-example" for rule in rules))
        self.assertTrue(all(set(rule.tags) <= set(MCC_TAGS) for rule in rules))

    def test_serialize_purchase_rows_roundtrip(self):
        rows = self._rows()
        text = serialize_purchases_csv(rows)
        first = text.splitlines()[0]
        self.assertEqual(first, "ts,amount,currency,mcc,merchant,location,"
                                "principal,compartment,source")
        principals = parse_principals_csv(principals_text(SELF_ROW), "feeds/principals.csv")
        reparsed = parse_purchases_csv(text, "stored.csv", principals)
        self.assertEqual(len(reparsed), len(rows))
        self.assertEqual(
            {(r.ts, r.amount, r.currency, r.mcc, r.merchant, r.location,
              r.principal, r.compartment)
             for r in reparsed},
            {(r.ts, r.amount, r.currency, r.mcc, r.merchant, r.location,
              r.principal, r.compartment)
             for r in rows})


class LensTests(unittest.TestCase):
    def _root(self, tmp):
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
            ["2026-12-20T09:00:00Z", "99.99", "USD", "5732", "Example Electronics",
             "denver", "self", "home", "test"],
        )
        return make_root(tmp, principals, catalog, rules, mobile, purchases)

    def test_five_lenses_have_scope_authority_limits_and_observations(self):
        self.assertEqual([lens["id"] for lens in LENSES], [
            "opportunistic_doxxer", "commercial_broker_adint",
            "legal_custodianship", "foreign_intelligence", "executive_opsec"])
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            report = build_report(root, now="2026-12-30T12:00:00Z")
            lenses = report["lenses"]
            self.assertEqual([lens["id"] for lens in lenses],
                             [lens["id"] for lens in LENSES])
            for lens in lenses:
                self.assertTrue(lens["scope"])
                self.assertTrue(lens["authority"])
                self.assertTrue(lens["limits"])
                self.assertEqual(lens["observation_count"],
                                 len(lens["observations"]))
                for obs in lens["observations"]:
                    self.assertEqual(obs["lens"], lens["id"])
                    self.assertIn(obs["label"],
                                  ("OBSERVED", "CORRELATED", "INFERRED", "SIMULATED"))
                    self.assertTrue(obs["id"].startswith("OBS-"))
                    self.assertTrue(obs["evidence"])
                    self.assertTrue(obs["summary"])
                    self.assertTrue(obs["basis"])
            counts = {lens["id"]: lens["observation_count"] for lens in lenses}
            self.assertEqual(counts, {
                "opportunistic_doxxer": 5,
                "commercial_broker_adint": 5,
                "legal_custodianship": 7,
                "foreign_intelligence": 6,
                "executive_opsec": 7,
            })
            self.assertEqual(report["summary"]["lens_observations"], 30)
            evaluated_again = evaluate_lenses(
                build_graph(load_principals(root),
                            report["mobile"], report["purchases"]),
                report["bridges"], report["mobile"], report["purchases"])
            self.assertEqual(evaluated_again, lenses)

    def test_specific_lens_observation_text_and_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            report = build_report(root, now="2026-12-30T12:00:00Z")
            lenses = {lens["id"]: lens for lens in report["lenses"]}
            doxxer = lenses["opportunistic_doxxer"]
            handle_obs = next(obs for obs in doxxer["observations"]
                              if obs["rule"] == "reused_handle")
            self.assertEqual(handle_obs["label"], CORRELATED)
            self.assertEqual(handle_obs["title"], "Reused public handle")
            self.assertEqual(
                handle_obs["summary"],
                "A public handle is declared in 2 compartments: home, side-project.")
            self.assertEqual(handle_obs["basis"],
                             "Shared handle declared in compartments home, side-project")
            commercial = lenses["commercial_broker_adint"]
            cat_obs = next(obs for obs in commercial["observations"]
                           if obs["rule"] == "catalog_category_contacts"
                           and "ad-tech" in obs["summary"])
            self.assertEqual(cat_obs["label"], CORRELATED)
            self.assertEqual(
                cat_obs["summary"],
                "Declared catalog category ad-tech matched 1 domains across 3 contacts.")
            bg = next(obs for obs in commercial["observations"]
                      if obs["rule"] == "background_contact_repeats")
            self.assertEqual(bg["label"], INFERRED)
            self.assertEqual(bg["summary"],
                             "An app/domain pair shows 2 background contacts in 2 UTC-day windows.")
            travel = next(obs for obs in commercial["observations"]
                          if obs["rule"] == "travel_trail_windows")
            self.assertEqual(travel["label"], INFERRED)
            self.assertEqual(
                travel["summary"],
                "Travel-tagged MCC purchases span 2 UTC days with 2 records in compartment home.")
            cadence = next(obs for obs in commercial["observations"]
                           if obs["rule"] == "purchase_cadence_signal")
            self.assertEqual(cadence["label"], INFERRED)
            self.assertEqual(
                cadence["summary"],
                "Recurring health purchases at one merchant span 3 UTC dates in compartment home.")
            legal = lenses["legal_custodianship"]
            ns_obs = next(obs for obs in legal["observations"]
                          if obs["rule"] == "shared_nameserver")
            self.assertEqual(ns_obs["summary"],
                             "A nameserver host is declared in 2 compartments: home, side-project.")
            self.assertEqual(ns_obs["label"], CORRELATED)
            foreign = lenses["foreign_intelligence"]
            telemetry = next(obs for obs in foreign["observations"]
                             if obs["rule"] == "telemetry_location_contacts")
            self.assertEqual(
                telemetry["summary"],
                "Declared catalog category telemetry matched 1 domains across 1 contacts.")
            executive = lenses["executive_opsec"]
            exec_bridge = next(obs for obs in executive["observations"]
                               if obs["rule"] == "executive_principal_bridge")
            self.assertEqual(exec_bridge["label"], CORRELATED)
            self.assertEqual(
                exec_bridge["summary"],
                "Shared phone links compartments exec-org, home with 1 executive principals.")
            security_obs = next(obs for obs in executive["observations"]
                                if obs["rule"] == "security_stack_purchase")
            self.assertEqual(security_obs["label"], INFERRED)
            self.assertEqual(
                security_obs["summary"],
                "A security-stack MCC purchase appears in compartment home on "
                "2026-12-20T09:00:00Z.")

    def test_empty_graph_returns_zero_lens_observations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, principals_text(principal_line()))
            report = build_report(root, now="2026-12-30T12:00:00Z")
            self.assertEqual(report["bridges"], [])
            self.assertEqual([lens["observation_count"] for lens in report["lenses"]],
                             [0, 0, 0, 0, 0])
            for lens in report["lenses"]:
                self.assertTrue(lens["scope"])
                self.assertTrue(lens["authority"])


class ShareableIsolationTests(unittest.TestCase):
    def _root(self, tmp):
        principals = principals_text(principal_line(
            ident="self", kind="self", role="owner",
            name="WPSENTINEL-NAME-7f3a", compartments="home|exec",
            emails="home:WPSENTINEL-EMAIL-7f3a@home.example.invalid",
            phones="home:+15559990001",
            handles="home:wpsentinel-handle-7f3a",
            domains="home:wpsentinel-domain.example.invalid",
            identifiers="home:wpsentinel-ident-7f3a",
            accounts="home:github:wpsentinel-account-7f3a",
            devices="home:wpsentinel-device-7f3a",
            locations="home:wpsentinel-location-7f3a",
            nameservers="home:ns-wpsentinel.example.invalid",
            consent_source="WPSENTINEL-CONSENT-7f3a"))
        catalog = catalog_text(
            ("ad-tech", "wpsentinel-ad.example.invalid",
             "WPSENTINEL-NOTE-7f3a", "seed-example"))
        rules = rules_text(
            ("5732", "WPSENTINEL-LABEL-7f3a", "security-stack",
             "WPSENTINEL-RULE-NOTE-7f3a", "seed-example"))
        mobile = mobile_line({
            "ts": "2026-12-01T08:00:00Z", "app": "WPSENTINEL-APP-7f3a",
            "domain": "wpsentinel-ad.example.invalid",
            "contact": "background", "principal": "self",
            "compartment": "home", "device": "wpsentinel-device-7f3a",
        }) + "\n"
        purchases = purchase_csv_text(
            ["2026-12-01T08:00:00Z", "9876.54", "USD", "5732",
             "WPSENTINEL-MERCHANT-7f3a", "wpsentinel-place-7f3a",
             "self", "home", "test"])
        return make_root(tmp, principals, catalog, rules, mobile, purchases)

    def test_shareable_summary_allowlist_and_sentinel_exclusion(self):
        sentinels = [
            "WPSENTINEL-NAME-7f3a",
            "wpsentinel-email-7f3a@home.example.invalid",
            "+15559990001",
            "wpsentinel-handle-7f3a",
            "wpsentinel-domain.example.invalid",
            "wpsentinel-ident-7f3a",
            "wpsentinel-account-7f3a",
            "wpsentinel-device-7f3a",
            "wpsentinel-location-7f3a",
            "ns-wpsentinel.example.invalid",
            "WPSENTINEL-CONSENT-7f3a",
            "WPSENTINEL-NOTE-7f3a",
            "WPSENTINEL-LABEL-7f3a",
            "WPSENTINEL-APP-7f3a",
            "wpsentinel-ad.example.invalid",
            "WPSENTINEL-MERCHANT-7f3a",
            "9876.54",
            "wpsentinel-place-7f3a",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            report = build_report(root, now="2026-12-30T12:00:00Z")
            local_text = json.dumps(report)
            for sentinel in sentinels:
                self.assertIn(sentinel, local_text, sentinel)
            shareable = report["shareable"]
            self.assertEqual(list(shareable), [
                "api", "generated_at", "counts", "nodes_by_kind",
                "bridge_by_subtype", "mobile_categories", "purchase_rules",
                "lens_by_id", "caveat"])
            self.assertEqual(shareable["api"], "watchpost-footprint-shareable/1")
            self.assertEqual(list(shareable["counts"]), [
                "principals", "compartments", "nodes", "edges", "findings",
                "bridges", "mobile_contacts", "mobile_catalog_matches",
                "mobile_background_repeats", "purchase_rows",
                "purchase_observations", "lens_observations"])
            self.assertEqual(shareable["counts"]["principals"], 1)
            self.assertEqual(shareable["counts"]["mobile_contacts"], 1)
            self.assertEqual(shareable["counts"]["mobile_catalog_matches"], 1)
            self.assertEqual(shareable["counts"]["purchase_rows"], 1)
            self.assertEqual(shareable["counts"]["purchase_observations"], 1)
            self.assertEqual(shareable["mobile_categories"], {"ad-tech": 1})
            self.assertEqual(shareable["purchase_rules"], {
                "travel_window": 0,
                "household_health_cadence": 0,
                "security_stack_purchase": 1,
            })
            self.assertEqual(shareable_summary(report), shareable)
            shareable_text = json.dumps(shareable)
            for sentinel in sentinels + ["WPSENTINEL-RULE-NOTE-7f3a"]:
                self.assertNotIn(sentinel, shareable_text, sentinel)

    def test_summary_cli_never_prints_sentinels(self):
        sentinels = [
            "WPSENTINEL-NAME-7f3a", "WPSENTINEL-EMAIL-7f3a",
            "+15559990001", "wpsentinel-handle-7f3a",
            "wpsentinel-domain.example.invalid", "wpsentinel-ident-7f3a",
            "wpsentinel-account-7f3a", "wpsentinel-device-7f3a",
            "wpsentinel-location-7f3a", "WPSENTINEL-MERCHANT-7f3a",
            "9876.54", "WPSENTINEL-APP-7f3a", "wpsentinel-ad.example.invalid",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            for extra in ([], ["--json"]):
                res = subprocess.run(
                    [sys.executable, str(REPO / "tools" / "footprint.py"),
                     "summary", "--root", str(root), "--now",
                     "2026-12-30T12:00:00Z", *extra],
                    capture_output=True, text=True, cwd=str(REPO))
                self.assertEqual(res.returncode, 0, res.stderr)
                for sentinel in sentinels:
                    self.assertNotIn(sentinel, res.stdout, sentinel)
                    self.assertNotIn(sentinel, res.stderr, sentinel)


class CLITests(unittest.TestCase):
    def _run(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / "footprint.py"), *args],
            capture_output=True, text=True, cwd=str(REPO))

    def test_import_validate_report_lenses_summary_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp,
                principals_text(SELF_ROW),
                catalog_text(("ad-tech", "ads.example.invalid", "seed", "test")),
                rules_text(("5732", "Electronics stores", "security-stack",
                            "seed", "test")),
            )
            mobile_src = Path(tmp) / "report.ndjson"
            mobile_src.write_text(
                mobile_line({"ts": "2026-12-01T08:00:00Z",
                             "app": "WPSENTINEL-APP-7f3a",
                             "domain": "ads.example.invalid",
                             "contact": "background", "principal": "self",
                             "compartment": "home", "device": "laptop-home"})
                + "\n"
                + mobile_line({"ts": "2026-12-02T08:00:00Z",
                               "app": "WPSENTINEL-APP-7f3a",
                               "domain": "ads.example.invalid",
                               "contact": "background", "principal": "self",
                               "compartment": "home", "device": "laptop-home"})
                + "\n",
                encoding="utf-8")
            purchases_src = Path(tmp) / "statement.csv"
            purchases_src.write_text(
                purchase_csv_text(
                    ["2026-12-01T08:00:00Z", "40.00", "USD", "5732",
                     "WPSENTINEL-MERCHANT-7f3a", "denver", "self", "home", "test"]),
                encoding="utf-8")

            res = self._run("import-mobile", "--root", str(root),
                            "--file", str(mobile_src), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            payload = json.loads(res.stdout)
            self.assertEqual(payload, {
                "stored": MOBILE_STORE, "records": 2, "apps": 1, "domains": 1})
            self.assertNotIn("WPSENTINEL-APP-7f3a", res.stdout)
            self.assertTrue((root / MOBILE_STORE).exists())
            self.assertGreater((root / MOBILE_STORE).stat().st_size, 0)

            res = self._run("import-purchases", "--root", str(root),
                            "--file", str(purchases_src), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(json.loads(res.stdout), {
                "stored": PURCHASE_STORE, "rows": 1})
            self.assertNotIn("WPSENTINEL-MERCHANT-7f3a", res.stdout)
            stored = (root / PURCHASE_STORE).read_text(encoding="utf-8")
            self.assertTrue(stored.startswith(
                "ts,amount,currency,mcc,merchant,location,principal,compartment,source\n"))

            res = self._run("validate", "--root", str(root), "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            counts = json.loads(res.stdout)
            self.assertEqual(counts["principals"], 1)
            self.assertEqual(counts["rtb_catalog"], 1)
            self.assertEqual(counts["mcc_rules"], 1)
            self.assertTrue(counts["mobile_configured"])
            self.assertEqual(counts["mobile_records"], 2)
            self.assertTrue(counts["purchases_configured"])
            self.assertEqual(counts["purchase_rows"], 1)

            res = self._run("report", "--root", str(root), "--now",
                            "2026-12-30T12:00:00Z", "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            report = json.loads(res.stdout)
            self.assertEqual(report["api"], FOOTPRINT_API)
            self.assertEqual(report["generated_at"], "2026-12-30T12:00:00Z")
            self.assertEqual(report["summary"]["principals"], 1)
            self.assertEqual(report["summary"]["mobile_contacts"], 2)
            self.assertEqual(report["summary"]["mobile_catalog_matches"], 1)
            self.assertEqual(report["summary"]["mobile_background_repeats"], 1)
            self.assertEqual(report["summary"]["purchase_observations"], 1)
            self.assertEqual(report["summary"]["bridges"], 0)
            self.assertEqual(report["purchases"]["rows"][0]["amount"], "40.00")
            self.assertEqual(len(report["lenses"]), 5)

            res = self._run("lenses", "--root", str(root), "--now",
                            "2026-12-30T12:00:00Z", "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            lens_doc = json.loads(res.stdout)
            self.assertNotIn("WPSENTINEL-APP-7f3a", res.stdout)
            self.assertNotIn("WPSENTINEL-MERCHANT-7f3a", res.stdout)
            self.assertEqual(lens_doc["api"], "watchpost-footprint-lenses/1")
            self.assertEqual([lens["id"] for lens in lens_doc["lenses"]],
                             [lens["id"] for lens in LENSES])
            commercial = next(lens for lens in lens_doc["lenses"]
                              if lens["id"] == "commercial_broker_adint")
            self.assertGreater(commercial["observation_count"], 0)

            res = self._run("summary", "--root", str(root), "--now",
                            "2026-12-30T12:00:00Z", "--json")
            self.assertEqual(res.returncode, 0, res.stderr)
            shareable = json.loads(res.stdout)
            self.assertEqual(shareable, report["shareable"])
            for sentinel in ("WPSENTINEL-APP-7f3a", "WPSENTINEL-MERCHANT-7f3a",
                             "40.00"):
                self.assertNotIn(sentinel, res.stdout)

            res = self._run("validate", "--root", str(root))
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("principals: 1", res.stdout)
            self.assertIn("mobile: configured records=2", res.stdout)

    def test_cli_errors_are_clean_lines_with_exit_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp,
                HEADER + "\n" + principal_line(consent="denied") + "\n")
            res = self._run("validate", "--root", str(root))
            self.assertEqual(res.returncode, 1)
            self.assertEqual(res.stdout, "")
            self.assertTrue(res.stderr.startswith(
                "footprint: error: feeds/principals.csv:2: consent must be granted"),
                res.stderr)
            self.assertNotIn("Traceback", res.stderr)

        with tempfile.TemporaryDirectory() as tmp2:
            valid_root = make_root(tmp2, principals_text(SELF_ROW))
            bad_mobile = Path(tmp2) / "bad.ndjson"
            bad_mobile.write_text(
                mobile_line({"ts": "2026-12-01T08:00:00Z", "app": "a",
                             "domain": "ads.example.invalid",
                             "contact": "background", "principal": "self",
                             "compartment": "home"})
                + "\n{bad\n", encoding="utf-8")
            res = self._run("import-mobile", "--root", str(valid_root),
                            "--file", str(bad_mobile))
            self.assertEqual(res.returncode, 1)
            self.assertIn("footprint: error:", res.stderr)
            self.assertIn(":2: malformed JSON", res.stderr)
            self.assertNotIn("Traceback", res.stderr)
            self.assertFalse((valid_root / MOBILE_STORE).exists())

            missing = Path(tmp2) / "missing.csv"
            res = self._run("import-purchases", "--root", str(valid_root),
                            "--file", str(missing))
            self.assertEqual(res.returncode, 1)
            self.assertIn("footprint: error:", res.stderr)
            self.assertIn("cannot read file", res.stderr)
            self.assertNotIn("Traceback", res.stderr)

            bad_ofx = Path(tmp2) / "bad.ofx"
            bad_ofx.write_text("<STMTTRN>broken", encoding="utf-8")
            res = self._run("import-purchases", "--root", str(valid_root),
                            "--file", str(bad_ofx))
            self.assertEqual(res.returncode, 1)
            self.assertIn("footprint: error:", res.stderr)
            self.assertIn("malformed OFX transaction block", res.stderr)
            self.assertNotIn("Traceback", res.stderr)

            res = self._run("report", "--root", str(valid_root), "--now", "bad-time")
            self.assertEqual(res.returncode, 1)
            self.assertIn("footprint: error: now: invalid timestamp", res.stderr)
            self.assertNotIn("Traceback", res.stderr)

            res = self._run("report", "--bogus")
            self.assertEqual(res.returncode, 2)

    def test_repo_seeds_validate_cleanly(self):
        counts = validate_footprint(REPO)
        self.assertEqual(counts, {
            "principals": 3,
            "compartments": 3,
            "rtb_catalog": 4,
            "mcc_rules": 7,
            "mobile_configured": False,
            "mobile_records": 0,
            "purchases_configured": False,
            "purchase_rows": 0,
        })
        report = build_report(REPO, now="2026-12-30T12:00:00Z")
        self.assertEqual(report["bridges"], [])
        self.assertEqual(report["summary"]["nodes"], 35)
        self.assertEqual(report["summary"]["edges"], 34)


if __name__ == "__main__":
    unittest.main()
