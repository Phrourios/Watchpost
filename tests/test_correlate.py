"""Intelligence correlation tests."""

from __future__ import annotations

import unittest
from types import SimpleNamespace

from watchpost.correlate import by_asset, by_event, correlate
from watchpost.normalize import normalize_record

RECORD_KEYS = {
    "asset_id",
    "event_id",
    "rule",
    "classification",
    "confidence",
    "evidence",
    "title",
    "ts",
    "hot",
    "category",
    "source",
    "prov",
}


def make_asset(asset_id="asset-1", **overrides):
    fields = {
        "id": asset_id,
        "name": "",
        "kind": "server",
        "criticality": "high",
        "owner": "ops",
        "location": "lab",
        "software": [],
        "packages": [],
        "cpes": [],
        "asns": [],
        "indicators": [],
        "tags": [],
        "cves": [],
        "source": "inventory",
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def make_inventory(*assets):
    return SimpleNamespace(assets={asset.id: asset for asset in assets})


def make_event(event_id="evt-1", **overrides):
    event = {
        "id": event_id,
        "ts": "2026-12-23T10:00:00Z",
        "source": "feed-a",
        "domain": "cyber",
        "category": "news",
        "title": "Example title",
        "body": "",
        "tags": [],
        "entities": [],
        "ll": None,
        "hot": 42,
        "confidence": 0.5,
        "priv": False,
        "prov": {
            "collector": "rss",
            "run_id": "run-1",
            "fetched_at": "2026-12-23T10:00:00Z",
            "raw_ref": "raw/1",
        },
    }
    event.update(overrides)
    return event


class CveRuleTests(unittest.TestCase):
    def test_matches_title_body_tags_and_entities(self):
        asset = make_asset("asset-cve", cves=["CVE-2024-1234"])
        events = [
            make_event("evt-title", title="Patch CVE-2024-1234 now"),
            make_event("evt-body", body="details: cve-2024-1234."),
            make_event("evt-tags", tags=["CVE-2024-1234"]),
            make_event("evt-entities", entities=["prefix CVE-2024-1234 suffix"]),
        ]
        records = correlate(make_inventory(asset), events)
        self.assertEqual(len(records), 4)
        for record in records:
            self.assertEqual(record["rule"], "cve_explicit")
            self.assertEqual(record["confidence"], 0.95)
            self.assertEqual(record["classification"], "CORRELATED")
            self.assertIn("CVE-2024-1234", record["evidence"])

    def test_boundary_and_invalid_cve_entries(self):
        asset = make_asset(
            "asset-cve",
            cves=["CVE-2024-1234", "CVE-2024-123", "CVE-24-1234", "bad", "CVE-2024-1234-extra"],
        )
        event = make_event(
            "evt-bad",
            title="XCVE-2024-1234 CVE-2024-1234X CVE-2024-12345 CVE-2024-123",
        )
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_multiple_cves_are_sorted_in_evidence(self):
        asset = make_asset("asset-cve", cves=["CVE-2024-2222", "CVE-2024-1111"])
        event = make_event("evt-multi", title="CVE-2024-2222 and CVE-2024-1111")
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        evidence = records[0]["evidence"]
        self.assertIn("CVE-2024-1111", evidence)
        self.assertIn("CVE-2024-2222", evidence)
        self.assertLess(evidence.index("CVE-2024-1111"), evidence.index("CVE-2024-2222"))


class IndicatorRuleTests(unittest.TestCase):
    def test_matches_title_body_entities_and_tags(self):
        asset = make_asset("asset-ind", indicators=["Evil.Example"])
        events = [
            make_event("evt-title", title="visit EVIL.EXAMPLE now"),
            make_event("evt-body", body="see (evil.example)."),
            make_event("evt-entities", entities=["evil.example"]),
            make_event("evt-tags", tags=["evil.example"]),
        ]
        records = correlate(make_inventory(asset), events)
        self.assertEqual(len(records), 4)
        for record in records:
            self.assertEqual(record["rule"], "indicator_match")
            self.assertEqual(record["confidence"], 0.80)
            self.assertIn('"Evil.Example"', record["evidence"])

    def test_boundary_blocks_substrings_inside_words(self):
        asset = make_asset("asset-ind", indicators=["evil"])
        bad = make_event("evt-bad", title="devilish evilx notevil")
        self.assertEqual(correlate(make_inventory(asset), [bad]), [])
        good = make_event("evt-good", title="the (evil) token")
        records = correlate(make_inventory(asset), [good])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "indicator_match")

    def test_punctuation_phrase_boundaries(self):
        asset = make_asset("asset-ind", indicators=["bad-actor.example"])
        good = make_event("evt-good", body="seen bad-actor.example.")
        records = correlate(make_inventory(asset), [good])
        self.assertEqual(len(records), 1)
        bad = make_event("evt-bad", title="bad-actor.exampleX")
        self.assertEqual(correlate(make_inventory(asset), [bad]), [])

    def test_short_indicators_are_skipped(self):
        short = make_asset("asset-short", indicators=["ab", " x "])
        event = make_event("evt-short", title="ab x ab")
        self.assertEqual(correlate(make_inventory(short), [event]), [])
        minimal = make_asset("asset-min", indicators=["abc"])
        good = make_event("evt-min", title="abc")
        records = correlate(make_inventory(minimal), [good])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "indicator_match")


class CpeRuleTests(unittest.TestCase):
    def test_cpe_23_match_with_wildcards(self):
        asset = make_asset(
            "asset-cpe",
            cpes=["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"],
        )
        event = make_event(
            "evt-1",
            body="fix cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*:* now",
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "cpe_match")
        self.assertEqual(records[0]["confidence"], 0.90)
        self.assertIn("openssl/openssl", records[0]["evidence"])

    def test_cpe_22_uri_form(self):
        asset = make_asset("asset-cpe", cpes=["cpe:/a:apache:tomcat:9.0"])
        event = make_event("evt-1", title="Advisory for CPE cpe:/a:apache:tomcat:9.0")
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "cpe_match")
        self.assertIn("apache/tomcat", records[0]["evidence"])

    def test_version_mismatch_does_not_match(self):
        asset = make_asset(
            "asset-cpe",
            cpes=["cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*:*"],
        )
        event = make_event("evt-1", body="cpe:2.3:a:openssl:openssl:1.1.1:*:*:*:*:*:*:*:*")
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_wildcard_version_matches_any(self):
        asset = make_asset(
            "asset-cpe",
            cpes=["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"],
        )
        event = make_event("evt-1", body="cpe:2.3:a:openssl:openssl:9.9.9:*:*:*:*:*:*:*:*")
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "cpe_match")

    def test_vendor_product_must_match(self):
        asset = make_asset(
            "asset-cpe",
            cpes=["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"],
        )
        event = make_event("evt-1", body="cpe:2.3:a:openssl:libssl:*:*:*:*:*:*:*:*")
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_case_insensitive(self):
        asset = make_asset(
            "asset-cpe",
            cpes=["CPE:2.3:A:OpenSSL:OpenSSL:*:*:*:*:*:*:*:*"],
        )
        event = make_event(
            "evt-1",
            body="CPE:2.3:A:openssl:openssl:3.0.13:*:*:*:*:*:*:*:*",
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "cpe_match")

    def test_plain_software_text_is_not_a_cpe_match(self):
        asset = make_asset("asset-cpe", cpes=["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"])
        event = make_event("evt-1", body="openssl users should upgrade")
        self.assertEqual(correlate(make_inventory(asset), [event]), [])


class AsnRuleTests(unittest.TestCase):
    def test_direct_asn_mention(self):
        asset = make_asset("asset-asn", asns=["AS64512"])
        event = make_event("evt-1", body="peer AS64512 leaked a prefix")
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "asn_match")
        self.assertEqual(records[0]["confidence"], 0.85)
        self.assertIn("AS64512", records[0]["evidence"])

    def test_bare_digits_and_explicit_asn_forms(self):
        asset = make_asset("asset-asn", asns=["64512"])
        for title in ("ASN 64512 leaked", "asn:64512 leaked", "ASN#64512 leaked"):
            with self.subTest(title=title):
                event = make_event("evt-1", title=title)
                records = correlate(make_inventory(asset), [event])
                self.assertEqual(len(records), 1)
                self.assertEqual(records[0]["rule"], "asn_match")

    def test_word_boundary(self):
        asset = make_asset("asset-asn", asns=["AS64512"])
        event = make_event("evt-1", body="XAS64512 and AS645123 are not it")
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_multiple_asns_are_sorted_in_evidence(self):
        asset = make_asset("asset-asn", asns=["AS64513", "AS64512"])
        event = make_event("evt-1", body="AS64512 and AS64513 both leaked")
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        evidence = records[0]["evidence"]
        self.assertLess(evidence.index("AS64512"), evidence.index("AS64513"))


class PackageRuleTests(unittest.TestCase):
    def test_explicit_package_marker(self):
        asset = make_asset("asset-pkg", packages=["openssl"])
        event = make_event("evt-1", body="update package:openssl on hosts")
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "package_match")
        self.assertEqual(records[0]["confidence"], 0.75)
        self.assertIn('"openssl"', records[0]["evidence"])

    def test_exact_token_in_tags_and_entities(self):
        asset = make_asset("asset-pkg", packages=["openssh-server"])
        tag_event = make_event("evt-tags", tags=["OpenSSH-Server"])
        entity_event = make_event("evt-entities", entities=["openssh-server"])
        records = correlate(make_inventory(asset), [tag_event, entity_event])
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(record["rule"], "package_match")

    def test_phrase_in_title_body_with_boundaries(self):
        asset = make_asset("asset-pkg", packages=["nginx"])
        event = make_event(
            "evt-1",
            title="nginx misconfiguration",
            body="the ngxin typo is not it",
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertIn('"nginx"', records[0]["evidence"])

    def test_short_package_names_are_skipped(self):
        asset = make_asset("asset-pkg", packages=["go"])
        event = make_event("evt-1", body="package:go and go everywhere")
        self.assertEqual(correlate(make_inventory(asset), [event]), [])


class HostTagRuleTests(unittest.TestCase):
    def test_single_tag_gives_060(self):
        asset = make_asset("asset-tag", tags=["bastion"])
        event = make_event("evt-1", tags=["Bastion"])
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "host_tag_match")
        self.assertEqual(records[0]["confidence"], 0.60)
        self.assertIn('"bastion"', records[0]["evidence"])

    def test_two_tags_give_075(self):
        asset = make_asset("asset-tag", tags=["edge", "perimeter"])
        event = make_event("evt-1", tags=["Edge", "Perimeter"])
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "host_tag_match")
        self.assertEqual(records[0]["confidence"], 0.75)

    def test_generic_tags_are_skipped(self):
        asset = make_asset("asset-tag", tags=["security", "vulnerability"])
        event = make_event("evt-1", tags=["security", "vulnerability"])
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(records, [])

    def test_exact_label_only_no_substring(self):
        # Regression: "vendor" must not match the KEV tag "Edge Vendor".
        asset = make_asset("asset-tag", tags=["vendor"])
        event = make_event("evt-1", tags=["Edge Vendor", "Edge Appliance", "KEV"])
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_exact_label_matches_after_trim_and_casefold(self):
        asset = make_asset("asset-tag", tags=["Edge"])
        event = make_event("evt-1", tags=[" edge "], entities=["EDGE"])
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "host_tag_match")


class RulePriorityTests(unittest.TestCase):
    def test_cpe_beats_indicator_on_confidence(self):
        asset = make_asset(
            "asset-multi",
            cpes=["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"],
            indicators=["evil.example"],
        )
        event = make_event(
            "evt-1",
            title="cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*:*",
            body="evil.example",
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "cpe_match")

    def test_package_beats_host_tag_on_tie(self):
        asset = make_asset(
            "asset-multi",
            packages=["openssl"],
            tags=["crypto", "edge"],
        )
        event = make_event("evt-1", body="package:openssl", tags=["Crypto", "Edge"])
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "package_match")
        self.assertEqual(records[0]["confidence"], 0.75)

    def test_one_record_per_asset_event_pair(self):
        asset = make_asset(
            "asset-multi",
            cves=["CVE-2024-1234"],
            cpes=["cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*"],
            asns=["AS64512"],
            indicators=["evil.example"],
            packages=["openssl"],
            tags=["edge"],
        )
        event = make_event(
            "evt-1",
            title="CVE-2024-1234",
            body="cpe:2.3:a:openssl:openssl:3.0.1:* AS64512 package:openssl evil.example",
            tags=["Edge"],
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "cve_explicit")
        self.assertEqual(records[0]["confidence"], 0.95)


class KevRuleTests(unittest.TestCase):
    def test_one_matched_tag_gives_065(self):
        asset = make_asset("asset-kev", name="ExampleVendor Gateway")
        event = make_event(
            "evt-kev-one",
            title="Vendor notice",
            category="vuln",
            domain="cyber",
            tags=["ExampleVendor", "KEV"],
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["rule"], "kev_vendor_product")
        self.assertEqual(record["confidence"], 0.65)
        self.assertIn('"ExampleVendor"', record["evidence"])

    def test_two_matched_tags_give_080(self):
        asset = make_asset(
            "asset-kev",
            name="Example Vendor Gateway",
            software=["Example Product 2.0"],
        )
        event = make_event(
            "evt-kev-two",
            title="Vendor notice",
            category="vuln",
            domain="cyber",
            tags=["Example Vendor", "Example Product", "KEV"],
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["rule"], "kev_vendor_product")
        self.assertEqual(record["confidence"], 0.80)
        self.assertIn('"Example Vendor"', record["evidence"])
        self.assertIn('"Example Product"', record["evidence"])

    def test_case_insensitive_category_domain_and_tag(self):
        asset = make_asset("asset-kev", name="Example Vendor Gateway")
        event = make_event(
            "evt-case",
            title="Vendor notice",
            category="VULN",
            domain="Cyber",
            tags=["example vendor", "kev"],
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "kev_vendor_product")
        self.assertEqual(records[0]["confidence"], 0.65)
        self.assertEqual(records[0]["category"], "VULN")

    def test_short_tags_are_skipped(self):
        asset = make_asset("asset-kev", name="Ab abc")
        event = make_event(
            "evt-short",
            category="vuln",
            domain="cyber",
            tags=["Ab", "abc", "KEV"],
        )
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_generic_tags_are_skipped(self):
        asset = make_asset(
            "asset-kev",
            name="Security Vulnerability Remote Code Execution Code Execution Privilege Escalation",
        )
        event = make_event(
            "evt-generic",
            category="vuln",
            domain="cyber",
            tags=[
                "Vulnerability",
                "Remote Code Execution",
                "Code Execution",
                "Privilege Escalation",
                "Security",
                "KEV",
            ],
        )
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_requires_category_vuln_domain_cyber_and_kev_tag(self):
        asset = make_asset("asset-kev", name="Example Vendor")
        cases = [
            make_event("e1", category="vuln", domain="cyber", tags=["Example Vendor"]),
            make_event("e2", category="news", domain="cyber", tags=["Example Vendor", "KEV"]),
            make_event("e3", category="vuln", domain="geo", tags=["Example Vendor", "KEV"]),
        ]
        for event in cases:
            with self.subTest(event=event["id"]):
                self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_substring_boundaries(self):
        cases = [
            (make_asset("a1", name="Vendors Inc"), ["Vendor", "KEV"]),
            (make_asset("a2", software=["Secure Workspaces"]), ["Secure Workspace", "KEV"]),
            (make_asset("a3", name="Xyvanti Suite"), ["Ivanti", "KEV"]),
        ]
        for asset, tags in cases:
            with self.subTest(asset=asset.id):
                event = make_event(
                    "evt-boundary",
                    category="vuln",
                    domain="cyber",
                    tags=tags,
                )
                self.assertEqual(correlate(make_inventory(asset), [event]), [])
        good = make_asset("a4", name="Ivanti Gateway")
        event = make_event("evt-good", category="vuln", domain="cyber", tags=["Ivanti", "KEV"])
        records = correlate(make_inventory(good), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "kev_vendor_product")

    def test_tag_phrase_must_match_within_one_asset_field(self):
        asset = make_asset("asset-kev", name="Example", software=["Product"])
        event = make_event(
            "evt-cross",
            category="vuln",
            domain="cyber",
            tags=["Example Product", "KEV"],
        )
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_unlisted_asset_fields_are_not_searched_for_kev(self):
        asset = make_asset(
            "asset-kev",
            name="Unrelated",
            owner="Example Vendor",
            location="Example Vendor Lab",
        )
        event = make_event(
            "evt-fields-only",
            category="vuln",
            domain="cyber",
            tags=["Example Vendor", "KEV"],
        )
        self.assertEqual(correlate(make_inventory(asset), [event]), [])

    def test_asset_tags_are_searched_for_kev(self):
        asset = make_asset("asset-kev", name="Other", tags=["Example Vendor"])
        event = make_event(
            "evt-asset-tag",
            category="vuln",
            domain="cyber",
            tags=["Example Vendor", "KEV"],
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["rule"], "kev_vendor_product")
        self.assertEqual(records[0]["confidence"], 0.65)


class SelectionAndShapeTests(unittest.TestCase):
    def test_best_rule_wins_and_evidence_comes_from_it(self):
        asset = make_asset(
            "asset-all",
            name="Acme Widget",
            software=["Widget Pro"],
            indicators=["evil.example"],
            cves=["CVE-2026-12345"],
        )
        event = make_event(
            "evt-all",
            title="evil.example hits CVE-2026-12345",
            category="vuln",
            domain="cyber",
            tags=["Acme", "Widget", "KEV"],
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["rule"], "cve_explicit")
        self.assertEqual(record["confidence"], 0.95)
        self.assertIn("CVE-2026-12345", record["evidence"])
        self.assertNotIn("evil.example", record["evidence"])
        self.assertNotIn("Acme", record["evidence"])

    def test_tie_prefers_indicator_over_kev(self):
        asset = make_asset(
            "asset-tie",
            name="Acme Widget",
            software=["Widget Pro"],
            indicators=["evil.example"],
        )
        event = make_event(
            "evt-tie",
            title="evil.example",
            category="vuln",
            domain="cyber",
            tags=["Acme", "Widget", "KEV"],
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["rule"], "indicator_match")
        self.assertEqual(record["confidence"], 0.80)
        self.assertIn('"evil.example"', record["evidence"])
        self.assertNotIn("Acme", record["evidence"])

    def test_record_shape_private_included_and_prov_copied(self):
        asset = make_asset("asset-shape", cves=["CVE-2026-1234"])
        event = make_event(
            "evt-shape",
            title="CVE-2026-1234",
            ts="2026-12-23T09:30:00Z",
            source="feed-shape",
            category="vuln",
            hot=77,
            priv=True,
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(set(record), RECORD_KEYS)
        self.assertEqual(record["asset_id"], "asset-shape")
        self.assertEqual(record["event_id"], "evt-shape")
        self.assertEqual(record["rule"], "cve_explicit")
        self.assertEqual(record["classification"], "CORRELATED")
        self.assertIsInstance(record["confidence"], float)
        self.assertEqual(record["confidence"], 0.95)
        self.assertEqual(record["title"], "CVE-2026-1234")
        self.assertEqual(record["ts"], "2026-12-23T09:30:00Z")
        self.assertEqual(record["hot"], 77)
        self.assertEqual(record["category"], "vuln")
        self.assertEqual(record["source"], "feed-shape")
        self.assertEqual(record["prov"], event["prov"])
        self.assertIsNot(record["prov"], event["prov"])
        self.assertIs(record["prov"]["fetched_at"], event["prov"]["fetched_at"])
        record["prov"]["extra"] = "x"
        self.assertNotIn("extra", event["prov"])
        self.assertNotIn("priv", record)

    def test_prov_independent_between_records_and_defaults(self):
        assets = [
            make_asset("asset-1", cves=["CVE-2026-1234"]),
            make_asset("asset-2", cves=["CVE-2026-1234"]),
        ]
        event = make_event("evt-prov", title="CVE-2026-1234")
        records = correlate(make_inventory(*assets), [event])
        self.assertEqual(len(records), 2)
        self.assertIsNot(records[0]["prov"], records[1]["prov"])
        records[0]["prov"]["extra"] = "x"
        self.assertNotIn("extra", records[1]["prov"])
        self.assertNotIn("extra", event["prov"])

        no_prov = make_event("evt-noprov", title="CVE-2026-1234")
        del no_prov["prov"]
        records = correlate(make_inventory(assets[0]), [no_prov])
        self.assertEqual(records[0]["prov"], {})

        bad_prov = make_event("evt-badprov", title="CVE-2026-1234", prov="not-a-dict")
        records = correlate(make_inventory(assets[0]), [bad_prov])
        self.assertEqual(records[0]["prov"], {})

    def test_evidence_limit_no_newlines_and_title_cap(self):
        long_indicator = "e" * 350
        asset = make_asset("asset-long", indicators=[long_indicator])
        event = make_event(
            "evt-long",
            title=long_indicator,
            body="line1\nline2 " + long_indicator,
        )
        records = correlate(make_inventory(asset), [event])
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertLessEqual(len(record["evidence"]), 300)
        self.assertNotIn("\n", record["evidence"])
        self.assertNotIn("\r", record["evidence"])
        self.assertLessEqual(len(record["title"]), 300)


class OrderingAndHelpersTests(unittest.TestCase):
    def test_multiple_assets_and_events_sorted(self):
        alpha = make_asset(
            "asset-a",
            name="Alpha Corp",
            software=["Alpha Suite"],
            indicators=["alpha-ind"],
            cves=["CVE-2026-2222"],
        )
        beta = make_asset(
            "asset-b",
            name="Beta Corp",
            software=["Beta Suite"],
            indicators=["beta-ind"],
            cves=["CVE-2026-1111"],
        )
        events = [
            make_event("evt-cve", title="CVE-2026-2222"),
            make_event("evt-ind", title="alpha-ind observed"),
            make_event(
                "evt-kev",
                title="notice",
                category="vuln",
                domain="cyber",
                tags=["Alpha Corp", "KEV"],
            ),
            make_event("evt-b-cve", title="CVE-2026-1111"),
            make_event("evt-b-ind", title="beta-ind observed"),
            make_event(
                "evt-b-kev",
                title="notice",
                category="vuln",
                domain="cyber",
                tags=["Beta Corp", "Beta Suite", "KEV"],
            ),
        ]
        records = correlate(make_inventory(beta, alpha), events)
        summary = [(r["asset_id"], r["confidence"], r["event_id"], r["rule"]) for r in records]
        self.assertEqual(
            summary,
            [
                ("asset-a", 0.95, "evt-cve", "cve_explicit"),
                ("asset-a", 0.80, "evt-ind", "indicator_match"),
                ("asset-a", 0.65, "evt-kev", "kev_vendor_product"),
                ("asset-b", 0.95, "evt-b-cve", "cve_explicit"),
                ("asset-b", 0.80, "evt-b-ind", "indicator_match"),
                ("asset-b", 0.80, "evt-b-kev", "kev_vendor_product"),
            ],
        )

    def test_by_asset_and_by_event_preserve_order(self):
        records = [
            {"asset_id": "a", "event_id": "e1", "confidence": 0.9},
            {"asset_id": "b", "event_id": "e1", "confidence": 0.5},
            {"asset_id": "a", "event_id": "e2", "confidence": 0.8},
            {"asset_id": "b", "event_id": "e2", "confidence": 0.5},
        ]
        grouped_assets = by_asset(records)
        self.assertEqual(list(grouped_assets), ["a", "b"])
        self.assertEqual(grouped_assets["a"], [records[0], records[2]])
        self.assertEqual(grouped_assets["b"], [records[1], records[3]])
        self.assertIs(grouped_assets["a"][0], records[0])

        grouped_events = by_event(records)
        self.assertEqual(list(grouped_events), ["e1", "e2"])
        self.assertEqual(grouped_events["e1"], [records[0], records[1]])
        self.assertEqual(grouped_events["e2"], [records[2], records[3]])
        self.assertIs(grouped_events["e2"][1], records[3])

        self.assertEqual(by_asset([]), {})
        self.assertEqual(by_event([]), {})
        self.assertEqual(by_asset(None), {})
        self.assertEqual(by_event(None), {})


class BadInputTests(unittest.TestCase):
    def test_bad_inventories_return_no_records(self):
        asset = make_asset("asset-1", cves=["CVE-2026-1234"])
        event = make_event("evt-1", title="CVE-2026-1234")
        inventories = [
            None,
            object(),
            SimpleNamespace(assets=None),
            SimpleNamespace(assets=[]),
            SimpleNamespace(assets="not-a-mapping"),
        ]
        for inventory in inventories:
            with self.subTest(inventory=inventory):
                self.assertEqual(correlate(inventory, [event]), [])
        for events in (None, 42, "events", {}):
            with self.subTest(events=events):
                self.assertEqual(correlate(make_inventory(asset), events), [])

    def test_malformed_assets_and_events_are_skipped(self):
        good_asset = make_asset("good", cves=["CVE-2026-1234"])
        assets = {
            "none": None,
            "int": 5,
            "str": "asset",
            "no-id": SimpleNamespace(name="No id"),
            "blank-id": make_asset("   "),
            "nonstr-id": SimpleNamespace(id=12, name="x"),
            "empty": SimpleNamespace(id="empty"),
            "bad-fields": SimpleNamespace(
                id="bad-fields",
                name=None,
                software="not-a-list",
                tags=3,
                indicators=None,
                cves=99,
            ),
            "good": good_asset,
        }
        events = [
            None,
            "event",
            7,
            [],
            {},
            {"id": "no-title"},
            {"title": "no-id"},
            {"id": "blank-title", "title": "  "},
            {"id": "bad-title", "title": 42},
            {"id": "good-event", "title": "CVE-2026-1234"},
        ]
        records = correlate(SimpleNamespace(assets=assets), events)
        self.assertEqual(
            [(r["asset_id"], r["event_id"], r["rule"]) for r in records],
            [("good", "good-event", "cve_explicit")],
        )


class RoundTripTests(unittest.TestCase):
    def test_normalized_kev_event_correlates(self):
        raw_record = {
            "v": 0,
            "kind": "event",
            "collector": "kev",
            "source": "kev",
            "id": "CVE-2024-1234",
            "run_id": "run-kev",
            "fetched_at": "2024-02-01T06:00:00Z",
            "raw": {
                "cveID": "CVE-2024-1234",
                "vendorProject": "Example Vendor",
                "product": "Example Product",
                "vulnerabilityName": "Example RCE Vulnerability",
                "dateAdded": "2024-01-15",
                "shortDescription": "A critical flaw allows remote code execution.",
                "requiredAction": "Apply updates.",
                "dueDate": "2024-02-05",
                "knownRansomwareCampaignUse": "Known",
            },
        }
        event = normalize_record(raw_record)
        self.assertEqual(event["category"], "vuln")
        self.assertEqual(event["tags"], ["Example Vendor", "Example Product", "KEV"])
        asset = make_asset(
            "srv-01",
            name="Example Vendor Gateway",
            software=["Example Product 2.1"],
        )
        cve_asset = make_asset("srv-02", name="Other", cves=["CVE-2024-1234"])
        records = correlate(make_inventory(asset, cve_asset), [event])

        self.assertEqual(len(records), 2)
        by_id = {r["asset_id"]: r for r in records}
        kev_record = by_id["srv-01"]
        self.assertEqual(kev_record["rule"], "kev_vendor_product")
        self.assertEqual(kev_record["confidence"], 0.80)
        self.assertIn('"Example Vendor"', kev_record["evidence"])
        self.assertIn('"Example Product"', kev_record["evidence"])
        self.assertEqual(kev_record["title"], event["title"])
        self.assertEqual(kev_record["ts"], event["ts"])
        self.assertEqual(kev_record["hot"], event["hot"])
        self.assertEqual(kev_record["category"], event["category"])
        self.assertEqual(kev_record["source"], event["source"])
        self.assertEqual(kev_record["prov"], event["prov"])
        self.assertIsNot(kev_record["prov"], event["prov"])

        cve_record = by_id["srv-02"]
        self.assertEqual(cve_record["rule"], "cve_explicit")
        self.assertEqual(cve_record["confidence"], 0.95)
        self.assertIn("CVE-2024-1234", cve_record["evidence"])


if __name__ == "__main__":
    unittest.main()
