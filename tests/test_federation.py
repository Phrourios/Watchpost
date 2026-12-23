"""Offline deterministic tests for the Stage 6 federation foundation."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.federation import (
    ALLOWED_ENTITY_TYPES,
    DEFAULT_ENTITY_TYPES,
    FORMAT,
    FederationError,
    build_bundle,
    import_bundle,
    inbox_report,
    validate_bundle,
)

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "federation.py"
PEER = "peer-alpha"
GENERATED = "2026-12-23T12:00:00Z"


def make_event(**overrides):
    event = {
        "id": "evt-1",
        "ts": "2026-12-23T10:00:00Z",
        "source": "feed-source-secret",
        "domain": "cyber",
        "category": "vuln",
        "title": "SENTINEL-TITLE",
        "body": "SENTINEL-BODY",
        "tags": ["EDGE", "edge", "Low"],
        "entities": ["cve-2026-12034"],
        "ll": [40.0, -105.0],
        "hot": 83,
        "confidence": 0.9,
        "priv": False,
        "prov": {
            "collector": "collector-secret",
            "run_id": "run-1",
            "fetched_at": "2026-12-23T10:01:00Z",
            "raw_ref": "raw-ref-secret",
        },
        "asset_id": "asset-secret",
    }
    event.update(overrides)
    return event


def event_id(peer, ident):
    digest = hashlib.sha256((peer + "\x00" + ident).encode("utf-8")).hexdigest()
    return "FED-" + digest[:16]


def canonical_core(bundle):
    core = {
        "format": bundle["format"],
        "peer": bundle["peer"],
        "generated_at": bundle["generated_at"],
        "records": bundle["records"],
    }
    return json.dumps(
        core, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def write_jsonl(path, items):
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(item, sort_keys=True) for item in items]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def read_rows(path):
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


class BuildBundleTests(unittest.TestCase):
    def test_constants(self):
        self.assertEqual(FORMAT, "watchpost-federation/0.1")
        self.assertEqual(ALLOWED_ENTITY_TYPES, ("cve", "domain", "ip", "hash", "url"))
        self.assertEqual(DEFAULT_ENTITY_TYPES, ("cve",))
        self.assertTrue(issubclass(FederationError, ValueError))

    def test_private_events_excluded_with_sentinel(self):
        events = [
            make_event(id="pub-1", title="PUBLIC"),
            make_event(id="PRIV-MISSING", priv=None, title="SENTINEL-MISSING"),
            make_event(id="PRIV-TRUE", priv=True, title="SENTINEL-TRUE"),
            make_event(id="PRIV-ZERO", priv=0, title="SENTINEL-ZERO"),
            make_event(id="PRIV-ONE", priv=1, title="SENTINEL-ONE"),
            make_event(id="PRIV-STR", priv="false", title="SENTINEL-STR"),
        ]
        event = make_event(id="PRIV-MISSING", title="SENTINEL-MISSING")
        del event["priv"]
        events.append(event)

        bundle = build_bundle(events, peer=PEER, generated_at=GENERATED)
        self.assertEqual(bundle["count"], 1)
        self.assertEqual(bundle["records"][0]["id"], event_id(PEER, "pub-1"))
        text = json.dumps(bundle)
        for marker in (
            "SENTINEL-MISSING",
            "SENTINEL-TRUE",
            "SENTINEL-ZERO",
            "SENTINEL-ONE",
            "SENTINEL-STR",
        ):
            self.assertNotIn(marker, text)

    def test_private_malformed_event_skipped(self):
        events = [{"priv": True}, make_event()]
        bundle = build_bundle(events, peer=PEER, generated_at=GENERATED)
        self.assertEqual(bundle["count"], 1)

    def test_default_optional_fields_absent(self):
        bundle = build_bundle([make_event()], peer=PEER, generated_at=GENERATED)
        record = bundle["records"][0]
        self.assertEqual(
            set(record.keys()),
            {"id", "ts", "domain", "category", "hot", "confidence", "entities"},
        )
        text = json.dumps(bundle)
        for marker in (
            "SENTINEL-TITLE",
            "SENTINEL-BODY",
            "feed-source-secret",
            "collector-secret",
            "raw-ref-secret",
            "asset-secret",
        ):
            self.assertNotIn(marker, text)
        self.assertNotIn('"title"', text)
        self.assertNotIn('"tags"', text)
        self.assertNotIn('"source"', text)
        self.assertNotIn('"body"', text)
        self.assertNotIn('"prov"', text)
        self.assertNotIn('"priv"', text)
        self.assertNotIn('"ll"', text)

    def test_include_optional_fields_sanitized(self):
        event = make_event(
            title="  Clean title  ",
            tags=[" zeta ", "Alpha", "alpha", "x" * 40, "", "Beta", "Beta"],
            ll=[40.5, -105.25],
        )
        bundle = build_bundle(
            [event],
            peer=PEER,
            generated_at=GENERATED,
            include_tags=True,
            include_titles=True,
            include_location=True,
        )
        record = bundle["records"][0]
        self.assertEqual(record["title"], "Clean title")
        self.assertEqual(record["tags"], ["Alpha", "Beta", "alpha", "x" * 32, "zeta"])
        self.assertEqual(record["ll"], [40.5, -105.25])
        self.assertNotIn("prov", record)
        self.assertNotIn("body", record)
        self.assertNotIn("source", record)

        long_title = make_event(title="T" * 250, ll=[120.0, 0.0], tags=[])
        bundle = build_bundle(
            [long_title],
            peer=PEER,
            generated_at=GENERATED,
            include_tags=True,
            include_titles=True,
            include_location=True,
        )
        record = bundle["records"][0]
        self.assertEqual(len(record["title"]), 200)
        self.assertNotIn("tags", record)
        self.assertNotIn("ll", record)

    def test_entity_filtering_and_normalization(self):
        hash40 = "A" * 40
        hash64 = "b" * 64
        entities = [
            "cve-2026-12034",
            "CVE-2024-21762",
            "CVE-2026-12034",
            "Example.COM",
            "trailing.example.com.",
            "bad_domain.com",
            "203.0.113.10",
            "2001:0db8:0:0:0:0:0:1",
            "not-an-ip",
            hash40,
            hash64,
            "a" * 32,
            "abc123",
            "https://Example.com/path?q=1",
            "http://[2001:db8::1]:8443/x",
            "ftp://example.com/file",
            "https://user:pass@example.com/",
            "http://exa mple.com/",
            "http://localhost",
            "http://bad_host.example/",
            "CVE-2026-123",
        ]
        event = make_event(entities=entities)

        def built(types):
            bundle = build_bundle(
                [event],
                peer=PEER,
                generated_at=GENERATED,
                entity_types=types,
            )
            return bundle["records"][0]["entities"]

        self.assertEqual(
            built(("cve",)), ["CVE-2024-21762", "CVE-2026-12034"]
        )
        self.assertEqual(built(("domain",)), ["example.com"])
        self.assertEqual(
            built(("ip",)), ["2001:db8::1", "203.0.113.10"]
        )
        self.assertEqual(
            built(("hash",)), ["a" * 32, "a" * 40, "b" * 64]
        )
        self.assertEqual(
            built(("url",)),
            [
                "http://[2001:db8::1]:8443/x",
                "http://localhost",
                "https://Example.com/path?q=1",
            ],
        )
        self.assertEqual(
            built(("cve", "domain", "ip")),
            ["2001:db8::1", "203.0.113.10", "CVE-2024-21762", "CVE-2026-12034",
             "example.com"],
        )
        self.assertEqual(built(("cve",)), built(["cve"]))

        with self.assertRaises(FederationError) as ctx:
            build_bundle([event], peer=PEER, generated_at=GENERATED,
                         entity_types=("bogus",))
        self.assertIn("bogus", str(ctx.exception))
        with self.assertRaises(FederationError):
            build_bundle([event], peer=PEER, generated_at=GENERATED,
                         entity_types="cve")
        with self.assertRaises(FederationError):
            build_bundle([event], peer=PEER, generated_at=GENERATED,
                         entity_types=(5,))
        with self.assertRaises(FederationError):
            build_bundle([event], peer=PEER, generated_at=GENERATED,
                         entity_types=("cve", "nope"))

    def test_id_and_record_order_deterministic(self):
        events = [
            make_event(id="e-z", ts="2026-12-23T12:00:00+02:00"),
            make_event(id="e-a", ts="2026-12-23T09:00:00Z"),
            make_event(id="e-b", ts="2026-12-23T12:00:00Z"),
            make_event(id="e-c", ts="2026-12-23T10:00:00Z"),
        ]
        first = build_bundle(events, peer=PEER, generated_at=GENERATED)
        second = build_bundle(list(reversed(events)), peer=PEER, generated_at=GENERATED)
        self.assertEqual(first, second)
        self.assertEqual(
            first["records"][0]["id"], event_id(PEER, "e-a")
        )
        self.assertEqual(first["records"][0]["ts"], "2026-12-23T09:00:00Z")
        e_z = event_id(PEER, "e-z")
        e_c = event_id(PEER, "e-c")
        self.assertEqual(
            [first["records"][1]["id"], first["records"][2]["id"]],
            sorted([e_z, e_c]),
        )
        self.assertEqual(first["records"][1]["ts"], "2026-12-23T10:00:00Z")
        self.assertEqual(first["records"][2]["ts"], "2026-12-23T10:00:00Z")
        self.assertEqual(
            first["records"][3]["id"], event_id(PEER, "e-b")
        )
        self.assertEqual(
            first["records"][3]["ts"], "2026-12-23T12:00:00Z"
        )
        self.assertRegex(first["records"][0]["id"], r"^FED-[0-9a-f]{16}$")
        self.assertNotEqual(
            first["records"][0]["id"],
            event_id("peer-beta", "e-a"),
        )

    def test_generated_at_and_peer_validation(self):
        bundle = build_bundle(
            [make_event()],
            peer="Peer_1.a-b",
            generated_at="2026-12-23T14:00:00+02:00",
        )
        self.assertEqual(bundle["generated_at"], "2026-12-23T12:00:00Z")
        bundle = build_bundle(
            [make_event()], peer=PEER, generated_at="2026-12-23"
        )
        self.assertEqual(bundle["generated_at"], "2026-12-23T00:00:00Z")
        for bad_peer in ("", ".bad", "-bad", "bad/peer", "a" * 49, 5, None):
            with self.assertRaises(FederationError):
                build_bundle([make_event()], peer=bad_peer, generated_at=GENERATED)
        for bad_ts in ("not-a-time", "", 123, None):
            with self.assertRaises(FederationError):
                build_bundle([make_event()], peer=PEER, generated_at=bad_ts)

    def test_event_validation_errors(self):
        with self.assertRaises(FederationError):
            build_bundle(
                [make_event(id="")], peer=PEER, generated_at=GENERATED
            )
        with self.assertRaises(FederationError):
            build_bundle(
                [make_event(hot=True)], peer=PEER, generated_at=GENERATED
            )
        with self.assertRaises(FederationError):
            build_bundle(
                [make_event(hot=101)], peer=PEER, generated_at=GENERATED
            )
        with self.assertRaises(FederationError):
            build_bundle(
                [make_event(confidence=-0.1)], peer=PEER, generated_at=GENERATED
            )
        with self.assertRaises(FederationError):
            build_bundle(
                [make_event(domain="unknown")], peer=PEER, generated_at=GENERATED
            )
        with self.assertRaises(FederationError):
            build_bundle("not-a-list", peer=PEER, generated_at=GENERATED)
        dup = [make_event(id="same"), make_event(id="same", ts="2026-12-23T11:00:00Z")]
        with self.assertRaises(FederationError):
            build_bundle(dup, peer=PEER, generated_at=GENERATED)

    def test_checksum_and_hmac_known_values(self):
        event = make_event()
        bundle = build_bundle([event], peer=PEER, generated_at=GENERATED)
        core = canonical_core(bundle)
        self.assertEqual(bundle["checksum"], hashlib.sha256(core).hexdigest())
        self.assertNotIn("auth", bundle)
        self.assertEqual(
            bundle["records"][0]["id"],
            "FED-" + hashlib.sha256((PEER + "\x00" + "evt-1").encode()).hexdigest()[:16],
        )

        keyed_bytes = build_bundle(
            [event], peer=PEER, generated_at=GENERATED, key=b"shared-secret"
        )
        keyed_str = build_bundle(
            [event], peer=PEER, generated_at=GENERATED, key="shared-secret"
        )
        self.assertEqual(keyed_bytes, keyed_str)
        self.assertEqual(keyed_bytes["auth"]["scheme"], "hmac-sha256")
        self.assertEqual(
            keyed_bytes["auth"]["value"],
            hmac.new(b"shared-secret", canonical_core(keyed_bytes), hashlib.sha256).hexdigest(),
        )
        self.assertEqual(keyed_bytes["checksum"], bundle["checksum"])

    def test_never_includes_forbidden_keys(self):
        bundle = build_bundle(
            [make_event()],
            peer=PEER,
            generated_at=GENERATED,
            include_tags=True,
            include_titles=True,
            include_location=True,
        )
        record = bundle["records"][0]
        for forbidden in (
            "source", "body", "prov", "priv", "collector", "raw_ref",
            "raw_refs", "asset_id", "asset_ids",
        ):
            self.assertNotIn(forbidden, record)
        text = json.dumps(bundle)
        for sentinel in (
            "feed-source-secret", "SENTINEL-BODY", "collector-secret",
            "raw-ref-secret", "asset-secret",
        ):
            self.assertNotIn(sentinel, text)


class ValidateBundleTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            make_event(id="e1", ts="2026-12-23T09:00:00Z"),
            make_event(id="e2", ts="2026-12-23T10:00:00Z", hot=55),
        ]
        self.bundle = build_bundle(
            self.events,
            peer=PEER,
            generated_at=GENERATED,
            entity_types=("cve", "domain"),
            include_tags=True,
            include_titles=True,
            include_location=True,
        )

    def test_valid_round_trip_no_mutation(self):
        original = copy.deepcopy(self.bundle)
        validated = validate_bundle(self.bundle)
        self.assertEqual(self.bundle, original)
        self.assertEqual(validated, self.bundle)
        self.assertIsNot(validated, self.bundle)
        self.assertIsNot(validated["records"][0], self.bundle["records"][0])
        validated["records"][0]["entities"].append("CVE-2026-99999")
        self.assertEqual(self.bundle, original)

    def test_top_level_schema_errors(self):
        with self.assertRaises(FederationError):
            validate_bundle([])
        missing = copy.deepcopy(self.bundle)
        del missing["checksum"]
        with self.assertRaises(FederationError):
            validate_bundle(missing)
        extra = copy.deepcopy(self.bundle)
        extra["extra"] = 1
        with self.assertRaises(FederationError):
            validate_bundle(extra)
        private = copy.deepcopy(self.bundle)
        private["source"] = "leak"
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(private)
        self.assertIn("source", str(ctx.exception))

        wrong_format = copy.deepcopy(self.bundle)
        wrong_format["format"] = "watchpost-federation/9.9"
        with self.assertRaises(FederationError):
            validate_bundle(wrong_format)
        bad_peer = copy.deepcopy(self.bundle)
        bad_peer["peer"] = "-bad"
        with self.assertRaises(FederationError):
            validate_bundle(bad_peer)
        bad_ts = copy.deepcopy(self.bundle)
        bad_ts["generated_at"] = "2026-12-23T12:00:00+00:00"
        with self.assertRaises(FederationError):
            validate_bundle(bad_ts)

    def test_count_and_records_limits(self):
        bad = copy.deepcopy(self.bundle)
        bad["count"] += 1
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bad)
        self.assertIn("count", str(ctx.exception))
        bad = copy.deepcopy(self.bundle)
        bad["count"] = True
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        too_many = copy.deepcopy(self.bundle)
        too_many["records"] = [None] * 10001
        too_many["count"] = 10001
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(too_many)
        self.assertIn("too many", str(ctx.exception).lower())

    def test_record_schema_and_private_fields(self):
        for forbidden in ("source", "body", "prov", "priv", "collector", "raw_ref"):
            bad = copy.deepcopy(self.bundle)
            bad["records"][0][forbidden] = "leak"
            with self.assertRaises(FederationError) as ctx:
                validate_bundle(bad)
            self.assertIn(forbidden, str(ctx.exception))
            self.assertIn("records[0]", str(ctx.exception))
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["extra"] = 1
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        del bad["records"][0]["category"]
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["category"] = "x" * 33
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["hot"] = 101
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["confidence"] = True
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["title"] = " " + "t" * 10
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["tags"] = ["b", "a"]
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["tags"] = ["a", "a"]
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["ll"] = [91.0, 0.0]
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["entities"] = ["CVE-2026-12034", "example.com"]
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["entities"] = ["example.com", "CVE-2026-12034"]
        with self.assertRaises(FederationError):
            validate_bundle(bad)
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["entities"] = ["cve-2026-12034"]
        with self.assertRaises(FederationError):
            validate_bundle(bad)

        duplicate = copy.deepcopy(self.bundle)
        duplicate["records"][1]["id"] = duplicate["records"][0]["id"]
        duplicate["checksum"] = hashlib.sha256(canonical_core(duplicate)).hexdigest()
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(duplicate)
        self.assertIn("duplicate", str(ctx.exception).lower())

        unsorted = copy.deepcopy(self.bundle)
        unsorted["records"].reverse()
        unsorted["checksum"] = hashlib.sha256(canonical_core(unsorted)).hexdigest()
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(unsorted)
        self.assertIn("sorted", str(ctx.exception).lower())

    def test_checksum_tamper(self):
        bad = copy.deepcopy(self.bundle)
        bad["checksum"] = "0" * 64
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bad)
        self.assertIn("checksum", str(ctx.exception))
        bad = copy.deepcopy(self.bundle)
        bad["records"][0]["hot"] = 99
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bad)
        self.assertIn("checksum", str(ctx.exception))
        bad = copy.deepcopy(self.bundle)
        bad["checksum"] = 123
        with self.assertRaises(FederationError):
            validate_bundle(bad)

    def test_auth_rules_and_wrong_keys(self):
        key = b"super-secret-key-value"
        keyed = build_bundle(
            self.events, peer=PEER, generated_at=GENERATED, key=key
        )
        validated = validate_bundle(keyed, key=key)
        self.assertEqual(validated["auth"]["scheme"], "hmac-sha256")
        self.assertEqual(validated["auth"], keyed["auth"])
        self.assertEqual(validate_bundle(keyed, key=key.decode()), validated)

        with self.assertRaises(FederationError) as ctx:
            validate_bundle(keyed)
        self.assertIn("auth", str(ctx.exception))
        self.assertNotIn("super-secret", str(ctx.exception))

        with self.assertRaises(FederationError) as ctx:
            validate_bundle(keyed, key=b"wrong-key-value")
        self.assertNotIn("super-secret", str(ctx.exception))
        self.assertNotIn("wrong-key-value", str(ctx.exception))

        with self.assertRaises(FederationError) as ctx:
            validate_bundle(self.bundle, key=key)
        self.assertIn("auth", str(ctx.exception))

        for bad_key in (b"", "", 123, []):
            with self.assertRaises(FederationError) as ctx:
                validate_bundle(keyed, key=bad_key)
            self.assertNotIn("super-secret", str(ctx.exception))

        empty_bundle = copy.deepcopy(keyed)
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(empty_bundle, key=b"")
        self.assertIn("key", str(ctx.exception).lower())

        tamper = copy.deepcopy(keyed)
        tamper["auth"]["value"] = "f" * 64
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(tamper, key=key)
        self.assertIn("HMAC", str(ctx.exception))
        tamper = copy.deepcopy(keyed)
        tamper["auth"]["scheme"] = "md5"
        with self.assertRaises(FederationError):
            validate_bundle(tamper, key=key)
        tamper = copy.deepcopy(keyed)
        del tamper["auth"]["value"]
        with self.assertRaises(FederationError):
            validate_bundle(tamper, key=key)
        tamper = copy.deepcopy(keyed)
        tamper["auth"]["extra"] = "x"
        with self.assertRaises(FederationError):
            validate_bundle(tamper, key=key)
        tamper = copy.deepcopy(keyed)
        tamper["auth"]["value"] = "A" * 64
        with self.assertRaises(FederationError):
            validate_bundle(tamper, key=key)


class ImportAndInboxTests(unittest.TestCase):
    def make_bundle(self, peer=PEER, generated=GENERATED, key=None, ids=("e1", "e2")):
        events = [
            make_event(id=ident, ts=f"2026-12-23T0{index + 1}:00:00Z",
                       hot=50 + index)
            for index, ident in enumerate(ids)
        ]
        return build_bundle(
            events,
            peer=peer,
            generated_at=generated,
            key=key,
            include_titles=True,
        )

    def test_import_upsert_and_sorted_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle_a = self.make_bundle(ids=("e1", "e2"))
            result = import_bundle(
                root, bundle_a, received_at="2026-12-23T12:00:00Z"
            )
            self.assertEqual(
                result, {"count": 2, "added": 2, "updated": 0, "inbox_total": 2}
            )
            inbox = root / "data" / "federation" / "inbox.jsonl"
            rows = read_rows(inbox)
            self.assertEqual(len(rows), 2)
            self.assertEqual(
                set(rows[0].keys()),
                {"id", "peer", "received_at", "origin_generated_at", "record"},
            )
            self.assertEqual(rows[0]["peer"], PEER)
            self.assertEqual(rows[0]["received_at"], "2026-12-23T12:00:00Z")
            self.assertEqual(rows[0]["origin_generated_at"], GENERATED)
            self.assertEqual(
                set(rows[0]["record"].keys()),
                {"id", "ts", "domain", "category", "hot", "confidence",
                 "entities", "title"},
            )
            self.assertNotIn("source", rows[0]["record"])
            self.assertNotIn("body", rows[0]["record"])

            bundle_b = self.make_bundle(
                generated="2026-12-23T13:00:00+00:00", ids=("e2", "e3")
            )
            result = import_bundle(
                root, bundle_b, received_at="2026-12-23T13:30:00+00:00"
            )
            self.assertEqual(
                result, {"count": 2, "added": 1, "updated": 1, "inbox_total": 3}
            )
            rows = read_rows(inbox)
            self.assertEqual(
                [(row["peer"], row["id"]) for row in rows],
                sorted((row["peer"], row["id"]) for row in rows),
            )
            by_id = {row["id"]: row for row in rows}
            e2_id = event_id(PEER, "e2")
            self.assertEqual(by_id[e2_id]["received_at"], "2026-12-23T13:30:00Z")
            self.assertEqual(
                by_id[e2_id]["origin_generated_at"], "2026-12-23T13:00:00Z"
            )
            e1_id = event_id(PEER, "e1")
            self.assertEqual(by_id[e1_id]["received_at"], "2026-12-23T12:00:00Z")

            peer_b = self.make_bundle(peer="peer-beta", ids=("e4",))
            result = import_bundle(
                root, peer_b, received_at="2026-12-23T12:00:00Z"
            )
            self.assertEqual(result["added"], 1)
            rows = read_rows(inbox)
            self.assertEqual(
                [(row["peer"], row["id"]) for row in rows],
                sorted((row["peer"], row["id"]) for row in rows),
            )

    def test_malformed_rows_skipped_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inbox = root / "data" / "federation" / "inbox.jsonl"
            self.assertEqual(
                inbox_report(root),
                {"count": 0, "peers": [], "items": []},
            )
            bundle = self.make_bundle(ids=("e1", "e2", "e3"))
            import_bundle(root, bundle, received_at="2026-12-23T12:00:00Z")
            bad = self.make_bundle(peer="peer-beta", ids=("e9",))
            import_bundle(root, bad, received_at="2026-12-23T12:30:00Z")
            with open(inbox, "a", encoding="utf-8") as handle:
                handle.write("{not valid json\n")
                handle.write('{"id":"FED-0000000000000000"}\n')
                handle.write('{"id": 5, "peer": "x", "received_at": "bad", '
                             '"origin_generated_at": "bad", "record": {}}\n')

            report = inbox_report(root)
            self.assertEqual(report["count"], 4)
            self.assertEqual(report["peers"], ["peer-alpha", "peer-beta"])
            self.assertEqual(len(report["items"]), 4)
            first = report["items"][0]
            self.assertEqual(
                set(first.keys()),
                {"id", "peer", "received_at", "origin_generated_at", "ts",
                 "domain", "category", "hot"},
            )
            self.assertEqual(first["peer"], "peer-beta")
            self.assertEqual(first["id"], event_id("peer-beta", "e9"))
            self.assertEqual(
                [(item["received_at"], item["id"]) for item in report["items"]],
                sorted(
                    ((item["received_at"], item["id"]) for item in report["items"]),
                    reverse=True,
                ),
            )
            limited = inbox_report(root, limit=2)
            self.assertEqual(limited["count"], 4)
            self.assertEqual(len(limited["items"]), 2)
            self.assertEqual(limited["items"], report["items"][:2])
            for item in report["items"]:
                self.assertNotIn("record", item)
                self.assertNotIn("title", item)

            # Importing again drops malformed lines and keeps valid rows.
            result = import_bundle(
                root, bundle, received_at="2026-12-23T14:00:00Z"
            )
            self.assertEqual(result["updated"], 3)
            self.assertEqual(result["inbox_total"], 4)
            rows = read_rows(inbox)
            self.assertEqual(len(rows), 4)
            self.assertEqual(inbox_report(root)["count"], 4)

            for bad_limit in (0, 501, -1, True, False, "5", 1.5, None):
                with self.assertRaises(FederationError):
                    inbox_report(root, limit=bad_limit)

    def test_same_received_at_orders_by_id_descending(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = self.make_bundle(ids=("e1", "e2", "e3"))
            import_bundle(root, bundle, received_at="2026-12-23T12:00:00Z")
            report = inbox_report(root)
            ids = [item["id"] for item in report["items"]]
            self.assertEqual(ids, sorted(ids, reverse=True))
            self.assertEqual(len(ids), 3)

    def test_import_does_not_touch_events_or_feeds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            events = root / "data" / "events.jsonl"
            events.parent.mkdir(parents=True)
            events.write_text(
                json.dumps(make_event()) + "\n", encoding="utf-8"
            )
            feeds = root / "feeds"
            feeds.mkdir()
            (feeds / "assets.csv").write_text("sentinel-assets\n", encoding="utf-8")
            (feeds / "feeds.txt").write_text("sentinel-feeds\n", encoding="utf-8")
            before = {
                path: path.read_bytes()
                for path in (events, feeds / "assets.csv", feeds / "feeds.txt")
            }
            bundle = self.make_bundle()
            import_bundle(root, bundle, received_at="2026-12-23T12:00:00Z")
            inbox_report(root)
            for path, content in before.items():
                self.assertEqual(path.read_bytes(), content)
            self.assertEqual(
                sorted(p.name for p in feeds.iterdir()),
                ["assets.csv", "feeds.txt"],
            )
            self.assertFalse((root / "data" / "federation" / "events.jsonl").exists())

    def test_import_key_failure_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            keyed = self.make_bundle(key=b"k" * 16)
            with self.assertRaises(FederationError):
                import_bundle(root, keyed, key=b"wrong-key", received_at=GENERATED)
            self.assertFalse((root / "data").exists())
            with self.assertRaises(FederationError):
                import_bundle(root, keyed, received_at=GENERATED)
            self.assertFalse((root / "data").exists())

    def test_received_at_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = self.make_bundle()
            with self.assertRaises(FederationError):
                import_bundle(root, bundle, received_at="not-a-time")
            import_bundle(root, bundle)
            rows = read_rows(root / "data" / "federation" / "inbox.jsonl")
            self.assertRegex(
                rows[0]["received_at"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$"
            )


class FederationCLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        events = [
            make_event(id="evt-a", source="feed-a", ts="2026-12-23T08:00:00Z"),
            make_event(id="evt-b", source="feed-b", ts="2026-12-23T11:59:59Z"),
            make_event(id="evt-priv", source="feed-a", priv=True,
                       title="CLI-PRIVATE-SENTINEL"),
            make_event(id="evt-late", source="feed-a", ts="2026-12-24T00:00:00Z"),
        ]
        write_jsonl(self.root / "data" / "events.jsonl", events)
        (self.root / "feeds").mkdir()
        (self.root / "feeds" / "assets.csv").write_text(
            "sentinel-feed\n", encoding="utf-8"
        )
        self.key = self.root / "federation.key"
        self.key.write_bytes(b"cli-shared-secret")
        self.out = self.root / "out" / "bundle.json"

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(TOOL), *[str(arg) for arg in args]],
            capture_output=True,
            text=True,
            cwd=str(REPO),
        )

    def test_export_requires_selector(self):
        result = self.run_cli(
            "export", "--root", self.root, "--peer", PEER, "--out", self.out
        )
        self.assertEqual(result.returncode, 1)
        self.assertTrue(result.stderr.startswith("federation: error:"))
        self.assertIn("selector", result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        self.assertFalse(self.out.exists())

    def test_export_inspect_import_round_trip(self):
        result = self.run_cli(
            "export",
            "--root", self.root,
            "--peer", PEER,
            "--out", self.out,
            "--source", "feed-a",
            "--since", "2026-12-23",
            "--until", "2026-12-23T23:59:59Z",
            "--category", "vuln",
            "--domain", "cyber",
            "--entity-type", "cve",
            "--entity-type", "domain",
            "--include-tags",
            "--include-titles",
            "--include-location",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            f"federation: exported 1 records to {self.out}",
        )
        self.assertTrue(self.out.exists())
        self.assertEqual(stat.S_IMODE(self.out.stat().st_mode), 0o600)
        data = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(data["peer"], PEER)
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["format"], FORMAT)
        self.assertRegex(
            data["generated_at"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$"
        )
        self.assertEqual(data["records"][0]["id"], event_id(PEER, "evt-a"))
        self.assertEqual(data["records"][0]["title"], "SENTINEL-TITLE")
        self.assertNotIn("CLI-PRIVATE-SENTINEL", self.out.read_text())
        self.assertNotIn("SENTINEL-BODY", self.out.read_text())

        inspect_json = self.run_cli("inspect", self.out, "--json")
        self.assertEqual(inspect_json.returncode, 0, inspect_json.stderr)
        summary = json.loads(inspect_json.stdout)
        self.assertEqual(
            set(summary.keys()),
            {"format", "peer", "generated_at", "count", "checksum",
             "authenticated"},
        )
        self.assertFalse(summary["authenticated"])
        self.assertEqual(summary["count"], 1)

        inspect_text = self.run_cli("inspect", self.out)
        self.assertEqual(inspect_text.returncode, 0, inspect_text.stderr)
        self.assertIn("format: watchpost-federation/0.1", inspect_text.stdout)
        self.assertIn("authenticated: false", inspect_text.stdout)

        dest = self.root / "dest"
        imported = self.run_cli("import", self.out, "--root", dest)
        self.assertEqual(imported.returncode, 0, imported.stderr)
        self.assertEqual(
            imported.stdout.strip(),
            "federation: imported 1 records (added=1 updated=0 inbox=1)",
        )
        self.assertTrue(
            (dest / "data" / "federation" / "inbox.jsonl").exists()
        )
        self.assertFalse((dest / "data" / "events.jsonl").exists())
        self.assertFalse((dest / "feeds").exists())
        again = self.run_cli("import", self.out, "--root", dest)
        self.assertEqual(again.returncode, 0, again.stderr)
        self.assertEqual(
            again.stdout.strip(),
            "federation: imported 1 records (added=0 updated=1 inbox=1)",
        )
        self.assertEqual(
            (self.root / "feeds" / "assets.csv").read_text(encoding="utf-8"),
            "sentinel-feed\n",
        )

    def test_all_public_export_excludes_private(self):
        result = self.run_cli(
            "export",
            "--root", self.root,
            "--peer", PEER,
            "--out", self.out,
            "--all-public",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout.strip(),
            f"federation: exported 3 records to {self.out}",
        )
        text = self.out.read_text(encoding="utf-8")
        self.assertNotIn("CLI-PRIVATE-SENTINEL", text)
        self.assertNotIn("evt-priv", text)

    def test_keyed_export_and_inspect(self):
        result = self.run_cli(
            "export",
            "--root", self.root,
            "--peer", PEER,
            "--out", self.out,
            "--source", "feed-b",
            "--key-file", self.key,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(data["auth"]["scheme"], "hmac-sha256")
        verified = self.run_cli(
            "inspect", self.out, "--key-file", self.key, "--json"
        )
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertTrue(json.loads(verified.stdout)["authenticated"])
        self.assertNotIn("cli-shared-secret", verified.stdout)
        self.assertNotIn("cli-shared-secret", verified.stderr)

        missing_key = self.run_cli("inspect", self.out, "--json")
        self.assertEqual(missing_key.returncode, 1)
        self.assertIn("federation: error:", missing_key.stderr)
        self.assertNotIn("Traceback", missing_key.stderr)
        self.assertNotIn("cli-shared-secret", missing_key.stderr)

        wrong_key = self.root / "wrong.key"
        wrong_key.write_bytes(b"wrong-secret-bytes")
        bad = self.run_cli("inspect", self.out, "--key-file", wrong_key)
        self.assertEqual(bad.returncode, 1)
        self.assertIn("federation: error:", bad.stderr)
        self.assertNotIn("wrong-secret-bytes", bad.stderr)
        self.assertNotIn("cli-shared-secret", bad.stderr)
        self.assertNotIn("Traceback", bad.stderr)

        import_bad = self.run_cli(
            "import", self.out, "--root", self.root / "dest",
            "--key-file", wrong_key,
        )
        self.assertEqual(import_bad.returncode, 1)
        self.assertFalse((self.root / "dest").exists())

    def test_cli_clean_errors(self):
        missing_events_root = self.root / "empty-root"
        result = self.run_cli(
            "export", "--root", missing_events_root, "--peer", PEER,
            "--out", self.out, "--all-public",
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("federation: error:", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

        bad_entity = self.run_cli(
            "export", "--root", self.root, "--peer", PEER,
            "--out", self.out, "--all-public", "--entity-type", "bogus",
        )
        self.assertEqual(bad_entity.returncode, 1)
        self.assertIn("federation: error:", bad_entity.stderr)
        self.assertIn("bogus", bad_entity.stderr)
        self.assertNotIn("Traceback", bad_entity.stderr)

        bad_peer = self.run_cli(
            "export", "--root", self.root, "--peer", ".bad", "--out", self.out,
            "--all-public",
        )
        self.assertEqual(bad_peer.returncode, 1)
        self.assertIn("federation: error:", bad_peer.stderr)

        bad_since = self.run_cli(
            "export", "--root", self.root, "--peer", PEER, "--out", self.out,
            "--since", "not-a-date",
        )
        self.assertEqual(bad_since.returncode, 1)
        self.assertIn("federation: error:", bad_since.stderr)
        self.assertNotIn("Traceback", bad_since.stderr)

        missing_key = self.root / "missing.key"
        no_key = self.run_cli(
            "export", "--root", self.root, "--peer", PEER, "--out", self.out,
            "--all-public", "--key-file", missing_key,
        )
        self.assertEqual(no_key.returncode, 1)
        self.assertIn("key file not found", no_key.stderr)
        self.assertNotIn("Traceback", no_key.stderr)

        empty_key = self.root / "empty.key"
        empty_key.write_bytes(b"")
        empty = self.run_cli(
            "export", "--root", self.root, "--peer", PEER, "--out", self.out,
            "--all-public", "--key-file", empty_key,
        )
        self.assertEqual(empty.returncode, 1)
        self.assertIn("key file is empty", empty.stderr)
        self.assertNotIn("Traceback", empty.stderr)

        bad_bundle = self.root / "bad.json"
        bad_bundle.write_text("{not json", encoding="utf-8")
        bad_inspect = self.run_cli("inspect", bad_bundle)
        self.assertEqual(bad_inspect.returncode, 1)
        self.assertIn("federation: error:", bad_inspect.stderr)
        self.assertNotIn("Traceback", bad_inspect.stderr)

        missing_bundle = self.run_cli("inspect", self.root / "nope.json")
        self.assertEqual(missing_bundle.returncode, 1)
        self.assertIn("federation: error:", missing_bundle.stderr)

        tampered = self.root / "tampered.json"
        data = build_bundle(
            [make_event()], peer=PEER, generated_at=GENERATED
        )
        data["checksum"] = "0" * 64
        tampered.write_text(json.dumps(data), encoding="utf-8")
        bad_checksum = self.run_cli("inspect", tampered)
        self.assertEqual(bad_checksum.returncode, 1)
        self.assertIn("federation: error:", bad_checksum.stderr)
        self.assertNotIn("Traceback", bad_checksum.stderr)

        unknown = self.run_cli("export", "--bogus")
        self.assertEqual(unknown.returncode, 2)

    def test_compileall(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "compileall",
                "-q",
                "watchpost/federation.py",
                "tools/federation.py",
                "tests/test_federation.py",
            ],
            cwd=str(REPO),
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
