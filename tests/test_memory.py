"""Offline deterministic tests for Watchpost Operational Memory."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.memory import (
    MemoryError,
    load_outcomes,
    load_predictions,
    record_outcomes,
    report,
    snapshot_board,
)

REPO = Path(__file__).resolve().parent.parent
RECORDED_AT = "2026-12-23T12:00:00Z"

PREDICTION_KEYS = {
    "id",
    "kind",
    "subject_id",
    "recorded_at",
    "classification",
    "confidence",
    "observed",
    "inferred",
    "predicted_affected",
    "predicted_critical",
    "assumptions",
}


def toy_board():
    return {
        "generated_at": RECORDED_AT,
        "assessments": [
            {
                "event_id": "evt-1",
                "title": "Fiber cut in office",
                "ts": "2026-12-23T10:00:00Z",
                "source": "rss",
                "category": "news",
                "hot": 80,
                "classification": "SIMULATED",
                "confidence": 0.8,
                "matched_assets": ["fiber"],
                "impacted": [
                    {
                        "asset_id": "vpn",
                        "depth": 1,
                        "path": ["fiber", "vpn"],
                        "criticality": 5,
                        "via": ["fiber"],
                    }
                ],
                "critical_affected": 1,
                "spofs": ["fiber"],
                "evidence": [
                    {
                        "asset_id": "fiber",
                        "rule": "indicator_match",
                        "confidence": 0.8,
                        "evidence": "match on fiber",
                    }
                ],
                "assumptions": ["Dependency edges are accurate.", "Impact is graph distance."],
                "extra": "ignored",
            }
        ],
        "incidents": [
            {
                "id": "INC-ABCDEF12",
                "event_ids": ["evt-2", "evt-1"],
                "events": [
                    {
                        "event_id": "evt-1",
                        "title": "Fiber cut in office",
                        "ts": "2026-12-23T10:00:00Z",
                        "source": "rss",
                        "category": "news",
                        "hot": 80,
                        "matched_assets": ["fiber"],
                    },
                    {
                        "event_id": "evt-2",
                        "title": "Board alert",
                        "ts": "2026-12-23T09:00:00Z",
                        "source": "kev",
                        "category": "vuln",
                        "hot": 40,
                        "matched_assets": ["vpn"],
                    },
                ],
                "basis": [
                    {"a": "evt-1", "b": "evt-2", "shared_assets": ["vpn"]}
                ],
                "shared_assets": ["vpn"],
                "affected_assets": ["web", "fiber", "vpn"],
                "critical_impacted": 2,
                "max_depth": 2,
                "spofs": ["fiber"],
                "assumptions": ["Overlap is a correlation signal."],
            }
        ],
        "scenarios": [
            {
                "id": "fiber-cut",
                "name": "Fiber cut",
                "failures": ["fiber"],
                "duration_min": 60,
                "baseline": {
                    "affected": ["vpn", "fiber"],
                    "critical_affected": 1,
                },
                "interventions": [
                    {
                        "id": "protect-vpn",
                        "name": "Protect VPN",
                        "type": "protect",
                        "assets": ["vpn"],
                        "reduction": {"affected": 1, "critical": 1},
                        "best": True,
                    }
                ],
                "best_intervention": "protect-vpn",
                "assumptions": ["Model assumptions hold."],
            }
        ],
    }


def valid_outcome(**overrides):
    data = {
        "id": "out-1",
        "kind": "consequence",
        "subject_id": "evt-1",
        "observed_at": "2026-12-23T14:00:00+02:00",
        "actual_affected": ["fiber", "vpn"],
    }
    data.update(overrides)
    return data


def spread_result(hours=24):
    return {
        "classification": "SIMULATED",
        "hours": hours,
        "entries": ["fiber"],
        "apply_hour": 0,
        "interventions": [],
        "weights": {
            "unit": "hours",
            "note": (
                "Modeled traversal hours, not probabilities; calibrate against "
                "recorded outcomes before reading them as likelihoods."
            ),
        },
        "snapshots": [
            {
                "hour": 0,
                "affected": ["fiber"],
                "affected_count": 1,
                "critical_affected": 1,
                "new_affected": ["fiber"],
            },
            {
                "hour": 3,
                "affected": ["fiber", "vpn"],
                "affected_count": 2,
                "critical_affected": 2,
                "new_affected": ["vpn"],
            },
            {
                "hour": hours,
                "affected": ["fiber", "vpn", "db"],
                "affected_count": 3,
                "critical_affected": 2,
                "new_affected": ["db"],
            },
        ],
        "summary": {
            "entry_count": 1,
            "affected_count": 3,
            "critical_affected": 2,
            "new_after_hour_zero": 2,
            "first_spread_hour": 3,
        },
        "assumptions": [
            "Hour 0 is the current state.",
            "Weights are modeled traversal hours, not probabilities.",
        ],
    }


def spread_board(hours=24):
    return {
        "generated_at": RECORDED_AT,
        "scenarios": [
            {
                "id": "fiber-spread",
                "failures": ["fiber"],
                "spread": spread_result(hours),
            }
        ],
    }


class SnapshotTests(unittest.TestCase):
    def test_snapshot_all_kinds_and_exact_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = snapshot_board(root, toy_board())
            self.assertEqual(len(records), 3)
            self.assertEqual(
                [row["kind"] for row in records],
                ["consequence", "incident", "whatif"],
            )
            by_kind = {row["kind"]: row for row in records}
            for row in records:
                self.assertEqual(set(row), PREDICTION_KEYS)
                self.assertRegex(row["id"], r"^PRED-[0-9a-f]{12}$")
                self.assertEqual(row["recorded_at"], RECORDED_AT)

            cons = by_kind["consequence"]
            self.assertEqual(cons["subject_id"], "evt-1")
            self.assertEqual(cons["classification"], "SIMULATED")
            self.assertEqual(cons["confidence"], 0.8)
            self.assertEqual(cons["predicted_affected"], ["fiber", "vpn"])
            self.assertEqual(cons["predicted_critical"], 1)
            self.assertEqual(
                set(cons["observed"]),
                {"title", "ts", "source", "category", "hot", "matched_assets"},
            )
            self.assertEqual(cons["observed"]["title"], "Fiber cut in office")
            self.assertEqual(cons["observed"]["matched_assets"], ["fiber"])
            self.assertEqual(
                set(cons["inferred"]), {"impacted", "evidence", "spofs"}
            )
            self.assertEqual(
                cons["inferred"]["impacted"],
                [
                    {
                        "asset_id": "vpn",
                        "depth": 1,
                        "path": ["fiber", "vpn"],
                        "criticality": 5,
                    }
                ],
            )
            self.assertEqual(cons["inferred"]["spofs"], ["fiber"])
            self.assertEqual(
                cons["inferred"]["evidence"],
                [
                    {
                        "asset_id": "fiber",
                        "rule": "indicator_match",
                        "confidence": 0.8,
                        "evidence": "match on fiber",
                    }
                ],
            )
            self.assertEqual(
                cons["assumptions"],
                ["Dependency edges are accurate.", "Impact is graph distance."],
            )

            inc = by_kind["incident"]
            self.assertEqual(inc["subject_id"], "INC-ABCDEF12")
            self.assertEqual(inc["classification"], "INFERRED")
            self.assertIsNone(inc["confidence"])
            self.assertEqual(inc["predicted_affected"], ["fiber", "vpn", "web"])
            self.assertEqual(inc["predicted_critical"], 2)
            self.assertEqual(
                set(inc["observed"]), {"event_ids", "events"}
            )
            self.assertEqual(inc["observed"]["event_ids"], ["evt-1", "evt-2"])
            for event in inc["observed"]["events"]:
                self.assertEqual(
                    set(event),
                    {"event_id", "title", "ts", "source", "category", "hot"},
                )
            self.assertEqual(
                set(inc["inferred"]),
                {"basis", "shared_assets", "max_depth", "spofs"},
            )
            self.assertEqual(inc["inferred"]["shared_assets"], ["vpn"])
            self.assertEqual(inc["inferred"]["max_depth"], 2)
            self.assertEqual(inc["inferred"]["spofs"], ["fiber"])
            self.assertEqual(
                inc["inferred"]["basis"],
                [{"a": "evt-1", "b": "evt-2", "shared_assets": ["vpn"]}],
            )

            what = by_kind["whatif"]
            self.assertEqual(what["subject_id"], "fiber-cut")
            self.assertEqual(what["classification"], "SIMULATED")
            self.assertIsNone(what["confidence"])
            self.assertEqual(what["predicted_affected"], ["fiber", "vpn"])
            self.assertEqual(what["predicted_critical"], 1)
            self.assertEqual(
                what["observed"], {"failures": ["fiber"], "duration_min": 60}
            )
            self.assertEqual(
                set(what["inferred"]), {"best_intervention", "interventions"}
            )
            self.assertEqual(what["inferred"]["best_intervention"], "protect-vpn")
            self.assertEqual(
                what["inferred"]["interventions"],
                [
                    {
                        "id": "protect-vpn",
                        "type": "protect",
                        "reduction": {"affected": 1, "critical": 1},
                        "best": True,
                    }
                ],
            )
            self.assertEqual(what["assumptions"], ["Model assumptions hold."])

            path = root / "data" / "memory" / "predictions.jsonl"
            self.assertTrue(path.is_file())
            self.assertEqual(len(load_predictions(root)), 3)

    def test_snapshot_dedupe_edit_and_recorded_at_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = snapshot_board(root, toy_board())
            first_ids = sorted(row["id"] for row in first)
            second = snapshot_board(root, toy_board())
            self.assertEqual(sorted(row["id"] for row in second), first_ids)
            self.assertEqual(len(load_predictions(root)), 3)

            updated = snapshot_board(
                root, toy_board(), recorded_at="2026-12-24T00:00:00Z"
            )
            self.assertEqual(sorted(row["id"] for row in updated), first_ids)
            loaded = {row["id"]: row for row in load_predictions(root)}
            consequence = next(
                row for row in loaded.values() if row["kind"] == "consequence"
            )
            self.assertEqual(consequence["recorded_at"], "2026-12-24T00:00:00Z")
            self.assertEqual(len(loaded), 3)

            edited = toy_board()
            edited["assessments"][0]["critical_affected"] = 3
            changed = snapshot_board(
                root, edited, recorded_at="2026-12-25T00:00:00Z"
            )
            new_consequence = next(
                row for row in changed if row["kind"] == "consequence"
            )
            old_consequence = next(
                row
                for row in load_predictions(root)
                if row["kind"] == "consequence"
                and row["id"] == consequence["id"]
            )
            self.assertEqual(old_consequence["predicted_critical"], 1)
            self.assertEqual(new_consequence["predicted_critical"], 3)
            self.assertNotIn(new_consequence["id"], first_ids)
            self.assertEqual(len(load_predictions(root)), 4)

    def test_snapshot_missing_sections_and_recorded_at_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            only_cons = {
                "generated_at": RECORDED_AT,
                "assessments": [toy_board()["assessments"][0]],
            }
            records = snapshot_board(root, only_cons)
            self.assertEqual([row["kind"] for row in records], ["consequence"])

            no_sections = {"generated_at": RECORDED_AT, "incidents": None}
            self.assertEqual(snapshot_board(root, no_sections), [])

            with self.assertRaises(MemoryError):
                snapshot_board(root, {"assessments": []})
            with self.assertRaises(MemoryError):
                snapshot_board(root, {"assessments": []}, recorded_at="")
            with self.assertRaises(MemoryError):
                snapshot_board(root, toy_board(), recorded_at=5)
            with self.assertRaises(MemoryError):
                snapshot_board(root, toy_board(), recorded_at="not-a-date")
            with self.assertRaises(MemoryError):
                snapshot_board(root, [])

            override = snapshot_board(
                root,
                {"assessments": [toy_board()["assessments"][0]]},
                recorded_at="2026-12-26T00:00:00Z",
            )
            self.assertEqual(override[0]["recorded_at"], "2026-12-26T00:00:00Z")

    def test_snapshot_skips_malformed_section_rows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            board = {
                "generated_at": RECORDED_AT,
                "assessments": [None, {}, {"event_id": ""}],
                "incidents": [{"id": 5}],
                "scenarios": [{"id": ""}],
            }
            self.assertEqual(snapshot_board(root, board), [])


class SpreadMemoryTests(unittest.TestCase):
    def test_spread_snapshot_schema_id_and_dedupe(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = snapshot_board(root, spread_board())
            self.assertEqual(
                [row["kind"] for row in records], ["whatif", "spread"]
            )
            spread = next(row for row in records if row["kind"] == "spread")
            self.assertEqual(set(spread), PREDICTION_KEYS)
            self.assertRegex(spread["id"], r"^PRED-[0-9a-f]{12}$")
            self.assertEqual(spread["subject_id"], "fiber-spread")
            self.assertEqual(spread["recorded_at"], RECORDED_AT)
            self.assertEqual(spread["classification"], "SIMULATED")
            self.assertIsNone(spread["confidence"])
            self.assertEqual(spread["predicted_affected"], ["db", "fiber", "vpn"])
            self.assertEqual(spread["predicted_critical"], 2)
            self.assertEqual(
                spread["observed"],
                {
                    "scenario_id": "fiber-spread",
                    "hours": 24,
                    "apply_hour": 0,
                    "entries": ["fiber"],
                },
            )
            self.assertEqual(
                set(spread["inferred"]),
                {"hour", "final_affected", "summary", "weights_note"},
            )
            self.assertEqual(spread["inferred"]["hour"], 24)
            self.assertEqual(
                spread["inferred"]["final_affected"], ["db", "fiber", "vpn"]
            )
            self.assertEqual(
                spread["inferred"]["summary"],
                {
                    "entry_count": 1,
                    "affected_count": 3,
                    "critical_affected": 2,
                    "new_after_hour_zero": 2,
                    "first_spread_hour": 3,
                },
            )
            self.assertIn(
                "not probabilities", spread["inferred"]["weights_note"].lower()
            )
            self.assertEqual(
                spread["assumptions"],
                [
                    "Hour 0 is the current state.",
                    "Weights are modeled traversal hours, not probabilities.",
                ],
            )
            basis = {
                "kind": "spread",
                "subject_id": "fiber-spread",
                "predicted_affected": ["db", "fiber", "vpn"],
                "predicted_critical": 2,
                "assumptions": spread["assumptions"],
                "confidence": None,
            }
            expected = "PRED-" + hashlib.sha256(
                json.dumps(
                    basis,
                    ensure_ascii=False,
                    sort_keys=True,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
            ).hexdigest()[:12]
            self.assertEqual(spread["id"], expected)

            again = snapshot_board(root, spread_board())
            self.assertEqual(
                sorted(row["id"] for row in again),
                sorted(row["id"] for row in records),
            )
            self.assertEqual(len(load_predictions(root)), 2)

            edited = spread_board()
            edited["scenarios"][0]["spread"]["snapshots"][-1]["affected"] = [
                "fiber",
                "vpn",
                "db",
                "web",
            ]
            edited["scenarios"][0]["spread"]["summary"]["affected_count"] = 4
            changed = snapshot_board(
                root, edited, recorded_at="2026-12-24T00:00:00Z"
            )
            new_spread = next(
                row for row in changed if row["kind"] == "spread"
            )
            self.assertNotEqual(new_spread["id"], spread["id"])
            self.assertEqual(
                new_spread["predicted_affected"],
                ["db", "fiber", "vpn", "web"],
            )
            loaded = {row["id"]: row for row in load_predictions(root)}
            self.assertIn(spread["id"], loaded)
            self.assertIn(new_spread["id"], loaded)
            self.assertEqual(loaded[spread["id"]]["predicted_affected"],
                             ["db", "fiber", "vpn"])

    def test_invalid_spread_prediction_records_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            good = next(
                row
                for row in snapshot_board(root, spread_board())
                if row["kind"] == "spread"
            )
            bad_rows = []
            bad_conf = json.loads(json.dumps(good))
            bad_conf["confidence"] = 0.5
            bad_rows.append(bad_conf)
            bad_class = json.loads(json.dumps(good))
            bad_class["classification"] = "INFERRED"
            bad_rows.append(bad_class)
            bad_id = json.loads(json.dumps(good))
            bad_id["id"] = "PRED-000000000000"
            bad_rows.append(bad_id)
            bad_note = json.loads(json.dumps(good))
            del bad_note["inferred"]["weights_note"]
            bad_rows.append(bad_note)
            bad_final = json.loads(json.dumps(good))
            bad_final["inferred"]["final_affected"] = ["fiber"]
            bad_rows.append(bad_final)
            bad_subject = json.loads(json.dumps(good))
            bad_subject["observed"]["scenario_id"] = "other"
            bad_rows.append(bad_subject)
            bad_hours = json.loads(json.dumps(good))
            bad_hours["observed"]["hours"] = True
            bad_rows.append(bad_hours)

            memory_dir = root / "data" / "memory"
            path = memory_dir / "predictions.jsonl"
            lines = [json.dumps(good, sort_keys=True)] + [
                json.dumps(row, sort_keys=True) for row in bad_rows
            ]
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            loaded = load_predictions(root)
            self.assertEqual([row["id"] for row in loaded], [good["id"]])

            malformed = {
                "generated_at": RECORDED_AT,
                "scenarios": [
                    {"id": "bad-one", "spread": "nope"},
                    {"id": "bad-two", "spread": {"snapshots": []}},
                    {"id": "bad-three", "spread": {"snapshots": [{"hour": 1}]}},
                ],
            }
            records = snapshot_board(root / "other", malformed)
            self.assertEqual([row["kind"] for row in records], ["whatif", "whatif", "whatif"])

    def test_spread_outcome_kind_and_report_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = snapshot_board(root, spread_board())
            spread = next(row for row in records if row["kind"] == "spread")
            record_outcomes(
                root,
                [
                    valid_outcome(
                        id="o-match",
                        kind="spread",
                        subject_id="fiber-spread",
                        observed_at="2026-12-23T15:00:00Z",
                        actual_affected=["vpn", "db", "fiber"],
                    ),
                    valid_outcome(
                        id="o-miss",
                        kind="spread",
                        subject_id="fiber-spread",
                        observed_at="2026-12-23T16:00:00Z",
                        actual_affected=["fiber", "web"],
                        prediction_id=spread["id"],
                    ),
                ],
            )
            result = report(root, min_sample=1)
            comparison = {
                row["outcome_id"]: row for row in result["comparisons"]
            }
            self.assertEqual(comparison["o-match"]["status"], "match")
            self.assertEqual(comparison["o-match"]["prediction_id"], spread["id"])
            self.assertEqual(comparison["o-match"]["kind"], "spread")
            self.assertEqual(
                comparison["o-match"]["predicted_affected"],
                ["db", "fiber", "vpn"],
            )
            self.assertEqual(comparison["o-miss"]["status"], "mismatch")
            self.assertEqual(comparison["o-miss"]["missed_affected"], ["web"])
            self.assertEqual(
                comparison["o-miss"]["false_affected"], ["db", "vpn"]
            )
            self.assertEqual(
                [(row["outcome_id"], row["type"], row["asset_id"])
                 for row in result["corrections"]],
                [
                    ("o-miss", "false_impact", "db"),
                    ("o-miss", "false_impact", "vpn"),
                    ("o-miss", "missed_impact", "web"),
                ],
            )
            for row in result["corrections"]:
                self.assertIs(row["review_only"], True)
                self.assertEqual(row["kind"], "spread")
            self.assertEqual(result["summary"]["compared"], 2)
            self.assertEqual(result["summary"]["matched"], 1)
            self.assertIs(result["summary"]["accuracy_claim"], False)
            self.assertNotIn("%", json.dumps(result["summary"]))

    def test_old_records_still_load_with_spread_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = snapshot_board(root, toy_board())
            new = snapshot_board(root, spread_board())
            loaded = load_predictions(root)
            self.assertEqual(len(loaded), len(old) + len(new))
            self.assertEqual(
                [row["kind"] for row in old],
                ["consequence", "incident", "whatif"],
            )
            by_kind = {}
            for row in loaded:
                by_kind.setdefault(row["kind"], 0)
                by_kind[row["kind"]] += 1
            self.assertEqual(by_kind["consequence"], 1)
            self.assertEqual(by_kind["incident"], 1)
            self.assertEqual(by_kind["whatif"], 2)
            self.assertEqual(by_kind["spread"], 1)


class MalformedStoreTests(unittest.TestCase):
    def test_malformed_jsonl_lines_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            memory_dir = root / "data" / "memory"
            memory_dir.mkdir(parents=True)
            good_prediction = snapshot_board(
                Path(tmp) / "other",
                {"generated_at": RECORDED_AT,
                 "assessments": [toy_board()["assessments"][0]]},
            )[0]
            pred_path = memory_dir / "predictions.jsonl"
            pred_path.write_text(
                json.dumps(good_prediction, sort_keys=True) + "\n"
                "not json\n"
                "\n"
                "[1,2,3]\n"
                '{"id": null}\n'
                '{"id": "PRED-000000000000"}\n',
                encoding="utf-8",
            )
            loaded = load_predictions(root)
            self.assertEqual([row["id"] for row in loaded], [good_prediction["id"]])

            out_path = memory_dir / "outcomes.jsonl"
            good_outcome = valid_outcome()
            out_path.write_text(
                json.dumps(good_outcome) + "\n"
                "{broken\n"
                '{"id": "bad id", "kind": "consequence", "subject_id": "x", '
                '"observed_at": "2026-12-23T12:00:00Z", "actual_affected": []}\n'
                '{"id": "missing-fields"}\n',
                encoding="utf-8",
            )
            loaded_out = load_outcomes(root)
            self.assertEqual([row["id"] for row in loaded_out], ["out-1"])
            self.assertEqual(
                loaded_out[0]["observed_at"], "2026-12-23T12:00:00Z"
            )

            built = record_outcomes(root, valid_outcome(id="out-2"))
            self.assertEqual([row["id"] for row in built], ["out-2"])
            self.assertEqual(
                [row["id"] for row in load_outcomes(root)], ["out-1", "out-2"]
            )
            lines = out_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)

            snapshot_board(
                root,
                {"generated_at": RECORDED_AT,
                 "assessments": [toy_board()["assessments"][0]]},
            )
            self.assertEqual(len(load_predictions(root)), 1)


class OutcomeValidationTests(unittest.TestCase):
    def test_valid_defaults_normalization_and_upsert_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            built = record_outcomes(
                root,
                [
                    valid_outcome(id="b-out", actual_affected=[]),
                    valid_outcome(id="a-out", notes="observed outage"),
                ],
            )
            self.assertEqual([row["id"] for row in built], ["b-out", "a-out"])
            by_id = {row["id"]: row for row in built}
            self.assertEqual(
                set(by_id["b-out"]),
                {
                    "id",
                    "kind",
                    "subject_id",
                    "observed_at",
                    "actual_affected",
                    "notes",
                    "prediction_id",
                },
            )
            self.assertEqual(by_id["b-out"]["observed_at"], "2026-12-23T12:00:00Z")
            self.assertEqual(by_id["b-out"]["notes"], "")
            self.assertIsNone(by_id["b-out"]["prediction_id"])
            self.assertEqual(by_id["b-out"]["actual_affected"], [])
            self.assertEqual(by_id["a-out"]["notes"], "observed outage")

            single = record_outcomes(
                root,
                valid_outcome(
                    id="a-out",
                    observed_at="2026-12-23T12:00:00",
                    actual_affected=["vpn"],
                    prediction_id="PRED-0123456789ab",
                ),
            )
            self.assertEqual(len(single), 1)
            self.assertEqual(single[0]["observed_at"], "2026-12-23T12:00:00Z")
            self.assertEqual(single[0]["prediction_id"], "PRED-0123456789ab")
            loaded = load_outcomes(root)
            self.assertEqual([row["id"] for row in loaded], ["a-out", "b-out"])
            self.assertEqual(loaded[0]["actual_affected"], ["vpn"])
            self.assertEqual(loaded[1]["actual_affected"], [])

    def test_validation_errors_have_field_paths(self):
        cases = [
            ("not object", ["nope"], "must be an object"),
            ("unknown key", valid_outcome(extra="x"), "extra"),
            ("missing id", {k: v for k, v in valid_outcome().items() if k != "id"}, "id"),
            ("missing kind", {k: v for k, v in valid_outcome().items() if k != "kind"}, "kind"),
            ("id type", valid_outcome(id=5), "id"),
            ("id leading dash", valid_outcome(id="-bad"), "id"),
            ("id space", valid_outcome(id="bad id"), "id"),
            ("id long", valid_outcome(id="a" * 65), "id"),
            ("kind invalid", valid_outcome(kind="other"), "kind"),
            ("kind type", valid_outcome(kind=1), "kind"),
            ("subject type", valid_outcome(subject_id=5), "subject_id"),
            ("subject empty", valid_outcome(subject_id=""), "subject_id"),
            ("subject blank", valid_outcome(subject_id="   "), "subject_id"),
            ("subject long", valid_outcome(subject_id="s" * 129), "subject_id"),
            ("observed type", valid_outcome(observed_at=5), "observed_at"),
            ("observed bad", valid_outcome(observed_at="yesterday"), "observed_at"),
            ("affected type", valid_outcome(actual_affected="a"), "actual_affected"),
            ("affected item type", valid_outcome(actual_affected=[5]), "actual_affected[0]"),
            ("affected item empty", valid_outcome(actual_affected=[""]), "actual_affected[0]"),
            ("affected item blank", valid_outcome(actual_affected=["  "]), "actual_affected[0]"),
            ("affected item long", valid_outcome(actual_affected=["a" * 129]), "actual_affected[0]"),
            ("affected duplicate", valid_outcome(actual_affected=["a", "a"]), "actual_affected[1]"),
            ("notes type", valid_outcome(notes=None), "notes"),
            ("notes long", valid_outcome(notes="n" * 1001), "notes"),
            ("prediction type", valid_outcome(prediction_id=5), "prediction_id"),
            ("prediction empty", valid_outcome(prediction_id=""), "prediction_id"),
            ("prediction blank", valid_outcome(prediction_id="   "), "prediction_id"),
        ]
        for label, payload, field in cases:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as tmp:
                    with self.assertRaises(MemoryError) as ctx:
                        record_outcomes(Path(tmp), payload)
                    message = str(ctx.exception)
                    self.assertIn("outcomes[0]", message)
                    self.assertIn(field, message)
                    self.assertFalse(
                        (Path(tmp) / "data" / "memory" / "outcomes.jsonl").exists()
                    )

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(MemoryError) as ctx:
                record_outcomes(
                    Path(tmp),
                    [valid_outcome(id="dup"), valid_outcome(id="dup")],
                )
            self.assertIn("outcomes[1].id", str(ctx.exception))
            self.assertIn("duplicate", str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(MemoryError):
                record_outcomes(Path(tmp), "nope")


class ReportTests(unittest.TestCase):
    def test_pinned_latest_and_unmatched_matching(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base = snapshot_board(root, toy_board(), recorded_at="2026-12-23T12:00:00Z")
            old_cons = next(row for row in base if row["kind"] == "consequence")
            edited = toy_board()
            edited["assessments"][0]["critical_affected"] = 2
            changed = snapshot_board(
                root, edited, recorded_at="2026-12-23T13:00:00Z"
            )
            new_cons = next(row for row in changed if row["kind"] == "consequence")
            self.assertNotEqual(old_cons["id"], new_cons["id"])
            self.assertEqual(old_cons["predicted_affected"], new_cons["predicted_affected"])

            outcomes = [
                valid_outcome(id="o-latest", actual_affected=["fiber", "vpn"]),
                valid_outcome(
                    id="o-pinned",
                    prediction_id=old_cons["id"],
                    actual_affected=["fiber", "vpn", "db"],
                ),
                valid_outcome(
                    id="o-unmatched",
                    kind="incident",
                    subject_id="INC-MISSING",
                    actual_affected=["fiber"],
                ),
                valid_outcome(
                    id="o-badpin",
                    kind="whatif",
                    subject_id="fiber-cut",
                    prediction_id="PRED-deadbeef0000",
                    actual_affected=["fiber"],
                ),
            ]
            record_outcomes(root, outcomes)
            result = report(root)
            self.assertEqual(
                set(result["summary"]),
                {
                    "predictions",
                    "outcomes",
                    "compared",
                    "matched",
                    "mismatched",
                    "unmatched_outcomes",
                    "corrections",
                    "min_validation_sample",
                    "validation_status",
                    "accuracy_claim",
                    "caveat",
                },
            )
            summary = result["summary"]
            self.assertEqual(summary["predictions"], 4)
            self.assertEqual(summary["outcomes"], 4)
            self.assertEqual(summary["compared"], 2)
            self.assertEqual(summary["matched"], 1)
            self.assertEqual(summary["mismatched"], 1)
            self.assertEqual(summary["unmatched_outcomes"], 2)
            self.assertEqual(summary["corrections"], 1)

            comparisons = {row["outcome_id"]: row for row in result["comparisons"]}
            self.assertEqual(
                set(comparisons), {"o-latest", "o-pinned"}
            )
            self.assertEqual(comparisons["o-latest"]["prediction_id"], new_cons["id"])
            self.assertEqual(comparisons["o-latest"]["status"], "match")
            self.assertEqual(comparisons["o-latest"]["missed_affected"], [])
            self.assertEqual(comparisons["o-latest"]["false_affected"], [])
            self.assertEqual(comparisons["o-pinned"]["prediction_id"], old_cons["id"])
            self.assertEqual(comparisons["o-pinned"]["status"], "mismatch")
            self.assertEqual(comparisons["o-pinned"]["missed_affected"], ["db"])
            self.assertEqual(comparisons["o-pinned"]["false_affected"], [])
            self.assertEqual(
                set(comparisons["o-pinned"]),
                {
                    "outcome_id",
                    "prediction_id",
                    "kind",
                    "subject_id",
                    "observed_at",
                    "predicted_affected",
                    "actual_affected",
                    "missed_affected",
                    "false_affected",
                    "status",
                    "notes",
                },
            )

    def test_match_mismatch_corrections_and_no_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "feeds").mkdir()
            (root / "feeds" / "assets.csv").write_text(
                "id,name\nfiber,Fiber\n", encoding="utf-8"
            )
            (root / "data").mkdir()
            (root / "data" / "board.json").write_text(
                json.dumps(toy_board()), encoding="utf-8"
            )
            before = {
                str(path.relative_to(root)): path.read_bytes()
                for path in sorted(root.rglob("*"))
                if path.is_file() and "data/memory" not in str(path.relative_to(root))
            }
            snapshot_board(root, toy_board())
            record_outcomes(
                root,
                [
                    valid_outcome(id="o-match", actual_affected=["vpn", "fiber"]),
                    valid_outcome(id="o-mismatch", actual_affected=["fiber", "db"]),
                ],
            )
            outside_before = {
                str(path.relative_to(root)): path.read_bytes()
                for path in sorted(root.rglob("*"))
                if path.is_file()
                and "data/memory" not in str(path.relative_to(root))
            }
            self.assertEqual(before, outside_before)

            first = report(root)
            second = report(root)
            self.assertEqual(first, second)
            outside_after = {
                str(path.relative_to(root)): path.read_bytes()
                for path in sorted(root.rglob("*"))
                if path.is_file()
                and "data/memory" not in str(path.relative_to(root))
            }
            self.assertEqual(outside_before, outside_after)
            self.assertEqual(
                sorted(path.name for path in (root / "data" / "memory").iterdir()),
                ["outcomes.jsonl", "predictions.jsonl"],
            )

            comparisons = {row["outcome_id"]: row for row in first["comparisons"]}
            self.assertEqual(comparisons["o-match"]["status"], "match")
            self.assertEqual(comparisons["o-mismatch"]["status"], "mismatch")
            self.assertEqual(comparisons["o-mismatch"]["missed_affected"], ["db"])
            self.assertEqual(comparisons["o-mismatch"]["false_affected"], ["vpn"])
            self.assertEqual(comparisons["o-mismatch"]["notes"], "")
            self.assertEqual(comparisons["o-mismatch"]["observed_at"], "2026-12-23T12:00:00Z")

            corrections = first["corrections"]
            self.assertEqual(len(corrections), 2)
            self.assertEqual(
                [(row["outcome_id"], row["type"], row["asset_id"]) for row in corrections],
                [
                    ("o-mismatch", "false_impact", "vpn"),
                    ("o-mismatch", "missed_impact", "db"),
                ],
            )
            expected_false = "COR-" + hashlib.sha256(
                ("o-mismatch" + "false_impact" + "vpn").encode("utf-8")
            ).hexdigest()[:10]
            expected_missed = "COR-" + hashlib.sha256(
                ("o-mismatch" + "missed_impact" + "db").encode("utf-8")
            ).hexdigest()[:10]
            self.assertEqual(corrections[0]["id"], expected_false)
            self.assertEqual(corrections[1]["id"], expected_missed)
            for row in corrections:
                self.assertEqual(
                    set(row),
                    {
                        "id",
                        "outcome_id",
                        "prediction_id",
                        "kind",
                        "subject_id",
                        "type",
                        "asset_id",
                        "suggestion",
                        "review_only",
                    },
                )
                self.assertTrue(row["review_only"])
                self.assertIn("Review", row["suggestion"])
                self.assertTrue(row["suggestion"].endswith("."))
            self.assertIn("dependency edge", corrections[0]["suggestion"])
            self.assertIn("event scope", corrections[0]["suggestion"])
            self.assertIn("dependency model", corrections[1]["suggestion"])
            self.assertIn("correlation", corrections[1]["suggestion"])

    def test_validation_guard_below_and_above_min_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            snapshot_board(root, toy_board())
            record_outcomes(
                root,
                [
                    valid_outcome(id="o-1", actual_affected=["fiber", "vpn"]),
                    valid_outcome(id="o-2", actual_affected=["fiber", "db"]),
                ],
            )
            below = report(root, min_sample=20)
            self.assertEqual(below["summary"]["compared"], 2)
            self.assertEqual(below["summary"]["validation_status"], "insufficient_data")
            self.assertIs(below["summary"]["accuracy_claim"], False)
            self.assertEqual(below["summary"]["min_validation_sample"], 20)
            caveat = below["summary"]["caveat"]
            self.assertIn("correlation signals", caveat)
            self.assertIn("accuracy", caveat)
            self.assertIn("backtesting", caveat)
            self.assertIn("calibration", caveat)
            self.assertNotIn("%", json.dumps(below["summary"]))

            at_threshold = report(root, min_sample=2)
            self.assertEqual(
                at_threshold["summary"]["validation_status"], "observing_only"
            )
            self.assertIs(at_threshold["summary"]["accuracy_claim"], False)
            self.assertEqual(at_threshold["summary"]["min_validation_sample"], 2)

            for bad in (0, -1, 10001, True, False, "5", 1.5, None):
                with self.subTest(min_sample=bad):
                    with self.assertRaises(MemoryError) as ctx:
                        report(root, min_sample=bad)
                    self.assertIn("min_sample", str(ctx.exception))

    def test_empty_memory_report_is_insufficient(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = report(Path(tmp), min_sample=1)
            self.assertEqual(result["summary"]["predictions"], 0)
            self.assertEqual(result["summary"]["outcomes"], 0)
            self.assertEqual(result["summary"]["compared"], 0)
            self.assertEqual(result["summary"]["validation_status"], "insufficient_data")
            self.assertEqual(result["comparisons"], [])
            self.assertEqual(result["corrections"], [])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / "memory.py"), *args],
            capture_output=True,
            text=True,
            cwd=str(REPO),
        )

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data").mkdir()
            (root / "data" / "board.json").write_text(
                json.dumps(toy_board()), encoding="utf-8"
            )

            snap = self.run_cli("snapshot", "--root", str(root))
            self.assertEqual(snap.returncode, 0, snap.stderr)
            self.assertIn("records=3", snap.stdout)
            self.assertIn("total=3", snap.stdout)

            outcome_file = root / "input-outcomes.json"
            outcome_file.write_text(
                json.dumps(
                    [
                        valid_outcome(
                            id="cli-o1",
                            observed_at="2026-12-23T14:00:00+02:00",
                            actual_affected=["fiber", "db"],
                        ),
                        valid_outcome(
                            id="cli-o2",
                            kind="incident",
                            subject_id="INC-MISSING",
                            actual_affected=[],
                        ),
                    ]
                ),
                encoding="utf-8",
            )
            rec = self.run_cli(
                "outcome", "--root", str(root), "--file", str(outcome_file)
            )
            self.assertEqual(rec.returncode, 0, rec.stderr)
            self.assertIn("records=2", rec.stdout)
            self.assertIn("total=2", rec.stdout)

            single_file = root / "single-outcome.json"
            single_file.write_text(
                json.dumps(
                    valid_outcome(
                        id="cli-o3",
                        kind="whatif",
                        subject_id="fiber-cut",
                        actual_affected=["fiber", "vpn"],
                    )
                ),
                encoding="utf-8",
            )
            single = self.run_cli(
                "outcome", "--root", str(root), "--file",
                str(single_file.relative_to(root)),
            )
            self.assertEqual(single.returncode, 0, single.stderr)
            self.assertIn("records=1", single.stdout)
            self.assertIn("total=3", single.stdout)

            text = self.run_cli("report", "--root", str(root))
            self.assertEqual(text.returncode, 0, text.stderr)
            self.assertIn("predictions=3", text.stdout)
            self.assertIn("outcomes=3", text.stdout)
            self.assertIn("compared=2", text.stdout)
            self.assertIn("matched=1", text.stdout)
            self.assertIn("mismatched=1", text.stdout)
            self.assertIn("unmatched=1", text.stdout)
            self.assertIn("corrections=2", text.stdout)
            self.assertIn("status=insufficient_data", text.stdout)
            self.assertIn("accuracy_claim=false", text.stdout)

            as_json = self.run_cli(
                "report", "--root", str(root), "--json", "--min-sample", "1"
            )
            self.assertEqual(as_json.returncode, 0, as_json.stderr)
            payload = json.loads(as_json.stdout)
            self.assertEqual(payload["summary"]["validation_status"], "observing_only")
            self.assertIs(payload["summary"]["accuracy_claim"], False)
            self.assertEqual(len(payload["comparisons"]), 2)
            self.assertEqual(
                [row["type"] for row in payload["corrections"]],
                ["false_impact", "missed_impact"],
            )

            stored = load_outcomes(root)
            first = next(row for row in stored if row["id"] == "cli-o1")
            self.assertEqual(first["observed_at"], "2026-12-23T12:00:00Z")

    def test_cli_spread_snapshot_outcome_and_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "data").mkdir()
            (root / "data" / "board.json").write_text(
                json.dumps(spread_board()), encoding="utf-8"
            )
            snap = self.run_cli("snapshot", "--root", str(root))
            self.assertEqual(snap.returncode, 0, snap.stderr)
            self.assertIn("records=2", snap.stdout)
            self.assertIn("total=2", snap.stdout)

            outcome_file = root / "spread-outcome.json"
            outcome_file.write_text(
                json.dumps(
                    valid_outcome(
                        id="cli-spread-1",
                        kind="spread",
                        subject_id="fiber-spread",
                        observed_at="2026-12-23T15:00:00Z",
                        actual_affected=["db", "fiber", "vpn"],
                    )
                ),
                encoding="utf-8",
            )
            rec = self.run_cli(
                "outcome", "--root", str(root), "--file", str(outcome_file)
            )
            self.assertEqual(rec.returncode, 0, rec.stderr)
            self.assertIn("records=1", rec.stdout)

            rep = self.run_cli("report", "--root", str(root), "--json")
            self.assertEqual(rep.returncode, 0, rep.stderr)
            payload = json.loads(rep.stdout)
            self.assertEqual(payload["summary"]["compared"], 1)
            self.assertEqual(payload["summary"]["matched"], 1)
            self.assertEqual(payload["comparisons"][0]["kind"], "spread")
            self.assertIs(payload["summary"]["accuracy_claim"], False)

    def test_cli_errors_are_clean_without_tracebacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = self.run_cli("snapshot", "--root", str(root))
            self.assertEqual(missing.returncode, 1)
            self.assertIn("memory: error:", missing.stderr)
            self.assertNotIn("Traceback", missing.stderr)

            (root / "data").mkdir()
            bad_board = root / "data" / "board.json"
            bad_board.write_text("{not json", encoding="utf-8")
            bad_snapshot = self.run_cli("snapshot", "--root", str(root))
            self.assertEqual(bad_snapshot.returncode, 1)
            self.assertIn("memory: error:", bad_snapshot.stderr)
            self.assertNotIn("Traceback", bad_snapshot.stderr)

            bad_outcome = root / "bad-outcome.json"
            bad_outcome.write_text("{broken", encoding="utf-8")
            bad_rec = self.run_cli(
                "outcome", "--root", str(root), "--file", str(bad_outcome)
            )
            self.assertEqual(bad_rec.returncode, 1)
            self.assertIn("memory: error:", bad_rec.stderr)
            self.assertNotIn("Traceback", bad_rec.stderr)

            invalid_outcome_file = root / "invalid-outcome.json"
            invalid_outcome_file.write_text(
                json.dumps(valid_outcome(notes=5)), encoding="utf-8"
            )
            invalid_rec = self.run_cli(
                "outcome", "--root", str(root), "--file",
                str(invalid_outcome_file),
            )
            self.assertEqual(invalid_rec.returncode, 1)
            self.assertIn("memory: error:", invalid_rec.stderr)
            self.assertIn("notes", invalid_rec.stderr)
            self.assertNotIn("Traceback", invalid_rec.stderr)

            missing_file = self.run_cli(
                "outcome", "--root", str(root), "--file",
                str(root / "absent.json"),
            )
            self.assertEqual(missing_file.returncode, 1)
            self.assertIn("memory: error:", missing_file.stderr)
            self.assertNotIn("Traceback", missing_file.stderr)

            bad_min = self.run_cli(
                "report", "--root", str(root), "--min-sample", "0"
            )
            self.assertEqual(bad_min.returncode, 1)
            self.assertIn("memory: error:", bad_min.stderr)
            self.assertNotIn("Traceback", bad_min.stderr)

            bad_min_text = self.run_cli(
                "report", "--root", str(root), "--min-sample", "abc"
            )
            self.assertEqual(bad_min_text.returncode, 1)
            self.assertIn("memory: error:", bad_min_text.stderr)
            self.assertNotIn("Traceback", bad_min_text.stderr)


if __name__ == "__main__":
    unittest.main()
