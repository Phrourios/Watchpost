"""Tests for the engagement journal: loading, validation, scoring, CLI, UI."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from tools import demo_data  # noqa: E402
from watchpost.aggregate import build, parse_now  # noqa: E402
from watchpost.engagement import (  # noqa: E402
    ENGAGEMENT_CAVEAT,
    EngagementError,
    load_engagement_file,
    load_engagements,
    parse_engagement,
    score_engagement,
    score_engagements,
)
from watchpost.inventory import Asset, Inventory  # noqa: E402

NOW = "2026-12-23T12:00:00Z"
NOW_DT = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)


def make_inventory(*assets) -> Inventory:
    return Inventory(assets={asset.id: asset for asset in assets})


def make_asset(asset_id: str, **kwargs) -> Asset:
    fields = {
        "id": asset_id, "name": asset_id, "kind": "server", "criticality": 3,
        "owner": "", "location": "", "software": (), "packages": (), "cpes": (),
        "indicators": (), "tags": (), "cves": (), "asns": (), "source": "test",
    }
    fields.update(kwargs)
    return Asset(**fields)


def base_engagement(**overrides) -> dict:
    data = {
        "id": "edge-exercise",
        "name": "Edge gateway exercise",
        "status": "closed",
        "authorization": "Written authorization: internal red-team exercise 2026-12-20",
        "started_at": "2026-12-22T12:00:00Z",
        "ended_at": "2026-12-23T11:30:00Z",
        "targets": ["vpn-hub"],
        "notes": "",
        "ttps": [],
        "fired": [],
    }
    data.update(overrides)
    return data


def base_board(**overrides) -> dict:
    board = {
        "generated_at": NOW,
        "items": [],
        "correlations": [],
        "attack_paths": [],
    }
    board.update(overrides)
    return board


def ttp_item(event_id: str, ts: str, *, title: str = "Exercise telemetry",
             body: str = "", tags=None, entities=None) -> dict:
    return {
        "id": event_id, "iso_ts": ts, "title": title, "body": body,
        "tags": tags or [], "entities": entities or [], "matched_assets": [],
        "priv": False, "source": "test",
    }


def corr_row(event_id: str, asset_id: str, *, rule: str = "indicator_match",
             confidence: float = 0.8, evidence: str = "indicator in body") -> dict:
    return {
        "event_id": event_id, "asset_id": asset_id, "rule": rule,
        "classification": "CORRELATED", "confidence": confidence,
        "evidence": evidence, "title": "corr", "ts": 0, "hot": 0,
        "category": "raw", "source": "test",
    }


def path_row(entry: str, target: str, path, techniques, *, depth: int = 2) -> dict:
    return {
        "entry": entry, "target": target, "path": list(path),
        "techniques": list(techniques), "depth": depth,
        "target_criticality": 5, "classification": "SIMULATED", "assumptions": [],
    }


class TestParseEngagement(unittest.TestCase):
    inventory = make_inventory(make_asset("vpn-hub"), make_asset("mail-relay"))

    def test_minimal_valid(self):
        row = parse_engagement(base_engagement(), self.inventory, "edge-exercise.json")
        self.assertEqual(row["id"], "edge-exercise")
        self.assertEqual(row["status"], "closed")
        self.assertEqual(row["targets"], ["vpn-hub"])
        self.assertEqual(row["ttps"], [])
        self.assertEqual(row["fired"], [])

    def test_timestamps_normalized_to_utc_z(self):
        row = parse_engagement(base_engagement(
            started_at="2026-12-22T14:00:00+02:00",
            ended_at="2026-12-23T06:30:00"), self.inventory)
        self.assertEqual(row["started_at"], "2026-12-22T12:00:00Z")
        self.assertEqual(row["ended_at"], "2026-12-23T06:30:00Z")

    def test_technique_uppercased(self):
        row = parse_engagement(base_engagement(ttps=[
            {"technique": "t1133", "target": "vpn-hub"}]), self.inventory)
        self.assertEqual(row["ttps"][0]["technique"], "T1133")

    def test_subtechnique_allowed(self):
        row = parse_engagement(base_engagement(ttps=[
            {"technique": "T1021.004", "target": "vpn-hub"}]), self.inventory)
        self.assertEqual(row["ttps"][0]["technique"], "T1021.004")

    def test_missing_dir_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(load_engagements(tmp, self.inventory), [])

    def test_missing_authorization(self):
        data = base_engagement()
        del data["authorization"]
        with self.assertRaises(EngagementError) as ctx:
            parse_engagement(data, self.inventory, "edge-exercise.json")
        self.assertIn("authorization", str(ctx.exception))
        self.assertIn("edge-exercise.json", str(ctx.exception))

    def test_empty_authorization(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(authorization="   "), self.inventory)

    def test_authorization_too_long(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(authorization="x" * 501), self.inventory)

    def test_bad_status(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(status="running"), self.inventory)

    def test_status_boolean_is_error(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(status=True), self.inventory)

    def test_closed_requires_ended_at(self):
        data = base_engagement()
        del data["ended_at"]
        with self.assertRaises(EngagementError) as ctx:
            parse_engagement(data, self.inventory)
        self.assertIn("ended_at", str(ctx.exception))

    def test_ended_before_started(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(
                started_at="2026-12-23T00:00:00Z",
                ended_at="2026-12-22T00:00:00Z"), self.inventory)

    def test_bad_started_at(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(started_at="yesterday"), self.inventory)

    def test_unknown_top_level_key(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(extra=1), self.inventory)

    def test_bad_id_slug(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(id="Edge Exercise"), self.inventory)

    def test_empty_targets(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(targets=[]), self.inventory)

    def test_duplicate_targets(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(targets=["vpn-hub", "vpn-hub"]),
                             self.inventory)

    def test_unknown_target_against_inventory(self):
        with self.assertRaises(EngagementError) as ctx:
            parse_engagement(base_engagement(targets=["nope"]), self.inventory)
        self.assertIn("unknown asset id", str(ctx.exception))

    def test_target_check_skipped_without_inventory(self):
        row = parse_engagement(base_engagement(targets=["nope"]), None)
        self.assertEqual(row["targets"], ["nope"])

    def test_ttp_unknown_key(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(ttps=[
                {"technique": "T1133", "target": "vpn-hub", "extra": 1}]),
                self.inventory)

    def test_ttp_bad_technique(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(ttps=[
                {"technique": "T113", "target": "vpn-hub"}]), self.inventory)

    def test_ttp_target_not_in_targets(self):
        with self.assertRaises(EngagementError) as ctx:
            parse_engagement(base_engagement(ttps=[
                {"technique": "T1133", "target": "mail-relay"}]), self.inventory)
        self.assertIn("unknown target", str(ctx.exception))

    def test_ttp_used_at_outside_window(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(ttps=[
                {"technique": "T1133", "target": "vpn-hub",
                 "used_at": "2026-12-21T00:00:00Z"}]), self.inventory)

    def test_ttp_used_at_after_ended_at(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(ttps=[
                {"technique": "T1133", "target": "vpn-hub",
                 "used_at": "2026-12-24T00:00:00Z"}]), self.inventory)

    def test_fired_bad_event_id_type(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(fired=[
                {"technique": "T1133", "target": "vpn-hub", "event_id": 5}]),
                self.inventory)

    def test_notes_too_long(self):
        with self.assertRaises(EngagementError):
            parse_engagement(base_engagement(notes="x" * 1001), self.inventory)


class TestLoadEngagements(unittest.TestCase):
    inventory = make_inventory(make_asset("vpn-hub"))

    def write_file(self, root: Path, name: str, data) -> None:
        directory = root / "feeds" / "engagements"
        directory.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            (directory / name).write_text(data, encoding="utf-8")
        else:
            (directory / name).write_text(json.dumps(data), encoding="utf-8")

    def test_sorted_by_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_file(root, "z.json", base_engagement(id="zeta", targets=["vpn-hub"]))
            self.write_file(root, "a.json", base_engagement(id="alpha", targets=["vpn-hub"]))
            rows = load_engagements(root, self.inventory)
            self.assertEqual([row["id"] for row in rows], ["alpha", "zeta"])

    def test_malformed_json_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_file(root, "bad.json", "{not json")
            with self.assertRaises(EngagementError) as ctx:
                load_engagements(root, self.inventory)
            self.assertIn("bad.json", str(ctx.exception))
            self.assertIn("invalid JSON", str(ctx.exception))

    def test_duplicate_ids_across_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write_file(root, "one.json", base_engagement(targets=["vpn-hub"]))
            self.write_file(root, "two.json", base_engagement(targets=["vpn-hub"]))
            with self.assertRaises(EngagementError) as ctx:
                load_engagements(root, self.inventory)
            self.assertIn("duplicate engagement id", str(ctx.exception))

    def test_load_engagement_file_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "missing.json"
            with self.assertRaises(EngagementError):
                load_engagement_file(path)
            (Path(tmp) / "empty.json").write_text("[]", encoding="utf-8")
            with self.assertRaises(EngagementError):
                load_engagement_file(Path(tmp) / "empty.json")


class TestScoreEngagement(unittest.TestCase):
    def observed_board(self):
        return base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z",
                            title="T1133 session against the hub",
                            tags=["RED-TEAM", "T1133"],
                            entities=["vpn-hub.example.invalid"])],
            correlations=[corr_row("evt-1", "vpn-hub")],
        )

    def test_observed_event_covers(self):
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, self.observed_board())
        row = result["ttps"][0]
        self.assertEqual(row["status"], "covered")
        self.assertEqual(row["classification"], "OBSERVED")
        self.assertFalse(row["would_have_missed"])
        self.assertEqual(row["evidence"][0]["type"], "observed_event")
        self.assertEqual(result["score"]["covered"], 1)
        self.assertEqual(result["score"]["coverage_fraction"], 1.0)
        self.assertEqual(result["headline"], "Covered all 1 TTP use")

    def test_token_must_be_whole(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z", title="T11330 session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "missed")

    def test_parent_matches_subtechnique_token(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z", title="SSH via T1021.004")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1021", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "covered")

    def test_subtechnique_requires_exact_token(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z", title="SSH via T1021")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1021.004", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "missed")

    def test_wrong_asset_correlation_ignored(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "mail-relay")])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "missed")

    def test_window_boundaries_inclusive(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        self.assertEqual(score_engagement(engagement, board)["ttps"][0]["status"],
                         "covered")
        # One second earlier is outside the window.
        board2 = base_board(
            items=[ttp_item("evt-1", "2026-12-22T15:59:59Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        self.assertEqual(score_engagement(engagement, board2)["ttps"][0]["status"],
                         "missed")

    def test_open_window_uses_generated_at(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-23T10:00:00Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(
            status="active", ended_at=None, ttps=[
                {"technique": "T1133", "target": "vpn-hub",
                 "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "covered")
        # After generated_at is outside the open window.
        board2 = base_board(
            generated_at="2026-12-22T17:00:00Z",
            items=[ttp_item("evt-1", "2026-12-23T10:00:00Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        self.assertEqual(score_engagement(engagement, board2)["ttps"][0]["status"],
                         "missed")

    def test_modeled_path_covers_simulated(self):
        board = base_board(attack_paths=[
            path_row("edge-gw-01", "vpn-hub", ["edge-gw-01", "vpn-hub"], ["T1133"])])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        row = result["ttps"][0]
        self.assertEqual(row["status"], "covered")
        self.assertEqual(row["classification"], "SIMULATED")
        self.assertEqual(row["evidence"][0]["type"], "modeled_path")
        self.assertEqual(row["evidence"][0]["classification"], "SIMULATED")

    def test_modeled_path_target_must_be_in_path(self):
        board = base_board(attack_paths=[
            path_row("edge-gw-01", "other", ["edge-gw-01", "other"], ["T1133"])])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "missed")

    def test_modeled_path_parent_covers_subtechnique(self):
        board = base_board(attack_paths=[
            path_row("edge-gw-01", "vpn-hub", ["edge-gw-01", "vpn-hub"], ["T1021.004"])])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1021", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "covered")

    def test_observed_beats_modeled_classification(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "vpn-hub")],
            attack_paths=[path_row("edge-gw-01", "vpn-hub",
                                   ["edge-gw-01", "vpn-hub"], ["T1133"])])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["classification"], "OBSERVED")

    def test_verified_fired_counts_as_observed(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:30:00Z", title="session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(
            ttps=[{"technique": "T1133", "target": "vpn-hub",
                   "used_at": "2026-12-22T16:00:00Z"}],
            fired=[{"technique": "T1133", "target": "vpn-hub",
                    "at": "2026-12-22T16:00:00Z", "event_id": "evt-1",
                    "note": "saw it"}]), None)
        result = score_engagement(engagement, board)
        row = result["ttps"][0]
        self.assertEqual(row["status"], "covered")
        self.assertEqual(row["classification"], "OBSERVED")
        self.assertIn("verified_fired", [e["type"] for e in row["evidence"]])
        self.assertEqual(result["score"]["fired_verified"], 1)
        self.assertEqual(result["fired"][0]["verified"], True)
        self.assertEqual(result["fired"][0]["matched_ttp_indexes"], [0])

    def test_unverified_fired_does_not_cover(self):
        engagement = parse_engagement(base_engagement(
            ttps=[{"technique": "T1133", "target": "vpn-hub",
                   "used_at": "2026-12-22T16:00:00Z"}],
            fired=[{"technique": "T1133", "target": "vpn-hub",
                    "event_id": "ghost"}]), None)
        result = score_engagement(engagement, base_board())
        self.assertEqual(result["ttps"][0]["status"], "missed")
        self.assertEqual(result["score"]["fired_unverified"], 1)
        self.assertEqual(result["fired"][0]["verified"], False)
        self.assertIn("not in board items", result["fired"][0]["verification_reason"])

    def test_fired_without_event_id_unverified(self):
        engagement = parse_engagement(base_engagement(
            ttps=[{"technique": "T1133", "target": "vpn-hub"}],
            fired=[{"technique": "T1133", "target": "vpn-hub", "note": "saw smoke"}]),
            None)
        result = score_engagement(engagement, base_board())
        self.assertEqual(result["fired"][0]["verification_reason"],
                         "no event_id recorded")
        self.assertFalse(result["fired"][0]["verified"])

    def test_fired_event_must_be_correlated_with_target(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:30:00Z", title="session")])
        engagement = parse_engagement(base_engagement(
            ttps=[{"technique": "T1133", "target": "vpn-hub"}],
            fired=[{"technique": "T1133", "target": "vpn-hub", "event_id": "evt-1"}]),
            None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["fired"][0]["verification_reason"],
                         "event not correlated with target")

    def test_fired_event_outside_window(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-24T00:00:00Z", title="session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(
            ttps=[{"technique": "T1133", "target": "vpn-hub"}],
            fired=[{"technique": "T1133", "target": "vpn-hub", "event_id": "evt-1"}]),
            None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["fired"][0]["verification_reason"],
                         "event outside window")

    def test_fired_at_raises_window_lower_bound(self):
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T15:00:00Z", title="session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        engagement = parse_engagement(base_engagement(
            ttps=[{"technique": "T1133", "target": "vpn-hub"}],
            fired=[{"technique": "T1133", "target": "vpn-hub", "event_id": "evt-1",
                    "at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        # fired.at 16:00 is later than the event at 15:00, so outside.
        self.assertEqual(result["fired"][0]["verification_reason"],
                         "event outside window")

    def test_missed_reason_text(self):
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1566", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, base_board())
        row = result["ttps"][0]
        self.assertTrue(row["would_have_missed"])
        self.assertEqual(row["classification"], "NONE")
        self.assertEqual(
            row["miss_reason"],
            "no correlated event, verified fired entry or modeled path "
            "covered T1566 on vpn-hub in the window")
        self.assertEqual(result["missed"][0]["reason"], row["miss_reason"])
        self.assertEqual(result["headline"], "Would have missed 1 of 1 TTP use")

    def test_zero_ttps_coverage_fraction_null(self):
        result = score_engagement(parse_engagement(base_engagement()), base_board())
        self.assertIsNone(result["score"]["coverage_fraction"])
        self.assertEqual(result["headline"], "No TTP uses recorded")

    def test_ttps_keep_input_order(self):
        board = base_board(
            items=[ttp_item("evt-2", "2026-12-22T18:00:00Z", title="T1566 phish"),
                   ttp_item("evt-1", "2026-12-22T16:00:00Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "vpn-hub"), corr_row("evt-2", "vpn-hub")])
        engagement = parse_engagement(base_engagement(targets=["vpn-hub"], ttps=[
            {"technique": "T1566", "target": "vpn-hub",
             "used_at": "2026-12-22T18:00:00Z"},
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual([row["technique"] for row in result["ttps"]],
                         ["T1566", "T1133"])

    def test_evidence_capped_counts_kept(self):
        items = [ttp_item(f"evt-{i}", "2026-12-22T16:00:00Z", title="T1133 session")
                 for i in range(8)]
        board = base_board(
            items=items,
            correlations=[corr_row(f"evt-{i}", "vpn-hub") for i in range(8)])
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        row = result["ttps"][0]
        self.assertLessEqual(len(row["evidence"]), 5)
        self.assertEqual(row["evidence_counts"]["observed_event"], 8)
        # Deterministic order: sorted by ts then event_id.
        ids = [e["event_id"] for e in row["evidence"]]
        self.assertEqual(ids, sorted(ids))

    def test_malformed_board_pieces_skipped(self):
        board = {"generated_at": "not a time", "items": [None, "x"],
                 "correlations": "nope", "attack_paths": [42]}
        engagement = parse_engagement(base_engagement(ttps=[
            {"technique": "T1133", "target": "vpn-hub",
             "used_at": "2026-12-22T16:00:00Z"}]), None)
        result = score_engagement(engagement, board)
        self.assertEqual(result["ttps"][0]["status"], "missed")


class TestScoreEngagements(unittest.TestCase):
    def test_summary_aggregates(self):
        engagements = [
            parse_engagement(base_engagement(id="one", ttps=[
                {"technique": "T1133", "target": "vpn-hub"}]), None),
            parse_engagement(base_engagement(id="two", targets=["mail-relay"], ttps=[
                {"technique": "T1133", "target": "mail-relay"}]), None),
        ]
        board = base_board(
            items=[ttp_item("evt-1", "2026-12-22T16:00:00Z", title="T1133 session")],
            correlations=[corr_row("evt-1", "vpn-hub")])
        results, summary = score_engagements(engagements, board)
        self.assertEqual(len(results), 2)
        self.assertEqual(summary["operations"], 2)
        self.assertEqual(summary["ttp_uses"], 2)
        self.assertEqual(summary["covered"], 1)
        self.assertEqual(summary["missed"], 1)
        self.assertEqual(summary["coverage_fraction"], 0.5)
        self.assertEqual(summary["operations_with_missed"], 1)
        self.assertEqual(summary["by_technique"], [
            {"technique": "T1133", "uses": 2, "covered": 1, "missed": 1}])
        self.assertFalse(summary["accuracy_claim"])
        self.assertEqual(summary["caveat"], ENGAGEMENT_CAVEAT)

    def test_empty_summary(self):
        results, summary = score_engagements([], base_board())
        self.assertEqual(results, [])
        self.assertIsNone(summary["coverage_fraction"])
        self.assertEqual(summary["operations"], 0)


class TestBoardIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        (cls.root / "web").mkdir()
        for name in ("shell.html", "app.css", "app.js"):
            (cls.root / "web" / name).write_bytes((REPO / "web" / name).read_bytes())
        demo_data.generate(cls.root, parse_now(NOW), seed=1)
        build(cls.root, now=NOW)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_board_carries_engagements(self):
        board = json.loads((self.root / "data" / "board.json").read_text())
        self.assertEqual(len(board["engagements"]), 1)
        self.assertEqual(board["engagements"][0]["id"], "edge-exercise")
        self.assertEqual(board["engagement_summary"]["operations"], 1)

    def test_demo_story(self):
        board = json.loads((self.root / "data" / "board.json").read_text())
        row = board["engagements"][0]
        by_key = {(t["technique"], t["target"]): t for t in row["ttps"]}
        t1133 = by_key[("T1133", "vpn-hub")]
        self.assertEqual(t1133["classification"], "OBSERVED")
        self.assertIn("observed_event", [e["type"] for e in t1133["evidence"]])
        self.assertIn("modeled_path", [e["type"] for e in t1133["evidence"]])
        t1190 = by_key[("T1190", "internal-app")]
        self.assertEqual(t1190["status"], "covered")
        self.assertEqual(t1190["classification"], "SIMULATED")
        t1566 = by_key[("T1566", "mail-relay")]
        self.assertEqual(t1566["status"], "missed")
        self.assertTrue(t1566["would_have_missed"])
        self.assertEqual(row["headline"], "Would have missed 1 of 3 TTP uses")
        verified = [f for f in row["fired"] if f["verified"]]
        unverified = [f for f in row["fired"] if not f["verified"]]
        self.assertEqual(len(verified), 1)
        self.assertEqual(len(unverified), 2)
        self.assertEqual(verified[0]["matched_ttp_indexes"], [0])
        self.assertEqual(board["engagement_summary"]["missed"], 1)
        self.assertFalse(board["engagement_summary"]["accuracy_claim"])

    def test_committed_demo_file_matches_generator(self):
        generated = (self.root / "feeds" / "engagements" / "edge-exercise.json").read_text()
        committed = (REPO / "feeds" / "engagements" / "edge-exercise.json").read_text()
        self.assertEqual(generated, committed)

    def test_wall_excludes_engagements(self):
        wall_text = (self.root / "data" / "wall.json").read_text()
        for key in ("engagements", "engagement_summary", "edge-exercise",
                    "authorization", "by_technique"):
            self.assertNotIn(key, wall_text)
        # wall.html inlines app.js, so only journal data tokens must be absent.
        wall_html = (self.root / "web" / "wall.html").read_text()
        self.assertNotIn("edge-exercise", wall_html)
        self.assertNotIn("internal red-team exercise 2026-12-20", wall_html)


class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        (cls.root / "web").mkdir()
        for name in ("shell.html", "app.css", "app.js"):
            (cls.root / "web" / name).write_bytes((REPO / "web" / name).read_bytes())
        demo_data.generate(cls.root, parse_now(NOW), seed=1)
        build(cls.root, now=NOW)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(REPO / "tools" / "engagement.py"), *args],
            capture_output=True, text=True, cwd=str(REPO))

    def test_list(self):
        proc = self.run_cli("list", "--root", str(self.root))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("edge-exercise", proc.stdout)
        self.assertIn("Edge gateway exercise", proc.stdout)
        self.assertIn("coverage 2/3", proc.stdout)
        self.assertIn("Would have missed 1 of 3 TTP uses", proc.stdout)

    def test_score_human(self):
        proc = self.run_cli("score", "edge-exercise", "--root", str(self.root))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("engagement edge-exercise", proc.stdout)
        self.assertIn("authorization: Written authorization", proc.stdout)
        self.assertIn("would have missed this: T1566 on mail-relay", proc.stdout)

    def test_score_json(self):
        proc = self.run_cli("score", "edge-exercise", "--json", "--root", str(self.root))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["id"], "edge-exercise")
        self.assertFalse(data["score"]["accuracy_claim"])

    def test_score_unknown_id(self):
        proc = self.run_cli("score", "nope", "--root", str(self.root))
        self.assertEqual(proc.returncode, 1)
        self.assertIn("engagement: error:", proc.stderr)

    def test_missing_board_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli("list", "--root", tmp)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("board.py", proc.stderr)

    def test_template_is_valid_skeleton(self):
        proc = self.run_cli("template")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["id"], "new-exercise")
        # The skeleton parses against the demo inventory shape.
        row = parse_engagement(data, make_inventory(make_asset("vpn-hub")),
                               "template.json")
        self.assertEqual(row["ttps"][0]["technique"], "T1133")


class TestUiStatic(unittest.TestCase):
    def test_engagement_view_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in ("function normEngEvidence(", "function normEngTtp(",
                      "function normEngFired(", "function normEngagement(",
                      "function normEngagementSummary(", "Array.isArray(WP.engagements)",
                      "WP.engagement_summary", "function engCard(",
                      "function viewEngagement(", "engagement: viewEngagement",
                      '["engagement", "ENGAGEMENTS"',
                      'engagement: "ENGAGEMENT JOURNAL"',
                      "NO ACCURACY CLAIM", "WOULD HAVE MISSED THIS",
                      "WRITTEN AUTHORIZATION ON FILE", "NO AUTHORIZATION RECORDED",
                      "OPERATIONS", "TTP USES", "COVERED", "MISSED",
                      "FIRED VERIFIED", "NO ENGAGEMENTS", "feeds/engagements/",
                      "engagementSummary.missed", "OBSERVED EVENT", "MODELED PATH",
                      "VERIFIED FIRED", "UNVERIFIED", "VERIFIED"):
            self.assertIn(token, js, token)
        self.assertNotIn("innerHTML", js)
        for token in (".eng-card", ".eng-ttp", ".eng-missed", ".eng-missed-flag",
                      ".eng-ev", ".eng-fired", ".eng-statusbadge", ".eng-kpis",
                      ".eng-cards", ".eng-technique", ".eng-status"):
            self.assertIn(token, css, token)

    def test_engagement_wall_boundary(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1)[0]
        for token in ("engagements", "engagementSummary", "viewEngagement",
                      "normEngagement", "engagement_summary"):
            self.assertNotIn(token, wall_block, token)


if __name__ == "__main__":
    unittest.main()