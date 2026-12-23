"""Independent hardening tests for Stage 5/6 backtest, keyring and transport."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from tools import demo_data
from watchpost import transport
from watchpost.aggregate import build, parse_now
from watchpost.backtest import BacktestError, run_backtest, save_backtest
from watchpost.federation import FederationError, build_bundle, validate_bundle
from watchpost.federation_keys import (
    KeyRingError,
    config_dir,
    generate_key,
    import_key,
    key_fingerprint,
    key_path,
    keys_dir,
    load_registry,
    registry_path,
    resolve_key,
    resolve_token,
    revoke_key,
    rotate_key,
    save_registry,
    status_report,
    validate_bundle_with_ring,
)
from watchpost.httpd import create_server
from watchpost.memory import load_predictions, record_outcomes, snapshot_board

REPO = Path(__file__).resolve().parent.parent
BACKTEST_TOOL = REPO / "tools" / "backtest.py"
FEDERATION_TOOL = REPO / "tools" / "federation.py"
CREATED = "2026-12-23T00:00:00Z"
NOW1 = "2026-12-23T12:00:00Z"
NOW2 = "2026-12-23T13:00:00Z"
LATER = "2026-12-24T12:00:00Z"
TOKEN_SENTINEL = "wp56-token-0123456789abcdef0123456789abcdef"
KEY_A = b"wp56-key-a-0123456789abcdef0123456789abcdef"
KEY_B = b"wp56-key-b-fedcba9876543210fedcba9876543210"
KEY_C = b"wp56-key-c-11112222333344445555666677778888"
KEY_R = b"wp56-key-r-aaaabbbbccccddddeeeeffff00001111"


def run_tool(tool: Path, *args: str, timeout: int = 15):
    return subprocess.run(
        [sys.executable, str(tool)] + list(args),
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def copy_web(root: Path) -> None:
    web = root / "web"
    web.mkdir(parents=True, exist_ok=True)
    for name in ("shell.html", "app.css", "app.js"):
        shutil.copyfile(REPO / "web" / name, web / name)


def make_event(**overrides):
    event = {
        "id": "evt-1",
        "ts": "2026-12-23T10:00:00Z",
        "source": "feed-source",
        "domain": "cyber",
        "category": "vuln",
        "title": "TITLE-WP56-SENTINEL",
        "body": "BODY-WP56-SENTINEL",
        "tags": ["edge"],
        "entities": ["cve-2026-12034"],
        "ll": [40.0, -105.0],
        "hot": 83,
        "confidence": 0.9,
        "priv": False,
    }
    event.update(overrides)
    return event


def write_events(root: Path, events) -> Path:
    path = root / "data" / "events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(item, sort_keys=True) for item in events]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return path


def canonical_bytes(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def signed_bundle(events, *, peer, key_bytes, key_id):
    return build_bundle(
        events,
        peer=peer,
        generated_at=NOW1,
        key=key_bytes,
        key_id=key_id,
    )


def assessment(event_id, affected, confidence=0.8):
    return {
        "event_id": event_id,
        "title": f"Event {event_id}",
        "ts": "2026-12-23T08:00:00Z",
        "source": "rss",
        "category": "news",
        "hot": 50,
        "matched_assets": list(affected),
        "impacted": [],
        "critical_affected": 0,
        "spofs": [],
        "evidence": [],
        "assumptions": [],
        "confidence": confidence,
    }


def add_prediction(root, subject, affected, recorded_at, confidence=0.8):
    board = {
        "generated_at": recorded_at,
        "assessments": [assessment(subject, affected, confidence)],
    }
    return snapshot_board(root, board, recorded_at=recorded_at)[0]["id"]


def add_incident_prediction(root, subject, affected, recorded_at):
    board = {
        "generated_at": recorded_at,
        "incidents": [
            {
                "id": subject,
                "event_ids": ["evt-1"],
                "events": [
                    {
                        "event_id": "evt-1",
                        "title": "Event",
                        "ts": "2026-12-23T08:00:00Z",
                        "source": "rss",
                        "category": "news",
                        "hot": 10,
                    }
                ],
                "affected_assets": list(affected),
                "critical_impacted": 0,
                "shared_assets": [],
                "max_depth": 1,
                "spofs": [],
                "basis": [],
                "assumptions": [],
            }
        ],
    }
    return snapshot_board(root, board, recorded_at=recorded_at)[0]["id"]


def add_outcome(
    root,
    outcome_id,
    kind,
    subject,
    observed_at,
    actual,
    notes="",
    prediction_id=None,
):
    record = {
        "id": outcome_id,
        "kind": kind,
        "subject_id": subject,
        "observed_at": observed_at,
        "actual_affected": list(actual),
        "notes": notes,
    }
    if prediction_id is not None:
        record["prediction_id"] = prediction_id
    record_outcomes(root, record)
    return record


def make_root(root, *, local_peer, local_key_id, keys, peers, tokens=None) -> None:
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    for key_id, spec in keys.items():
        source = root / f".source-{key_id}.key"
        source.write_bytes(spec["secret"])
        os.chmod(source, 0o600)
        try:
            import_key(root, key_id, source, now=CREATED)
        finally:
            source.unlink()
    registry = load_registry(root)
    registry["local_peer"] = local_peer
    registry["local_key_id"] = local_key_id
    registry["keys"] = {
        key_id: {
            "status": spec.get("status", "active"),
            "created_at": CREATED,
            "peer": spec.get("peer"),
        }
        for key_id, spec in keys.items()
    }
    registry["peers"] = {
        name: {
            "inbox_url": entry.get("inbox_url"),
            "bundle_url": entry.get("bundle_url"),
            "token_file": entry.get("token_file"),
            "key_ids": list(entry.get("key_ids", [])),
        }
        for name, entry in peers.items()
    }
    save_registry(root, registry)
    if tokens:
        base = config_dir(root)
        for relative, data in tokens.items():
            path = base / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(path.parent, 0o700)
            path.write_bytes(data)
            os.chmod(path, 0o600)


def make_creds(base: Path) -> Path:
    creds = base / "creds"
    creds.write_text("admin:correct-horse-battery\n", encoding="utf-8")
    os.chmod(creds, 0o600)
    return creds


@contextlib.contextmanager
def watchpost_server(root, creds_path):
    server = create_server(root, port=0, creds_path=creds_path, env={})
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield server, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def raw_exchange(port: int, payload: bytes, timeout: float = 3.0):
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        sock.sendall(payload)
        sock.shutdown(socket.SHUT_WR)
        buffer = b""
        while True:
            try:
                chunk = sock.recv(8192)
            except socket.timeout:
                break
            if not chunk:
                break
            buffer += chunk
            head, sep, body = buffer.partition(b"\r\n\r\n")
            if sep:
                match = re.search(
                    rb"(?i)\r\nContent-Length:\s*(\d+)", b"\r\n" + head
                )
                if not match or len(body) >= int(match.group(1)):
                    break
    finally:
        sock.close()
    head, _sep, body = buffer.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            name, value = line.split(b":", 1)
            headers[name.decode().strip().lower()] = value.decode().strip()
    return status, headers, body


def raw_inbox_request(
    port: int,
    *,
    headers: list[tuple[str, str]],
    body: bytes = b"",
    path: str = "/federation/inbox",
    method: str = "POST",
):
    head = [
        f"{method} {path} HTTP/1.1",
        f"Host: 127.0.0.1:{port}",
    ] + [f"{name}: {value}" for name, value in headers]
    return raw_exchange(port, ("\r\n".join(head) + "\r\n\r\n").encode() + body)


class _StubHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _handle(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else b""
        record = {
            "method": self.command,
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        }
        self.server.requests.append(record)
        try:
            self.server.responder(self, record)
        except OSError:
            pass

    do_GET = _handle
    do_POST = _handle


class _StubServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, responder):
        self.responder = responder
        self.requests = []
        super().__init__(("127.0.0.1", 0), _StubHandler)


@contextlib.contextmanager
def stub_server(responder):
    server = _StubServer(responder)
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield server, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def stub_send(handler, status, obj, *, headers=None, ctype="application/json"):
    data = obj if isinstance(obj, (bytes, bytearray)) else json.dumps(obj).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(data)))
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    handler.end_headers()
    if data:
        handler.wfile.write(data)


class BacktestHardeningTests(unittest.TestCase):
    def test_pinned_lookahead_and_as_of_filter_counts_unmatched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pid = add_prediction(
                root, "evt-pin", ["a"], "2026-12-23T12:00:00Z"
            )
            add_outcome(
                root, "o-pin", "consequence", "evt-pin",
                "2026-12-23T10:00:00Z", ["a"], prediction_id=pid,
            )
            add_outcome(
                root, "o-kind", "incident", "evt-pin",
                "2026-12-23T11:00:00Z", ["a"], prediction_id=pid,
            )
            cutoff = run_backtest(
                root, as_of="2026-12-23T11:00:00Z",
                min_sample=1, min_bin_sample=1,
            )["summary"]
            self.assertEqual(cutoff["predictions"], 0)
            self.assertEqual(cutoff["outcomes"], 2)
            self.assertEqual(cutoff["compared"], 0)
            self.assertEqual(cutoff["skipped_lookahead"], 0)
            self.assertEqual(cutoff["unmatched_outcomes"], 2)

            full = run_backtest(root, min_sample=1, min_bin_sample=1)["summary"]
            self.assertEqual(full["predictions"], 1)
            self.assertEqual(full["outcomes"], 2)
            self.assertEqual(full["compared"], 0)
            self.assertEqual(full["skipped_lookahead"], 1)
            self.assertEqual(full["unmatched_outcomes"], 1)

    def test_unpinned_same_instant_offsets_order_and_lookahead_split(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(
                root, "s-off", ["a"], "2026-12-23T12:00:00Z"
            )
            add_outcome(
                root, "o-b", "consequence", "s-off",
                "2026-12-23T07:00:00-05:00", ["a"],
            )
            add_outcome(
                root, "o-a", "consequence", "s-off",
                "2026-12-23T12:00:00Z", ["a"],
            )
            add_outcome(
                root, "o-c", "consequence", "s-off",
                "2026-12-23T12:30:00+00:00", ["a"],
            )
            add_prediction(
                root, "s-late", ["b"], "2026-12-23T13:30:00+01:00"
            )
            add_outcome(
                root, "o-late", "consequence", "s-late",
                "2026-12-23T12:00:00Z", ["b"],
            )
            add_outcome(
                root, "o-none", "consequence", "s-none",
                "2026-12-23T12:00:00Z", [],
            )
            result = run_backtest(root, min_sample=1, min_bin_sample=1)
            rows = result["comparisons"]
            self.assertEqual(
                [row["outcome_id"] for row in rows], ["o-a", "o-b", "o-c"]
            )
            self.assertEqual(
                [row["lead_minutes"] for row in rows], [0, 0, 30]
            )
            self.assertTrue(
                all(
                    row["observed_at"] == "2026-12-23T12:00:00Z"
                    for row in rows[:2]
                )
            )
            self.assertEqual(rows[2]["observed_at"], "2026-12-23T12:30:00Z")
            summary = result["summary"]
            self.assertEqual(summary["compared"], 3)
            self.assertEqual(summary["skipped_lookahead"], 1)
            self.assertEqual(summary["unmatched_outcomes"], 1)

    def test_as_of_boundary_equal_instant_and_utc_canonical(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(
                root, "evt-edge", ["a"], "2026-12-23T08:00:00-04:00"
            )
            add_outcome(
                root, "o-edge", "consequence", "evt-edge",
                "2026-12-23T12:00:00Z", ["a"],
            )
            add_prediction(
                root, "evt-late", ["b"], "2026-12-23T12:00:01Z"
            )
            add_outcome(
                root, "o-late", "consequence", "evt-late",
                "2026-12-23T12:00:01Z", ["b"],
            )
            result = run_backtest(
                root, as_of="2026-12-23T08:00:00-04:00",
                min_sample=1, min_bin_sample=1,
            )
            summary = result["summary"]
            self.assertEqual(summary["as_of"], "2026-12-23T12:00:00Z")
            self.assertEqual(summary["predictions"], 1)
            self.assertEqual(summary["outcomes"], 1)
            self.assertEqual(summary["compared"], 1)
            self.assertEqual(result["comparisons"][0]["outcome_id"], "o-edge")

    def test_lead_floor_asset_counts_and_correction_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(
                root, "evt-lead", ["b", "a"],
                "2026-12-23T10:00:00Z", confidence=0.4,
            )
            add_outcome(
                root, "o-mis", "consequence", "evt-lead",
                "2026-12-23T10:01:59Z", ["d", "b", "c"], notes="observed",
            )
            result = run_backtest(root, min_sample=1, min_bin_sample=1)
            row = result["comparisons"][0]
            self.assertEqual(row["lead_minutes"], 1)
            self.assertEqual(row["predicted_affected"], ["a", "b"])
            self.assertEqual(row["actual_affected"], ["d", "b", "c"])
            self.assertEqual(row["missed_affected"], ["c", "d"])
            self.assertEqual(row["false_affected"], ["a"])
            self.assertEqual(row["status"], "mismatch")
            self.assertEqual(
                row["asset_counts"],
                {"true_positive": 1, "false_positive": 1, "false_negative": 2},
            )
            self.assertEqual(
                result["summary"]["asset_counts"],
                {"true_positive": 1, "false_positive": 1, "false_negative": 2},
            )
            corrections = result["corrections"]
            self.assertEqual(
                [(c["type"], c["asset_id"]) for c in corrections],
                [
                    ("false_impact", "a"),
                    ("missed_impact", "c"),
                    ("missed_impact", "d"),
                ],
            )
            for row in corrections:
                raw = row["outcome_id"] + row["type"] + row["asset_id"]
                expected = "COR-" + hashlib.sha256(raw.encode()).hexdigest()[:10]
                self.assertEqual(row["id"], expected)
                self.assertIs(row["review_only"], True)

    def test_calibration_boundaries_missing_and_min_bin_sample(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            confidences = [0.0, 0.25, 0.5, 0.75, 1.0]
            for index, confidence in enumerate(confidences):
                add_prediction(
                    root, f"c-{index}", ["a"], "2026-12-23T10:00:00Z",
                    confidence=confidence,
                )
            outcomes = (
                ("c-0", ["a"]),
                ("c-1", ["b"]),
                ("c-2", ["a"]),
                ("c-3", ["b"]),
                ("c-4", ["a"]),
            )
            for index, (subject, actual) in enumerate(outcomes):
                add_outcome(
                    root, f"o-{index}", "consequence", subject,
                    "2026-12-23T10:01:00Z", actual,
                )
            add_incident_prediction(
                root, "INC-CAL", ["x"], "2026-12-23T10:00:00Z"
            )
            add_outcome(
                root, "o-inc", "incident", "INC-CAL",
                "2026-12-23T10:01:00Z", ["x"],
            )
            result = run_backtest(root, min_sample=6, min_bin_sample=2)
            summary = result["summary"]
            calibration = result["calibration"]
            self.assertEqual(summary["compared"], 6)
            self.assertEqual(summary["validation_status"], "observing_only")
            self.assertEqual(summary["calibration_status"], "insufficient_data")
            self.assertEqual(calibration["status"], "insufficient_data")
            self.assertEqual(calibration["confidence_missing"], 1)
            bins = calibration["bins"]
            self.assertEqual(
                [
                    (b["label"], b["lower"], b["upper"],
                     b["upper_inclusive"], b["compared"], b["matched"],
                     b["mismatched"], b["status"],
                     b["observed_match_fraction"])
                    for b in bins
                ],
                [
                    ("0.00-0.25", 0.0, 0.25, False, 1, 1, 0,
                     "insufficient_data", None),
                    ("0.25-0.50", 0.25, 0.5, False, 1, 0, 1,
                     "insufficient_data", None),
                    ("0.50-0.75", 0.5, 0.75, False, 1, 1, 0,
                     "insufficient_data", None),
                    ("0.75-1.00", 0.75, 1.0, True, 2, 1, 1,
                     "observing_only", 0.5),
                ],
            )
            other = run_backtest(root, min_sample=5, min_bin_sample=1)
            self.assertEqual(other["summary"]["calibration_status"],
                             "observing_only")
            self.assertEqual(
                [b["observed_match_fraction"] for b in other["calibration"]["bins"]],
                [1.0, 0.0, 1.0, 0.5],
            )

    def test_invalid_stored_confidence_skipped_and_save_rejects_bad_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(root, "s-ok", ["a"], "2026-12-23T10:00:00Z", 0.5)
            add_prediction(root, "s-bool", ["a"], "2026-12-23T10:00:00Z", 0.6)
            add_prediction(root, "s-range", ["a"], "2026-12-23T10:00:00Z", 0.7)
            path = root / "data" / "memory" / "predictions.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            for row in rows:
                if row["subject_id"] == "s-bool":
                    row["confidence"] = True
                elif row["subject_id"] == "s-range":
                    row["confidence"] = 1.5
            path.write_text(
                "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows),
                encoding="utf-8",
            )
            for subject in ("s-ok", "s-bool", "s-range"):
                add_outcome(
                    root, f"o-{subject}", "consequence", subject,
                    "2026-12-23T10:01:00Z", ["a"],
                )
            result = run_backtest(root, min_sample=1, min_bin_sample=1)
            summary = result["summary"]
            self.assertEqual(summary["predictions"], 1)
            self.assertEqual(summary["outcomes"], 3)
            self.assertEqual(summary["compared"], 1)
            self.assertEqual(summary["unmatched_outcomes"], 2)
            self.assertEqual(result["calibration"]["confidence_missing"], 0)

            for bad in (True, 1.5, "0.5"):
                broken = json.loads(json.dumps(result))
                broken["comparisons"][0]["confidence"] = bad
                with self.subTest(confidence=bad):
                    with self.assertRaises(BacktestError) as ctx:
                        save_backtest(root, broken)
                    self.assertIn("confidence", str(ctx.exception))

    def test_save_artifact_mode_idempotence_and_cli_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            add_prediction(root, "evt-save", ["a"], "2026-12-23T10:00:00Z")
            add_outcome(
                root, "o-save", "consequence", "evt-save",
                "2026-12-23T10:10:00Z", ["a"],
            )
            preds_before = (root / "data" / "memory" / "predictions.jsonl").read_bytes()
            outcomes_before = (root / "data" / "memory" / "outcomes.jsonl").read_bytes()
            result = run_backtest(root, min_sample=1, min_bin_sample=1)
            first_path = save_backtest(root, result)
            directory = root / "data" / "memory" / "backtests"
            self.assertEqual(first_path, directory / f"{result['id']}.json")
            self.assertEqual(stat.S_IMODE(first_path.stat().st_mode), 0o600)
            expected = (
                json.dumps(
                    result, ensure_ascii=False, sort_keys=True,
                    separators=(",", ":"), allow_nan=False,
                )
                + "\n"
            ).encode("utf-8")
            self.assertEqual(first_path.read_bytes(), expected)
            self.assertEqual(save_backtest(root, result), first_path)
            self.assertEqual(first_path.read_bytes(), expected)
            self.assertEqual(
                sorted(p.name for p in directory.iterdir()),
                [f"{result['id']}.json"],
            )
            self.assertEqual(
                (root / "data" / "memory" / "predictions.jsonl").read_bytes(),
                preds_before,
            )
            self.assertEqual(
                (root / "data" / "memory" / "outcomes.jsonl").read_bytes(),
                outcomes_before,
            )

            for mutate in (
                lambda r: r.update({"extra": 1}),
                lambda r: r["summary"].update({"accuracy_claim": True}),
                lambda r: r.update({"id": "BT-000000000000"}),
            ):
                broken = json.loads(json.dumps(result))
                mutate(broken)
                with self.assertRaises(BacktestError):
                    save_backtest(root, broken)
            self.assertEqual(len(list(directory.iterdir())), 1)

            proc = run_tool(
                BACKTEST_TOOL, "run", "--root", str(root), "--json", "--save",
                "--min-sample", "1", "--min-bin-sample", "1",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stderr, "")
            self.assertEqual(json.loads(proc.stdout), result)
            for bad_args in (
                ("run", "--root", str(root), "--min-sample", "0"),
                ("run", "--root", str(root), "--as-of", "not-a-time"),
            ):
                failed = run_tool(BACKTEST_TOOL, *bad_args)
                self.assertEqual(failed.returncode, 1)
                self.assertEqual(failed.stdout, "")
                self.assertTrue(failed.stderr.startswith("backtest: error:"))
                self.assertNotIn("Traceback", failed.stderr)
            self.assertEqual(len(list(directory.iterdir())), 1)


class KeyRingHardeningTests(unittest.TestCase):
    def test_registry_strict_fields_local_active_and_no_write_on_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                load_registry(root),
                {
                    "version": 1,
                    "local_peer": None,
                    "local_key_id": None,
                    "keys": {},
                    "peers": {},
                },
            )
            base = {
                "version": 1,
                "local_peer": "site-a",
                "local_key_id": "k-active",
                "keys": {
                    "k-active": {
                        "status": "active",
                        "created_at": NOW1,
                        "peer": "site-a",
                    },
                    "k-ret": {
                        "status": "retired",
                        "created_at": NOW1,
                        "peer": "peer-a",
                    },
                },
                "peers": {
                    "peer-a": {
                        "inbox_url": "https://peer-a.example/in",
                        "bundle_url": None,
                        "token_file": None,
                        "key_ids": ["k-ret"],
                    }
                },
            }
            save_registry(root, base)
            self.assertEqual(
                stat.S_IMODE(registry_path(root).stat().st_mode), 0o600
            )
            self.assertEqual(
                stat.S_IMODE(config_dir(root).stat().st_mode), 0o700
            )
            before = registry_path(root).read_bytes()

            cases = []
            for label, mutate in (
                ("unknown top", lambda r: r.update({"extra": 1})),
                ("missing peers", lambda r: r.pop("peers")),
                ("version bool", lambda r: r.update({"version": True})),
                ("key extra", lambda r: r["keys"]["k-ret"].update({"x": 1})),
                ("key created offset",
                 lambda r: r["keys"]["k-ret"].update(
                     {"created_at": "2026-12-23T12:00:00+00:00"})),
                ("key status", lambda r: r["keys"]["k-ret"].update({"status": "gone"})),
                ("peer extra", lambda r: r["peers"]["peer-a"].update({"x": 1})),
                ("token dotdot", lambda r: r["peers"]["peer-a"].update({"token_file": "../token"})),
                ("token abs", lambda r: r["peers"]["peer-a"].update({"token_file": "/etc/passwd"})),
                ("key_ids duplicate",
                 lambda r: r["peers"]["peer-a"].update({"key_ids": ["k-ret", "k-ret"]})),
                ("key_ids unknown",
                 lambda r: r["peers"]["peer-a"].update({"key_ids": ["ghost"]})),
                ("url credentials",
                 lambda r: r["peers"]["peer-a"].update(
                     {"inbox_url": "https://user:SENTINEL-PASS@peer.example/in"}),
                 ),
                ("local retired", lambda r: r.update({"local_key_id": "k-ret"})),
                ("local unknown", lambda r: r.update({"local_key_id": "ghost"})),
            ):
                item = json.loads(json.dumps(base))
                mutate(item)
                cases.append((label, item))
            for label, item in cases:
                with self.subTest(label=label):
                    with self.assertRaises(KeyRingError) as ctx:
                        save_registry(root, item)
                    self.assertNotIn("SENTINEL-PASS", str(ctx.exception))
                    self.assertEqual(registry_path(root).read_bytes(), before)

            bad = json.loads(json.dumps(base))
            bad["keys"]["k-ret"]["created_at"] = "2026-12-23T12:00:00+00:00"
            registry_path(root).write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(KeyRingError):
                load_registry(root)
            registry_path(root).write_bytes(before)
            self.assertEqual(load_registry(root), base)

    def test_key_and_token_file_edge_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            summary = generate_key(root, "k-base", peer="peer-a", now=NOW1)
            path = key_path(root, "k-base")
            original = path.read_bytes()
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(keys_dir(root).stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(config_dir(root).stat().st_mode), 0o700)
            self.assertEqual(summary["fingerprint"], key_fingerprint(original))

            target = keys_dir(root) / "sibling.key"
            target.write_bytes(original)
            os.chmod(target, 0o600)
            path.unlink()
            path.symlink_to(target)
            with self.assertRaises(KeyRingError):
                resolve_key(root, "k-base")
            path.unlink()
            path.mkdir()
            with self.assertRaises(KeyRingError):
                resolve_key(root, "k-base")
            path.rmdir()
            path.write_bytes(b"")
            with self.assertRaises(KeyRingError):
                resolve_key(root, "k-base")
            path.write_bytes(b"x" * 4097)
            os.chmod(path, 0o600)
            with self.assertRaises(KeyRingError):
                resolve_key(root, "k-base")
            outside = base / "outside.key"
            outside.write_bytes(b"hard-secret")
            os.chmod(outside, 0o600)
            path.unlink()
            os.link(outside, path)
            self.assertEqual(resolve_key(root, "k-base"), b"hard-secret")
            os.chmod(outside, 0o644)
            with self.assertRaises(KeyRingError) as ctx:
                resolve_key(root, "k-base")
            self.assertIn("0600", str(ctx.exception))

            dangling_root = base / "dangling"
            (dangling_root / "config" / "federation" / "keys").mkdir(parents=True)
            os.chmod(dangling_root / "config" / "federation", 0o700)
            os.chmod(keys_dir(dangling_root), 0o700)
            dangling = key_path(dangling_root, "k-dangle")
            dangling.symlink_to(base / "missing-target")
            with self.assertRaises(KeyRingError):
                generate_key(dangling_root, "k-dangle", now=NOW1)
            self.assertTrue(dangling.is_symlink())
            self.assertNotIn("k-dangle", load_registry(dangling_root)["keys"])

            link_root = base / "linkroot"
            cfg = link_root / "config" / "federation"
            cfg.mkdir(parents=True)
            os.chmod(cfg, 0o700)
            escape_dir = base / "escape-keys"
            escape_dir.mkdir()
            (cfg / "keys").symlink_to(escape_dir)
            with self.assertRaises(KeyRingError):
                generate_key(link_root, "k5", now=NOW1)
            self.assertEqual(list(escape_dir.iterdir()), [])

            token_root = base / "tokenroot"
            generate_key(token_root, "tok-key", now=NOW1)
            registry = load_registry(token_root)
            registry["peers"]["peer-a"] = {
                "inbox_url": None,
                "bundle_url": None,
                "token_file": "tokens/t.token",
                "key_ids": ["tok-key"],
            }
            save_registry(token_root, registry)
            tokens = config_dir(token_root) / "tokens"
            tokens.mkdir()
            os.chmod(tokens, 0o700)
            token_path = tokens / "t.token"
            token_path.write_bytes(b"tok-secret")
            os.chmod(token_path, 0o600)
            self.assertEqual(resolve_token(token_root, "peer-a"), b"tok-secret")
            os.chmod(token_path, 0o644)
            with self.assertRaises(KeyRingError):
                resolve_token(token_root, "peer-a")
            os.chmod(token_path, 0o600)
            token_path.unlink()
            token_path.mkdir()
            with self.assertRaises(KeyRingError):
                resolve_token(token_root, "peer-a")
            token_path.rmdir()
            token_path.write_bytes(b"")
            os.chmod(token_path, 0o600)
            with self.assertRaises(KeyRingError):
                resolve_token(token_root, "peer-a")
            outside_token = base / "outside.token"
            outside_token.write_bytes(b"outside-secret")
            os.chmod(outside_token, 0o600)
            token_path.unlink()
            token_path.symlink_to(outside_token)
            with self.assertRaises(KeyRingError) as ctx:
                resolve_token(token_root, "peer-a")
            self.assertIn("escapes", str(ctx.exception))
            inside_token = tokens / "inside.token"
            inside_token.write_bytes(b"inside-secret")
            os.chmod(inside_token, 0o600)
            token_path.unlink()
            token_path.symlink_to(inside_token)
            self.assertEqual(resolve_token(token_root, "peer-a"), b"inside-secret")

    def test_key_id_path_traversal_has_no_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad in (
                "../escape", "a/b", "/abs", ".hidden", "a b",
                "a" * 49, "..", "-lead",
            ):
                with self.subTest(key_id=bad):
                    with self.assertRaises(KeyRingError):
                        key_path(root, bad)
                    with self.assertRaises(KeyRingError):
                        generate_key(root, bad, now=NOW1)
                    with self.assertRaises(KeyRingError):
                        import_key(root, bad, root / "missing.key", now=NOW1)
                    with self.assertRaises(KeyRingError):
                        rotate_key(root, bad, now=NOW1)
                    with self.assertRaises(KeyRingError):
                        revoke_key(root, bad)
            self.assertFalse((root / "config").exists())
            bundle = {
                "format": "watchpost-federation/0.1",
                "peer": "peer-a",
                "generated_at": NOW1,
                "count": 0,
                "records": [],
                "checksum": "0" * 64,
                "auth": {
                    "scheme": "hmac-sha256",
                    "value": "0" * 64,
                    "key_id": "../escape",
                },
            }
            with self.assertRaises(FederationError):
                validate_bundle_with_ring(root, bundle)
            self.assertFalse((root / "config").exists())

    def test_import_preserves_newline_hmac_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            source = base / "external.key"
            secret = b"wp-secret-with-trailing-newline\n"
            source.write_bytes(secret)
            os.chmod(source, 0o644)
            summary = import_key(
                root, "imported", source, peer="peer-a", now=NOW1
            )
            dest = key_path(root, "imported")
            self.assertEqual(dest.read_bytes(), secret)
            self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
            self.assertEqual(source.read_bytes(), secret)
            self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o644)
            self.assertEqual(summary["fingerprint"], key_fingerprint(secret))
            key = resolve_key(root, "imported")
            self.assertEqual(key, secret)

            event = make_event()
            bundle = build_bundle(
                [event], peer="peer-a", generated_at=NOW1,
                key=key, key_id="imported",
            )
            plain = build_bundle(
                [event], peer="peer-a", generated_at=NOW1, key=key
            )
            self.assertEqual(bundle["checksum"], plain["checksum"])
            self.assertEqual(
                bundle["auth"]["value"], plain["auth"]["value"]
            )
            self.assertEqual(set(bundle["auth"]), {"scheme", "value", "key_id"})
            validated = validate_bundle(bundle, key=key)
            self.assertEqual(validated["auth"]["key_id"], "imported")
            with self.assertRaises(FederationError) as ctx:
                validate_bundle(bundle, key=secret.strip())
            self.assertIn("HMAC", str(ctx.exception))
            self.assertNotIn(secret.decode().strip(), str(ctx.exception))

            with self.assertRaises(KeyRingError):
                import_key(root, "imported", source, now=NOW1)
            self.assertEqual(dest.read_bytes(), secret)
            orphan = keys_dir(root) / "orphan.key"
            orphan.write_bytes(b"orphan-bytes")
            os.chmod(orphan, 0o600)
            with self.assertRaises(KeyRingError):
                import_key(root, "orphan", source, now=NOW1)
            self.assertEqual(orphan.read_bytes(), b"orphan-bytes")
            with self.assertRaises(KeyRingError):
                generate_key(root, "orphan", now=NOW1)
            self.assertEqual(orphan.read_bytes(), b"orphan-bytes")

            bundle_path = base / "bundle.json"
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            proc = run_tool(
                FEDERATION_TOOL, "inspect", str(bundle_path),
                "--root", str(root), "--json",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            inspected = json.loads(proc.stdout)
            self.assertIs(inspected["authenticated"], True)
            self.assertNotIn(secret.decode().strip(), proc.stdout + proc.stderr)

    def test_rotate_revoke_export_rules_and_cli_key_output_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_events(root, [make_event()])
            first = generate_key(
                root, "site-1", peer="site-a", local=True, now=NOW1
            )
            self.assertEqual(first["status"], "active")
            old_key = resolve_key(root, "site-1")
            old_bundle = build_bundle(
                [make_event()], peer="site-a", generated_at=NOW1,
                key=old_key, key_id="site-1",
            )
            self.assertEqual(
                validate_bundle_with_ring(
                    root, old_bundle, expected_peer="site-a"
                )["auth"]["key_id"],
                "site-1",
            )
            rotated = rotate_key(root, "site-2", now=NOW2)
            self.assertEqual(rotated["status"], "active")
            registry = load_registry(root)
            self.assertEqual(registry["local_key_id"], "site-2")
            self.assertEqual(registry["keys"]["site-1"]["status"], "retired")
            self.assertEqual(registry["keys"]["site-2"]["peer"], "site-a")
            self.assertEqual(registry["peers"]["site-a"]["key_ids"], ["site-1"])
            self.assertEqual(
                stat.S_IMODE(key_path(root, "site-2").stat().st_mode), 0o600
            )
            self.assertNotEqual(resolve_key(root, "site-2"), old_key)
            self.assertEqual(
                validate_bundle_with_ring(
                    root, old_bundle, expected_peer="site-a"
                )["auth"]["key_id"],
                "site-1",
            )

            generate_key(root, "peer-k", peer="peer-a", now=NOW1)
            peer_key = resolve_key(root, "peer-k")
            revoked = revoke_key(root, "peer-k")
            self.assertEqual(revoked["status"], "revoked")
            self.assertEqual(revoked["fingerprint"], key_fingerprint(peer_key))
            with self.assertRaises(KeyRingError):
                resolve_key(root, "peer-k")
            with self.assertRaises(KeyRingError):
                revoke_key(root, "site-2")
            self.assertEqual(
                load_registry(root)["keys"]["site-2"]["status"], "active"
            )

            rotated_cli = run_tool(
                FEDERATION_TOOL, "key-rotate", "--root", str(root),
                "--new-key-id", "site-3",
            )
            self.assertEqual(rotated_cli.returncode, 0, rotated_cli.stderr)
            site3_key = resolve_key(root, "site-3")
            self.assertNotIn(site3_key.decode(), rotated_cli.stdout + rotated_cli.stderr)
            self.assertEqual(
                load_registry(root)["keys"]["site-2"]["status"], "retired"
            )

            revoke_cli = run_tool(
                FEDERATION_TOOL, "key-revoke", "--root", str(root),
                "--key-id", "peer-k",
            )
            self.assertEqual(revoke_cli.returncode, 0, revoke_cli.stderr)
            self.assertIn("status=revoked", revoke_cli.stdout)
            self.assertNotIn(peer_key.decode(), revoke_cli.stdout + revoke_cli.stderr)
            local_revoke = run_tool(
                FEDERATION_TOOL, "key-revoke", "--root", str(root),
                "--key-id", "site-3",
            )
            self.assertEqual(local_revoke.returncode, 1)
            self.assertTrue(local_revoke.stderr.startswith("federation: error:"))
            self.assertNotIn("Traceback", local_revoke.stderr)
            self.assertEqual(
                load_registry(root)["keys"]["site-3"]["status"], "active"
            )

            ret_out = root / "retired.json"
            retired_export = run_tool(
                FEDERATION_TOOL, "export", "--root", str(root),
                "--peer", "site-a", "--out", str(ret_out), "--all-public",
                "--key-id", "site-2",
            )
            self.assertEqual(retired_export.returncode, 1)
            self.assertIn("not active", retired_export.stderr)
            self.assertNotIn("Traceback", retired_export.stderr)
            self.assertFalse(ret_out.exists())
            rev_out = root / "revoked.json"
            revoked_export = run_tool(
                FEDERATION_TOOL, "export", "--root", str(root),
                "--peer", "site-a", "--out", str(rev_out), "--all-public",
                "--key-id", "peer-k",
            )
            self.assertEqual(revoked_export.returncode, 1)
            self.assertFalse(rev_out.exists())
            active_out = root / "active.json"
            active_export = run_tool(
                FEDERATION_TOOL, "export", "--root", str(root),
                "--peer", "site-a", "--out", str(active_out), "--all-public",
                "--key-id", "site-3",
            )
            self.assertEqual(active_export.returncode, 0, active_export.stderr)
            self.assertEqual(
                stat.S_IMODE(active_out.stat().st_mode), 0o600
            )
            bundle = json.loads(active_out.read_text())
            self.assertEqual(bundle["auth"]["key_id"], "site-3")
            inspected = run_tool(
                FEDERATION_TOOL, "inspect", str(active_out),
                "--root", str(root), "--json",
            )
            self.assertEqual(inspected.returncode, 0, inspected.stderr)
            self.assertIs(json.loads(inspected.stdout)["authenticated"], True)

    def test_ring_expected_peer_and_key_ids_explicit_and_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            make_root(
                root,
                local_peer=None,
                local_key_id=None,
                keys={
                    "ka": {"secret": KEY_A, "peer": "peer-a"},
                    "kb": {"secret": KEY_B, "peer": "peer-b"},
                    "kret": {
                        "secret": b"retired-secret-wp56",
                        "peer": "peer-a",
                        "status": "retired",
                    },
                    "krev": {
                        "secret": b"revoked-secret-wp56",
                        "status": "revoked",
                    },
                },
                peers={
                    "peer-a": {"key_ids": ["ka"]},
                    "peer-b": {"key_ids": []},
                },
            )
            cases = (
                ("peer-a", "ka", KEY_A, "peer-a", True, None),
                ("peer-a", "kb", KEY_B, "peer-a", False, "not listed"),
                ("peer-a", "kret", b"retired-secret-wp56", "peer-a", False, "not listed"),
                ("peer-b", "ka", KEY_A, "peer-b", True, None),
                ("peer-b", "kret", b"retired-secret-wp56", "peer-b", True, None),
                ("peer-b", "krev", b"revoked-secret-wp56", "peer-b", False, "revoked"),
                ("peer-b", "ghost", KEY_A, "peer-b", False, "unknown key id"),
                ("peer-b", "kb", KEY_B, "peer-a", False, "expected peer"),
            )
            for peer, key_id, key_bytes, expected, ok, needle in cases:
                with self.subTest(peer=peer, key_id=key_id, expected=expected):
                    bundle = build_bundle(
                        [make_event()],
                        peer=peer,
                        generated_at=NOW1,
                        key=key_bytes,
                        key_id=key_id,
                    )
                    if ok:
                        validated = validate_bundle_with_ring(
                            root, bundle, expected_peer=expected
                        )
                        self.assertEqual(validated["auth"]["key_id"], key_id)
                    else:
                        with self.assertRaises(KeyRingError) as ctx:
                            validate_bundle_with_ring(
                                root, bundle, expected_peer=expected
                            )
                        self.assertIn(needle, str(ctx.exception))
                        for secret in (KEY_A, KEY_B, b"retired-secret-wp56",
                                       b"revoked-secret-wp56"):
                            self.assertNotIn(secret.decode(), str(ctx.exception))

            with self.assertRaises(KeyRingError):
                validate_bundle_with_ring(
                    root, signed_bundle([make_event()], peer="peer-a", key_bytes=KEY_A, key_id="ka"),
                    expected_peer="ghost",
                )
            with self.assertRaises(KeyRingError):
                validate_bundle_with_ring(
                    root, signed_bundle([make_event()], peer="peer-a", key_bytes=KEY_A, key_id="ka"),
                    expected_peer="../bad",
                )
            unsigned = build_bundle([make_event()], peer="peer-a", generated_at=NOW1)
            with self.assertRaises(FederationError):
                validate_bundle_with_ring(root, unsigned, expected_peer="peer-a")
            legacy = build_bundle(
                [make_event()], peer="peer-a", generated_at=NOW1, key=KEY_A
            )
            with self.assertRaises(FederationError):
                validate_bundle_with_ring(root, legacy, expected_peer="peer-a")

    def test_status_report_and_cli_keys_redact_tokens_paths_and_key_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            generate_key(root, "site-k", peer="site-a", local=True, now=NOW1)
            key_bytes = resolve_key(root, "site-k")
            registry = load_registry(root)
            registry["peers"]["site-a"]["inbox_url"] = "https://site-a.example/inbox"
            registry["peers"]["site-a"]["bundle_url"] = "https://site-a.example/bundle"
            registry["peers"]["site-a"]["token_file"] = (
                "tokens/wp56-secret-token-path.token"
            )
            save_registry(root, registry)
            token_path = config_dir(root) / "tokens" / "wp56-secret-token-path.token"
            token_path.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(token_path.parent, 0o700)
            token_path.write_bytes(TOKEN_SENTINEL.encode())
            os.chmod(token_path, 0o600)

            report = status_report(root)
            self.assertEqual(
                set(report), {"local_peer", "local_key_id", "keys", "peers"}
            )
            self.assertEqual(
                set(report["keys"][0]),
                {"id", "status", "created_at", "peer", "fingerprint", "has_file"},
            )
            self.assertEqual(
                set(report["peers"][0]),
                {"name", "inbox_url", "bundle_url", "token_configured", "key_ids"},
            )
            self.assertIs(report["peers"][0]["token_configured"], True)
            self.assertEqual(report["peers"][0]["key_ids"], ["site-k"])
            forbidden = (
                TOKEN_SENTINEL,
                key_bytes.decode(),
                "wp56-secret-token-path.token",
                str(key_path(root, "site-k")),
                str(config_dir(root)),
            )
            blob = json.dumps(report, sort_keys=True)
            for value in forbidden:
                self.assertNotIn(value, blob)

            summary = transport.status_summary(root)
            self.assertIs(summary["local_key_active"], True)
            summary_blob = json.dumps(summary, sort_keys=True)
            for value in forbidden:
                self.assertNotIn(value, summary_blob)

            keys_json = run_tool(
                FEDERATION_TOOL, "keys", "--root", str(root), "--json"
            )
            self.assertEqual(keys_json.returncode, 0, keys_json.stderr)
            self.assertEqual(json.loads(keys_json.stdout), report)
            keys_text = run_tool(FEDERATION_TOOL, "keys", "--root", str(root))
            self.assertEqual(keys_text.returncode, 0, keys_text.stderr)
            self.assertIn("token_configured=true", keys_text.stdout)
            for value in forbidden:
                self.assertNotIn(value, keys_text.stdout + keys_text.stderr)
                self.assertNotIn(value, keys_json.stdout + keys_json.stderr)

            keygen = run_tool(
                FEDERATION_TOOL, "keygen", "--root", str(root),
                "--key-id", "cli-key",
            )
            self.assertEqual(keygen.returncode, 0, keygen.stderr)
            cli_key = resolve_key(root, "cli-key")
            self.assertNotIn(cli_key.decode(), keygen.stdout + keygen.stderr)
            self.assertIn("fingerprint=sha256:", keygen.stdout)

            source = base / "cli-import.key"
            source.write_bytes(b"WP56-IMPORT-SECRET")
            os.chmod(source, 0o600)
            imported = run_tool(
                FEDERATION_TOOL, "key-import", "--root", str(root),
                "--key-id", "cli-imp", "--file", str(source),
            )
            self.assertEqual(imported.returncode, 0, imported.stderr)
            self.assertNotIn(
                "WP56-IMPORT-SECRET", imported.stdout + imported.stderr
            )
            self.assertEqual(
                resolve_key(root, "cli-imp"), b"WP56-IMPORT-SECRET"
            )

            for bad_args, needle in (
                (("keygen", "--root", str(root), "--key-id", "site-k"), "already exists"),
                (("key-import", "--root", str(root), "--key-id", "missing",
                  "--file", str(base / "missing.key")), "not found"),
                (("key-import", "--root", str(root), "--key-id", "../escape",
                  "--file", str(source)), "key id"),
                (("key-revoke", "--root", str(root), "--key-id", "site-k"), "local"),
            ):
                with self.subTest(args=bad_args):
                    proc = run_tool(FEDERATION_TOOL, *bad_args)
                    self.assertEqual(proc.returncode, 1)
                    self.assertTrue(proc.stderr.startswith("federation: error:"))
                    self.assertNotIn("Traceback", proc.stderr)
                    for value in forbidden + (key_bytes.decode(),):
                        self.assertNotIn(value, proc.stdout + proc.stderr)
                    self.assertNotIn("WP56-IMPORT-SECRET", proc.stdout + proc.stderr)


class TransportHardeningTests(unittest.TestCase):
    def test_push_and_fetch_refuse_redirects_without_forwarding_auth(self):
        def responder(handler, record):
            if record["path"] in ("/federation/inbox", "/bundle"):
                stub_send(
                    handler, 307, b"",
                    headers={"Location": f"/leak"},
                )
            else:
                stub_send(handler, 200, {"count": 0, "added": 0, "updated": 0,
                                         "inbox_total": 0})

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            root = Path(tmp)
            base_url = f"http://127.0.0.1:{port}"
            make_root(
                root,
                local_peer="site-local",
                local_key_id="local-1",
                keys={
                    "local-1": {"secret": KEY_A, "peer": "site-local"},
                    "b-1": {"secret": KEY_B, "peer": "lab-b"},
                },
                peers={
                    "lab-b": {
                        "inbox_url": base_url + "/federation/inbox",
                        "bundle_url": base_url + "/bundle",
                        "token_file": "tokens/b.token",
                        "key_ids": ["b-1"],
                    }
                },
                tokens={"tokens/b.token": TOKEN_SENTINEL.encode()},
            )
            bundle = signed_bundle(
                [make_event()], peer="lab-b", key_bytes=KEY_B, key_id="b-1"
            )
            with self.assertRaises(transport.TransportError) as push_ctx:
                transport.push_bundle(root, "lab-b", bundle, timeout=3.0)
            self.assertIn("redirect refused", str(push_ctx.exception))
            self.assertNotIn(TOKEN_SENTINEL, str(push_ctx.exception))
            with self.assertRaises(transport.TransportError) as fetch_ctx:
                transport.fetch_bundle(root, "lab-b", timeout=3.0)
            self.assertIn("redirect refused", str(fetch_ctx.exception))
            self.assertNotIn(TOKEN_SENTINEL, str(fetch_ctx.exception))
            self.assertEqual(
                [req["path"] for req in stub.requests],
                ["/federation/inbox", "/bundle"],
            )
            self.assertTrue(
                all(
                    req["headers"]["authorization"] == "Bearer " + TOKEN_SENTINEL
                    for req in stub.requests
                )
            )

    def test_transport_ignores_environment_proxy_settings(self):
        bundle = signed_bundle(
            [make_event()], peer="lab-a", key_bytes=KEY_A, key_id="a-1"
        )

        def peer_responder(handler, record):
            if record["path"] == "/bundle":
                stub_send(handler, 200, bundle)
            else:
                stub_send(handler, 200, {"count": 1, "added": 1, "updated": 0,
                                         "inbox_total": 1})

        def proxy_responder(handler, record):
            stub_send(handler, 200, {"proxy": True})

        with tempfile.TemporaryDirectory() as tmp:
            with stub_server(peer_responder) as (peer_stub, peer_port), stub_server(
                proxy_responder
            ) as (proxy_stub, proxy_port):
                root = Path(tmp)
                base_url = f"http://127.0.0.1:{peer_port}"
                make_root(
                    root,
                    local_peer="site-local",
                    local_key_id="local-1",
                    keys={
                        "local-1": {"secret": KEY_B, "peer": "site-local"},
                        "a-1": {"secret": KEY_A, "peer": "lab-a"},
                    },
                    peers={
                        "lab-a": {
                            "inbox_url": base_url + "/federation/inbox",
                            "bundle_url": base_url + "/bundle",
                            "token_file": "tokens/a.token",
                            "key_ids": ["a-1"],
                        }
                    },
                    tokens={"tokens/a.token": TOKEN_SENTINEL.encode()},
                )
                proxy_url = f"http://127.0.0.1:{proxy_port}"
                env = {
                    "http_proxy": proxy_url,
                    "HTTP_PROXY": proxy_url,
                    "https_proxy": proxy_url,
                    "HTTPS_PROXY": proxy_url,
                    "all_proxy": proxy_url,
                    "ALL_PROXY": proxy_url,
                    "no_proxy": "",
                    "NO_PROXY": "",
                }
                with mock.patch.dict(os.environ, env, clear=False):
                    pushed = transport.push_bundle(
                        root, "lab-a", bundle, timeout=3.0
                    )
                    fetched = transport.fetch_bundle(root, "lab-a", timeout=3.0)
                self.assertEqual(pushed["status"], 200)
                self.assertEqual(fetched["count"], 1)
                self.assertEqual(proxy_stub.requests, [])
                self.assertEqual(
                    [req["path"] for req in peer_stub.requests],
                    ["/federation/inbox", "/bundle"],
                )

    def test_timeout_bounds_and_response_size_content_type_caps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for bad in (True, 0.09, 60.01, float("nan"), float("inf"), "10"):
                with self.subTest(timeout=bad):
                    with self.assertRaises(transport.TransportError) as ctx:
                        transport.push_bundle(root, "p", {}, timeout=bad)
                    self.assertIn("timeout", str(ctx.exception))
                    with self.assertRaises(transport.TransportError) as ctx:
                        transport.fetch_bundle(root, "p", timeout=bad)
                    self.assertIn("timeout", str(ctx.exception))

            def responder(handler, record):
                path = record["path"]
                if path == "/inbox-nocl":
                    handler.send_response(200)
                    handler.send_header("Content-Type", "application/json")
                    handler.end_headers()
                    handler.wfile.write(
                        b'{"x":"' + b"a" * transport.MAX_RESPONSE_BYTES + b'"}'
                    )
                    handler.close_connection = True
                elif path == "/inbox-ctype":
                    stub_send(handler, 200, b"<html/>", ctype="text/plain")
                elif path == "/bundle-big":
                    handler.send_response(200)
                    handler.send_header("Content-Type", "application/json")
                    handler.send_header(
                        "Content-Length", str(transport.MAX_BUNDLE_BYTES + 1)
                    )
                    handler.end_headers()
                    handler.close_connection = True
                elif path == "/bundle-list":
                    stub_send(handler, 200, [1, 2, 3])
                else:
                    stub_send(handler, 200, {"count": 0, "added": 0,
                                             "updated": 0, "inbox_total": 0})

            cases = (
                ("lab-b", "/inbox-nocl", "push", "maximum size"),
                ("lab-b", "/inbox-ctype", "push", "Content-Type application/json"),
                ("lab-a", "/bundle-big", "fetch", "maximum size"),
                ("lab-a", "/bundle-list", "fetch", "JSON object"),
            )
            for index, (peer, path, action, needle) in enumerate(cases):
                with self.subTest(path=path), stub_server(responder) as (stub, port):
                    subroot = root / f"case-{index}"
                    base_url = f"http://127.0.0.1:{port}"
                    make_root(
                        subroot,
                        local_peer="site-local",
                        local_key_id="local-1",
                        keys={
                            "local-1": {"secret": KEY_B, "peer": "site-local"},
                            "a-1": {"secret": KEY_A, "peer": "lab-a"},
                            "b-1": {"secret": KEY_B, "peer": "lab-b"},
                        },
                        peers={
                            "lab-a": {
                                "inbox_url": base_url + "/federation/inbox",
                                "bundle_url": base_url + path,
                                "token_file": "tokens/a.token",
                                "key_ids": ["a-1"],
                            },
                            "lab-b": {
                                "inbox_url": base_url + path,
                                "bundle_url": base_url + "/bundle",
                                "token_file": "tokens/b.token",
                                "key_ids": ["b-1"],
                            },
                        },
                        tokens={
                            "tokens/a.token": TOKEN_SENTINEL.encode(),
                            "tokens/b.token": TOKEN_SENTINEL.encode(),
                        },
                    )
                    with self.assertRaises(transport.TransportError) as ctx:
                        if action == "push":
                            transport.push_bundle(
                                subroot, peer, {"x": 1}, timeout=0.1
                            )
                        else:
                            transport.fetch_bundle(subroot, peer, timeout=60)
                    self.assertIn(needle, str(ctx.exception))
                    self.assertNotIn(TOKEN_SENTINEL, str(ctx.exception))
                    self.assertEqual(len(stub.requests), 1)

            # Boundary timeouts accepted on fast responses.
            with stub_server(responder) as (stub, port):
                subroot = root / "boundary"
                base_url = f"http://127.0.0.1:{port}"
                make_root(
                    subroot,
                    local_peer="site-local",
                    local_key_id="local-1",
                    keys={
                        "local-1": {"secret": KEY_B, "peer": "site-local"},
                        "b-1": {"secret": KEY_B, "peer": "lab-b"},
                    },
                    peers={
                        "lab-b": {
                            "inbox_url": base_url + "/federation/inbox",
                            "bundle_url": base_url + "/bundle",
                            "token_file": "tokens/b.token",
                            "key_ids": ["b-1"],
                        }
                    },
                    tokens={"tokens/b.token": TOKEN_SENTINEL.encode()},
                )
                self.assertEqual(
                    transport.push_bundle(
                        subroot, "lab-b", {"x": 1}, timeout=0.1
                    )["status"],
                    200,
                )
                self.assertEqual(
                    transport.push_bundle(
                        subroot, "lab-b", {"x": 1}, timeout=60
                    )["status"],
                    200,
                )

    def test_fetch_ring_rejections_unsigned_legacy_unlisted_and_revoked(self):
        root_key_retired = b"retired-secret-wp56"
        valid = signed_bundle(
            [make_event()], peer="lab-a", key_bytes=KEY_A, key_id="a-1"
        )
        legacy = build_bundle(
            [make_event()], peer="lab-a", generated_at=NOW1, key=KEY_A
        )
        unsigned = build_bundle(
            [make_event()], peer="lab-a", generated_at=NOW1
        )
        bundles = {
            "/unsigned": (unsigned, "auth.key_id"),
            "/legacy": (legacy, "auth.key_id"),
            "/unknown": (
                signed_bundle([make_event()], peer="lab-a", key_bytes=KEY_A,
                              key_id="zz-1"),
                "unknown key id",
            ),
            "/unlisted": (
                signed_bundle([make_event()], peer="lab-a", key_bytes=KEY_C,
                              key_id="c-1"),
                "not listed",
            ),
            "/wrong-peer": (
                signed_bundle([make_event()], peer="lab-c", key_bytes=KEY_A,
                              key_id="a-1"),
                "expected peer",
            ),
            "/revoked": (
                signed_bundle([make_event()], peer="lab-a", key_bytes=KEY_R,
                              key_id="r-1"),
                "revoked",
            ),
            "/bad-hmac": (
                signed_bundle([make_event()], peer="lab-a", key_bytes=KEY_C,
                              key_id="a-1"),
                "HMAC",
            ),
        }

        def responder(handler, record):
            if record["path"] == "/valid":
                stub_send(handler, 200, valid)
            else:
                stub_send(handler, 200, bundles[record["path"]][0])

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            base = Path(tmp)
            for index, (path, (_bundle, needle)) in enumerate(bundles.items()):
                with self.subTest(path=path):
                    subroot = base / f"r{index}"
                    make_root(
                        subroot,
                        local_peer="lab-b",
                        local_key_id="b-1",
                        keys={
                            "a-1": {"secret": KEY_A, "peer": "lab-a"},
                            "b-1": {"secret": KEY_B, "peer": "lab-b"},
                            "c-1": {"secret": KEY_C, "peer": "lab-c"},
                            "r-1": {
                                "secret": KEY_R,
                                "peer": "lab-a",
                                "status": "revoked",
                            },
                        },
                        peers={
                            "lab-a": {
                                "inbox_url": None,
                                "bundle_url": f"http://127.0.0.1:{port}{path}",
                                "token_file": None,
                                "key_ids": ["a-1", "r-1"],
                            }
                        },
                    )
                    with self.assertRaises(transport.TransportError) as ctx:
                        transport.fetch_bundle(subroot, "lab-a", now=NOW1)
                    self.assertIn(needle, str(ctx.exception))
                    self.assertNotIn(TOKEN_SENTINEL, str(ctx.exception))
                    for secret in (KEY_A, KEY_B, KEY_C, KEY_R,
                                   root_key_retired):
                        self.assertNotIn(secret.decode(), str(ctx.exception))
                    self.assertFalse(
                        (subroot / "data" / "federation" / "inbox.jsonl").exists()
                    )

    def test_inbound_content_length_edges_and_truncated_body(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            make_root(
                root,
                local_peer="site-local",
                local_key_id="b-1",
                keys={
                    "a-1": {"secret": KEY_A, "peer": "lab-a"},
                    "b-1": {"secret": KEY_B, "peer": "site-local"},
                },
                peers={
                    "lab-a": {
                        "inbox_url": None,
                        "bundle_url": None,
                        "token_file": "tokens/a.token",
                        "key_ids": ["a-1"],
                    }
                },
                tokens={"tokens/a.token": TOKEN_SENTINEL.encode()},
            )
            creds = make_creds(base)
            with watchpost_server(root, creds) as (_server, port):
                with contextlib.redirect_stderr(io.StringIO()):
                    auth = ("Authorization", "Bearer " + TOKEN_SENTINEL)
                    ctype = ("Content-Type", "application/json")
                    cases = (
                        ("duplicate",
                         [auth, ctype, ("Content-Length", "2"),
                          ("Content-Length", "2")], b"{}", 400),
                        ("negative", [auth, ctype, ("Content-Length", "-1")], b"", 400),
                        ("zero", [auth, ctype, ("Content-Length", "0")], b"", 400),
                        ("plus", [auth, ctype, ("Content-Length", "+2")], b"{}", 400),
                        ("alpha", [auth, ctype, ("Content-Length", "abc")], b"", 400),
                        ("chunked",
                         [auth, ctype, ("Transfer-Encoding", "chunked")],
                         b"2\r\n{}\r\n0\r\n\r\n", 411),
                    )
                    for label, headers, body, expected in cases:
                        with self.subTest(label=label):
                            status, _headers, _body = raw_inbox_request(
                                port, headers=headers, body=body
                            )
                            self.assertEqual(status, expected)
                    start = time.monotonic()
                    status, _headers, _body = raw_inbox_request(
                        port,
                        headers=[auth, ctype, ("Content-Length", "100")],
                        body=b"{",
                    )
                    elapsed = time.monotonic() - start
                self.assertEqual(status, 400)
                self.assertLess(elapsed, 3.0)
                self.assertFalse(
                    (root / "data" / "federation" / "inbox.jsonl").exists()
                )

    def test_inbound_huge_positive_content_length_returns_413_per_contract(self):
        # FEDERATION-TRANSPORT.md HTTP contract: a Content-Length over
        # 16 MiB (MAX_BUNDLE_BYTES) must return 413. A 13-digit positive
        # integer exceeds the limit, but httpd.py rejects length strings
        # longer than 12 characters with 400 before comparing to the limit.
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            make_root(
                root,
                local_peer="site-local",
                local_key_id="b-1",
                keys={
                    "a-1": {"secret": KEY_A, "peer": "lab-a"},
                    "b-1": {"secret": KEY_B, "peer": "site-local"},
                },
                peers={
                    "lab-a": {
                        "inbox_url": None,
                        "bundle_url": None,
                        "token_file": "tokens/a.token",
                        "key_ids": ["a-1"],
                    }
                },
                tokens={"tokens/a.token": TOKEN_SENTINEL.encode()},
            )
            creds = make_creds(base)
            with watchpost_server(root, creds) as (_server, port):
                with contextlib.redirect_stderr(io.StringIO()):
                    status, _headers, _body = raw_inbox_request(
                        port,
                        headers=[
                            ("Authorization", "Bearer " + TOKEN_SENTINEL),
                            ("Content-Type", "application/json"),
                            ("Content-Length", "1000000000000"),
                        ],
                    )
                self.assertEqual(status, 413)

    def test_inbound_auth_content_peer_errors_success_and_log_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            make_root(
                root,
                local_peer="site-local",
                local_key_id="b-1",
                keys={
                    "a-1": {"secret": KEY_A, "peer": "lab-a"},
                    "b-1": {"secret": KEY_B, "peer": "site-local"},
                },
                peers={
                    "lab-a": {
                        "inbox_url": None,
                        "bundle_url": None,
                        "token_file": "tokens/a.token",
                        "key_ids": ["a-1"],
                    }
                },
                tokens={"tokens/a.token": TOKEN_SENTINEL.encode()},
            )
            events_path = write_events(root, [make_event(id="local-keep", source="local")])
            events_before = events_path.read_bytes()
            feeds = root / "feeds" / "feeds.txt"
            feeds.parent.mkdir(parents=True, exist_ok=True)
            feeds.write_text("feed-wp56-sentinel\n", encoding="utf-8")
            feeds_before = feeds.read_bytes()
            creds = make_creds(base)
            valid = signed_bundle(
                [make_event()], peer="lab-a", key_bytes=KEY_A, key_id="a-1"
            )
            valid_bytes = canonical_bytes(valid)
            mismatch = signed_bundle(
                [make_event()], peer="lab-b", key_bytes=KEY_A, key_id="a-1"
            )
            unsigned = build_bundle(
                [make_event()], peer="lab-a", generated_at=NOW1
            )
            bad_checksum = json.loads(json.dumps(valid))
            bad_checksum["records"][0]["hot"] = 1
            bad_hmac = signed_bundle(
                [make_event()], peer="lab-a", key_bytes=KEY_B, key_id="a-1"
            )
            headers_base = [
                ("Content-Type", "application/json"),
                ("Content-Length", str(len(valid_bytes))),
            ]

            buf = io.StringIO()
            with watchpost_server(root, creds) as (_server, port):
                with contextlib.redirect_stderr(buf):
                    missing, h_missing, b_missing = raw_inbox_request(
                        port, headers=headers_base, body=valid_bytes
                    )
                    self.assertEqual(missing, 401)
                    self.assertEqual(h_missing.get("www-authenticate"), "Bearer")
                    self.assertNotIn(TOKEN_SENTINEL, b_missing.decode())
                    basic, _h, _b = raw_inbox_request(
                        port,
                        headers=[("Authorization", "Basic abc")]
                        + headers_base,
                        body=valid_bytes,
                    )
                    self.assertEqual(basic, 401)
                    wrong, _h, _b = raw_inbox_request(
                        port,
                        headers=[("Authorization", "Bearer wrong-token")]
                        + headers_base,
                        body=valid_bytes,
                    )
                    self.assertEqual(wrong, 401)
                    bad_type, _h, _b = raw_inbox_request(
                        port,
                        headers=[
                            ("Authorization", "Bearer " + TOKEN_SENTINEL),
                            ("Content-Type", "text/plain"),
                            ("Content-Length", str(len(valid_bytes))),
                        ],
                        body=valid_bytes,
                    )
                    self.assertEqual(bad_type, 415)
                    mismatch_bytes = canonical_bytes(mismatch)
                    peer_bad, _h, _b = raw_inbox_request(
                        port,
                        headers=[
                            ("Authorization", "Bearer " + TOKEN_SENTINEL),
                            ("Content-Type", "application/json"),
                            ("Content-Length", str(len(mismatch_bytes))),
                        ],
                        body=mismatch_bytes,
                    )
                    self.assertEqual(peer_bad, 403)
                    for payload in (unsigned, bad_checksum, bad_hmac):
                        data = canonical_bytes(payload)
                        status, _h, _b = raw_inbox_request(
                            port,
                            headers=[
                                ("Authorization", "Bearer " + TOKEN_SENTINEL),
                                ("Content-Type", "application/json"),
                                ("Content-Length", str(len(data))),
                            ],
                            body=data,
                        )
                        self.assertEqual(status, 400)
                    ok, h_ok, b_ok = raw_inbox_request(
                        port,
                        headers=[
                            ("Authorization", "Bearer " + TOKEN_SENTINEL),
                            ("Content-Type", "application/json"),
                            ("Content-Length", str(len(valid_bytes))),
                        ],
                        body=valid_bytes,
                    )
                    self.assertEqual(ok, 200)
                    self.assertTrue(
                        h_ok.get("content-type", "").startswith("application/json")
                    )
                    self.assertEqual(h_ok.get("cache-control"), "no-store")
                    self.assertEqual(h_ok.get("x-content-type-options"), "nosniff")
                    self.assertEqual(
                        json.loads(b_ok),
                        {"added": 1, "count": 1, "inbox_total": 1, "updated": 0},
                    )
                    time.sleep(0.05)
                log = buf.getvalue()

            self.assertIn("POST /federation/inbox", log)
            for secret in (TOKEN_SENTINEL, "Bearer", "Authorization", "wrong-token"):
                self.assertNotIn(secret, log)
            inbox = root / "data" / "federation" / "inbox.jsonl"
            rows = [json.loads(line) for line in inbox.read_text().splitlines()]
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["peer"], "lab-a")
            self.assertNotIn("BODY-WP56-SENTINEL", inbox.read_text())
            self.assertEqual(events_path.read_bytes(), events_before)
            self.assertEqual(feeds.read_bytes(), feeds_before)

    def test_routes_disabled_inbox_and_concurrent_peers(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            make_root(
                root,
                local_peer="site-local",
                local_key_id="b-1",
                keys={
                    "a-1": {"secret": KEY_A, "peer": "lab-a"},
                    "c-1": {"secret": KEY_C, "peer": "lab-c"},
                    "b-1": {"secret": KEY_B, "peer": "site-local"},
                },
                peers={
                    "lab-a": {
                        "inbox_url": None,
                        "bundle_url": None,
                        "token_file": "tokens/a.token",
                        "key_ids": ["a-1"],
                    },
                    "lab-c": {
                        "inbox_url": None,
                        "bundle_url": None,
                        "token_file": "tokens/c.token",
                        "key_ids": ["c-1"],
                    },
                },
                tokens={
                    "tokens/a.token": TOKEN_SENTINEL.encode(),
                    "tokens/c.token": b"token-c-wp56-0123456789abcdef",
                },
            )
            creds = make_creds(base)
            bundle_a = signed_bundle(
                [make_event(id="evt-a")], peer="lab-a", key_bytes=KEY_A,
                key_id="a-1",
            )
            bundle_c = signed_bundle(
                [make_event(id="evt-c")], peer="lab-c", key_bytes=KEY_C,
                key_id="c-1",
            )
            data_a = canonical_bytes(bundle_a)
            data_c = canonical_bytes(bundle_c)
            with watchpost_server(root, creds) as (_server, port):
                with contextlib.redirect_stderr(io.StringIO()):
                    get_status, _h, _b = raw_inbox_request(
                        port, method="GET",
                        headers=[("Authorization", "Bearer " + TOKEN_SENTINEL)],
                    )
                    self.assertEqual(get_status, 404)
                    head_status, _h, _b = raw_inbox_request(
                        port, method="HEAD",
                        headers=[("Authorization", "Bearer " + TOKEN_SENTINEL)],
                    )
                    self.assertEqual(head_status, 404)
                    post_root, h_root, _b = raw_inbox_request(
                        port, path="/",
                        headers=[("Authorization", "Bearer " + TOKEN_SENTINEL),
                                 ("Content-Type", "application/json"),
                                 ("Content-Length", "2")],
                        body=b"{}",
                    )
                    self.assertEqual(post_root, 405)
                    self.assertEqual(h_root.get("allow"), "GET, HEAD")
                    post_other, h_other, _b = raw_inbox_request(
                        port, path="/nope", headers=[("Content-Length", "0")]
                    )
                    self.assertEqual(post_other, 405)
                    self.assertEqual(h_other.get("allow"), "GET, HEAD")

                    def send(token, data):
                        return raw_inbox_request(
                            port,
                            headers=[
                                ("Authorization", "Bearer " + token),
                                ("Content-Type", "application/json"),
                                ("Content-Length", str(len(data))),
                            ],
                            body=data,
                        )

                    with ThreadPoolExecutor(max_workers=2) as pool:
                        futs = [
                            pool.submit(send, TOKEN_SENTINEL, data_a),
                            pool.submit(send, "token-c-wp56-0123456789abcdef", data_c),
                        ]
                        results = [fut.result() for fut in futs]
                    for status, _headers, body in results:
                        self.assertEqual(status, 200)
                        payload = json.loads(body)
                        self.assertEqual(payload["count"], 1)
                        self.assertEqual(payload["added"], 1)
                        self.assertIn(payload["inbox_total"], (1, 2))
                    inbox = root / "data" / "federation" / "inbox.jsonl"
                    rows = [
                        json.loads(line)
                        for line in inbox.read_text().splitlines()
                    ]
                    self.assertEqual(len(rows), 2)
                    self.assertEqual(
                        sorted(row["peer"] for row in rows),
                        ["lab-a", "lab-c"],
                    )
                    inbox_before = inbox.read_bytes()
                    cross, _h, _b = send(TOKEN_SENTINEL, data_c)
                    self.assertEqual(cross, 403)
                    cross_key = canonical_bytes(
                        signed_bundle(
                            [make_event(id="evt-x")], peer="lab-a",
                            key_bytes=KEY_C, key_id="c-1",
                        )
                    )
                    unlisted, _h, _b = send(TOKEN_SENTINEL, cross_key)
                    self.assertEqual(unlisted, 400)
                    self.assertEqual(inbox.read_bytes(), inbox_before)

            disabled_root = base / "disabled"
            make_root(
                disabled_root,
                local_peer="site-local",
                local_key_id="b-1",
                keys={
                    "a-1": {"secret": KEY_A, "peer": "lab-a"},
                    "b-1": {"secret": KEY_B, "peer": "site-local"},
                },
                peers={
                    "lab-a": {
                        "inbox_url": None,
                        "bundle_url": None,
                        "token_file": None,
                        "key_ids": ["a-1"],
                    }
                },
            )
            with watchpost_server(disabled_root, creds) as (_server, port):
                with contextlib.redirect_stderr(io.StringIO()):
                    status, _h, _b = raw_inbox_request(
                        port,
                        headers=[
                            ("Authorization", "Bearer " + TOKEN_SENTINEL),
                            ("Content-Type", "application/json"),
                            ("Content-Length", "2"),
                        ],
                        body=b"{}",
                    )
                self.assertEqual(status, 404)


class IntegrationWallHardeningTests(unittest.TestCase):
    def test_board_wall_boundary_excludes_keys_backtest_and_federation_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            key_bytes = b"wp56-wall-key-0123456789abcdef0123456789"
            token_bytes = b"wp56-wall-token-secret-0123456789abcdef"
            make_root(
                root,
                local_peer="wp56-peer-a",
                local_key_id="wp56-site-key",
                keys={
                    "wp56-site-key": {
                        "secret": key_bytes,
                        "peer": "wp56-peer-a",
                    }
                },
                peers={
                    "wp56-peer-a": {
                        "inbox_url": "https://peer-a.example/inbox",
                        "bundle_url": None,
                        "token_file": "tokens/wp56.token",
                        "key_ids": ["wp56-site-key"],
                    }
                },
                tokens={"tokens/wp56.token": token_bytes},
            )
            demo_data.generate(root, parse_now(NOW1), seed=1)
            build(root, now=NOW1)
            board = json.loads((root / "data" / "board.json").read_text())
            wall_text = (root / "data" / "wall.json").read_text()
            wall = json.loads(wall_text)
            wall_html = (root / "web" / "wall.html").read_text()
            prefix = "window.WP_PAYLOAD = "
            start = wall_html.index(prefix) + len(prefix)
            payload, _end = json.JSONDecoder().raw_decode(wall_html[start:])
            self.assertEqual(payload, wall)
            self.assertIn("window.WP_WALL = true;", wall_html)

            self.assertEqual(
                set(board["backtest"]),
                {"id", "summary", "comparisons", "corrections", "calibration"},
            )
            self.assertEqual(board["backtest"]["calibration"], board["calibration"])
            self.assertEqual(board["backtest"]["summary"], board["backtest_summary"])
            status = board["federation_status"]
            self.assertEqual(
                set(status), {"local_peer", "local_key_id", "keys", "peers"}
            )
            self.assertEqual(status["local_key_id"], "wp56-site-key")
            self.assertEqual(
                status["keys"][0]["fingerprint"], key_fingerprint(key_bytes)
            )
            self.assertIs(status["peers"][0]["token_configured"], True)
            status_blob = json.dumps(status, sort_keys=True)
            for value in (
                key_bytes.decode(),
                token_bytes.decode(),
                "tokens/wp56.token",
                str(key_path(root, "wp56-site-key")),
            ):
                self.assertNotIn(value, status_blob)

            self.assertEqual(
                set(wall),
                {
                    "schema", "wall", "generated_at", "node", "build",
                    "items", "feeds", "service_summary", "hist",
                },
            )
            self.assertIs(wall["wall"], True)
            for item in wall["items"]:
                self.assertEqual(
                    set(item), {"src", "cat", "dom", "title", "ts", "hot", "ll"}
                )
            forbidden = (
                key_bytes.decode(),
                token_bytes.decode(),
                "tokens/wp56.token",
                str(key_path(root, "wp56-site-key")),
                key_fingerprint(key_bytes),
                "wp56-site-key",
                "wp56-peer-a",
            )
            for value in forbidden:
                self.assertNotIn(value, wall_text)
                self.assertNotIn(value, wall_html)
            for key in (
                "backtest", "backtest_summary", "calibration",
                "federation_status", "memory", "memory_summary", "federation",
                "skipped_lookahead", "confidence_missing",
                "observed_match_fraction", "fingerprint", "has_file",
                "token_configured", "key_ids", "local_key_id", "local_peer",
                "bins", "lead_minutes", "asset_counts",
            ):
                self.assertNotIn(f'"{key}"', wall_text, key)
                self.assertNotIn(f'"{key}":', wall_html, key)

    def test_aggregate_preserves_recorded_at_and_stamps_new_prediction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW1), seed=1)
            build(root, now=NOW1)
            before = {
                row["subject_id"]: row for row in load_predictions(root)
            }
            self.assertEqual(
                before["demo-fiber-cut"]["recorded_at"],
                "2026-12-23T11:00:00Z",
            )
            scenarios = root / "feeds" / "scenarios"
            (scenarios / "wp56-new.json").write_text(
                json.dumps(
                    {
                        "id": "wp56-new",
                        "name": "WP56 extra scenario",
                        "description": "Hardening scenario",
                        "duration_min": 120,
                        "failures": ["vpn-hub"],
                        "interventions": [
                            {
                                "id": "patch",
                                "name": "Patch VPN hub",
                                "type": "prevent",
                                "assets": ["vpn-hub"],
                                "assumption": "The patch keeps the VPN hub up.",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            build(root, now=NOW2)
            after = {
                row["subject_id"]: row for row in load_predictions(root)
            }
            self.assertEqual(len(after), len(before) + 1)
            for subject, old in before.items():
                self.assertEqual(after[subject]["id"], old["id"])
                self.assertEqual(
                    after[subject]["recorded_at"], old["recorded_at"]
                )
            self.assertEqual(after["wp56-new"]["recorded_at"], NOW2)
            self.assertTrue(after["wp56-new"]["id"].startswith("PRED-"))
            board = json.loads((root / "data" / "board.json").read_text())
            self.assertEqual(board["backtest_summary"]["skipped_lookahead"], 0)
            self.assertEqual(board["backtest_summary"]["compared"], 2)

    def test_demo_generate_same_now_is_idempotent_without_lookahead(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW1), seed=1)
            build(root, now=NOW1)
            paths = {
                "predictions": root / "data" / "memory" / "predictions.jsonl",
                "outcomes": root / "data" / "memory" / "outcomes.jsonl",
                "inbox": root / "data" / "federation" / "inbox.jsonl",
            }
            first = {name: path.read_bytes() for name, path in paths.items()}
            rows = load_predictions(root)
            predictions_before = len(rows)
            by_subject = {row["subject_id"]: row for row in rows}
            self.assertEqual(
                by_subject["demo-fiber-cut"]["recorded_at"],
                "2026-12-23T11:00:00Z",
            )
            board = json.loads((root / "data" / "board.json").read_text())
            self.assertEqual(board["backtest_summary"]["skipped_lookahead"], 0)
            self.assertEqual(board["backtest_summary"]["compared"], 2)

            demo_data.generate(root, parse_now(NOW1), seed=1)
            self.assertEqual(
                {name: path.read_bytes() for name, path in paths.items()},
                first,
            )
            build(root, now=NOW1)
            self.assertEqual(
                {name: path.read_bytes() for name, path in paths.items()},
                first,
            )
            board = json.loads((root / "data" / "board.json").read_text())
            self.assertEqual(len(load_predictions(root)), predictions_before)
            self.assertEqual(board["backtest_summary"]["skipped_lookahead"], 0)
            self.assertEqual(board["backtest_summary"]["compared"], 2)
            self.assertEqual(board["federation"]["count"], 1)

    def test_demo_generate_later_now_keeps_historical_recorded_at_per_contract(self):
        # MEMORY.md: "When board.py snapshots a prediction whose content is
        # unchanged, it keeps the earlier recorded_at so the historical lead
        # stays honest for backtesting." The prediction id/content is
        # unchanged after demo_data regenerates events at a later now; only
        # observed timestamps move. aggregate._preserve_prediction_recorded_at
        # compares the whole record minus recorded_at, so it drops the earlier
        # timestamp and backtest reports lookahead instead of comparisons.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            copy_web(root)
            demo_data.generate(root, parse_now(NOW1), seed=1)
            build(root, now=NOW1)
            before = {
                row["subject_id"]: row for row in load_predictions(root)
            }
            demo_data.generate(root, parse_now(LATER), seed=1)
            build(root, now=LATER)
            after = {
                row["subject_id"]: row for row in load_predictions(root)
            }
            self.assertEqual(
                after["demo-fiber-cut"]["id"], before["demo-fiber-cut"]["id"]
            )
            self.assertEqual(
                after["demo-fiber-cut"]["recorded_at"],
                before["demo-fiber-cut"]["recorded_at"],
            )
            board = json.loads((root / "data" / "board.json").read_text())
            self.assertEqual(board["backtest_summary"]["skipped_lookahead"], 0)
            self.assertGreaterEqual(board["backtest_summary"]["compared"], 2)

    def test_ui_static_safety_and_wall_scene_boundary(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        shell = (REPO / "web" / "shell.html").read_text(encoding="utf-8")
        for token in (
            "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
            "eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket",
            "EventSource", "sendBeacon",
        ):
            self.assertNotIn(token, js, token)
        urls = set(re.findall(r"https?://[A-Za-z0-9._/:%-]+", js))
        self.assertEqual(urls, {"http://www.w3.org/2000/svg"})
        for token in ("url(", "@import", "http://", "https://"):
            self.assertNotIn(token, css, token)
        for token in ("http://", "https://", "<link", "<script src", "@import"):
            self.assertNotIn(token, shell.lower(), token)
        self.assertIn("function viewBacktest(", js)
        self.assertIn("function federationStatusPanel(", js)
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1
        )[0]
        self.assertIn("filter((i) => !i.priv)", wall_block)
        for token in (
            "backtest", "calibration", "federation", "federationStatus",
            "memory", "key_ids", "fingerprint", "has_file", "token_configured",
            "local_peer", "local_key_id", "skipped_lookahead",
            "observed_match_fraction", "confidence_missing", "asset_counts",
            "lead_minutes", "matched_assets", "classification",
            "review_only", "accuracy_claim",
        ):
            self.assertNotIn(token, wall_block, token)


if __name__ == "__main__":
    unittest.main()
