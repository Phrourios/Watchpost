"""Offline deterministic tests for signed federation schedules."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from watchpost import federation, federation_keys, federation_schedule
from watchpost.federation import build_bundle
from watchpost.federation_schedule import (
    FORMAT,
    MAX_JOBS,
    ScheduleError,
    ScheduleRunError,
    build_schedule,
    load_schedule,
    run_schedule,
    sign_schedule_file,
    validate_draft,
    validate_schedule,
    validate_schedule_with_ring,
)
from watchpost.federation_keys import KeyRingError, rotate_key, save_registry

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "federation_sync.py"
PEER_A = "lab-a"
PEER_B = "lab-b"
KEY_A = b"schedule-key-a-0123456789abcdef0123456789abcdef"
KEY_B = b"schedule-key-b-fedcba9876543210fedcba9876543210"
TOKEN_AB = b"tok-schedule-0123456789abcdef0123456789abcdef"
GENERATED = "2026-12-30T12:00:00Z"
CREATED = "2026-12-30T00:00:00Z"


def make_event(**overrides):
    event = {
        "id": "evt-1",
        "ts": "2026-12-30T10:00:00Z",
        "source": "feed-source",
        "domain": "cyber",
        "category": "vuln",
        "title": "Example title",
        "body": "SENTINEL-BODY-SECRET",
        "tags": ["edge"],
        "entities": ["cve-2026-12034"],
        "ll": [40.0, -105.0],
        "hot": 80,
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


def push_job(**overrides):
    job = {
        "id": "push-one",
        "action": "push",
        "peer": PEER_B,
        "source": "feed-source",
        "entity_types": ["cve"],
        "include_titles": True,
        "timeout": 10,
    }
    job.update(overrides)
    return job


def pull_job(**overrides):
    job = {"id": "pull-one", "action": "pull", "peer": PEER_B, "timeout": 5}
    job.update(overrides)
    return job


def draft(jobs=None, **overrides):
    item = {
        "format": FORMAT,
        "generated_at": GENERATED,
        "jobs": [push_job(), pull_job()] if jobs is None else jobs,
    }
    item.update(overrides)
    return item


def make_root(root, *, local_peer=PEER_A, local_key_id="a-1", keys, peers, tokens=None):
    root = Path(root)
    cfg = federation_keys.config_dir(root)
    if cfg.exists():
        shutil.rmtree(cfg)
    cfg.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg, 0o700)
    for key_id, spec in keys.items():
        source = cfg / f".source-{key_id}.key"
        source.write_bytes(spec["secret"])
        os.chmod(source, 0o600)
        try:
            federation_keys.import_key(
                root,
                key_id,
                source,
                peer=spec.get("peer"),
                local=(key_id == local_key_id),
                now=CREATED,
            )
        finally:
            try:
                source.unlink()
            except OSError:
                pass
    if tokens:
        token_dir = cfg / "tokens"
        token_dir.mkdir(exist_ok=True)
        os.chmod(token_dir, 0o700)
        for name, data in tokens.items():
            path = token_dir / name
            path.write_bytes(data)
            os.chmod(path, 0o600)
    registry = federation_keys.load_registry(root)
    registry["local_peer"] = local_peer
    registry["local_key_id"] = local_key_id
    registry["peers"] = {
        name: {
            "inbox_url": entry.get("inbox_url"),
            "bundle_url": entry.get("bundle_url"),
            "token_file": entry.get("token_file"),
            "key_ids": list(entry.get("key_ids", [])),
        }
        for name, entry in peers.items()
    }
    for key_id, spec in keys.items():
        registry["keys"][key_id]["status"] = spec.get("status", "active")
        registry["keys"][key_id]["peer"] = spec.get("peer")
    save_registry(root, registry)


def peer_entry(*, inbox_url=None, bundle_url=None, token_file=None, key_ids=()):
    return {
        "inbox_url": inbox_url,
        "bundle_url": bundle_url,
        "token_file": token_file,
        "key_ids": list(key_ids),
    }


def sender_root(root, base_url="https://peer-b.invalid"):
    make_root(
        root,
        keys={
            "a-1": {"secret": KEY_A, "peer": PEER_A},
            "b-1": {"secret": KEY_B, "peer": PEER_B},
        },
        peers={
            PEER_B: peer_entry(
                inbox_url=base_url + "/federation/inbox",
                bundle_url=base_url + "/bundle",
                token_file="tokens/lab-b.token",
                key_ids=["b-1"],
            )
        },
        tokens={"lab-b.token": TOKEN_AB},
    )


def canonical_bytes(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def recompute_checksum(schedule: dict) -> None:
    core = {
        "format": schedule["format"],
        "generated_at": schedule["generated_at"],
        "jobs": schedule["jobs"],
    }
    schedule["checksum"] = hashlib.sha256(canonical_bytes(core)).hexdigest()


def write_schedule_raw(root: Path, schedule: dict) -> Path:
    federation_keys.config_dir(root).mkdir(parents=True, exist_ok=True)
    os.chmod(federation_keys.config_dir(root), 0o700)
    path = federation_schedule.schedule_path(root)
    path.write_text(json.dumps(schedule, sort_keys=True), encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def run_cli(args):
    return subprocess.run(
        [sys.executable, str(TOOL)] + list(args),
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=20,
    )


def send_json(handler, status, obj):
    data = json.dumps(obj).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.end_headers()
    handler.wfile.write(data)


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


class ScheduleSchemaAndSignatureTests(unittest.TestCase):
    def setUp(self):
        self.signed = build_schedule(draft(), key=KEY_A, key_id="a-1")

    def test_build_and_validate_round_trip(self):
        self.assertEqual(
            set(self.signed),
            {"format", "generated_at", "count", "jobs", "checksum", "auth"},
        )
        self.assertEqual(self.signed["format"], FORMAT)
        self.assertEqual(self.signed["count"], 2)
        self.assertEqual(
            set(self.signed["auth"]), {"scheme", "value", "key_id"}
        )
        self.assertEqual(self.signed["auth"]["scheme"], "hmac-sha256")
        self.assertEqual(self.signed["auth"]["key_id"], "a-1")
        self.assertRegex(self.signed["checksum"], r"^[0-9a-f]{64}$")
        self.assertRegex(self.signed["auth"]["value"], r"^[0-9a-f]{64}$")
        validated = validate_schedule(self.signed, key=KEY_A)
        self.assertEqual(validated, self.signed)
        self.assertIsNot(validated, self.signed)
        self.assertIsNot(validated["jobs"][0], self.signed["jobs"][0])
        self.assertNotIn(KEY_A.decode(), json.dumps(self.signed))

    def test_validate_does_not_mutate_input(self):
        before = copy.deepcopy(self.signed)
        validate_schedule(self.signed, key=KEY_A)
        self.assertEqual(self.signed, before)

    def test_wrong_key_refused(self):
        with self.assertRaises(ScheduleError) as ctx:
            validate_schedule(self.signed, key=KEY_B)
        self.assertIn("signature mismatch", str(ctx.exception))

    def test_tamper_and_recomputed_checksum_refused(self):
        tampered = copy.deepcopy(self.signed)
        tampered["jobs"][0]["source"] = "other-source"
        with self.assertRaises(ScheduleError) as ctx:
            validate_schedule(tampered, key=KEY_A)
        self.assertIn("checksum mismatch", str(ctx.exception))

        recomputed = copy.deepcopy(tampered)
        recompute_checksum(recomputed)
        with self.assertRaises(ScheduleError) as ctx:
            validate_schedule(recomputed, key=KEY_A)
        self.assertIn("signature mismatch", str(ctx.exception))

        changed_time = copy.deepcopy(self.signed)
        changed_time["generated_at"] = "2026-12-30T12:00:01Z"
        recompute_checksum(changed_time)
        with self.assertRaises(ScheduleError):
            validate_schedule(changed_time, key=KEY_A)

        changed_value = copy.deepcopy(self.signed)
        value = changed_value["auth"]["value"]
        changed_value["auth"]["value"] = ("0" if value[0] != "0" else "1") + value[1:]
        with self.assertRaises(ScheduleError) as ctx:
            validate_schedule(changed_value, key=KEY_A)
        self.assertIn("signature mismatch", str(ctx.exception))

        changed_key_id = copy.deepcopy(self.signed)
        changed_key_id["auth"]["key_id"] = "b-1"
        with self.assertRaises(ScheduleError) as ctx:
            validate_schedule(changed_key_id, key=KEY_B)
        self.assertIn("signature mismatch", str(ctx.exception))

    def test_signed_schema_errors(self):
        cases = []
        for field in ("format", "generated_at", "count", "jobs", "checksum", "auth"):
            item = copy.deepcopy(self.signed)
            del item[field]
            cases.append((f"missing {field}", item))
        item = copy.deepcopy(self.signed)
        item["extra"] = 1
        cases.append(("extra field", item))
        item = copy.deepcopy(self.signed)
        item["format"] = "watchpost-federation-schedule/9.9"
        cases.append(("bad format", item))
        item = copy.deepcopy(self.signed)
        item["count"] = 3
        cases.append(("count mismatch", item))
        for bad in (True, "2", 2.0, None):
            item = copy.deepcopy(self.signed)
            item["count"] = bad
            cases.append((f"count {bad!r}", item))
        item = copy.deepcopy(self.signed)
        item["checksum"] = "ABC"
        cases.append(("bad checksum form", item))
        item = copy.deepcopy(self.signed)
        item["auth"] = "x"
        cases.append(("auth not object", item))
        for field in ("scheme", "value", "key_id"):
            item = copy.deepcopy(self.signed)
            del item["auth"][field]
            cases.append((f"auth missing {field}", item))
        item = copy.deepcopy(self.signed)
        item["auth"]["extra"] = 1
        cases.append(("auth extra", item))
        item = copy.deepcopy(self.signed)
        item["auth"]["scheme"] = "ed25519"
        cases.append(("bad scheme", item))
        item = copy.deepcopy(self.signed)
        item["auth"]["value"] = "abc"
        cases.append(("bad auth value", item))
        item = copy.deepcopy(self.signed)
        item["auth"]["key_id"] = ".bad"
        cases.append(("bad key_id", item))
        for label, item in cases:
            with self.subTest(label=label):
                with self.assertRaises(ScheduleError):
                    validate_schedule(item, key=KEY_A)

    def test_draft_and_job_schema_errors(self):
        cases = []
        cases.append(("draft list", []))
        for field in ("format", "generated_at", "jobs"):
            item = draft()
            del item[field]
            cases.append((f"draft missing {field}", item))
        cases.append(("draft extra auth", draft(auth={})))
        cases.append(("draft extra count", draft(count=2)))
        cases.append(("draft extra checksum", draft(checksum="x")))
        cases.append(("bad format", draft(format="x")))
        cases.append(("bad generated_at", draft(generated_at="2026-12-30 12:00:00")))
        cases.append(("date only generated_at", draft(generated_at="2026-12-30")))
        cases.append(("jobs not list", draft(jobs={})))
        cases.append(("jobs empty", draft(jobs=[])))
        too_many = [
            pull_job(id=f"pull-{index}") for index in range(MAX_JOBS + 1)
        ]
        cases.append(("too many jobs", draft(jobs=too_many)))
        cases.append(("job not object", draft(jobs=["x"])))
        for field in ("id", "action", "peer"):
            job = push_job()
            del job[field]
            cases.append((f"job missing {field}", draft(jobs=[job])))
        for bad in (".bad", "", "a" * 49, 7, None):
            cases.append(
                (f"job id {bad!r}", draft(jobs=[push_job(id=bad)]))
            )
        cases.append(
            (
                "duplicate job id",
                draft(jobs=[pull_job(id="same"), pull_job(id="same")]),
            )
        )
        for bad in ("sync", "", 1, None):
            cases.append(
                (f"action {bad!r}", draft(jobs=[push_job(action=bad)]))
            )
        for bad in (".bad", "has space", 7, None):
            cases.append(
                (f"peer {bad!r}", draft(jobs=[push_job(peer=bad)]))
            )
        cases.append(
            ("push unknown field", draft(jobs=[push_job(token="x")]))
        )
        no_selector = {
            "id": "push-one",
            "action": "push",
            "peer": PEER_B,
        }
        cases.append(("push no selector", draft(jobs=[no_selector])))
        cases.append(
            (
                "push all_public false no selector",
                draft(jobs=[{**no_selector, "all_public": False}]),
            )
        )
        cases.append(
            ("all_public not bool", draft(jobs=[push_job(all_public=1)]))
        )
        for name in ("source", "category"):
            for bad in ("", "   ", 7, None):
                cases.append(
                    (
                        f"{name} {bad!r}",
                        draft(jobs=[push_job(**{name: bad})]),
                    )
                )
        for name in ("since", "until"):
            for bad in ("not-a-date", "2026-13-40", 7, None):
                cases.append(
                    (
                        f"{name} {bad!r}",
                        draft(jobs=[push_job(**{name: bad})]),
                    )
                )
        for bad in ("other", "", 7, None):
            cases.append(
                (f"domain {bad!r}", draft(jobs=[push_job(domain=bad)]))
            )
        for bad in ([], "cve", ["bad"], ["cve", "cve"], [1], None):
            cases.append(
                (
                    f"entity_types {bad!r}",
                    draft(jobs=[push_job(entity_types=bad)]),
                )
            )
        for name in ("include_tags", "include_titles", "include_location"):
            cases.append(
                (
                    f"{name} not bool",
                    draft(jobs=[push_job(**{name: "yes"})]),
                )
            )
        for bad in (0, 0.05, 60.1, 100, float("nan"), float("inf"), True, "10", None):
            cases.append(
                (f"timeout {bad!r}", draft(jobs=[push_job(timeout=bad)]))
            )
        cases.append(
            ("pull with source", draft(jobs=[pull_job(source="feed-source")]))
        )
        cases.append(
            ("pull unknown field", draft(jobs=[pull_job(all_public=True)]))
        )
        for label, item in cases:
            with self.subTest(label=label):
                with self.assertRaises(
                    (ScheduleError, ValueError), msg=label
                ) as ctx:
                    validate_draft(item)
                self.assertIn("schedule", str(ctx.exception))

    def test_draft_accepts_all_documented_push_fields(self):
        job = {
            "id": "push-all",
            "action": "push",
            "peer": PEER_B,
            "source": "feed-source",
            "since": "2026-12-01",
            "until": "2026-12-31T23:59:59Z",
            "category": "vuln",
            "domain": "cyber",
            "all_public": True,
            "entity_types": ["cve", "domain", "ip", "hash", "url"],
            "include_tags": True,
            "include_titles": False,
            "include_location": True,
            "timeout": 1.5,
        }
        cleaned = validate_draft(draft(jobs=[job]))
        self.assertEqual(cleaned["jobs"][0], job)


class ScheduleRingAndFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        sender_root(self.root)
        self.draft_path = self.root / "draft.json"
        self.draft_path.write_text(json.dumps(draft()), encoding="utf-8")
        self.signed = build_schedule(draft(), key=KEY_A, key_id="a-1")

    def tearDown(self):
        self.tmp.cleanup()

    def test_sign_writes_secure_file_and_redacted_summary(self):
        os.chmod(federation_keys.config_dir(self.root), 0o755)
        existing = federation_schedule.schedule_path(self.root)
        existing.write_text("old", encoding="utf-8")
        os.chmod(existing, 0o644)
        summary = sign_schedule_file(self.root, self.draft_path)
        path = federation_schedule.schedule_path(self.root)
        self.assertEqual(summary["path"], str(path))
        self.assertEqual(summary["count"], 2)
        self.assertEqual(summary["key_id"], "a-1")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(federation_keys.config_dir(self.root).stat().st_mode),
            0o700,
        )
        text = path.read_text(encoding="utf-8")
        self.assertNotIn(KEY_A.decode(), text)
        self.assertNotIn(KEY_A.decode(), json.dumps(summary))
        loaded = load_schedule(self.root)
        self.assertEqual(loaded["count"], 2)
        self.assertEqual(loaded["auth"]["key_id"], "a-1")

    def test_missing_schedule_and_draft_errors(self):
        with self.assertRaises(ScheduleError) as ctx:
            load_schedule(self.root)
        self.assertIn("not found", str(ctx.exception))
        with self.assertRaises(ScheduleError) as ctx:
            sign_schedule_file(self.root, self.root / "missing.json")
        self.assertIn("draft not found", str(ctx.exception))

    def test_file_and_directory_mode_rules(self):
        sign_schedule_file(self.root, self.draft_path)
        path = federation_schedule.schedule_path(self.root)
        os.chmod(path, 0o644)
        with self.assertRaises(ScheduleError) as ctx:
            load_schedule(self.root)
        self.assertIn("0600", str(ctx.exception))
        os.chmod(path, 0o600)
        os.chmod(federation_keys.config_dir(self.root), 0o755)
        with self.assertRaises(ScheduleError) as ctx:
            load_schedule(self.root)
        self.assertIn("0700", str(ctx.exception))
        os.chmod(federation_keys.config_dir(self.root), 0o700)
        target = self.root / "real-schedule.json"
        path.rename(target)
        path.symlink_to(target)
        with self.assertRaises(ScheduleError) as ctx:
            load_schedule(self.root)
        self.assertIn("regular file", str(ctx.exception))
        path.unlink()
        target.rename(path)
        self.assertEqual(load_schedule(self.root)["count"], 2)

    def test_bad_file_content_errors(self):
        path = federation_schedule.schedule_path(self.root)
        federation_keys.config_dir(self.root).mkdir(parents=True, exist_ok=True)
        os.chmod(federation_keys.config_dir(self.root), 0o700)
        for label, data in (
            ("empty", b""),
            ("utf8", b"\xff\xfe"),
            ("json", b"{not json"),
        ):
            with self.subTest(label=label):
                path.write_bytes(data)
                os.chmod(path, 0o600)
                with self.assertRaises(ScheduleError):
                    load_schedule(self.root)
        path.write_bytes(b"x" * (federation_schedule.MAX_SCHEDULE_BYTES + 1))
        os.chmod(path, 0o600)
        with self.assertRaises(ScheduleError) as ctx:
            load_schedule(self.root)
        self.assertIn("too large", str(ctx.exception))

    def test_ring_unknown_remote_and_revoked_keys_refused(self):
        unknown = build_schedule(draft(), key=KEY_A, key_id="missing")
        write_schedule_raw(self.root, unknown)
        with self.assertRaises(KeyRingError) as ctx:
            load_schedule(self.root)
        self.assertIn("unknown key id", str(ctx.exception))

        remote = build_schedule(draft(), key=KEY_B, key_id="b-1")
        write_schedule_raw(self.root, remote)
        with self.assertRaises(KeyRingError) as ctx:
            load_schedule(self.root)
        self.assertIn("not a local key", str(ctx.exception))

        registry = federation_keys.load_registry(self.root)
        registry["keys"]["a-2"] = {
            "status": "revoked",
            "created_at": CREATED,
            "peer": PEER_A,
        }
        save_registry(self.root, registry)
        revoked = build_schedule(draft(), key=KEY_A, key_id="a-2")
        write_schedule_raw(self.root, revoked)
        with self.assertRaises(KeyRingError) as ctx:
            load_schedule(self.root)
        self.assertIn("revoked", str(ctx.exception))

    def test_retired_local_key_still_verifies_old_schedule(self):
        sign_schedule_file(self.root, self.draft_path)
        old = load_schedule(self.root)
        rotate_key(self.root, "a-new", now=CREATED)
        old_loaded = load_schedule(self.root)
        self.assertEqual(old_loaded, old)
        new_summary = sign_schedule_file(self.root, self.draft_path)
        self.assertEqual(new_summary["key_id"], "a-new")
        new_loaded = load_schedule(self.root)
        self.assertEqual(new_loaded["auth"]["key_id"], "a-new")
        self.assertNotEqual(new_loaded["auth"]["value"], old["auth"]["value"])

    def test_sign_requires_local_key_and_peer(self):
        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaises(KeyRingError):
            sign_schedule_file(empty, self.draft_path)

    def test_sign_rejects_invalid_draft_without_writing(self):
        bad = self.root / "bad-draft.json"
        bad.write_text(json.dumps(draft(jobs=[pull_job(source="x")])), encoding="utf-8")
        with self.assertRaises(ScheduleError):
            sign_schedule_file(self.root, bad)
        self.assertFalse(federation_schedule.schedule_path(self.root).exists())

    def test_run_schedule_requires_valid_signature(self):
        write_schedule_raw(self.root, self.signed)
        tampered = copy.deepcopy(self.signed)
        tampered["jobs"][0]["peer"] = "lab-c"
        write_schedule_raw(self.root, tampered)
        with self.assertRaises(ScheduleError) as ctx:
            run_schedule(self.root, dry_run=True)
        self.assertIn("checksum mismatch", str(ctx.exception))

    def test_validate_schedule_with_ring_direct(self):
        validated = validate_schedule_with_ring(self.root, self.signed)
        self.assertEqual(validated["count"], 2)


class ScheduleCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write_events(self.root, [make_event()])

    def tearDown(self):
        self.tmp.cleanup()

    def make_remote_bundle(self):
        return build_bundle(
            [make_event(id="evt-remote", ts="2026-12-29T09:00:00Z")],
            peer=PEER_B,
            generated_at=GENERATED,
            key=KEY_B,
            key_id="b-1",
        )

    def make_responder(self, *, fail_on=None):
        responses = {"count": 0}
        remote = self.make_remote_bundle()

        def responder(handler, record):
            responses["count"] += 1
            if record["method"] == "POST" and record["path"] == "/federation/inbox":
                if fail_on == "post" or (
                    fail_on == "second-post" and responses["count"] == 2
                ):
                    send_json(handler, 500, {"error": "no"})
                    return
                send_json(
                    handler,
                    200,
                    {"count": 1, "added": 1, "updated": 0, "inbox_total": 1},
                )
                return
            if record["method"] == "GET" and record["path"] == "/bundle":
                send_json(handler, 200, remote)
                return
            send_json(handler, 404, {"error": "not found"})

        return responder

    def sign_via_cli(self, draft_obj):
        draft_path = self.root / "draft.json"
        draft_path.write_text(json.dumps(draft_obj), encoding="utf-8")
        result = run_cli(
            ["schedule-sign", "--root", str(self.root), "--file", str(draft_path)]
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def assert_no_secrets(self, text: str):
        self.assertNotIn(KEY_A.decode(), text)
        self.assertNotIn(KEY_B.decode(), text)
        self.assertNotIn(TOKEN_AB.decode(), text)

    def test_sign_validate_run_and_dry_run(self):
        responder = self.make_responder()
        with stub_server(responder) as (stub, port):
            sender_root(self.root, f"http://127.0.0.1:{port}")
            write_events(self.root, [make_event()])
            signed_result = self.sign_via_cli(draft())
            self.assert_no_secrets(signed_result.stdout + signed_result.stderr)
            self.assertIn("signed schedule with 2 jobs", signed_result.stdout)
            path = federation_schedule.schedule_path(self.root)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(
                stat.S_IMODE(federation_keys.config_dir(self.root).stat().st_mode),
                0o700,
            )

            validate_result = run_cli(
                ["schedule-validate", "--root", str(self.root), "--json"]
            )
            self.assertEqual(validate_result.returncode, 0, validate_result.stderr)
            self.assert_no_secrets(validate_result.stdout)
            summary = json.loads(validate_result.stdout)
            self.assertEqual(
                set(summary),
                {
                    "format",
                    "generated_at",
                    "count",
                    "checksum",
                    "authenticated",
                    "key_id",
                    "jobs",
                },
            )
            self.assertTrue(summary["authenticated"])
            self.assertEqual(summary["key_id"], "a-1")
            self.assertEqual(summary["count"], 2)
            self.assertEqual(
                summary["jobs"],
                [
                    {"id": "push-one", "action": "push", "peer": PEER_B},
                    {"id": "pull-one", "action": "pull", "peer": PEER_B},
                ],
            )
            text_result = run_cli(["schedule-validate", "--root", str(self.root)])
            self.assertEqual(text_result.returncode, 0, text_result.stderr)
            self.assertIn("authenticated: true", text_result.stdout)
            self.assert_no_secrets(text_result.stdout)

            dry_result = run_cli(
                ["schedule-run", "--root", str(self.root), "--dry-run"]
            )
            self.assertEqual(dry_result.returncode, 0, dry_result.stderr)
            self.assertEqual(stub.requests, [])
            self.assertIn("dry-run", dry_result.stdout)
            self.assertIn("schedule dry-run: jobs=2", dry_result.stdout)
            self.assert_no_secrets(dry_result.stdout)

            run_result = run_cli(["schedule-run", "--root", str(self.root)])
            self.assertEqual(run_result.returncode, 0, run_result.stderr)
            self.assert_no_secrets(run_result.stdout + run_result.stderr)
            self.assertIn("job push-one", run_result.stdout)
            self.assertIn("pushed 1 records to lab-b", run_result.stdout)
            self.assertIn("job pull-one", run_result.stdout)
            self.assertIn("pulled 1 records from lab-b", run_result.stdout)
            self.assertIn("schedule complete: jobs=2 key_id=a-1", run_result.stdout)
            self.assertEqual(len(stub.requests), 2)
            push_req, pull_req = stub.requests
            self.assertEqual(push_req["method"], "POST")
            self.assertEqual(push_req["path"], "/federation/inbox")
            self.assertEqual(
                push_req["headers"]["authorization"], "Bearer " + TOKEN_AB.decode()
            )
            self.assertEqual(push_req["headers"]["content-type"], "application/json")
            self.assertEqual(pull_req["method"], "GET")
            self.assertEqual(pull_req["path"], "/bundle")
            self.assertEqual(
                pull_req["headers"]["authorization"], "Bearer " + TOKEN_AB.decode()
            )
            report = federation.inbox_report(self.root)
            self.assertEqual(report["count"], 1)
            self.assertEqual(report["peers"], [PEER_B])

    def test_cli_tamper_refused_without_network(self):
        responder = self.make_responder()
        with stub_server(responder) as (stub, port):
            sender_root(self.root, f"http://127.0.0.1:{port}")
            self.sign_via_cli(draft())
            path = federation_schedule.schedule_path(self.root)
            data = json.loads(path.read_text(encoding="utf-8"))
            data["jobs"][0]["source"] = "tampered-source"
            path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")
            os.chmod(path, 0o600)
            validate_result = run_cli(["schedule-validate", "--root", str(self.root)])
            self.assertEqual(validate_result.returncode, 1)
            self.assertIn("checksum mismatch", validate_result.stderr)
            self.assertNotIn("Traceback", validate_result.stderr)
            self.assert_no_secrets(validate_result.stdout + validate_result.stderr)

            recomputed = copy.deepcopy(data)
            recompute_checksum(recomputed)
            path.write_text(json.dumps(recomputed, sort_keys=True), encoding="utf-8")
            os.chmod(path, 0o600)
            run_result = run_cli(["schedule-run", "--root", str(self.root)])
            self.assertEqual(run_result.returncode, 1)
            self.assertIn("signature mismatch", run_result.stderr)
            self.assertNotIn("Traceback", run_result.stderr)
            self.assertEqual(stub.requests, [])
            self.assert_no_secrets(run_result.stdout + run_result.stderr)

    def test_cli_schema_error_and_file_mode_error(self):
        responder = self.make_responder()
        with stub_server(responder) as (stub, port):
            sender_root(self.root, f"http://127.0.0.1:{port}")
            bad_draft = self.root / "bad.json"
            bad_draft.write_text(
                json.dumps(draft(jobs=[pull_job(source="x")])), encoding="utf-8"
            )
            result = run_cli(
                ["schedule-sign", "--root", str(self.root), "--file", str(bad_draft)]
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("unexpected field: source", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertFalse(federation_schedule.schedule_path(self.root).exists())
            self.sign_via_cli(draft())
            path = federation_schedule.schedule_path(self.root)
            os.chmod(path, 0o644)
            result = run_cli(["schedule-run", "--root", str(self.root)])
            self.assertEqual(result.returncode, 1)
            self.assertIn("0600", result.stderr)
            self.assertEqual(stub.requests, [])

    def test_cli_failure_stops_later_jobs(self):
        responder = self.make_responder(fail_on="second-post")
        with stub_server(responder) as (stub, port):
            sender_root(self.root, f"http://127.0.0.1:{port}")
            jobs = [
                push_job(id="ok-one", source="feed-source"),
                push_job(id="fail-two", source="feed-source"),
                push_job(id="never-three", source="feed-source"),
            ]
            self.sign_via_cli(draft(jobs=jobs))
            result = run_cli(["schedule-run", "--root", str(self.root)])
            self.assertEqual(result.returncode, 1)
            self.assertIn("job ok-one", result.stdout)
            self.assertIn("job fail-two", result.stderr)
            self.assertIn("HTTP 500", result.stderr)
            self.assertNotIn("never-three", result.stdout)
            self.assertNotIn("job never-three", result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(len(stub.requests), 2)
            self.assert_no_secrets(result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
