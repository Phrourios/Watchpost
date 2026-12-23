"""Offline deterministic tests for the Stage 6 peer key registry."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.federation import (
    FederationError,
    build_bundle,
    validate_bundle,
)
from watchpost.federation_keys import (
    KEY_STATUSES,
    KeyRingError,
    config_dir,
    generate_key,
    import_key,
    inbound_peer_tokens,
    key_fingerprint,
    key_path,
    keys_dir,
    load_registry,
    peer_config,
    registry_path,
    resolve_key,
    resolve_token,
    revoke_key,
    rotate_key,
    save_registry,
    status_report,
    validate_bundle_with_ring,
)

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "federation.py"
GENERATED = "2026-12-23T12:00:00Z"
NOW = "2026-12-23T13:00:00Z"


def make_event(**overrides):
    event = {
        "id": "evt-1",
        "ts": "2026-12-23T10:00:00Z",
        "source": "feed-source",
        "domain": "cyber",
        "category": "vuln",
        "title": "Example title",
        "body": "SENTINEL-BODY",
        "tags": ["edge"],
        "entities": ["cve-2026-12034"],
        "ll": [40.0, -105.0],
        "hot": 80,
        "confidence": 0.9,
        "priv": False,
    }
    event.update(overrides)
    return event


def write_registry_raw(root: Path, text: str) -> None:
    path = root / "config" / "federation" / "peers.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o600)


def base_registry():
    return {
        "version": 1,
        "local_peer": None,
        "local_key_id": None,
        "keys": {},
        "peers": {},
    }


def write_jsonl(path: Path, items) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(item, sort_keys=True) for item in items]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_registry_and_path_helpers(self):
        self.assertEqual(KEY_STATUSES, ("active", "retired", "revoked"))
        self.assertEqual(
            load_registry(self.root),
            {
                "version": 1,
                "local_peer": None,
                "local_key_id": None,
                "keys": {},
                "peers": {},
            },
        )
        self.assertEqual(
            registry_path(self.root),
            self.root / "config" / "federation" / "peers.json",
        )
        self.assertEqual(
            config_dir(self.root), self.root / "config" / "federation"
        )
        self.assertEqual(
            keys_dir(self.root), self.root / "config" / "federation" / "keys"
        )
        self.assertEqual(
            key_path(self.root, "key-one"),
            self.root / "config" / "federation" / "keys" / "key-one.key",
        )
        with self.assertRaises(KeyRingError):
            key_path(self.root, "../escape")
        first = load_registry(self.root)
        first["peers"]["x"] = {}
        self.assertEqual(load_registry(self.root)["peers"], {})

    def test_save_and_load_round_trip(self):
        registry = base_registry()
        registry["local_peer"] = "site-a"
        registry["local_key_id"] = "local-one"
        registry["keys"] = {
            "local-one": {
                "status": "active",
                "created_at": NOW,
                "peer": "site-a",
            },
            "peer-one": {
                "status": "retired",
                "created_at": GENERATED,
                "peer": "peer-b",
            },
        }
        registry["peers"] = {
            "site-a": {
                "inbox_url": "https://site-a.example/api/inbox",
                "bundle_url": "http://127.0.0.1:8443/bundle",
                "token_file": "tokens/site-a.token",
                "key_ids": ["local-one"],
            },
            "peer-b": {
                "inbox_url": "http://localhost:9000/inbox",
                "bundle_url": "http://[::1]:9001/bundle",
                "token_file": None,
                "key_ids": ["peer-one"],
            },
        }
        save_registry(self.root, registry)
        path = registry_path(self.root)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(config_dir(self.root).stat().st_mode), 0o700
        )
        loaded = load_registry(self.root)
        self.assertEqual(loaded, registry)
        loaded["keys"]["local-one"]["status"] = "revoked"
        self.assertEqual(
            load_registry(self.root)["keys"]["local-one"]["status"], "active"
        )

    def test_registry_rejections_and_no_credential_echo(self):
        base = base_registry()
        cases = []
        cases.append(("array", "[]"))
        cases.append(("bad json", "{not json"))
        missing = base_registry()
        del missing["peers"]
        cases.append(("missing", missing))
        extra = copy.deepcopy(base)
        extra["extra"] = True
        cases.append(("extra", extra))
        for version in (2, 0, True, "1", None):
            item = copy.deepcopy(base)
            item["version"] = version
            cases.append((f"version {version!r}", item))
        for local_peer in ("", ".bad", "has space", 7, "a" * 49):
            item = copy.deepcopy(base)
            item["local_peer"] = local_peer
            cases.append(("local_peer", item))
        item = copy.deepcopy(base)
        item["keys"] = []
        cases.append(("keys list", item))
        item = copy.deepcopy(base)
        item["keys"] = {"../bad": {"status": "active", "created_at": NOW, "peer": None}}
        cases.append(("key id", item))
        for entry in (
            "not-object",
            {"status": "active", "created_at": NOW},
            {"status": "active", "created_at": NOW, "peer": None, "extra": 1},
            {"status": "gone", "created_at": NOW, "peer": None},
            {"status": "active", "created_at": "2026-12-23 12:00:00", "peer": None},
            {"status": "active", "created_at": NOW, "peer": ".bad"},
        ):
            item = copy.deepcopy(base)
            item["keys"] = {"k1": entry}
            cases.append(("key entry", item))
        item = copy.deepcopy(base)
        item["keys"] = {
            "k1": {"status": "retired", "created_at": NOW, "peer": None}
        }
        item["local_key_id"] = "k1"
        cases.append(("local retired", item))
        item = copy.deepcopy(base)
        item["local_key_id"] = "missing"
        cases.append(("local unknown", item))
        item = copy.deepcopy(base)
        item["local_key_id"] = ".bad"
        cases.append(("local bad", item))
        item = copy.deepcopy(base)
        item["peers"] = []
        cases.append(("peers list", item))
        item = copy.deepcopy(base)
        item["peers"] = {
            "peer-a": {
                "inbox_url": None,
                "bundle_url": None,
                "token_file": None,
                "key_ids": [],
                "extra": 1,
            }
        }
        cases.append(("peer extra", item))
        item = copy.deepcopy(base)
        item["peers"] = {
            "peer-a": {"inbox_url": None, "bundle_url": None, "token_file": None}
        }
        cases.append(("peer missing", item))
        item = copy.deepcopy(base)
        item["peers"] = {
            ".bad": {
                "inbox_url": None,
                "bundle_url": None,
                "token_file": None,
                "key_ids": [],
            }
        }
        cases.append(("peer name", item))
        bad_urls = (
            "http://example.com/inbox",
            "http://127.0.0.2/inbox",
            "https://user:SENTINEL-PASSWORD@example.com/x",
            "https://example.com:99999/x",
            "https://example.com:0/x",
            "https://exa mple.com/x",
            "https://example.com/<ctrl>",
            "ftp://example.com/x",
            "http://",
            "//example.com/x",
            "https://example.com./x",
            "https://example.com\\x",
        )
        for bad in bad_urls:
            item = copy.deepcopy(base)
            item["peers"] = {
                "peer-a": {
                    "inbox_url": bad.replace("<ctrl>", "\x07"),
                    "bundle_url": None,
                    "token_file": None,
                    "key_ids": [],
                }
            }
            cases.append((f"url {bad}", item))
        bad_tokens = (
            "/etc/passwd",
            "../secret.token",
            "tokens/../../escape",
            "tokens//double",
            "tokens/./dot",
            "",
            "tokens\\escape",
            123,
        )
        for bad in bad_tokens:
            item = copy.deepcopy(base)
            item["peers"] = {
                "peer-a": {
                    "inbox_url": None,
                    "bundle_url": None,
                    "token_file": bad,
                    "key_ids": [],
                }
            }
            cases.append((f"token_file {bad!r}", item))
        for key_ids in (
            "k1",
            ["../bad"],
            ["k1", "k1"],
            ["missing"],
            [123],
        ):
            item = base_registry()
            item["keys"] = {
                "k1": {"status": "active", "created_at": NOW, "peer": None}
            }
            item["peers"] = {
                "peer-a": {
                    "inbox_url": None,
                    "bundle_url": None,
                    "token_file": None,
                    "key_ids": key_ids,
                }
            }
            cases.append((f"key_ids {key_ids!r}", item))

        for label, case in cases:
            with self.subTest(label=label):
                write_registry_raw(
                    self.root, json.dumps(case) if not isinstance(case, str) else case
                )
                with self.assertRaises(KeyRingError) as ctx:
                    load_registry(self.root)
                self.assertNotIn("SENTINEL-PASSWORD", str(ctx.exception))
        write_registry_raw(self.root, "\xff\xfe")
        with self.assertRaises(KeyRingError):
            load_registry(self.root)

    def test_save_registry_validates_input(self):
        bad = base_registry()
        bad["unknown"] = 1
        with self.assertRaises(KeyRingError):
            save_registry(self.root, bad)
        self.assertFalse(registry_path(self.root).exists())

    def test_registry_requires_mode_600_and_regular_file(self):
        save_registry(self.root, base_registry())
        path = registry_path(self.root)
        os.chmod(path, 0o644)
        with self.assertRaises(KeyRingError) as ctx:
            load_registry(self.root)
        self.assertIn("0600", str(ctx.exception))
        os.chmod(path, 0o600)
        self.assertEqual(load_registry(self.root), base_registry())
        target = self.root / "config" / "federation" / "real.json"
        path.rename(target)
        path.symlink_to(target)
        with self.assertRaises(KeyRingError):
            load_registry(self.root)
        path.unlink()
        target.rename(path)
        self.assertEqual(load_registry(self.root), base_registry())


class KeyLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_key_fingerprint(self):
        self.assertEqual(
            key_fingerprint(b"abc"),
            "sha256:" + hashlib.sha256(b"abc").hexdigest()[:16],
        )
        self.assertRegex(key_fingerprint(b"x"), r"^sha256:[0-9a-f]{16}$")
        for bad in (b"", bytearray(), "abc", 123, None):
            with self.assertRaises(KeyRingError):
                key_fingerprint(bad)

    def test_generate_key_perms_summary_and_redaction(self):
        summary = generate_key(
            self.root, "key-one", peer="peer-a", now=NOW
        )
        self.assertEqual(
            set(summary.keys()),
            {"id", "status", "created_at", "peer", "fingerprint", "file"},
        )
        self.assertEqual(summary["id"], "key-one")
        self.assertEqual(summary["status"], "active")
        self.assertEqual(summary["created_at"], NOW)
        self.assertEqual(summary["peer"], "peer-a")
        self.assertEqual(summary["file"], str(key_path(self.root, "key-one")))
        path = key_path(self.root, "key-one")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertEqual(
            stat.S_IMODE(keys_dir(self.root).stat().st_mode), 0o700
        )
        self.assertEqual(
            stat.S_IMODE(registry_path(self.root).stat().st_mode), 0o600
        )
        data = path.read_bytes()
        self.assertEqual(len(data), 64)
        self.assertRegex(data.decode("ascii"), r"^[0-9a-f]{64}$")
        self.assertEqual(summary["fingerprint"], key_fingerprint(data))
        secret_text = data.decode("ascii")
        self.assertNotIn(secret_text, json.dumps(summary))
        self.assertNotIn(secret_text, registry_path(self.root).read_text())
        registry = load_registry(self.root)
        self.assertEqual(
            registry["keys"]["key-one"],
            {"status": "active", "created_at": NOW, "peer": "peer-a"},
        )
        self.assertEqual(registry["peers"]["peer-a"]["key_ids"], ["key-one"])
        self.assertIsNone(registry["peers"]["peer-a"]["inbox_url"])
        self.assertIsNone(registry["local_key_id"])
        default = generate_key(self.root, "key-two")
        self.assertRegex(
            default["created_at"], r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$"
        )

    def test_generate_refuses_duplicate_and_existing_file(self):
        generate_key(self.root, "key-one", now=NOW)
        with self.assertRaises(KeyRingError) as ctx:
            generate_key(self.root, "key-one", now=NOW)
        self.assertIn("key-one", str(ctx.exception))
        dest = key_path(self.root, "key-two")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(b"pre-existing-key-bytes")
        os.chmod(dest, 0o600)
        with self.assertRaises(KeyRingError):
            generate_key(self.root, "key-two", now=NOW)
        self.assertEqual(dest.read_bytes(), b"pre-existing-key-bytes")
        self.assertNotIn("key-two", load_registry(self.root)["keys"])
        for bad in ("", ".bad", "bad/id", "-bad", "a" * 49, 123, None):
            with self.assertRaises(KeyRingError):
                generate_key(self.root, bad)
        with self.assertRaises(KeyRingError):
            generate_key(self.root, "key-three", peer=".bad")

    def test_local_key_associations_and_rotate(self):
        first = generate_key(
            self.root, "old-local", peer="site-a", local=True, now=GENERATED
        )
        self.assertEqual(first["peer"], "site-a")
        registry = load_registry(self.root)
        self.assertEqual(registry["local_peer"], "site-a")
        self.assertEqual(registry["local_key_id"], "old-local")
        with self.assertRaises(KeyRingError):
            generate_key(
                self.root, "conflict", peer="site-b", local=True, now=NOW
            )
        self.assertNotIn("conflict", load_registry(self.root)["keys"])
        self.assertFalse(key_path(self.root, "conflict").exists())

        old_bytes = resolve_key(self.root, "old-local")
        bundle = build_bundle(
            [make_event()],
            peer="site-a",
            generated_at=GENERATED,
            key=old_bytes,
            key_id="old-local",
        )
        validated = validate_bundle_with_ring(
            self.root, bundle, expected_peer="site-a"
        )
        self.assertEqual(validated["auth"]["key_id"], "old-local")

        rotated = rotate_key(self.root, "new-local", now=NOW)
        self.assertEqual(rotated["id"], "new-local")
        self.assertEqual(rotated["status"], "active")
        self.assertEqual(rotated["peer"], "site-a")
        registry = load_registry(self.root)
        self.assertEqual(registry["local_key_id"], "new-local")
        self.assertEqual(registry["keys"]["old-local"]["status"], "retired")
        self.assertEqual(registry["keys"]["new-local"]["status"], "active")
        self.assertEqual(registry["peers"]["site-a"]["key_ids"], ["old-local"])
        self.assertNotEqual(rotated["fingerprint"], first["fingerprint"])
        self.assertEqual(resolve_key(self.root, "old-local"), old_bytes)
        new_bytes = resolve_key(self.root, "new-local")
        self.assertNotEqual(new_bytes, old_bytes)
        old_validated = validate_bundle_with_ring(self.root, bundle)
        self.assertEqual(old_validated["auth"]["key_id"], "old-local")
        new_bundle = build_bundle(
            [make_event()],
            peer="site-a",
            generated_at=GENERATED,
            key=new_bytes,
            key_id="new-local",
        )
        self.assertEqual(
            validate_bundle_with_ring(self.root, new_bundle)["auth"]["key_id"],
            "new-local",
        )
        second = generate_key(self.root, "other-local", local=True, now=NOW)
        self.assertEqual(second["peer"], "site-a")
        registry = load_registry(self.root)
        self.assertEqual(registry["local_key_id"], "other-local")
        self.assertEqual(registry["peers"]["site-a"]["key_ids"], ["old-local"])
        with self.assertRaises(KeyRingError):
            rotate_key(self.root, "new-local", now=NOW)
        with self.assertRaises(KeyRingError):
            rotate_key(self.root, "bad/id")
        empty_root = self.root / "empty"
        with self.assertRaises(KeyRingError):
            rotate_key(empty_root, "x", now=NOW)

    def test_import_key_exact_bytes_and_limits(self):
        source = self.root / "shared.key"
        payload = b"shared-secret\nwith trailing newline\n"
        source.write_bytes(payload)
        os.chmod(source, 0o644)
        summary = import_key(
            self.root, "imported", source, peer="peer-b", now=NOW
        )
        dest = key_path(self.root, "imported")
        self.assertEqual(dest.read_bytes(), payload)
        self.assertEqual(stat.S_IMODE(dest.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o644)
        self.assertEqual(source.read_bytes(), payload)
        self.assertEqual(summary["fingerprint"], key_fingerprint(payload))
        self.assertEqual(summary["status"], "active")
        self.assertEqual(summary["peer"], "peer-b")
        self.assertEqual(
            load_registry(self.root)["peers"]["peer-b"]["key_ids"], ["imported"]
        )
        self.assertEqual(resolve_key(self.root, "imported"), payload)
        with self.assertRaises(KeyRingError) as ctx:
            import_key(self.root, "imported", source, now=NOW)
        self.assertNotIn("shared-secret", str(ctx.exception))
        self.assertNotIn("shared-secret", json.dumps(summary))

        exact_limit = self.root / "limit.key"
        exact_limit.write_bytes(b"a" * 4096)
        import_key(self.root, "limit-key", exact_limit, now=NOW)
        self.assertEqual(
            resolve_key(self.root, "limit-key"), b"a" * 4096
        )
        too_big = self.root / "big.key"
        too_big.write_bytes(b"b" * 4097)
        with self.assertRaises(KeyRingError) as ctx:
            import_key(self.root, "big-key", too_big, now=NOW)
        self.assertNotIn("b" * 16, str(ctx.exception))
        self.assertFalse(key_path(self.root, "big-key").exists())

        empty = self.root / "empty.key"
        empty.write_bytes(b"")
        with self.assertRaises(KeyRingError):
            import_key(self.root, "empty-key", empty, now=NOW)
        missing = self.root / "missing.key"
        with self.assertRaises(KeyRingError):
            import_key(self.root, "missing-key", missing, now=NOW)
        directory = self.root / "dir.key"
        directory.mkdir()
        with self.assertRaises(KeyRingError):
            import_key(self.root, "dir-key", directory, now=NOW)
        link = self.root / "link.key"
        link.symlink_to(source)
        with self.assertRaises(KeyRingError):
            import_key(self.root, "link-key", link, now=NOW)

    def test_revoke_key_and_verification_failure(self):
        generate_key(self.root, "peer-key", peer="peer-a", now=GENERATED)
        generate_key(
            self.root, "local-key", peer="site-a", local=True, now=GENERATED
        )
        key_bytes = resolve_key(self.root, "peer-key")
        bundle = build_bundle(
            [make_event()],
            peer="peer-a",
            generated_at=GENERATED,
            key=key_bytes,
            key_id="peer-key",
        )
        self.assertEqual(
            validate_bundle_with_ring(
                self.root, bundle, expected_peer="peer-a"
            )["auth"]["key_id"],
            "peer-key",
        )
        result = revoke_key(self.root, "peer-key")
        self.assertEqual(result["id"], "peer-key")
        self.assertEqual(result["status"], "revoked")
        registry = load_registry(self.root)
        self.assertEqual(registry["keys"]["peer-key"]["status"], "revoked")
        with self.assertRaises(KeyRingError) as ctx:
            resolve_key(self.root, "peer-key")
        self.assertIn("revoked", str(ctx.exception))
        self.assertNotIn(key_bytes.decode("ascii"), str(ctx.exception))
        with self.assertRaises(KeyRingError) as ctx:
            validate_bundle_with_ring(self.root, bundle, expected_peer="peer-a")
        self.assertNotIn(key_bytes.decode("ascii"), str(ctx.exception))
        with self.assertRaises(KeyRingError) as ctx:
            revoke_key(self.root, "local-key")
        self.assertIn("local", str(ctx.exception))
        self.assertEqual(
            load_registry(self.root)["keys"]["local-key"]["status"], "active"
        )
        with self.assertRaises(KeyRingError):
            revoke_key(self.root, "missing")
        self.assertEqual(revoke_key(self.root, "peer-key")["status"], "revoked")

    def test_missing_or_loose_key_files(self):
        summary = generate_key(self.root, "key-one", now=NOW)
        path = key_path(self.root, "key-one")
        secret = path.read_bytes()
        path.unlink()
        with self.assertRaises(KeyRingError) as ctx:
            resolve_key(self.root, "key-one")
        self.assertIn("key-one", str(ctx.exception))
        report = status_report(self.root)
        self.assertIsNone(report["keys"][0]["fingerprint"])
        self.assertFalse(report["keys"][0]["has_file"])

        path.write_bytes(secret)
        os.chmod(path, 0o644)
        with self.assertRaises(KeyRingError) as ctx:
            resolve_key(self.root, "key-one")
        self.assertIn("0600", str(ctx.exception))
        self.assertNotIn(secret.decode("ascii"), str(ctx.exception))
        self.assertFalse(status_report(self.root)["keys"][0]["has_file"])

        os.chmod(path, 0o600)
        path.write_bytes(b"")
        with self.assertRaises(KeyRingError):
            resolve_key(self.root, "key-one")
        path.write_bytes(b"k" * 4097)
        os.chmod(path, 0o600)
        with self.assertRaises(KeyRingError):
            resolve_key(self.root, "key-one")
        path.unlink()
        target = self.root / "target.key"
        target.write_bytes(secret)
        os.chmod(target, 0o600)
        path.symlink_to(target)
        with self.assertRaises(KeyRingError):
            resolve_key(self.root, "key-one")
        path.unlink()
        path.mkdir()
        with self.assertRaises(KeyRingError):
            resolve_key(self.root, "key-one")
        self.assertEqual(summary["id"], "key-one")


class TokenAndRingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def configure_tokens(self, peers):
        generate_key(self.root, "k-one", now=GENERATED)
        registry = load_registry(self.root)
        registry["peers"] = peers
        save_registry(self.root, registry)

    def write_token(self, relative: str, data: bytes, mode: int = 0o600) -> Path:
        path = config_dir(self.root) / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, mode)
        return path

    def test_token_resolution_permissions_and_escape(self):
        self.configure_tokens(
            {
                "peer-a": {
                    "inbox_url": "https://peer-a.example/inbox",
                    "bundle_url": None,
                    "token_file": "tokens/peer-a.token",
                    "key_ids": ["k-one"],
                },
                "peer-b": {
                    "inbox_url": None,
                    "bundle_url": None,
                    "token_file": None,
                    "key_ids": [],
                },
            }
        )
        token_path = self.write_token("tokens/peer-a.token", b"token-secret-a")
        self.assertEqual(resolve_token(self.root, "peer-a"), b"token-secret-a")
        self.assertEqual(
            inbound_peer_tokens(self.root), {"peer-a": b"token-secret-a"}
        )
        config = peer_config(self.root, "peer-a")
        self.assertEqual(config["token_file"], "tokens/peer-a.token")
        self.assertEqual(config["key_ids"], ["k-one"])
        config["key_ids"].append("mutated")
        self.assertEqual(peer_config(self.root, "peer-a")["key_ids"], ["k-one"])
        with self.assertRaises(KeyRingError):
            peer_config(self.root, "unknown-peer")
        with self.assertRaises(KeyRingError) as ctx:
            resolve_token(self.root, "peer-b")
        self.assertIn("not configured", str(ctx.exception))
        with self.assertRaises(KeyRingError):
            resolve_token(self.root, "unknown-peer")
        with self.assertRaises(KeyRingError):
            resolve_token(self.root, ".bad")

        os.chmod(token_path, 0o644)
        with self.assertRaises(KeyRingError) as ctx:
            resolve_token(self.root, "peer-a")
        self.assertIn("0600", str(ctx.exception))
        self.assertNotIn("token-secret-a", str(ctx.exception))
        os.chmod(token_path, 0o600)
        token_path.write_bytes(b"")
        with self.assertRaises(KeyRingError) as ctx:
            resolve_token(self.root, "peer-a")
        self.assertNotIn("token-secret-a", str(ctx.exception))
        token_path.unlink()
        with self.assertRaises(KeyRingError):
            inbound_peer_tokens(self.root)

        self.write_token("tokens/peer-a.token", b"token-secret-a")
        outside = self.root / "outside.token"
        outside.write_bytes(b"outside-secret")
        os.chmod(outside, 0o600)
        link = config_dir(self.root) / "tokens" / "leak.token"
        link.symlink_to(outside)
        registry = load_registry(self.root)
        registry["peers"]["peer-a"]["token_file"] = "tokens/leak.token"
        save_registry(self.root, registry)
        with self.assertRaises(KeyRingError) as ctx:
            resolve_token(self.root, "peer-a")
        self.assertIn("escapes", str(ctx.exception))
        self.assertNotIn("outside-secret", str(ctx.exception))

    def test_status_report_redaction(self):
        generate_key(self.root, "key-b", now=GENERATED)
        generate_key(self.root, "key-a", peer="peer-a", now=NOW)
        registry = load_registry(self.root)
        registry["local_peer"] = "site-a"
        registry["local_key_id"] = "key-b"
        registry["peers"]["peer-a"]["inbox_url"] = "https://peer-a.example/in"
        registry["peers"]["peer-a"]["bundle_url"] = "https://peer-a.example/out"
        registry["peers"]["peer-a"]["token_file"] = "tokens/secret-path.token"
        registry["peers"]["peer-b"] = {
            "inbox_url": None,
            "bundle_url": None,
            "token_file": None,
            "key_ids": [],
        }
        save_registry(self.root, registry)
        self.write_token("tokens/secret-path.token", b"TOKEN-SENTINEL-VALUE")
        key_secret = key_path(self.root, "key-a").read_bytes().decode("ascii")
        report = status_report(self.root)
        self.assertEqual(
            set(report.keys()), {"local_peer", "local_key_id", "keys", "peers"}
        )
        self.assertEqual(report["local_peer"], "site-a")
        self.assertEqual(report["local_key_id"], "key-b")
        self.assertEqual([k["id"] for k in report["keys"]], ["key-a", "key-b"])
        for item in report["keys"]:
            self.assertEqual(
                set(item.keys()),
                {"id", "status", "created_at", "peer", "fingerprint", "has_file"},
            )
            self.assertTrue(item["has_file"])
            self.assertRegex(item["fingerprint"], r"^sha256:[0-9a-f]{16}$")
        self.assertEqual([p["name"] for p in report["peers"]], ["peer-a", "peer-b"])
        peer_a = report["peers"][0]
        self.assertEqual(
            set(peer_a.keys()),
            {
                "name",
                "inbox_url",
                "bundle_url",
                "token_configured",
                "key_ids",
            },
        )
        self.assertTrue(peer_a["token_configured"])
        self.assertEqual(peer_a["key_ids"], ["key-a"])
        self.assertFalse(report["peers"][1]["token_configured"])
        text = json.dumps(report, sort_keys=True)
        self.assertNotIn("TOKEN-SENTINEL-VALUE", text)
        self.assertNotIn("secret-path.token", text)
        self.assertNotIn(key_secret, text)
        self.assertNotIn("tokens/", text)

    def test_validate_bundle_with_ring_rules(self):
        generate_key(self.root, "key-p1", peer="peer-a", now=GENERATED)
        generate_key(self.root, "key-free", now=GENERATED)
        generate_key(self.root, "key-p2", peer="peer-b", now=GENERATED)
        generate_key(self.root, "key-revoked", now=GENERATED)
        generate_key(
            self.root, "key-local-old", peer="site-a", local=True, now=GENERATED
        )
        rotate_key(self.root, "key-local-new", now=NOW)
        revoke_key(self.root, "key-revoked")
        registry = load_registry(self.root)
        registry["peers"]["peer-b"]["key_ids"] = []
        save_registry(self.root, registry)

        def signed(key_id, peer, key):
            return build_bundle(
                [make_event()],
                peer=peer,
                generated_at=GENERATED,
                key=key,
                key_id=key_id,
            )

        key_p1 = resolve_key(self.root, "key-p1")
        bundle_p1 = signed("key-p1", "peer-a", key_p1)
        validated = validate_bundle_with_ring(
            self.root, bundle_p1, expected_peer="peer-a"
        )
        self.assertEqual(validated["auth"]["key_id"], "key-p1")
        self.assertEqual(validated, bundle_p1)
        self.assertIsNot(validated, bundle_p1)

        key_free = resolve_key(self.root, "key-free")
        bundle_free = signed("key-free", "peer-a", key_free)
        with self.assertRaises(KeyRingError) as ctx:
            validate_bundle_with_ring(
                self.root, bundle_free, expected_peer="peer-a"
            )
        self.assertNotIn(key_free.decode("ascii"), str(ctx.exception))
        self.assertEqual(
            validate_bundle_with_ring(self.root, bundle_free)["peer"], "peer-a"
        )

        key_p2 = resolve_key(self.root, "key-p2")
        bundle_p2 = signed("key-p2", "peer-b", key_p2)
        self.assertEqual(
            validate_bundle_with_ring(
                self.root, bundle_p2, expected_peer="peer-b"
            )["peer"],
            "peer-b",
        )
        with self.assertRaises(KeyRingError):
            validate_bundle_with_ring(
                self.root, bundle_p2, expected_peer="peer-a"
            )
        with self.assertRaises(KeyRingError):
            validate_bundle_with_ring(
                self.root, bundle_p1, expected_peer="peer-b"
            )
        with self.assertRaises(KeyRingError):
            validate_bundle_with_ring(
                self.root, bundle_p1, expected_peer="unknown-peer"
            )
        with self.assertRaises(KeyRingError):
            validate_bundle_with_ring(
                self.root, bundle_p1, expected_peer=".bad"
            )

        unknown = signed("missing-key", "peer-a", b"some-key-bytes")
        with self.assertRaises(KeyRingError) as ctx:
            validate_bundle_with_ring(self.root, unknown)
        self.assertIn("unknown key", str(ctx.exception))

        revoked_key = key_path(self.root, "key-revoked").read_bytes()
        revoked = signed("key-revoked", "peer-a", revoked_key)
        with self.assertRaises(KeyRingError) as ctx:
            validate_bundle_with_ring(self.root, revoked)
        self.assertIn("revoked", str(ctx.exception))
        self.assertNotIn(revoked_key.decode("ascii"), str(ctx.exception))

        old_local_key = resolve_key(self.root, "key-local-old")
        retired = signed("key-local-old", "site-a", old_local_key)
        self.assertEqual(
            validate_bundle_with_ring(
                self.root, retired, expected_peer="site-a"
            )["auth"]["key_id"],
            "key-local-old",
        )

        unsigned = build_bundle(
            [make_event()], peer="peer-a", generated_at=GENERATED
        )
        with self.assertRaises(FederationError):
            validate_bundle_with_ring(self.root, unsigned)
        old_style = build_bundle(
            [make_event()],
            peer="peer-a",
            generated_at=GENERATED,
            key=key_p1,
        )
        with self.assertRaises(FederationError):
            validate_bundle_with_ring(self.root, old_style)
        bad_key_id = copy.deepcopy(bundle_p1)
        bad_key_id["auth"]["key_id"] = "../bad"
        with self.assertRaises(FederationError):
            validate_bundle_with_ring(self.root, bad_key_id)
        bad_peer = copy.deepcopy(bundle_p1)
        bad_peer["peer"] = ".bad"
        with self.assertRaises(FederationError):
            validate_bundle_with_ring(
                self.root, bad_peer, expected_peer="peer-a"
            )
        tampered = copy.deepcopy(bundle_p1)
        tampered["auth"]["value"] = "0" * 64
        with self.assertRaises(FederationError) as ctx:
            validate_bundle_with_ring(self.root, tampered)
        self.assertNotIn(key_p1.decode("ascii"), str(ctx.exception))
        with self.assertRaises(FederationError):
            validate_bundle_with_ring(self.root, ["not", "a", "bundle"])
        no_auth = copy.deepcopy(bundle_p1)
        del no_auth["auth"]
        with self.assertRaises(FederationError):
            validate_bundle_with_ring(self.root, no_auth)
        os.chmod(key_path(self.root, "key-p1"), 0o644)
        with self.assertRaises(KeyRingError):
            validate_bundle_with_ring(self.root, bundle_p1)
        os.chmod(key_path(self.root, "key-p1"), 0o600)


class KeyIdBundleTests(unittest.TestCase):
    def test_key_id_bundle_round_trip_and_compatibility(self):
        key = b"bundle-signing-key"
        events = [make_event()]
        bundle = build_bundle(
            events,
            peer="peer-a",
            generated_at=GENERATED,
            key=key,
            key_id="key-one",
        )
        self.assertEqual(
            bundle["auth"],
            {
                "scheme": "hmac-sha256",
                "value": bundle["auth"]["value"],
                "key_id": "key-one",
            },
        )
        validated = validate_bundle(bundle, key=key)
        self.assertEqual(validated["auth"]["key_id"], "key-one")
        self.assertEqual(validated, bundle)
        self.assertIsNot(validated, bundle)
        self.assertEqual(
            validate_bundle(bundle, key=key.decode("utf-8")), bundle
        )

        unsigned = build_bundle(
            events, peer="peer-a", generated_at=GENERATED
        )
        self.assertNotIn("auth", unsigned)
        self.assertEqual(validate_bundle(unsigned), unsigned)

        old_keyed = build_bundle(
            events, peer="peer-a", generated_at=GENERATED, key=key
        )
        self.assertEqual(set(old_keyed["auth"].keys()), {"scheme", "value"})
        self.assertEqual(validate_bundle(old_keyed, key=key), old_keyed)

        for bad_key_id in ("", ".bad", "../x", "bad/id", "a" * 49, 123, None):
            if bad_key_id is None:
                continue
            with self.assertRaises(FederationError):
                build_bundle(
                    events,
                    peer="peer-a",
                    generated_at=GENERATED,
                    key=key,
                    key_id=bad_key_id,
                )
        with self.assertRaises(FederationError):
            build_bundle(
                events,
                peer="peer-a",
                generated_at=GENERATED,
                key_id="key-one",
            )

        for bad_auth in (
            {"scheme": "hmac-sha256", "value": "0" * 64, "key_id": 5},
            {"scheme": "hmac-sha256", "value": "0" * 64, "key_id": ".bad"},
            {"scheme": "hmac-sha256", "value": "0" * 64, "key_id": None},
            {
                "scheme": "hmac-sha256",
                "value": "0" * 64,
                "key_id": "key-one",
                "extra": 1,
            },
        ):
            tampered = copy.deepcopy(bundle)
            tampered["auth"] = bad_auth
            with self.assertRaises(FederationError):
                validate_bundle(tampered, key=key)
        with self.assertRaises(FederationError) as ctx:
            validate_bundle(bundle, key=b"wrong-key")
        self.assertNotIn("bundle-signing-key", str(ctx.exception))
        with self.assertRaises(FederationError):
            validate_bundle(bundle)
        with self.assertRaises(FederationError):
            validate_bundle(old_keyed)


class FederationKeysCLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        write_jsonl(
            self.root / "data" / "events.jsonl",
            [
                make_event(id="evt-a", ts="2026-12-23T08:00:00Z"),
                make_event(id="evt-b", ts="2026-12-23T09:00:00Z", hot=55),
                make_event(id="evt-priv", priv=True, title="PRIVATE-SENTINEL"),
            ],
        )
        (self.root / "feeds").mkdir()
        (self.root / "feeds" / "app.csv").write_text("row\n", encoding="utf-8")
        self.out = self.root / "exports" / "bundle.json"

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args, root=None):
        argv = [sys.executable, str(TOOL), *[str(arg) for arg in args]]
        return subprocess.run(
            argv, capture_output=True, text=True, cwd=str(REPO)
        )

    def test_cli_key_commands_and_redaction(self):
        result = self.run_cli(
            "keygen",
            "--root", self.root,
            "--key-id", "site-key",
            "--peer", "site-a",
            "--local",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("site-key", result.stdout)
        self.assertIn("status=active", result.stdout)
        self.assertRegex(result.stdout, r"fingerprint=sha256:[0-9a-f]{16}")
        secret = key_path(self.root, "site-key").read_bytes().decode("ascii")
        self.assertNotIn(secret, result.stdout)
        self.assertNotIn(secret, result.stderr)
        self.assertEqual(
            stat.S_IMODE(key_path(self.root, "site-key").stat().st_mode), 0o600
        )
        self.assertNotIn(secret, registry_path(self.root).read_text())

        duplicate = self.run_cli(
            "keygen", "--root", self.root, "--key-id", "site-key"
        )
        self.assertEqual(duplicate.returncode, 1)
        self.assertTrue(duplicate.stderr.startswith("federation: error:"))
        self.assertNotIn("Traceback", duplicate.stderr)
        self.assertNotIn(secret, duplicate.stderr)

        bad_id = self.run_cli(
            "keygen", "--root", self.root, "--key-id", "../escape"
        )
        self.assertEqual(bad_id.returncode, 1)
        self.assertIn("federation: error:", bad_id.stderr)
        self.assertNotIn("Traceback", bad_id.stderr)

        keys_json = self.run_cli("keys", "--root", self.root, "--json")
        self.assertEqual(keys_json.returncode, 0, keys_json.stderr)
        report = json.loads(keys_json.stdout)
        self.assertEqual(report["local_peer"], "site-a")
        self.assertEqual(report["local_key_id"], "site-key")
        self.assertEqual(report["keys"][0]["id"], "site-key")
        self.assertEqual(report["keys"][0]["status"], "active")
        self.assertNotIn(secret, keys_json.stdout)
        keys_text = self.run_cli("keys", "--root", self.root)
        self.assertEqual(keys_text.returncode, 0, keys_text.stderr)
        self.assertIn("local_peer: site-a", keys_text.stdout)
        self.assertIn("key site-key: status=active", keys_text.stdout)
        self.assertIn("peer site-a:", keys_text.stdout)
        self.assertNotIn(secret, keys_text.stdout)
        empty_root = self.root / "empty"
        empty = self.run_cli("keys", "--root", empty_root, "--json")
        self.assertEqual(empty.returncode, 0, empty.stderr)
        self.assertEqual(
            json.loads(empty.stdout),
            {
                "local_peer": None,
                "local_key_id": None,
                "keys": [],
                "peers": [],
            },
        )

    def test_cli_import_rotate_revoke(self):
        external = self.root / "external.key"
        external.write_bytes(b"external-shared-secret\n")
        imported = self.run_cli(
            "key-import",
            "--root", self.root,
            "--key-id", "peer-key",
            "--file", external,
            "--peer", "peer-b",
        )
        self.assertEqual(imported.returncode, 0, imported.stderr)
        self.assertIn("peer-key", imported.stdout)
        self.assertIn("status=active", imported.stdout)
        self.assertRegex(imported.stdout, r"fingerprint=sha256:[0-9a-f]{16}")
        self.assertNotIn("external-shared-secret", imported.stdout)
        self.assertNotIn("external-shared-secret", imported.stderr)
        self.assertEqual(
            key_path(self.root, "peer-key").read_bytes(),
            b"external-shared-secret\n",
        )
        missing = self.run_cli(
            "key-import",
            "--root", self.root,
            "--key-id", "missing-key",
            "--file", self.root / "nope.key",
        )
        self.assertEqual(missing.returncode, 1)
        self.assertIn("federation: error:", missing.stderr)
        self.assertNotIn("Traceback", missing.stderr)

        local_old = self.run_cli(
            "keygen",
            "--root", self.root,
            "--key-id", "local-old",
            "--peer", "site-a",
            "--local",
        )
        self.assertEqual(local_old.returncode, 0, local_old.stderr)
        old_secret = key_path(self.root, "local-old").read_bytes()
        rotated = self.run_cli(
            "key-rotate", "--root", self.root, "--new-key-id", "local-new"
        )
        self.assertEqual(rotated.returncode, 0, rotated.stderr)
        self.assertIn("local-new", rotated.stdout)
        self.assertIn("status=active", rotated.stdout)
        self.assertNotIn(old_secret.decode("ascii"), rotated.stdout)
        report = json.loads(
            self.run_cli("keys", "--root", self.root, "--json").stdout
        )
        self.assertEqual(report["local_key_id"], "local-new")
        statuses = {item["id"]: item["status"] for item in report["keys"]}
        self.assertEqual(statuses["local-old"], "retired")
        self.assertEqual(statuses["local-new"], "active")
        registry = load_registry(self.root)
        self.assertEqual(registry["peers"]["site-a"]["key_ids"], ["local-old"])
        rotate_again = self.run_cli(
            "key-rotate", "--root", self.root, "--new-key-id", "local-new"
        )
        self.assertEqual(rotate_again.returncode, 1)
        self.assertIn("federation: error:", rotate_again.stderr)
        revoke_local = self.run_cli(
            "key-revoke", "--root", self.root, "--key-id", "local-new"
        )
        self.assertEqual(revoke_local.returncode, 1)
        self.assertIn("local", revoke_local.stderr)
        self.assertNotIn("Traceback", revoke_local.stderr)
        revoked = self.run_cli(
            "key-revoke", "--root", self.root, "--key-id", "peer-key"
        )
        self.assertEqual(revoked.returncode, 0, revoked.stderr)
        self.assertIn("peer-key", revoked.stdout)
        self.assertIn("status=revoked", revoked.stdout)
        report = json.loads(
            self.run_cli("keys", "--root", self.root, "--json").stdout
        )
        statuses = {item["id"]: item["status"] for item in report["keys"]}
        self.assertEqual(statuses["peer-key"], "revoked")
        no_local_root = self.root / "no-local"
        no_rotate = self.run_cli(
            "key-rotate", "--root", no_local_root, "--new-key-id", "x"
        )
        self.assertEqual(no_rotate.returncode, 1)
        self.assertIn("federation: error:", no_rotate.stderr)

    def test_cli_export_inspect_import_with_keyring(self):
        generated = self.run_cli(
            "keygen",
            "--root", self.root,
            "--key-id", "site-key",
            "--peer", "site-a",
            "--local",
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)
        secret = key_path(self.root, "site-key").read_bytes()

        exported = self.run_cli(
            "export",
            "--root", self.root,
            "--peer", "site-a",
            "--out", self.out,
            "--all-public",
            "--key-id", "site-key",
        )
        self.assertEqual(exported.returncode, 0, exported.stderr)
        bundle = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(bundle["auth"]["scheme"], "hmac-sha256")
        self.assertEqual(bundle["auth"]["key_id"], "site-key")
        self.assertEqual(bundle["count"], 2)
        self.assertNotIn(secret.decode("ascii"), self.out.read_text())
        self.assertNotIn("PRIVATE-SENTINEL", self.out.read_text())

        both = self.run_cli(
            "export",
            "--root", self.root,
            "--peer", "site-a",
            "--out", self.out,
            "--all-public",
            "--key-id", "site-key",
            "--key-file", self.root / "any.key",
        )
        self.assertEqual(both.returncode, 2)

        inspected = self.run_cli(
            "inspect", self.out, "--root", self.root, "--json"
        )
        self.assertEqual(inspected.returncode, 0, inspected.stderr)
        summary = json.loads(inspected.stdout)
        self.assertTrue(summary["authenticated"])
        self.assertEqual(summary["count"], 2)
        self.assertNotIn(secret.decode("ascii"), inspected.stdout)
        self.assertNotIn(secret.decode("ascii"), inspected.stderr)
        inspected_key_file = self.run_cli(
            "inspect",
            self.out,
            "--key-file", key_path(self.root, "site-key"),
            "--json",
        )
        self.assertEqual(inspected_key_file.returncode, 0, inspected_key_file.stderr)
        self.assertTrue(json.loads(inspected_key_file.stdout)["authenticated"])
        other_root = self.run_cli(
            "inspect", self.out, "--root", self.root / "empty", "--json"
        )
        self.assertEqual(other_root.returncode, 1)
        self.assertIn("federation: error:", other_root.stderr)
        self.assertNotIn("Traceback", other_root.stderr)
        self.assertNotIn(secret.decode("ascii"), other_root.stderr)

        imported = self.run_cli("import", self.out, "--root", self.root)
        self.assertEqual(imported.returncode, 0, imported.stderr)
        self.assertIn("federation: imported 2 records", imported.stdout)
        inbox = self.root / "data" / "federation" / "inbox.jsonl"
        self.assertTrue(inbox.exists())
        self.assertNotIn("PRIVATE-SENTINEL", inbox.read_text())
        self.assertEqual(
            (self.root / "feeds" / "app.csv").read_text(encoding="utf-8"),
            "row\n",
        )

        tampered = copy.deepcopy(bundle)
        tampered["auth"]["value"] = "0" * 64
        tampered_path = self.root / "tampered.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        bad_import = self.run_cli(
            "import", tampered_path, "--root", self.root
        )
        self.assertEqual(bad_import.returncode, 1)
        self.assertIn("federation: error:", bad_import.stderr)
        self.assertNotIn("Traceback", bad_import.stderr)
        self.assertNotIn(secret.decode("ascii"), bad_import.stderr)

        unknown_bundle = build_bundle(
            [make_event(id="evt-u")],
            peer="site-a",
            generated_at=GENERATED,
            key=b"unknown-key-bytes",
            key_id="unknown-key",
        )
        unknown_path = self.root / "unknown.json"
        unknown_path.write_text(json.dumps(unknown_bundle), encoding="utf-8")
        unknown = self.run_cli("inspect", unknown_path, "--root", self.root)
        self.assertEqual(unknown.returncode, 1)
        self.assertIn("federation: error:", unknown.stderr)
        self.assertIn("unknown", unknown.stderr.lower())
        self.assertNotIn("Traceback", unknown.stderr)

        # Retired local key still verifies old bundles but cannot export.
        old_bytes = resolve_key(self.root, "site-key")
        old_bundle = build_bundle(
            [make_event(id="evt-old")],
            peer="site-a",
            generated_at=GENERATED,
            key=old_bytes,
            key_id="site-key",
        )
        old_path = self.root / "old.json"
        old_path.write_text(json.dumps(old_bundle), encoding="utf-8")
        rotated = self.run_cli(
            "key-rotate", "--root", self.root, "--new-key-id", "site-key-2"
        )
        self.assertEqual(rotated.returncode, 0, rotated.stderr)
        old_inspect = self.run_cli("inspect", old_path, "--root", self.root, "--json")
        self.assertEqual(old_inspect.returncode, 0, old_inspect.stderr)
        self.assertTrue(json.loads(old_inspect.stdout)["authenticated"])
        old_export = self.run_cli(
            "export",
            "--root", self.root,
            "--peer", "site-a",
            "--out", self.out,
            "--all-public",
            "--key-id", "site-key",
        )
        self.assertEqual(old_export.returncode, 1)
        self.assertIn("federation: error:", old_export.stderr)
        self.assertIn("active", old_export.stderr)
        new_export = self.run_cli(
            "export",
            "--root", self.root,
            "--peer", "site-a",
            "--out", self.out,
            "--all-public",
            "--key-id", "site-key-2",
        )
        self.assertEqual(new_export.returncode, 0, new_export.stderr)
        new_bundle = json.loads(self.out.read_text(encoding="utf-8"))
        self.assertEqual(new_bundle["auth"]["key_id"], "site-key-2")
        new_inspect = self.run_cli("inspect", self.out, "--root", self.root, "--json")
        self.assertEqual(new_inspect.returncode, 0, new_inspect.stderr)
        self.assertTrue(json.loads(new_inspect.stdout)["authenticated"])

        # Revoked keys fail inspect and import cleanly.
        generated2 = self.run_cli(
            "keygen", "--root", self.root, "--key-id", "peer-key-2"
        )
        self.assertEqual(generated2.returncode, 0, generated2.stderr)
        peer_secret = resolve_key(self.root, "peer-key-2")
        revoked_bundle = build_bundle(
            [make_event(id="evt-revoked")],
            peer="peer-a",
            generated_at=GENERATED,
            key=peer_secret,
            key_id="peer-key-2",
        )
        revoked_path = self.root / "revoked.json"
        revoked_path.write_text(json.dumps(revoked_bundle), encoding="utf-8")
        revoke = self.run_cli(
            "key-revoke", "--root", self.root, "--key-id", "peer-key-2"
        )
        self.assertEqual(revoke.returncode, 0, revoke.stderr)
        revoked_inspect = self.run_cli(
            "inspect", revoked_path, "--root", self.root
        )
        self.assertEqual(revoked_inspect.returncode, 1)
        self.assertIn("federation: error:", revoked_inspect.stderr)
        self.assertIn("revoked", revoked_inspect.stderr)
        self.assertNotIn(peer_secret.decode("ascii"), revoked_inspect.stderr)
        self.assertNotIn("Traceback", revoked_inspect.stderr)
        revoked_import = self.run_cli(
            "import", revoked_path, "--root", self.root
        )
        self.assertEqual(revoked_import.returncode, 1)
        self.assertIn("revoked", revoked_import.stderr)
        self.assertNotIn("Traceback", revoked_import.stderr)

    def test_cli_keys_hides_token_paths(self):
        generated = self.run_cli(
            "keygen",
            "--root", self.root,
            "--key-id", "peer-key",
            "--peer", "peer-a",
        )
        self.assertEqual(generated.returncode, 0, generated.stderr)
        registry = load_registry(self.root)
        registry["peers"]["peer-a"]["token_file"] = "tokens/HIDDEN-TOKEN-PATH"
        save_registry(self.root, registry)
        token_path = config_dir(self.root) / "tokens" / "HIDDEN-TOKEN-PATH"
        token_path.parent.mkdir(parents=True, exist_ok=True)
        token_path.write_bytes(b"TOKEN-VALUE-SENTINEL")
        os.chmod(token_path, 0o600)
        for args in (("keys", "--root", self.root, "--json"), ("keys", "--root", self.root)):
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("HIDDEN-TOKEN-PATH", result.stdout)
            self.assertNotIn("TOKEN-VALUE-SENTINEL", result.stdout)
        report = json.loads(
            self.run_cli("keys", "--root", self.root, "--json").stdout
        )
        self.assertTrue(report["peers"][0]["token_configured"])


if __name__ == "__main__":
    unittest.main()
