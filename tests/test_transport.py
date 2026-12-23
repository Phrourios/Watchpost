"""Offline deterministic tests for Stage 6 federation transport and peer inbox."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

from watchpost import federation_keys, transport
from watchpost.federation import build_bundle
from watchpost.httpd import create_server

REPO = Path(__file__).resolve().parent.parent
TOOL = REPO / "tools" / "federation_sync.py"
PEER_A = "lab-a"
PEER_B = "lab-b"
TOKEN_AB = b"tok-a-to-b-0123456789abcdef0123456789abcdef"
WRONG_TOKEN = b"wrong-token-fedcba9876543210fedcba9876543210"
KEY_A = b"shared-key-a-0123456789abcdef0123456789abcdef"
KEY_B = b"shared-key-b-fedcba9876543210fedcba9876543210"
GENERATED = "2026-12-23T12:00:00Z"
CREATED = "2026-12-23T00:00:00Z"
NOW_RECEIVED = "2026-12-23T13:00:00Z"
SECRET_TITLE = "SENTINEL-TITLE-SECRET"
SECRET_BODY = "SENTINEL-BODY-SECRET"

SECURITY_HEADERS = (
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cache-control",
)


def make_event(**overrides):
    event = {
        "id": "evt-1",
        "ts": "2026-12-23T10:00:00Z",
        "source": "feed-source",
        "domain": "cyber",
        "category": "vuln",
        "title": SECRET_TITLE,
        "body": SECRET_BODY,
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


def key(secret: bytes, *, status: str = "active", peer=None) -> dict:
    return {"secret": secret, "status": status, "peer": peer}


def peer(*, inbox_url=None, bundle_url=None, token_file=None, key_ids=()) -> dict:
    return {
        "inbox_url": inbox_url,
        "bundle_url": bundle_url,
        "token_file": token_file,
        "key_ids": list(key_ids),
    }


def make_root(root, *, local_peer, local_key_id, keys, peers, tokens=None) -> None:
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
            "inbox_url": entry["inbox_url"],
            "bundle_url": entry["bundle_url"],
            "token_file": entry["token_file"],
            "key_ids": list(entry["key_ids"]),
        }
        for name, entry in peers.items()
    }
    for key_id, spec in keys.items():
        registry["keys"][key_id]["status"] = spec.get("status", "active")
        registry["keys"][key_id]["peer"] = spec.get("peer")
    federation_keys.save_registry(root, registry)


def sender_root(
    root,
    base_url,
    *,
    peer_name=PEER_B,
    token=TOKEN_AB,
    inbox_path="/federation/inbox",
    bundle_path="/bundle",
    token_name=None,
):
    if token_name is None:
        token_name = f"{peer_name}.token"
    make_root(
        root,
        local_peer=PEER_A,
        local_key_id="a-1",
        keys={
            "a-1": key(KEY_A, peer=PEER_A),
            "b-1": key(KEY_B, peer=PEER_B),
        },
        peers={
            peer_name: peer(
                inbox_url=base_url + inbox_path,
                bundle_url=base_url + bundle_path,
                token_file=f"tokens/{token_name}",
                key_ids=["b-1"],
            )
        },
        tokens={token_name: token},
    )


def receiver_root(
    root,
    base_url="https://peer-a.invalid",
    *,
    local_peer=PEER_B,
    local_key_id="b-1",
    peer_name=PEER_A,
    token=TOKEN_AB,
    with_token=True,
    a_status="active",
    key_ids=("a-1",),
):
    token_name = f"{peer_name}.token"
    tokens = {token_name: token} if with_token else None
    make_root(
        root,
        local_peer=local_peer,
        local_key_id=local_key_id,
        keys={
            "a-1": key(KEY_A, status=a_status, peer=PEER_A),
            "b-1": key(KEY_B, peer=PEER_B),
            "c-1": key(KEY_A, peer="lab-c"),
        },
        peers={
            peer_name: peer(
                inbox_url=base_url + "/federation/inbox",
                bundle_url=base_url + "/bundle",
                token_file=f"tokens/{token_name}" if with_token else None,
                key_ids=list(key_ids),
            )
        },
        tokens=tokens,
    )


def signed_bundle(events, *, peer=PEER_A, key_bytes=KEY_A, key_id="a-1"):
    kwargs = {"peer": peer, "generated_at": GENERATED}
    if key_bytes is not None:
        kwargs["key"] = key_bytes
    if key_id is not None:
        kwargs["key_id"] = key_id
    return build_bundle(events, **kwargs)


def canonical_bytes(obj) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def assert_security_headers(testcase: unittest.TestCase, headers: dict) -> None:
    for name in SECURITY_HEADERS:
        testcase.assertIn(name, headers)
    testcase.assertEqual(headers["x-content-type-options"], "nosniff")
    testcase.assertEqual(headers["x-frame-options"], "DENY")
    testcase.assertEqual(headers["referrer-policy"], "no-referrer")
    testcase.assertEqual(headers["cache-control"], "no-store")
    testcase.assertNotIn("access-control-allow-origin", headers)
    testcase.assertIn("default-src 'none'", headers["content-security-policy"])


def send_json(handler, status, obj, *, headers=None, ctype="application/json"):
    if isinstance(obj, (bytes, bytearray)):
        data = bytes(obj)
    else:
        data = json.dumps(obj).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Length", str(len(data)))
    for name, value in (headers or {}).items():
        handler.send_header(name, value)
    handler.end_headers()
    if data:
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


@contextlib.contextmanager
def watchpost_server(root, creds_path):
    server = create_server(
        root, port=0, creds_path=creds_path, kiosk_token=None, env={}
    )
    thread = threading.Thread(
        target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
    )
    thread.start()
    try:
        yield server, server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def make_creds(tmp: Path) -> Path:
    creds = tmp / "creds"
    creds.write_text("admin:correct-horse-battery\n", encoding="utf-8")
    os.chmod(creds, 0o600)
    return creds


def inbox_request(
    port,
    *,
    body=b"",
    token=None,
    content_type="application/json",
    content_length=None,
    include_content_type=True,
    include_length=True,
    path="/federation/inbox",
    method="POST",
):
    headers = []
    if token is not None:
        headers.append(("Authorization", f"Bearer {token}"))
    if include_content_type:
        headers.append(("Content-Type", content_type))
    if include_length:
        headers.append(
            (
                "Content-Length",
                str(len(body) if content_length is None else content_length),
            )
        )
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.putrequest(method, path, skip_accept_encoding=True)
        for name, value in headers:
            conn.putheader(name, value)
        conn.endheaders()
        if method != "GET" and body:
            try:
                conn.send(body)
            except OSError:
                pass
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, data
    finally:
        conn.close()


def run_cli(args):
    return subprocess.run(
        [sys.executable, str(TOOL)] + list(args),
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=15,
    )


class TransportConfigTests(unittest.TestCase):
    def test_constants(self):
        self.assertTrue(issubclass(transport.TransportError, ValueError))
        self.assertEqual(transport.MAX_BUNDLE_BYTES, 16 * 1024 * 1024)
        self.assertEqual(transport.MAX_RESPONSE_BYTES, 128 * 1024)
        self.assertEqual(transport.DEFAULT_TIMEOUT, 10.0)

    def test_timeout_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender_root(root, "http://127.0.0.1:1")
            for bad in (0.0, 0.05, -1, 60.1, 100, float("nan"), float("inf"), True, "10"):
                with self.assertRaises(transport.TransportError, msg=repr(bad)):
                    transport.push_bundle(root, PEER_B, {}, timeout=bad)
                with self.assertRaises(transport.TransportError, msg=repr(bad)):
                    transport.fetch_bundle(root, PEER_A, timeout=bad)

    def test_non_loopback_http_url_rejected_by_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender_root(root, "http://127.0.0.1:1")
            write_events(root, [make_event()])
            reg_path = root / "config" / "federation" / "peers.json"
            registry = json.loads(reg_path.read_text(encoding="utf-8"))
            registry["peers"][PEER_B]["inbox_url"] = "http://198.51.100.25:8470/federation/inbox"
            registry["peers"][PEER_B]["bundle_url"] = "http://198.51.100.25:8470/bundle"
            reg_path.write_text(json.dumps(registry), encoding="utf-8")
            os.chmod(reg_path, 0o600)
            with mock.patch.object(
                transport, "_opener", side_effect=AssertionError("must not connect")
            ):
                with self.assertRaises(transport.TransportError) as ctx:
                    transport.push_bundle(root, PEER_B, {"format": "x"})
            self.assertIn("inbox_url", str(ctx.exception))
            with self.assertRaises(transport.TransportError):
                transport.fetch_bundle(root, PEER_B)
            with self.assertRaises(transport.TransportError):
                transport.export_and_push(root, PEER_B, all_public=True)

    def test_peer_config_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sender_root(root, "http://127.0.0.1:1")
            with self.assertRaises(transport.TransportError):
                transport.push_bundle(root, "unknown-peer", {})
            os.unlink(root / "config" / "federation" / "tokens" / "lab-b.token")
            with self.assertRaises(transport.TransportError) as ctx:
                transport.push_bundle(root, PEER_B, {})
            self.assertNotIn(TOKEN_AB.decode(), str(ctx.exception))

    def test_url_validation_rules(self):
        for bad in (
            "ftp://127.0.0.1/x",
            "http://user:pass@127.0.0.1/x",
            "http://127.0.0.1:99999/x",
            "http://127.0.0.1/a b",
            "",
        ):
            with self.assertRaises(transport.TransportError, msg=bad):
                transport._validate_url(bad, "url")
        self.assertEqual(
            transport._validate_url("http://127.0.0.1:8470/inbox", "url"),
            "http://127.0.0.1:8470/inbox",
        )
        self.assertEqual(
            transport._validate_url("https://peer.example/inbox", "url"),
            "https://peer.example/inbox",
        )
        with self.assertRaises(transport.TransportError):
            transport._validate_url("http://peer.example/inbox", "url")


class PushStubTests(unittest.TestCase):
    def test_push_canonical_request_and_response(self):
        def responder(handler, record):
            send_json(handler, 200, {"count": 1, "added": 1, "updated": 0, "inbox_total": 4})

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            root = Path(tmp)
            sender_root(root, f"http://127.0.0.1:{port}")
            bundle = signed_bundle([make_event()])
            result = transport.push_bundle(root, PEER_B, bundle, now=GENERATED)
            self.assertEqual(
                result,
                {
                    "status": 200,
                    "response": {"count": 1, "added": 1, "updated": 0, "inbox_total": 4},
                },
            )
            self.assertEqual(len(stub.requests), 1)
            req = stub.requests[0]
            self.assertEqual(req["method"], "POST")
            self.assertEqual(req["path"], "/federation/inbox")
            self.assertEqual(req["headers"]["authorization"], "Bearer " + TOKEN_AB.decode())
            self.assertEqual(req["headers"]["content-type"], "application/json")
            self.assertEqual(req["headers"]["accept"], "application/json")
            self.assertEqual(req["body"], canonical_bytes(bundle))
            self.assertNotIn(b"SENTINEL-BODY-SECRET", req["body"])

    def test_push_response_errors(self):
        def make_responder(kind):
            def responder(handler, record):
                if kind == "401":
                    send_json(handler, 401, {"error": "no"})
                elif kind == "500":
                    send_json(handler, 500, {"error": "no"})
                elif kind == "html":
                    send_json(handler, 200, b"<html></html>", ctype="text/html")
                elif kind == "badjson":
                    send_json(handler, 200, b"{not json", ctype="application/json")
                elif kind == "list":
                    send_json(handler, 200, [1, 2, 3])
                elif kind == "big":
                    handler.send_response(200)
                    handler.send_header("Content-Type", "application/json")
                    handler.send_header(
                        "Content-Length", str(transport.MAX_RESPONSE_BYTES + 1)
                    )
                    handler.end_headers()
                    handler.close_connection = True
            return responder

        cases = (
            ("401", "HTTP 401"),
            ("500", "HTTP 500"),
            ("html", "Content-Type application/json"),
            ("badjson", "not valid JSON"),
            ("list", "JSON object"),
            ("big", "maximum size"),
        )
        for kind, expected in cases:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                with stub_server(make_responder(kind)) as (_stub, port):
                    root = Path(tmp)
                    sender_root(root, f"http://127.0.0.1:{port}")
                    with self.assertRaises(transport.TransportError) as ctx:
                        transport.push_bundle(root, PEER_B, signed_bundle([make_event()]))
                    self.assertIn(expected, str(ctx.exception))
                    self.assertNotIn(TOKEN_AB.decode(), str(ctx.exception))

    def test_push_redirect_refused_and_no_auth_leak(self):
        def responder(handler, record):
            if record["path"] == "/leak":
                send_json(handler, 200, {"count": 0})
                return
            send_json(
                handler,
                302,
                b"",
                headers={"Location": f"http://127.0.0.1:{handler.server.server_address[1]}/leak"},
            )

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            root = Path(tmp)
            sender_root(root, f"http://127.0.0.1:{port}")
            with self.assertRaises(transport.TransportError) as ctx:
                transport.push_bundle(root, PEER_B, signed_bundle([make_event()]))
            self.assertIn("redirect refused", str(ctx.exception))
            self.assertEqual([r["path"] for r in stub.requests], ["/federation/inbox"])
            self.assertNotIn(TOKEN_AB.decode(), str(ctx.exception))

    def test_push_timeout(self):
        def responder(handler, record):
            time.sleep(0.35)
            send_json(handler, 200, {"count": 0})

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (_stub, port):
            root = Path(tmp)
            sender_root(root, f"http://127.0.0.1:{port}")
            start = time.monotonic()
            with self.assertRaises(transport.TransportError) as ctx:
                transport.push_bundle(
                    root, PEER_B, signed_bundle([make_event()]), timeout=0.1
                )
            elapsed = time.monotonic() - start
            self.assertLess(elapsed, 1.5)
            self.assertIn("timed out", str(ctx.exception))

    def test_push_oversize_request_rejected_before_network(self):
        def responder(handler, record):
            send_json(handler, 200, {"count": 0})

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            root = Path(tmp)
            sender_root(root, f"http://127.0.0.1:{port}")
            with mock.patch.object(transport, "MAX_BUNDLE_BYTES", 256):
                with self.assertRaises(transport.TransportError) as ctx:
                    transport.push_bundle(root, PEER_B, {"data": "x" * 1000})
            self.assertIn("maximum size", str(ctx.exception))
            self.assertEqual(stub.requests, [])


class FetchStubTests(unittest.TestCase):
    def test_fetch_bundle_imports_quarantine_only(self):
        events = [make_event(id="evt-1"), make_event(id="evt-2", ts="2026-12-23T11:00:00Z")]
        bundle = signed_bundle(events)

        def responder(handler, record):
            send_json(handler, 200, bundle)

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            root = Path(tmp)
            receiver_root(root, f"http://127.0.0.1:{port}")
            events_path = write_events(root, [make_event(id="local-keep", source="local")])
            events_before = events_path.read_bytes()
            feeds = root / "feeds" / "feeds.txt"
            feeds.parent.mkdir(parents=True, exist_ok=True)
            feeds.write_text("feed-sentinel\n", encoding="utf-8")
            feeds_before = feeds.read_bytes()

            result = transport.fetch_bundle(root, PEER_A, now=NOW_RECEIVED)
            self.assertEqual(
                result,
                {
                    "peer": PEER_A,
                    "count": 2,
                    "added": 2,
                    "updated": 0,
                    "inbox_total": 2,
                    "authenticated": True,
                },
            )
            self.assertEqual(len(stub.requests), 1)
            req = stub.requests[0]
            self.assertEqual(req["method"], "GET")
            self.assertEqual(req["path"], "/bundle")
            self.assertEqual(req["headers"]["authorization"], "Bearer " + TOKEN_AB.decode())
            self.assertEqual(req["headers"]["accept"], "application/json")
            self.assertNotIn(b"Authorization", req["body"])

            inbox = root / "data" / "federation" / "inbox.jsonl"
            rows = [json.loads(line) for line in inbox.read_text(encoding="utf-8").splitlines()]
            self.assertEqual(len(rows), 2)
            self.assertTrue(all(row["peer"] == PEER_A for row in rows))
            self.assertTrue(all(row["received_at"] == NOW_RECEIVED for row in rows))
            self.assertEqual(events_path.read_bytes(), events_before)
            self.assertEqual(feeds.read_bytes(), feeds_before)

            again = transport.fetch_bundle(root, PEER_A, now=NOW_RECEIVED)
            self.assertEqual(again["added"], 0)
            self.assertEqual(again["updated"], 2)
            self.assertEqual(again["inbox_total"], 2)
            self.assertEqual(events_path.read_bytes(), events_before)
            self.assertEqual(feeds.read_bytes(), feeds_before)

    def test_fetch_without_token_file_sends_no_auth(self):
        bundle = signed_bundle([make_event()])

        def responder(handler, record):
            send_json(handler, 200, bundle)

        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            root = Path(tmp)
            receiver_root(root, f"http://127.0.0.1:{port}", with_token=False)
            result = transport.fetch_bundle(root, PEER_A, now=NOW_RECEIVED)
            self.assertEqual(result["count"], 1)
            self.assertNotIn("authorization", stub.requests[0]["headers"])

    def test_fetch_rejections(self):
        valid = signed_bundle([make_event()])
        unsigned = signed_bundle([make_event()], key_bytes=None, key_id=None)
        wrong_peer = signed_bundle([make_event()], peer="lab-c")
        bad_checksum = json.loads(json.dumps(valid))
        bad_checksum["records"][0]["hot"] = 1
        bad_hmac = signed_bundle([make_event()], key_bytes=KEY_B)

        def responder(handler, record):
            path = record["path"]
            if path == "/bad-json":
                send_json(handler, 200, b"{oops", ctype="application/json")
            elif path == "/html":
                send_json(handler, 200, b"<html></html>", ctype="text/html")
            elif path == "/redirect":
                send_json(handler, 302, b"", headers={"Location": "/ok"})
            elif path == "/unsigned":
                send_json(handler, 200, unsigned)
            elif path == "/bad-checksum":
                send_json(handler, 200, bad_checksum)
            elif path == "/bad-hmac":
                send_json(handler, 200, bad_hmac)
            elif path == "/wrong-peer":
                send_json(handler, 200, wrong_peer)
            elif path == "/list":
                send_json(handler, 200, [1, 2])
            elif path == "/big":
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header(
                    "Content-Length", str(transport.MAX_BUNDLE_BYTES + 1)
                )
                handler.end_headers()
                handler.close_connection = True
            elif path == "/revoked":
                send_json(handler, 200, valid)
            else:
                send_json(handler, 200, valid)

        cases = (
            ("/bad-json", "not valid JSON", "active", False),
            ("/html", "Content-Type application/json", "active", False),
            ("/redirect", "redirect refused", "active", False),
            ("/unsigned", "auth.key_id", "active", False),
            ("/bad-checksum", "checksum", "active", False),
            ("/bad-hmac", "HMAC", "active", False),
            ("/wrong-peer", "expected peer", "active", False),
            ("/list", "JSON object", "active", False),
            ("/big", "maximum size", "active", False),
            ("/revoked", "revoked", "revoked", True),
        )
        with tempfile.TemporaryDirectory() as tmp, stub_server(responder) as (stub, port):
            root = Path(tmp)
            for path, expected, status, use_token in cases:
                with self.subTest(path=path):
                    receiver_root(
                        root,
                        f"http://127.0.0.1:{port}",
                        a_status=status,
                        with_token=use_token,
                    )
                    root_peer = PEER_A
                    # point peer bundle_url at the case path
                    make_root(
                        root,
                        local_peer=PEER_B,
                        local_key_id="b-1",
                        keys={
                            "a-1": key(KEY_A, status=status, peer=PEER_A),
                            "b-1": key(KEY_B, peer=PEER_B),
                        },
                        peers={
                            root_peer: peer(
                                inbox_url=f"http://127.0.0.1:{port}/federation/inbox",
                                bundle_url=f"http://127.0.0.1:{port}{path}",
                                token_file=None,
                                key_ids=["a-1"],
                            )
                        },
                    )
                    with self.assertRaises(transport.TransportError, msg=path) as ctx:
                        transport.fetch_bundle(root, PEER_A, now=NOW_RECEIVED)
                    self.assertIn(expected, str(ctx.exception), path)
                    self.assertNotIn(TOKEN_AB.decode(), str(ctx.exception))
                    inbox = root / "data" / "federation" / "inbox.jsonl"
                    self.assertFalse(inbox.exists(), path)
            paths = [r["path"] for r in stub.requests]
            self.assertEqual(paths.count("/redirect"), 1)
            self.assertNotIn("/ok", paths)


class WatchpostInboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root_a = self.base / "root-a"
        self.root_b = self.base / "root-b"
        self.creds = make_creds(self.base)
        receiver_root(self.root_b)
        write_events(
            self.root_a,
            [
                make_event(id="pub-1"),
                make_event(
                    id="pub-2",
                    ts="2026-12-23T11:00:00Z",
                    category="news",
                    entities=["cve-2026-99999"],
                ),
                make_event(id="priv-1", priv=True, title="PRIVATE-SENTINEL"),
            ],
        )
        self.events_a = (self.root_a / "data" / "events.jsonl").read_bytes()
        write_events(self.root_b, [make_event(id="local-keep", source="local")])
        self.events_b = (self.root_b / "data" / "events.jsonl").read_bytes()
        feeds_b = self.root_b / "feeds" / "feeds.txt"
        feeds_b.parent.mkdir(parents=True, exist_ok=True)
        feeds_b.write_text("feed-keep\n", encoding="utf-8")
        self.feeds_b = feeds_b.read_bytes()
        self._server_cm = watchpost_server(self.root_b, self.creds)
        self.server, self.port = self._server_cm.__enter__()
        sender_root(self.root_a, f"http://127.0.0.1:{self.port}")

    def tearDown(self):
        self._server_cm.__exit__(None, None, None)
        self.tmp.cleanup()

    def test_export_and_push_lands_in_inbox_only(self):
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            result = transport.export_and_push(
                self.root_a,
                PEER_B,
                all_public=True,
                include_titles=False,
                generated_at=GENERATED,
                timeout=5.0,
            )
            time.sleep(0.05)
        self.assertEqual(result["peer"], PEER_B)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["status"], 200)
        self.assertEqual(result["key_id"], "a-1")
        self.assertEqual(
            result["response"],
            {"count": 2, "added": 2, "updated": 0, "inbox_total": 2},
        )
        inbox = self.root_b / "data" / "federation" / "inbox.jsonl"
        text = inbox.read_text(encoding="utf-8")
        rows = [json.loads(line) for line in text.splitlines()]
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["peer"] == PEER_A for row in rows))
        self.assertNotIn(SECRET_TITLE, text)
        self.assertNotIn(SECRET_BODY, text)
        self.assertNotIn("PRIVATE-SENTINEL", text)
        self.assertNotIn("priv-1", text)
        self.assertEqual((self.root_a / "data" / "events.jsonl").read_bytes(), self.events_a)
        self.assertEqual((self.root_b / "data" / "events.jsonl").read_bytes(), self.events_b)
        self.assertEqual(
            (self.root_b / "feeds" / "feeds.txt").read_bytes(), self.feeds_b
        )
        log = buf.getvalue()
        self.assertIn("POST /federation/inbox", log)
        self.assertNotIn(TOKEN_AB.decode(), log)
        self.assertNotIn("Bearer", log)
        self.assertNotIn(SECRET_BODY, log)
        self.assertNotIn(SECRET_TITLE, log)

    def test_wrong_token_401_and_no_leak(self):
        root_bad = self.base / "root-bad"
        write_events(root_bad, [make_event(id="pub-1")])
        sender_root(root_bad, f"http://127.0.0.1:{self.port}", token=WRONG_TOKEN)
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            with self.assertRaises(transport.TransportError) as ctx:
                transport.export_and_push(
                    root_bad, PEER_B, all_public=True, generated_at=GENERATED, timeout=5.0
                )
            time.sleep(0.05)
        self.assertIn("HTTP 401", str(ctx.exception))
        self.assertNotIn(WRONG_TOKEN.decode(), str(ctx.exception))
        self.assertNotIn(TOKEN_AB.decode(), str(ctx.exception))
        log = buf.getvalue()
        self.assertNotIn(WRONG_TOKEN.decode(), log)
        self.assertNotIn(TOKEN_AB.decode(), log)
        self.assertFalse((self.root_b / "data" / "federation" / "inbox.jsonl").exists())

    def test_disabled_inbox_returns_404(self):
        root_c = self.base / "root-c"
        creds = self.creds
        with watchpost_server(root_c, creds) as (_server, port):
            with contextlib.redirect_stderr(io.StringIO()):
                status, headers, body = inbox_request(
                    port, body=b"{}", token=TOKEN_AB.decode()
                )
            self.assertEqual(status, 404)
            self.assertIn(b"404 Not Found", body)
            assert_security_headers(self, headers)
        make_root(
            root_c,
            local_peer="lab-c",
            local_key_id="c-1",
            keys={"c-1": key(KEY_B, peer="lab-c")},
            peers={
                PEER_A: peer(
                    inbox_url="https://peer-a.invalid/federation/inbox",
                    bundle_url="https://peer-a.invalid/bundle",
                    token_file=None,
                    key_ids=["c-1"],
                )
            },
        )
        with watchpost_server(root_c, creds) as (_server, port):
            with contextlib.redirect_stderr(io.StringIO()):
                status, headers, _body = inbox_request(
                    port, body=b"{}", token="anything"
                )
            self.assertEqual(status, 404)

    def test_inbox_auth_validation_statuses(self):
        valid = signed_bundle([make_event(id="pub-1")])
        valid_bytes = canonical_bytes(valid)
        unsigned = signed_bundle([make_event(id="pub-1")], key_bytes=None, key_id=None)
        mismatch = signed_bundle([make_event(id="pub-1")], peer=PEER_B)
        bad_hmac = signed_bundle([make_event(id="pub-1")], key_bytes=KEY_B)
        bad_checksum = json.loads(json.dumps(valid))
        bad_checksum["records"][0]["hot"] = 1
        unknown_key = signed_bundle([make_event(id="pub-1")], key_id="zz-1")

        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            status, headers, body = inbox_request(self.port, body=valid_bytes, token=None)
            self.assertEqual(status, 401)
            self.assertEqual(headers.get("www-authenticate"), "Bearer")
            assert_security_headers(self, headers)
            self.assertNotIn(b"404", body)

            status, headers, _ = inbox_request(
                self.port, body=valid_bytes, token=WRONG_TOKEN.decode()
            )
            self.assertEqual(status, 401)
            self.assertEqual(headers.get("www-authenticate"), "Bearer")

            status, headers, _ = inbox_request(
                self.port,
                body=valid_bytes,
                token=TOKEN_AB.decode(),
                content_type="text/plain",
            )
            self.assertEqual(status, 415)
            assert_security_headers(self, headers)

            status, _, _ = inbox_request(
                self.port, token=TOKEN_AB.decode(), body=valid_bytes, include_length=False
            )
            self.assertEqual(status, 411)

            status, _, _ = inbox_request(
                self.port, token=TOKEN_AB.decode(), body=b"", include_length=True
            )
            self.assertEqual(status, 400)

            status, _, _ = inbox_request(
                self.port,
                token=TOKEN_AB.decode(),
                body=b"{}",
                content_length="abc",
            )
            self.assertEqual(status, 400)

            status, _, _ = inbox_request(
                self.port,
                token=TOKEN_AB.decode(),
                body=b"",
                content_length=str(transport.MAX_BUNDLE_BYTES + 1),
            )
            self.assertEqual(status, 413)

            status, _, _ = inbox_request(
                self.port, token=TOKEN_AB.decode(), body=b"{oops"
            )
            self.assertEqual(status, 400)

            status, _, _ = inbox_request(
                self.port, token=TOKEN_AB.decode(), body=b"[]"
            )
            self.assertEqual(status, 400)

            status, _, _ = inbox_request(
                self.port, token=TOKEN_AB.decode(), body=canonical_bytes(mismatch)
            )
            self.assertEqual(status, 403)

            for payload in (unsigned, bad_hmac, bad_checksum, unknown_key):
                status, headers, _ = inbox_request(
                    self.port,
                    token=TOKEN_AB.decode(),
                    body=canonical_bytes(payload),
                )
                self.assertEqual(status, 400, payload.get("auth"))
                assert_security_headers(self, headers)

            inbox = self.root_b / "data" / "federation" / "inbox.jsonl"
            self.assertFalse(inbox.exists())

            # revoke the peer key, then a valid bundle must fail too
            receiver_root(self.root_b, a_status="revoked")
            status, _, _ = inbox_request(
                self.port, token=TOKEN_AB.decode(), body=valid_bytes
            )
            self.assertEqual(status, 400)
            self.assertFalse(inbox.exists())
            receiver_root(self.root_b)

            status, headers, body = inbox_request(
                self.port, token=TOKEN_AB.decode(), body=valid_bytes
            )
            self.assertEqual(status, 200)
            assert_security_headers(self, headers)
            self.assertIn("application/json", headers["content-type"])
            self.assertEqual(
                json.loads(body),
                {"count": 1, "added": 1, "updated": 0, "inbox_total": 1},
            )
            self.assertTrue(inbox.exists())
            time.sleep(0.05)

        log = buf.getvalue()
        self.assertNotIn(TOKEN_AB.decode(), log)
        self.assertNotIn(WRONG_TOKEN.decode(), log)
        self.assertNotIn("Authorization", log)
        self.assertNotIn("Bearer", log)

    def test_existing_routes_and_methods_unchanged(self):
        with contextlib.redirect_stderr(io.StringIO()):
            status, headers, _ = inbox_request(
                self.port, path="/", method="POST", body=b"", token=TOKEN_AB.decode()
            )
            self.assertEqual(status, 405)
            self.assertEqual(headers.get("allow"), "GET, HEAD")
            assert_security_headers(self, headers)
            status, headers, _ = inbox_request(
                self.port,
                path="/federation/inbox",
                method="GET",
                token=TOKEN_AB.decode(),
                include_length=False,
                include_content_type=False,
            )
            self.assertEqual(status, 404)
            status, headers, _ = inbox_request(
                self.port, path="/nope", method="POST", body=b""
            )
            self.assertEqual(status, 405)

    def test_status_summary_has_no_secrets(self):
        summary = transport.status_summary(self.root_a)
        self.assertEqual(summary["local_peer"], PEER_A)
        self.assertEqual(summary["local_key_id"], "a-1")
        self.assertTrue(summary["local_key_active"])
        blob = json.dumps(summary, sort_keys=True)
        self.assertNotIn(KEY_A.decode(), blob)
        self.assertNotIn(TOKEN_AB.decode(), blob)
        self.assertNotIn(str(self.root_a / "config" / "federation" / "keys" / "a-1.key"), blob)

        receiver_root(self.root_b, a_status="revoked")
        summary_b = transport.status_summary(self.root_b)
        self.assertEqual(summary_b["local_key_id"], "b-1")
        self.assertTrue(summary_b["local_key_active"])
        self.assertIn("revoked", [k["status"] for k in summary_b["keys"]])

    def test_export_selectors_and_write_failure(self):
        with self.assertRaises(transport.TransportError):
            transport.export_and_push(self.root_a, PEER_B)
        for kwargs in (
            {"domain": "bogus"},
            {"source": ""},
            {"category": "  "},
            {"since": "not-a-date"},
            {"all_public": True, "domain": "bogus"},
        ):
            with self.assertRaises(transport.TransportError, msg=repr(kwargs)):
                transport.export_and_push(self.root_a, PEER_B, **kwargs)
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            narrow = transport.export_and_push(
                self.root_a,
                PEER_B,
                source="feed-source",
                since="2026-12-23",
                until="2026-12-23T23:59:59Z",
                domain="cyber",
                category="vuln",
                entity_type=["cve"],
                generated_at=CREATED,
            )
        self.assertEqual(narrow["count"], 1)
        self.assertEqual(narrow["status"], 200)


class FederationSyncCLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root_a = self.base / "root-a"
        self.root_b = self.base / "root-b"
        self.creds = make_creds(self.base)
        receiver_root(self.root_b)
        write_events(self.root_a, [make_event(id="pub-1")])
        self._server_cm = watchpost_server(self.root_b, self.creds)
        self.server, self.port = self._server_cm.__enter__()
        sender_root(self.root_a, f"http://127.0.0.1:{self.port}")

    def tearDown(self):
        self._server_cm.__exit__(None, None, None)
        self.tmp.cleanup()

    def test_push_and_status_cli(self):
        with contextlib.redirect_stderr(io.StringIO()):
            res = run_cli(["push", "--root", str(self.root_a), "--peer", PEER_B,
                           "--all-public", "--include-titles", "--entity-type", "cve",
                           "--timeout", "5"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("federation-sync: pushed 1 records to lab-b as a-1", res.stdout)
        self.assertIn("status=200", res.stdout)
        self.assertNotIn(TOKEN_AB.decode(), res.stdout + res.stderr)
        self.assertNotIn(KEY_A.decode(), res.stdout + res.stderr)

        res = run_cli(["status", "--root", str(self.root_a), "--json"])
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["local_peer"], PEER_A)
        self.assertEqual(data["local_key_id"], "a-1")
        self.assertTrue(data["local_key_active"])
        self.assertNotIn(TOKEN_AB.decode(), res.stdout + res.stderr)
        self.assertNotIn(KEY_A.decode(), res.stdout + res.stderr)

        res = run_cli(["status", "--root", str(self.root_a)])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("local_peer: lab-a", res.stdout)
        self.assertIn("local_key_active: true", res.stdout)
        self.assertNotIn(TOKEN_AB.decode(), res.stdout + res.stderr)

    def test_cli_clean_errors(self):
        res = run_cli(["push", "--root", str(self.root_a), "--peer", PEER_B])
        self.assertEqual(res.returncode, 1)
        self.assertTrue(res.stderr.startswith("federation-sync: error:"), res.stderr)
        self.assertIn("selector", res.stderr)
        self.assertNotIn("Traceback", res.stderr)
        self.assertNotIn(TOKEN_AB.decode(), res.stdout + res.stderr)

        res = run_cli(
            ["push", "--root", str(self.root_a), "--peer", PEER_B, "--all-public",
             "--timeout", "0.01"]
        )
        self.assertEqual(res.returncode, 1)
        self.assertTrue(res.stderr.startswith("federation-sync: error:"), res.stderr)
        self.assertNotIn("Traceback", res.stderr)

        missing_root = self.base / "empty-root"
        res = run_cli(["status", "--root", str(missing_root), "--json"])
        self.assertEqual(res.returncode, 0, res.stderr)
        status_data = json.loads(res.stdout)
        self.assertFalse(status_data["local_key_active"])

    def test_pull_cli_success_and_error(self):
        bundle = signed_bundle([make_event(id="pub-9")], peer=PEER_B, key_bytes=KEY_B, key_id="b-1")
        mode = {"kind": "ok"}

        def responder(handler, record):
            if mode["kind"] == "401":
                send_json(handler, 401, {"error": "no"})
                return
            send_json(handler, 200, bundle)

        root_c = self.base / "root-c"
        with stub_server(responder) as (stub, port):
            receiver_root(
                root_c,
                f"http://127.0.0.1:{port}",
                local_peer=PEER_A,
                local_key_id="a-1",
                peer_name=PEER_B,
                key_ids=("b-1",),
            )
            res = run_cli(
                ["pull", "--root", str(root_c), "--peer", PEER_B, "--timeout", "5"]
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("federation-sync: pulled 1 records from lab-b", res.stdout)
            self.assertIn("added=1", res.stdout)
            self.assertNotIn(TOKEN_AB.decode(), res.stdout + res.stderr)
            self.assertEqual(
                stub.requests[-1]["headers"]["authorization"],
                "Bearer " + TOKEN_AB.decode(),
            )
            mode["kind"] = "401"
            res = run_cli(
                ["pull", "--root", str(root_c), "--peer", PEER_B, "--timeout", "5"]
            )
            self.assertEqual(res.returncode, 1)
            self.assertTrue(res.stderr.startswith("federation-sync: error:"))
            self.assertIn("HTTP 401", res.stderr)
            self.assertNotIn("Traceback", res.stderr)
            self.assertNotIn(TOKEN_AB.decode(), res.stdout + res.stderr)
            self.assertEqual(stub.requests[-1]["method"], "GET")


if __name__ == "__main__":
    unittest.main()
