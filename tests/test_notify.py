"""Tests for push notifications: offline, deterministic, temp dirs only."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from watchpost.notify import (  # noqa: E402
    TRIGGERS,
    NotifyError,
    collect_alerts,
    deliver_alert,
    format_message,
    load_routes,
    load_state,
    prune_state,
    route_status,
    run_notify,
)

NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
NOW_ISO = "2026-12-23T12:00:00Z"

NTFY_ENV = {"WATCHPOST_NTFY_URL": "https://ntfy.test/topic",
            "WATCHPOST_NTFY_TOKEN": "t-sec3t"}
MATRIX_ENV = {"WATCHPOST_MATRIX_HOMESERVER": "https://matrix.test",
              "WATCHPOST_MATRIX_ROOM": "!ops:matrix.test",
              "WATCHPOST_MATRIX_TOKEN": "mx-sec3t"}
DISCORD_ENV = {"WATCHPOST_DISCORD_WEBHOOK": "https://discord.test/api/webhooks/1/abc"}
SLACK_ENV = {"WATCHPOST_SLACK_WEBHOOK": "https://slack.test/services/T000/B000/xxx"}


class FakeTransport:
    """Records requests; raises HTTP 500 for URLs containing fail fragments."""

    def __init__(self, fail_urls=()):
        self.calls = []
        self.fail_urls = tuple(fail_urls)

    def __call__(self, method, url, headers, data, timeout):
        self.calls.append({"method": method, "url": url, "headers": dict(headers),
                           "data": data, "timeout": timeout})
        if any(fragment in url for fragment in self.fail_urls):
            raise urllib.error.HTTPError(url, 500, "server blew up", {}, None)
        return 200, b"ok"


def kev_hit(event_id="CVE-2026-11002", minutes_ago=30, matches=None,
            impacted=None, affected=1, critical=0, depth=0, is_kev=True,
            ts=None):
    if matches is None:
        matches = [{"asset_id": "edge-gw-01", "name": "edge gateway",
                    "criticality": 5, "rule": "cpe_match", "confidence": 0.9}]
    if ts is None:
        ts = (NOW - timedelta(minutes=minutes_ago)).isoformat().replace("+00:00", "Z")
    return {
        "id": event_id,
        "title": "Edge appliance auth bypass",
        "ts": ts,
        "is_kev": is_kev,
        "matches": matches,
        "blast_radius": {
            "affected_count": affected,
            "critical_affected": critical,
            "max_depth": depth,
            "impacted": impacted or [],
        },
    }


def board_with(hit=None, assets=None, feeds=None, items=None):
    board = {"hits": [], "assets": assets or [], "feeds": feeds or [],
             "items": items or []}
    if hit is not None:
        board["hits"].append(hit)
        board["items"].append({"id": hit["id"], "priv": hit.get("_priv", False)})
    return board


class NotifyTestBase(unittest.TestCase):
    def setUp(self):
        handle = tempfile.TemporaryDirectory()
        self.addCleanup(handle.cleanup)
        self.root = Path(handle.name)

    def write_board(self, board):
        (self.root / "data").mkdir(parents=True, exist_ok=True)
        (self.root / "data" / "board.json").write_text(
            json.dumps(board), encoding="utf-8")

    def write_config(self, obj):
        (self.root / "feeds").mkdir(parents=True, exist_ok=True)
        text = obj if isinstance(obj, str) else json.dumps(obj)
        (self.root / "feeds" / "notify.json").write_text(text, encoding="utf-8")

    def state_path(self):
        return self.root / "data" / "notifications" / "state.json"

    def read_state(self):
        return json.loads(self.state_path().read_text(encoding="utf-8"))

    def run_notify(self, board, env=None, transport=None, dry_run=False,
                   now=NOW, config=None):
        self.write_board(board)
        if config is not None:
            self.write_config(config)
        return run_notify(self.root, now=now, dry_run=dry_run,
                          env=env if env is not None else {},
                          transport=transport or FakeTransport(),
                          config_path=self.root / "feeds" / "notify.json")


class TestRoutePayloads(NotifyTestBase):
    def test_ntfy_headers_and_body(self):
        transport = FakeTransport()
        result = self.run_notify(board_with(kev_hit()), env=NTFY_ENV,
                                 transport=transport)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(result["deliveries"]), 1)
        call = transport.calls[0]
        self.assertEqual(call["method"], "POST")
        self.assertEqual(call["url"], "https://ntfy.test/topic")
        self.assertEqual(call["headers"]["Title"], "Watchpost KEV match")
        self.assertEqual(call["headers"]["Priority"], "5")
        self.assertEqual(call["headers"]["Authorization"], "Bearer t-sec3t")
        body = call["data"].decode("utf-8")
        self.assertIn("KEV match: Edge appliance auth bypass", body)
        self.assertIn("CVE-2026-11002", body)
        self.assertIn("edge-gw-01", body)
        self.assertIn("criticality 5", body)
        self.assertIn("rule cpe_match", body)
        self.assertIn("confidence 0.9", body)
        self.assertIn("Blast radius: 1 assets affected", body)
        state = self.read_state()
        self.assertIn("new_kev_match:CVE-2026-11002:", next(iter(state["sent"])))
        self.assertIn("env-ntfy", state["sent"][next(iter(state["sent"]))])

    def test_ntfy_priority_four_without_critical_match(self):
        transport = FakeTransport()
        hit = kev_hit(matches=[{"asset_id": "lab-01", "name": "lab",
                                "criticality": 2, "rule": "package_match",
                                "confidence": 0.75}])
        self.run_notify(board_with(hit), env=NTFY_ENV, transport=transport)
        self.assertEqual(transport.calls[0]["headers"]["Priority"], "4")

    def test_discord_payload(self):
        transport = FakeTransport()
        result = self.run_notify(board_with(kev_hit()), env=DISCORD_ENV,
                                 transport=transport)
        self.assertEqual(len(result["deliveries"]), 1)
        call = transport.calls[0]
        self.assertEqual(call["url"], "https://discord.test/api/webhooks/1/abc")
        self.assertEqual(call["headers"]["Content-Type"], "application/json")
        payload = json.loads(call["data"].decode("utf-8"))
        self.assertIn("content", payload)
        self.assertLessEqual(len(payload["content"]), 2000)
        self.assertIn("KEV match", payload["content"])
        # Untrusted feed titles cannot ping anyone: mentions are not parsed.
        self.assertEqual(payload["allowed_mentions"], {"parse": []})

    def test_slack_payload(self):
        transport = FakeTransport()
        self.run_notify(board_with(kev_hit()), env=SLACK_ENV, transport=transport)
        call = transport.calls[0]
        self.assertEqual(call["url"], "https://slack.test/services/T000/B000/xxx")
        payload = json.loads(call["data"].decode("utf-8"))
        self.assertIn("text", payload)
        self.assertLessEqual(len(payload["text"]), 4000)

    def test_slack_escapes_mention_syntax(self):
        hit = kev_hit()
        hit["title"] = "R&D <!channel> <!here> @everyone <@U123>"
        transport = FakeTransport()
        self.run_notify(board_with(hit), env=SLACK_ENV, transport=transport)
        text = json.loads(transport.calls[0]["data"].decode("utf-8"))["text"]
        # Control characters are escaped; & in "R&D" becomes &amp;.
        self.assertIn("&amp;", text)
        self.assertIn("&lt;!channel&gt;", text)
        self.assertIn("&lt;!here&gt;", text)
        self.assertIn("&lt;@U123&gt;", text)
        # No raw mention syntax survives.
        self.assertNotIn("<!channel>", text)
        self.assertNotIn("<!here>", text)
        self.assertNotIn("<@U123>", text)
        self.assertLessEqual(len(text), 4000)

    def test_discord_blocks_mentions(self):
        hit = kev_hit()
        hit["title"] = "@everyone <!channel>"
        transport = FakeTransport()
        self.run_notify(board_with(hit), env=DISCORD_ENV, transport=transport)
        payload = json.loads(transport.calls[0]["data"].decode("utf-8"))
        # Text is kept verbatim; allowed_mentions stops it from pinging.
        self.assertEqual(payload["allowed_mentions"], {"parse": []})
        self.assertIn("@everyone", payload["content"])
        self.assertIn("<!channel>", payload["content"])

    def test_matrix_payload_and_txn(self):
        transport = FakeTransport()
        self.run_notify(board_with(kev_hit()), env=MATRIX_ENV, transport=transport)
        call = transport.calls[0]
        self.assertTrue(call["url"].startswith(
            "https://matrix.test/_matrix/client/v3/rooms/%21ops%3Amatrix.test"
            "/send/m.room.message/wp"))
        txn = call["url"].rsplit("/", 1)[-1]
        self.assertEqual(len(txn), 22)  # wp + 20 hex
        int(txn[2:], 16)  # raises if not hex
        self.assertEqual(call["headers"]["Authorization"], "Bearer mx-sec3t")
        self.assertEqual(call["headers"]["Content-Type"], "application/json")
        payload = json.loads(call["data"].decode("utf-8"))
        self.assertEqual(payload["msgtype"], "m.text")
        self.assertIn("KEV match", payload["body"])

    def test_matrix_txn_deterministic_per_alert(self):
        route = {"id": "mx", "kind": "matrix", "url_env": None,
                 "token_env": "WATCHPOST_MATRIX_TOKEN",
                 "homeserver_env": "WATCHPOST_MATRIX_HOMESERVER",
                 "room_env": "WATCHPOST_MATRIX_ROOM",
                 "events": list(TRIGGERS),
                 "enabled": True}
        alert = {"id": "new_kev_match:CVE-2026-11002:abc", "trigger": "new_kev_match",
                 "title": "Watchpost KEV match", "priority": 5,
                 "meta": {"event_id": "CVE-2026-11002", "title": "t", "ts": NOW_ISO,
                          "matches": [], "affected_count": 0, "critical_affected": 0,
                          "max_depth": 0, "top_impacted": []}}
        first = FakeTransport()
        second = FakeTransport()
        deliver_alert(route, alert, first, MATRIX_ENV)
        deliver_alert(route, alert, second, MATRIX_ENV)
        self.assertEqual(first.calls[0]["url"], second.calls[0]["url"])

    def test_discord_truncates_long_text(self):
        route = {"id": "dc", "kind": "discord", "url_env": "WATCHPOST_DISCORD_WEBHOOK",
                 "token_env": None, "homeserver_env": None, "room_env": None,
                 "events": ["new_kev_match"], "enabled": True}
        alert = {"id": "a", "trigger": "new_kev_match", "title": "t", "priority": 4,
                 "meta": {"event_id": "X", "title": "X" * 5000, "ts": NOW_ISO,
                          "matches": [], "affected_count": 0, "critical_affected": 0,
                          "max_depth": 0, "top_impacted": []}}
        transport = FakeTransport()
        deliver_alert(route, alert, transport, DISCORD_ENV)
        payload = json.loads(transport.calls[0]["data"].decode("utf-8"))
        self.assertLessEqual(len(payload["content"]), 2000)
        self.assertTrue(payload["content"].endswith("..."))


class TestConfig(NotifyTestBase):
    def test_autodetect_from_env(self):
        settings, routes, used = load_routes(None, {**NTFY_ENV, **MATRIX_ENV,
                                                    **DISCORD_ENV, **SLACK_ENV})
        self.assertIsNone(used)
        self.assertEqual([route["id"] for route in routes],
                         ["env-ntfy", "env-matrix", "env-discord", "env-slack"])
        self.assertEqual(settings["lookback_hours"], 168)
        self.assertEqual(settings["silent_minutes"], 360)

    def test_autodetect_partial_matrix_inactive(self):
        settings, routes, _ = load_routes(None, {
            "WATCHPOST_MATRIX_HOMESERVER": "https://matrix.test",
            "WATCHPOST_MATRIX_ROOM": "!ops:matrix.test",
        })
        self.assertEqual(len(routes), 1)
        status = route_status(
            routes[0], {"WATCHPOST_MATRIX_HOMESERVER": "https://matrix.test",
                        "WATCHPOST_MATRIX_ROOM": "!ops:matrix.test"})
        self.assertFalse(status["active"])
        self.assertEqual(status["missing"], ["WATCHPOST_MATRIX_TOKEN"])

    def test_missing_config_file_autodetects(self):
        settings, routes, used = load_routes(self.root / "feeds" / "notify.json",
                                             NTFY_ENV)
        self.assertIsNone(used)
        self.assertEqual(len(routes), 1)

    def test_config_file_loads(self):
        self.write_config({"routes": [{
            "id": "ops", "kind": "ntfy", "url_env": "MY_URL",
            "token_env": "MY_TOKEN", "events": ["feed_silent"], "enabled": True,
        }], "lookback_hours": 48, "silent_minutes": 120})
        settings, routes, used = load_routes(self.root / "feeds" / "notify.json", {})
        self.assertEqual(used, str(self.root / "feeds" / "notify.json"))
        self.assertEqual(settings["lookback_hours"], 48)
        self.assertEqual(settings["silent_minutes"], 120)
        self.assertEqual(routes[0]["id"], "ops")
        self.assertEqual(routes[0]["events"], ["feed_silent"])

    def test_custom_env_names_used_for_delivery(self):
        self.write_config({"routes": [{
            "id": "ops", "kind": "ntfy", "url_env": "MY_URL",
        }]})
        transport = FakeTransport()
        result = self.run_notify(board_with(kev_hit()),
                                 env={"MY_URL": "https://custom.test/t"},
                                 transport=transport)
        self.assertEqual(len(result["deliveries"]), 1)
        self.assertEqual(transport.calls[0]["url"], "https://custom.test/t")

    def test_invalid_configs_raise(self):
        cases = [
            {"routes": [], "extra": 1},
            {"routes": [{"id": "a", "kind": "ntfy", "url_env": "U", "bogus": 1}]},
            {"routes": [{"id": "a", "kind": "ntfy", "url_env": "U"},
                        {"id": "a", "kind": "slack", "url_env": "U"}]},
            {"routes": [{"id": "a", "kind": "pager", "url_env": "U"}]},
            {"routes": [{"id": "a", "kind": "ntfy", "url_env": "BAD NAME"}]},
            {"routes": [{"id": "a", "kind": "ntfy", "url_env": "U",
                         "events": ["nope"]} ]},
            {"routes": [{"id": "A", "kind": "ntfy", "url_env": "U"}]},
            {"routes": [{"id": "a", "kind": "ntfy"}]},
            {"routes": [{"id": "a", "kind": "ntfy", "url_env": "U",
                         "enabled": "yes"}]},
            {"routes": "nope"},
            {"routes": [], "lookback_hours": True},
            {"routes": [], "lookback_hours": 0},
            {"routes": [], "silent_minutes": 1.5},
            ["routes"],
            "not json",
        ]
        for case in cases:
            self.write_config(case)
            with self.assertRaises(NotifyError, msg=repr(case)):
                load_routes(self.root / "feeds" / "notify.json", {})

    def test_matrix_defaults(self):
        self.write_config({"routes": [{"id": "mx", "kind": "matrix"}]})
        _settings, routes, _used = load_routes(self.root / "feeds" / "notify.json", {})
        self.assertEqual(routes[0]["homeserver_env"], "WATCHPOST_MATRIX_HOMESERVER")
        self.assertEqual(routes[0]["room_env"], "WATCHPOST_MATRIX_ROOM")
        self.assertEqual(routes[0]["token_env"], "WATCHPOST_MATRIX_TOKEN")


class TestTriggers(NotifyTestBase):
    def test_kev_skips_private_nonkev_old_and_bad_ts(self):
        private = kev_hit("CVE-PRIV-1")
        private["_priv"] = True
        old = kev_hit("CVE-OLD-1", minutes_ago=200 * 60)
        bad_ts = kev_hit("CVE-BAD-1", ts="not-a-time")
        plain = kev_hit("CVE-PLAIN-1", is_kev=False)
        fresh = kev_hit("CVE-FRESH-1")
        board = board_with()
        board["hits"] = [private, old, bad_ts, plain, fresh]
        board["items"] = [{"id": hit["id"], "priv": hit.get("_priv", False)}
                          for hit in (private, old, bad_ts, plain, fresh)]
        result = self.run_notify(board, env=NTFY_ENV)
        self.assertEqual(len(result["alerts"]), 1)
        self.assertEqual(result["alerts"][0]["meta"]["event_id"], "CVE-FRESH-1")

    def test_lookback_configurable(self):
        old = kev_hit("CVE-OLD-1", minutes_ago=200 * 60)
        board = board_with(old)
        self.write_config({"routes": [{"id": "ops", "kind": "ntfy",
                                       "url_env": "WATCHPOST_NTFY_URL"}],
                           "lookback_hours": 336})
        result = self.run_notify(board, env=NTFY_ENV)
        self.assertEqual(len(result["alerts"]), 1)

    def test_stable_id_and_realert_on_new_assets(self):
        hit = kev_hit(matches=[{"asset_id": "a1", "name": "one", "criticality": 3,
                                "rule": "indicator_match", "confidence": 0.8}])
        first = self.run_notify(board_with(hit), env=NTFY_ENV)
        alert_id = first["alerts"][0]["id"]
        second = self.run_notify(board_with(hit), env=NTFY_ENV)
        self.assertEqual(len(second["deliveries"]), 0)
        self.assertEqual(len(second["skipped"]), 1)
        self.assertEqual(second["skipped"][0]["reason"], "already_sent")
        grown = kev_hit(matches=[
            {"asset_id": "a1", "name": "one", "criticality": 3,
             "rule": "indicator_match", "confidence": 0.8},
            {"asset_id": "a2", "name": "two", "criticality": 4,
             "rule": "cve_explicit", "confidence": 0.95},
        ])
        third = self.run_notify(board_with(grown), env=NTFY_ENV)
        self.assertEqual(len(third["deliveries"]), 1)
        self.assertNotEqual(third["alerts"][0]["id"], alert_id)
        state = self.read_state()
        self.assertEqual(len(state["sent"]), 2)

    def test_criticality_first_run_silent_then_change(self):
        assets = [{"id": "gw-01", "name": "gateway", "kind": "network",
                   "criticality": 3}]
        first = self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        self.assertEqual(first["alerts"], [])
        self.assertEqual(self.read_state()["asset_baseline"], {"gw-01": 3})
        assets[0]["criticality"] = 5
        second = self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        self.assertEqual(len(second["alerts"]), 1)
        alert = second["alerts"][0]
        self.assertEqual(alert["trigger"], "asset_criticality_changed")
        self.assertEqual(alert["meta"]["old"], 3)
        self.assertEqual(alert["meta"]["new"], 5)
        self.assertEqual(alert["priority"], 5)
        self.assertEqual(self.read_state()["asset_baseline"]["gw-01"], 5)

    def test_criticality_failure_keeps_old_baseline_and_retries(self):
        assets = [{"id": "gw-01", "name": "gateway", "kind": "network",
                   "criticality": 3}]
        self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        assets[0]["criticality"] = 5
        transport = FakeTransport(fail_urls=("ntfy.test",))
        failed = self.run_notify(board_with(assets=assets), env=NTFY_ENV,
                                 transport=transport)
        self.assertEqual(len(failed["failures"]), 1)
        self.assertEqual(self.read_state()["asset_baseline"]["gw-01"], 3)
        retried = self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        self.assertEqual(len(retried["deliveries"]), 1)
        self.assertEqual(self.read_state()["asset_baseline"]["gw-01"], 5)

    def test_criticality_two_routes_one_fails_retries_then_advances(self):
        self.write_config({"routes": [
            {"id": "route-a", "kind": "ntfy", "url_env": "URL_A"},
            {"id": "route-b", "kind": "ntfy", "url_env": "URL_B"},
        ]})
        env = {"URL_A": "https://alpha.test/t", "URL_B": "https://beta.test/t"}
        assets = [{"id": "gw-01", "name": "gateway", "kind": "network",
                   "criticality": 3}]
        self.run_notify(board_with(assets=assets), env=env)
        self.assertEqual(self.read_state()["asset_baseline"], {"gw-01": 3})
        assets[0]["criticality"] = 5
        # route-b fails, route-a delivers: the baseline must NOT advance yet.
        failing = FakeTransport(fail_urls=("beta.test",))
        second = self.run_notify(board_with(assets=assets), env=env,
                                 transport=failing)
        self.assertEqual(len(second["deliveries"]), 1)
        self.assertEqual(second["deliveries"][0]["route_id"], "route-a")
        self.assertEqual(len(second["failures"]), 1)
        self.assertEqual(second["failures"][0]["route_id"], "route-b")
        self.assertEqual(self.read_state()["asset_baseline"]["gw-01"], 3)
        # Retry: route-a is skipped (already sent), route-b is retried, then
        # the baseline advances.
        third = self.run_notify(board_with(assets=assets), env=env)
        self.assertEqual(len(third["skipped"]), 1)
        self.assertEqual(third["skipped"][0]["route_id"], "route-a")
        self.assertEqual(len(third["deliveries"]), 1)
        self.assertEqual(third["deliveries"][0]["route_id"], "route-b")
        self.assertEqual(self.read_state()["asset_baseline"]["gw-01"], 5)

    def test_criticality_no_subscribed_route_advances_silently(self):
        # Only a feed_silent route exists; the criticality change still
        # advances the baseline so the alert does not repeat forever.
        self.write_config({"routes": [
            {"id": "fs-only", "kind": "ntfy", "url_env": "URL_FS",
             "events": ["feed_silent"]},
        ]})
        env = {"URL_FS": "https://fs.test/t"}
        assets = [{"id": "gw-01", "name": "gateway", "kind": "network",
                   "criticality": 3}]
        self.run_notify(board_with(assets=assets), env=env)
        self.assertEqual(self.read_state()["asset_baseline"], {"gw-01": 3})
        assets[0]["criticality"] = 5
        second = self.run_notify(board_with(assets=assets), env=env)
        self.assertEqual(len(second["alerts"]), 1)
        self.assertEqual(second["alerts"][0]["trigger"],
                         "asset_criticality_changed")
        self.assertEqual(len(second["deliveries"]), 0)
        self.assertEqual(self.read_state()["asset_baseline"]["gw-01"], 5)
        third = self.run_notify(board_with(assets=assets), env=env)
        self.assertEqual(third["alerts"], [])

    def test_feed_silent_two_routes_one_fails_retries_then_activates(self):
        self.write_config({"routes": [
            {"id": "route-a", "kind": "ntfy", "url_env": "URL_A"},
            {"id": "route-b", "kind": "ntfy", "url_env": "URL_B"},
        ]})
        env = {"URL_A": "https://alpha.test/t", "URL_B": "https://beta.test/t"}
        feed = {"id": "kev", "name": "CISA KEV", "ageMin": 400}
        # route-b fails, route-a delivers: the feed must NOT activate yet.
        failing = FakeTransport(fail_urls=("beta.test",))
        first = self.run_notify(board_with(feeds=[feed]), env=env,
                                transport=failing)
        self.assertEqual(len(first["deliveries"]), 1)
        self.assertEqual(first["deliveries"][0]["route_id"], "route-a")
        self.assertEqual(len(first["failures"]), 1)
        self.assertEqual(first["failures"][0]["route_id"], "route-b")
        self.assertEqual(self.read_state()["silent_active"], [])
        # Retry: route-a skipped, route-b retried, then the feed activates.
        second = self.run_notify(board_with(feeds=[feed]), env=env)
        self.assertEqual(len(second["skipped"]), 1)
        self.assertEqual(second["skipped"][0]["route_id"], "route-a")
        self.assertEqual(len(second["deliveries"]), 1)
        self.assertEqual(second["deliveries"][0]["route_id"], "route-b")
        self.assertEqual(self.read_state()["silent_active"], ["kev"])

    def test_feed_silent_no_subscribed_route_activates_silently(self):
        # Only a new_kev_match route exists; the silent feed still activates
        # so the alert does not repeat forever.
        self.write_config({"routes": [
            {"id": "kev-only", "kind": "ntfy", "url_env": "URL_KEV",
             "events": ["new_kev_match"]},
        ]})
        env = {"URL_KEV": "https://kev.test/t"}
        feed = {"id": "rss", "name": "News", "ageMin": 400}
        first = self.run_notify(board_with(feeds=[feed]), env=env)
        self.assertEqual(len(first["alerts"]), 1)
        self.assertEqual(first["alerts"][0]["trigger"], "feed_silent")
        self.assertEqual(len(first["deliveries"]), 0)
        self.assertEqual(self.read_state()["silent_active"], ["rss"])
        second = self.run_notify(board_with(feeds=[feed]), env=env)
        self.assertEqual(second["alerts"], [])
        self.assertEqual(self.read_state()["silent_active"], ["rss"])

    def test_added_and_removed_assets_update_baseline_silently(self):
        assets = [{"id": "gw-01", "name": "gateway", "kind": "network",
                   "criticality": 3}]
        self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        assets.append({"id": "db-01", "name": "database", "kind": "server",
                       "criticality": 4})
        second = self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        self.assertEqual(second["alerts"], [])
        self.assertEqual(self.read_state()["asset_baseline"],
                         {"gw-01": 3, "db-01": 4})
        assets.pop()
        third = self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        self.assertEqual(third["alerts"], [])
        self.assertEqual(self.read_state()["asset_baseline"], {"gw-01": 3})

    def test_feed_silent_once_then_recovery_then_realert(self):
        feed = {"id": "kev", "name": "CISA KEV", "ageMin": 400}
        first = self.run_notify(board_with(feeds=[feed]), env=NTFY_ENV)
        self.assertEqual(len(first["alerts"]), 1)
        self.assertEqual(first["alerts"][0]["trigger"], "feed_silent")
        self.assertEqual(first["alerts"][0]["meta"]["threshold"], 360)
        self.assertEqual(self.read_state()["silent_active"], ["kev"])
        text = format_message(first["alerts"][0])
        self.assertIn("Last pull: 400 minutes ago", text)
        self.assertIn("Threshold: 360 minutes", text)
        second = self.run_notify(board_with(feeds=[feed]), env=NTFY_ENV)
        self.assertEqual(second["alerts"], [])
        self.assertEqual(len(second["deliveries"]), 0)
        self.assertEqual(self.read_state()["silent_active"], ["kev"])
        fresh = {"id": "kev", "name": "CISA KEV", "ageMin": 10}
        third = self.run_notify(board_with(feeds=[fresh]), env=NTFY_ENV)
        self.assertEqual(third["alerts"], [])
        self.assertEqual(self.read_state()["silent_active"], [])
        fourth = self.run_notify(board_with(feeds=[feed]), env=NTFY_ENV)
        self.assertEqual(len(fourth["deliveries"]), 1)

    def test_feed_never_pulled(self):
        feed = {"id": "rss", "name": "News", "ageMin": None}
        result = self.run_notify(board_with(feeds=[feed]), env=NTFY_ENV)
        self.assertEqual(len(result["alerts"]), 1)
        text = format_message(result["alerts"][0])
        self.assertIn("Last pull: never", text)

    def test_route_events_filter(self):
        self.write_config({"routes": [
            {"id": "ops-ntfy", "kind": "ntfy", "url_env": "WATCHPOST_NTFY_URL",
             "events": ["feed_silent"]},
            {"id": "ops-discord", "kind": "discord",
             "url_env": "WATCHPOST_DISCORD_WEBHOOK",
             "events": ["new_kev_match"]},
        ]})
        transport = FakeTransport()
        board = board_with(kev_hit(), feeds=[{"id": "kev", "name": "KEV",
                                              "ageMin": 400}])
        result = self.run_notify(board, env={**NTFY_ENV, **DISCORD_ENV},
                                 transport=transport)
        self.assertEqual(len(result["deliveries"]), 2)
        delivered_ids = {item["route_id"] for item in result["deliveries"]}
        self.assertEqual(delivered_ids, {"ops-ntfy", "ops-discord"})
        kinds = {call["url"].split("/")[2]: call for call in transport.calls}
        self.assertIn("ntfy.test", kinds)
        self.assertIn("discord.test", kinds)

    def test_collect_alerts_does_not_mutate_state(self):
        state = load_state(self.root / "missing.json")
        state["asset_baseline"]["gw-01"] = 3
        state["silent_active"] = ["kev"]
        board = board_with(
            assets=[{"id": "gw-01", "name": "gateway", "kind": "network",
                     "criticality": 4}],
            feeds=[{"id": "kev", "name": "KEV", "ageMin": 10}])
        before = json.dumps(state, sort_keys=True)
        collect_alerts(board, state, NOW,
                       {"lookback_hours": 168, "silent_minutes": 360})
        self.assertEqual(json.dumps(state, sort_keys=True), before)


class TestStateAndDelivery(NotifyTestBase):
    def test_dry_run_no_delivery_no_state(self):
        transport = FakeTransport()
        result = self.run_notify(board_with(kev_hit()), env=NTFY_ENV,
                                 transport=transport, dry_run=True)
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["dry_run"])
        self.assertEqual(transport.calls, [])
        self.assertEqual(len(result["alerts"]), 1)
        self.assertFalse(self.state_path().exists())

    def test_dry_run_without_routes_is_ok(self):
        result = self.run_notify(board_with(kev_hit()), env={}, dry_run=True)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["routes"], [])

    def test_no_active_routes_errors_without_state(self):
        result = self.run_notify(board_with(kev_hit()), env={})
        self.assertEqual(result["status"], "error")
        self.assertEqual(len(result["alerts"]), 1)
        self.assertFalse(self.state_path().exists())

    def test_corrupt_state_tolerated(self):
        (self.root / "data").mkdir(parents=True, exist_ok=True)
        (self.root / "data" / "board.json").write_text("{}", encoding="utf-8")
        state_dir = self.root / "data" / "notifications"
        state_dir.mkdir(parents=True, exist_ok=True)
        self.state_path().write_text("not json{{{", encoding="utf-8")
        result = run_notify(self.root, now=NOW, env=NTFY_ENV,
                            transport=FakeTransport())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.read_state()["version"], 1)

    def test_old_shape_state_tolerated(self):
        (self.root / "data").mkdir(parents=True, exist_ok=True)
        (self.root / "data" / "board.json").write_text("{}", encoding="utf-8")
        state_dir = self.root / "data" / "notifications"
        state_dir.mkdir(parents=True, exist_ok=True)
        self.state_path().write_text(
            json.dumps({"version": 0, "sent": "garbage", "asset_baseline": 7}),
            encoding="utf-8")
        result = run_notify(self.root, now=NOW, env=NTFY_ENV,
                            transport=FakeTransport())
        self.assertEqual(result["status"], "ok")
        state = self.read_state()
        self.assertEqual(state["sent"], {})
        self.assertEqual(state["asset_baseline"], {})

    def test_prune_removes_old_sent_entries(self):
        state = {
            "version": 1,
            "sent": {
                "old": {"env-ntfy": "2026-09-01T00:00:00Z"},
                "recent": {"env-ntfy": "2026-12-22T00:00:00Z"},
                "mixed": {"env-ntfy": "2026-09-01T00:00:00Z",
                          "env-discord": "2026-12-22T00:00:00Z"},
            },
            "asset_baseline": {},
            "silent_active": [],
            "asset_names": {},
        }
        pruned = prune_state(state, NOW)
        self.assertNotIn("old", pruned["sent"])
        self.assertIn("recent", pruned["sent"])
        self.assertEqual(pruned["sent"]["mixed"], {"env-discord": "2026-12-22T00:00:00Z"})
        self.assertEqual(sorted(state["sent"]), ["mixed", "old", "recent"])

    def test_pruned_entry_allows_realert(self):
        hit = kev_hit()
        first = self.run_notify(board_with(hit), env=NTFY_ENV)
        alert_id = first["alerts"][0]["id"]
        state = self.read_state()
        state["sent"][alert_id] = {"env-ntfy": "2026-09-01T00:00:00Z"}
        self.state_path().write_text(json.dumps(state), encoding="utf-8")
        second = self.run_notify(board_with(hit), env=NTFY_ENV)
        self.assertEqual(len(second["deliveries"]), 1)

    def test_per_route_dedupe_and_retry(self):
        env = {**NTFY_ENV, **DISCORD_ENV}
        transport = FakeTransport(fail_urls=("discord.test",))
        first = self.run_notify(board_with(kev_hit()), env=env, transport=transport)
        self.assertEqual(len(first["deliveries"]), 1)
        self.assertEqual(len(first["failures"]), 1)
        self.assertEqual(first["failures"][0]["route_id"], "env-discord")
        state = self.read_state()
        sent = next(iter(state["sent"].values()))
        self.assertEqual(list(sent), ["env-ntfy"])
        second = self.run_notify(board_with(kev_hit()), env=env)
        self.assertEqual(len(second["skipped"]), 1)
        self.assertEqual(second["skipped"][0]["route_id"], "env-ntfy")
        self.assertEqual(len(second["deliveries"]), 1)
        self.assertEqual(second["deliveries"][0]["route_id"], "env-discord")
        sent = next(iter(self.read_state()["sent"].values()))
        self.assertEqual(sorted(sent), ["env-discord", "env-ntfy"])

    def test_error_sanitized_no_secrets(self):
        def exploding_transport(method, url, headers, data, timeout):
            raise ValueError(f"connect to {url} failed with token t-sec3t")

        result = self.run_notify(board_with(kev_hit()), env=NTFY_ENV,
                                 transport=exploding_transport)
        self.assertEqual(len(result["failures"]), 1)
        self.assertEqual(result["failures"][0]["error"], "ValueError")
        blob = json.dumps(result)
        self.assertNotIn("t-sec3t", blob)
        self.assertNotIn("ntfy.test", blob)

    def test_http_error_status_recorded(self):
        transport = FakeTransport(fail_urls=("ntfy.test",))
        result = self.run_notify(board_with(kev_hit()), env=NTFY_ENV,
                                 transport=transport)
        self.assertEqual(result["failures"][0]["error"], "HTTPError:500")
        self.assertEqual(result["failures"][0]["status"], 500)

    def test_state_names_updated(self):
        assets = [{"id": "gw-01", "name": "gateway", "kind": "network",
                   "criticality": 3}]
        self.run_notify(board_with(assets=assets), env=NTFY_ENV)
        self.assertEqual(self.read_state()["asset_names"], {"gw-01": "gateway"})

    def test_missing_board_raises(self):
        with self.assertRaises(NotifyError):
            run_notify(self.root, now=NOW, env=NTFY_ENV)


class TestCli(NotifyTestBase):
    def _run_cli(self, *extra, env=None):
        cmd = [sys.executable, str(REPO / "tools" / "notify.py"),
               "--root", str(self.root), "--now", NOW_ISO, *extra]
        proc_env = {"PATH": os.defpath}
        if env:
            proc_env.update(env)
        return subprocess.run(cmd, capture_output=True, text=True, env=proc_env,
                              timeout=60)

    def test_cli_dry_run_json(self):
        self.write_board(board_with(kev_hit()))
        proc = self._run_cli("--dry-run", "--json", env=NTFY_ENV)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["schema"], "watchpost-notify/1")
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["dry_run"])
        self.assertEqual(len(result["routes"]), 1)
        route = result["routes"][0]
        self.assertEqual(route["id"], "env-ntfy")
        self.assertEqual(route["kind"], "ntfy")
        self.assertTrue(route["active"])
        self.assertEqual(route["events"],
                         ["new_kev_match", "asset_criticality_changed", "feed_silent"])
        self.assertEqual(len(result["alerts"]), 1)
        self.assertIn("state_path", result)
        self.assertNotIn("t-sec3t", proc.stdout)
        self.assertFalse(self.state_path().exists())

    def test_cli_no_routes_exit_one(self):
        self.write_board(board_with(kev_hit()))
        proc = self._run_cli("--json")
        self.assertEqual(proc.returncode, 1)
        result = json.loads(proc.stdout)
        self.assertEqual(result["status"], "error")
        self.assertFalse(self.state_path().exists())

    def test_cli_missing_board_exit_one(self):
        proc = self._run_cli("--dry-run")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("board file not found", proc.stderr)

    def test_cli_human_output(self):
        self.write_board(board_with(kev_hit()))
        proc = self._run_cli("--dry-run", env=NTFY_ENV)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("notify: config=env auto-detect routes=1 active=1", proc.stdout)
        self.assertIn("notify: route env-ntfy ntfy active", proc.stdout)
        self.assertIn("notify: alert new_kev_match:", proc.stdout)

    def test_cli_config_flag(self):
        self.write_board(board_with(kev_hit()))
        self.write_config({"routes": [{"id": "ops", "kind": "ntfy",
                                       "url_env": "MY_URL"}]})
        proc = self._run_cli("--dry-run", "--json", "--config",
                             str(self.root / "feeds" / "notify.json"),
                             env={"MY_URL": "https://custom.test/t"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = json.loads(proc.stdout)
        self.assertEqual(result["config_path"],
                         str(self.root / "feeds" / "notify.json"))
        self.assertTrue(result["routes"][0]["active"])


if __name__ == "__main__":
    unittest.main()
