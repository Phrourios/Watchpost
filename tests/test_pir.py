"""Offline deterministic tests for the PIR and Indicators & Warnings engine."""
from __future__ import annotations

import copy
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from watchpost.admiralty import (
    AdmiraltyError,
    load_admiralty,
    parse_admiralty_csv,
)
from watchpost.pir import (
    DOMAINS,
    PIR_CAVEAT,
    PirError,
    load_pir_config,
    parse_pir_config,
    pir_report,
    validate_pir_config,
)

REPO = Path(__file__).resolve().parent.parent
NOW = "2026-12-23T12:00:00Z"
PIR_CLI = REPO / "tools" / "pir.py"


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_json(path: Path, obj) -> None:
    write_text(path, json.dumps(obj))


def build_config(
    pirs,
    *,
    window_min=60,
    elevation_window=30,
    exposure_stale=120,
    verify_stale=60,
    stale_factor=2,
):
    return {
        "version": 1,
        "name": "Test PIRs",
        "window_min": window_min,
        "elevation": {"window_min": elevation_window},
        "silence": {
            "stale_factor": stale_factor,
            "exposure_stale_min": exposure_stale,
            "verify_stale_min": verify_stale,
        },
        "pirs": pirs,
    }


def indicator(
    ident,
    domain,
    kind,
    *,
    requires=None,
    title=None,
    **params,
):
    obj = {
        "id": ident,
        "domain": domain,
        "title": title or ident,
        "kind": kind,
    }
    if requires is not None:
        obj["requires"] = requires
    obj.update(params)
    return obj


def pir_config(ident, indicators, *, priority=1, title=None):
    return {
        "id": ident,
        "priority": priority,
        "title": title or ident,
        "question": f"Question for {ident}?",
        "sirs": [
            {
                "id": f"SIR-{ident}",
                "title": "SIR",
                "question": "Does the indicator trip?",
                "indicators": indicators,
            }
        ],
    }


def feed_row(feed_id, name=None, *, interval=15, health="ok", age_min=1):
    return {
        "id": feed_id,
        "name": name or feed_id.upper(),
        "cls": "MEDIA",
        "interval": interval,
        "ageMin": age_min,
        "new24": 0,
        "health": health,
        "latest": "",
        "pulls": "1",
        "up": "1",
    }


def service_row(name, *, state="UP", probe="TCP:22", ms=5):
    return {"name": name, "probe": probe, "ms": ms if state == "UP" else None,
            "state": state, "lat": [ms]}


def event_item(
    eid,
    ts,
    *,
    source=None,
    src="NEWS WIRE",
    dom="cyber",
    cat="vuln",
    title="Event title",
    tags=None,
    entities=None,
    hot=50,
    matched_assets=None,
    collector="rss",
):
    item = {
        "id": eid,
        "src": src,
        "cat": cat,
        "dom": dom,
        "title": title,
        "body": "",
        "ts": 0,
        "iso_ts": ts,
        "hot": hot,
        "confidence": 0.5,
        "classification": "OBSERVED",
        "tags": list(tags or []),
        "entities": list(entities or []),
        "actor": None,
        "ll": None,
        "priv": False,
        "prov": {"collector": collector, "run_id": "run-1",
                 "fetched_at": ts, "raw_ref": ""},
        "matched_assets": list(matched_assets or []),
    }
    if source is not None:
        item["source"] = source
    return item


def empty_exposure(**overrides):
    report = {
        "configured": False,
        "snapshot_id": "",
        "snapshot_at": "",
        "targets": {"domains": [], "ips": [], "asns": [], "certs": [], "endpoints": []},
        "http": {},
        "tls": {},
        "changes": [],
        "findings": [],
    }
    report.update(overrides)
    return report


def empty_verify(**overrides):
    report = {
        "configured": False,
        "run_id": "",
        "run_at": "",
        "targets": {"count": 0, "ids": []},
        "results": [],
        "changes": [],
        "findings": [],
    }
    report.update(overrides)
    return report


def base_board(
    *,
    now=NOW,
    feeds=None,
    services=None,
    items=None,
    exposure=None,
    verify=None,
):
    return {
        "schema": 0,
        "generated_at": now,
        "node": "TEST",
        "build": 1,
        "items": list(items or []),
        "feeds": list(feeds or []),
        "services": list(services or []),
        "exposure": exposure if exposure is not None else empty_exposure(),
        "verify": verify if verify is not None else empty_verify(),
    }


def health_line(
    collector,
    source,
    fetched_at,
    *,
    ok=True,
    result="ok",
    interval_min=5,
    check=None,
):
    line = {
        "v": 0,
        "kind": "health",
        "collector": collector,
        "source": source,
        "run_id": "run-1",
        "fetched_at": fetched_at,
        "ok": ok,
        "result": result,
        "duration_ms": 40,
        "interval_min": interval_min,
        "check": check,
    }
    return line


def write_health(root: Path, filename: str, lines: list) -> None:
    text = "".join(json.dumps(line, sort_keys=True) + "\n" for line in lines)
    write_text(root / "data" / "health" / filename, text)


def make_root(
    tmp,
    *,
    config=None,
    admiralty=None,
    board=None,
    health_rss=None,
    health_checks=None,
    checks_txt=None,
    feeds_txt=None,
) -> Path:
    root = Path(tmp)
    if config is not None:
        write_json(root / "feeds" / "pirs.json", config)
    if admiralty is not None:
        write_text(root / "feeds" / "admiralty.csv", admiralty)
    if board is not None:
        write_json(root / "data" / "board.json", board)
    if health_rss:
        write_health(root, "rss.jsonl", health_rss)
    if health_checks:
        write_health(root, "checks.jsonl", health_checks)
    if checks_txt is not None:
        write_text(root / "feeds" / "checks.txt", checks_txt)
    if feeds_txt is not None:
        write_text(root / "feeds" / "feeds.txt", feeds_txt)
    return root


def ind_by_id(report: dict, ident: str) -> dict:
    for pir in report["pirs"]:
        for sir in pir["sirs"]:
            for item in sir["indicators"]:
                if item["id"] == ident:
                    return item
    raise AssertionError(f"indicator not found: {ident}")


def pir_result(report: dict, ident: str) -> dict:
    for pir in report["pirs"]:
        if pir["id"] == ident:
            return pir
    raise AssertionError(f"PIR not found: {ident}")


ADMIRALTY_HEADER = "collector,source,reliability,credibility,note\n"


class AdmiraltyTests(unittest.TestCase):
    def test_lookup_explicit_wildcards_and_f6_default(self):
        table = parse_admiralty_csv(
            ADMIRALTY_HEADER
            + "rss,news,B,2,Wire feed\n"
            + "rss,*,C,3,Any rss source\n"
            + 'checks,mail-relay,A,1,"Direct probe, with comma"\n'
            + "*,special,A,1,Source wildcard\n",
            filename="feeds/admiralty.csv",
        )
        news = table.lookup("rss", "news")
        self.assertEqual(news.label, "B2")
        self.assertEqual(news.to_dict(), {
            "label": "B2", "reliability": "B", "credibility": "2",
            "graded": True, "note": "Wire feed",
        })
        other = table.lookup("rss", "patch")
        self.assertEqual((other.label, other.graded), ("C3", True))
        proxied = table.lookup("checks", "mail-relay")
        self.assertEqual((proxied.label, proxied.note), ("A1", "Direct probe, with comma"))
        wild_source = table.lookup("kev", "special")
        self.assertEqual((wild_source.label, wild_source.graded), ("A1", True))
        missing = table.lookup("misp", "feed-x")
        self.assertEqual(missing.to_dict(), {
            "label": "F6", "reliability": "F", "credibility": "6",
            "graded": False, "note": "",
        })
        self.assertEqual(table.lookup("", "news").label, "F6")

    def test_lookup_precedence(self):
        table = parse_admiralty_csv(
            ADMIRALTY_HEADER
            + "*,feedx,A,1,Source wildcard\n"
            + "rss,*,B,2,Collector wildcard\n"
            + "rss,feedx,C,3,Exact row\n"
            + "*,*,D,4,Global wildcard\n",
            filename="feeds/admiralty.csv",
        )
        self.assertEqual(table.lookup("rss", "feedx").label, "C3")
        self.assertEqual(table.lookup("kev", "feedx").label, "A1")
        self.assertEqual(table.lookup("rss", "other").label, "B2")
        self.assertEqual(table.lookup("misp", "other").label, "D4")
        no_global = parse_admiralty_csv(
            ADMIRALTY_HEADER + "rss,feedx,C,3,Exact row\n")
        self.assertEqual(no_global.lookup("misp", "other").label, "F6")
        self.assertEqual(len(no_global), 1)

    def test_empty_and_missing_mapping_are_ungraded(self):
        self.assertEqual(len(parse_admiralty_csv("# comment only\n\n")), 0)
        with tempfile.TemporaryDirectory() as tmp:
            table = load_admiralty(Path(tmp))
            self.assertEqual(len(table), 0)
            self.assertEqual(table.lookup("rss", "news").label, "F6")

    def test_invalid_mapping_errors(self):
        cases = [
            ("collector,source,reliability\n", "header must be"),
            (ADMIRALTY_HEADER + "rss,news,G,2,bad\n", ":2: reliability must be A-F"),
            (ADMIRALTY_HEADER + "rss,news,B,7,bad\n", ":2: credibility must be 1-6"),
            (ADMIRALTY_HEADER + "bad collector,news,B,2,bad\n", ":2: invalid collector"),
            (ADMIRALTY_HEADER + "rss,news,B,2\n", ":2: expected 5 fields, got 4"),
            (
                ADMIRALTY_HEADER + "rss,news,B,2,one\nrss,news,C,3,two\n",
                ":3: duplicate grade row for rss/news (first at line 2)",
            ),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(AdmiraltyError) as ctx:
                    parse_admiralty_csv(text, filename="feeds/admiralty.csv")
                self.assertIn("feeds/admiralty.csv", str(ctx.exception))
                self.assertIn(expected, str(ctx.exception))


class ConfigValidationTests(unittest.TestCase):
    def test_seed_files_validate_and_cover_all_domains(self):
        result = validate_pir_config(REPO)
        self.assertEqual(result, {
            "ok": True, "pirs": 5, "sirs": 7,
            "indicators": 14, "grade_rows": 5,
        })
        config = load_pir_config(REPO)
        self.assertEqual(config.window_min, 1440)
        self.assertEqual(config.elevation_window_min, 120)
        self.assertEqual(config.silence.stale_factor, 2)
        self.assertEqual(config.silence.exposure_stale_min, 1440)
        self.assertEqual(config.silence.verify_stale_min, 360)
        domains = {item.domain for item in config.indicators()}
        self.assertEqual(domains, set(DOMAINS))
        self.assertEqual(len(config.pirs), 5)
        for pir in config.pirs:
            self.assertIn(pir.priority, (1, 2, 3))
            self.assertTrue(pir.sirs)

    def test_valid_config_round_trip_defaults(self):
        raw = {
            "version": 1,
            "pirs": [pir_config(
                "PIR-1",
                [indicator("IND-1", "net", "service_down", requires=["checks-1"])],
            )],
        }
        config = parse_pir_config(json.dumps(raw))
        self.assertEqual(config.name, "Watchpost standing PIRs")
        self.assertEqual(config.window_min, 1440)
        self.assertEqual(config.elevation_window_min, 60)
        self.assertEqual(
            (config.silence.stale_factor, config.silence.exposure_stale_min,
             config.silence.verify_stale_min),
            (2, 1440, 360),
        )
        ind = next(config.indicators())
        self.assertEqual(ind.requires, ("checks-1",))
        self.assertEqual(ind.options, {})

    def test_invalid_configs_fail_with_clean_messages(self):
        valid = build_config([pir_config(
            "PIR-1",
            [indicator("IND-1", "cyber", "event_match", requires=["news"])],
        )])

        def mutated(fn):
            doc = copy.deepcopy(valid)
            fn(doc)
            return json.dumps(doc)

        cases = [
            ("{", "feeds/pirs.json: invalid JSON"),
            (mutated(lambda d: d.update(extra=1)), "unknown key(s): extra"),
            (mutated(lambda d: d.update(version=2)), "version: must be 1"),
            (
                mutated(lambda d: d["pirs"][0].update(priority=0)),
                "pirs[0].priority: must be an integer 1..5",
            ),
            (
                mutated(lambda d: d["pirs"][0]["sirs"][0]["indicators"][0].update(id="PIR-1")),
                "duplicate id: PIR-1",
            ),
            (
                mutated(lambda d: d["pirs"][0].update(sirs=[])),
                "pirs[0].sirs: must be a non-empty array",
            ),
            (
                mutated(lambda d: d["pirs"][0]["sirs"][0]["indicators"][0].update(kind="nope")),
                "kind: unknown indicator kind",
            ),
            (
                mutated(lambda d: d["pirs"][0]["sirs"][0]["indicators"][0].update(domain="verify")),
                "domain verify is not valid for kind event_match",
            ),
            (
                mutated(lambda d: d["pirs"][0]["sirs"][0]["indicators"][0].pop("requires")),
                "requires: must list at least one source id",
            ),
            (
                mutated(lambda d: d["pirs"][0]["sirs"][0]["indicators"][0].update(bogus=1)),
                "unknown key(s) for kind event_match: bogus",
            ),
            (
                mutated(lambda d: d["pirs"][0]["sirs"][0]["indicators"][0].update(
                    categories=["weird"])),
                "must be one of news, vuln, scene, raw",
            ),
            (
                mutated(lambda d: d["pirs"][0]["sirs"][0]["indicators"][0].update(
                    min_count=True)),
                "must be an integer 1..1000",
            ),
        ]
        for text, expected in cases:
            with self.subTest(expected=expected):
                with self.assertRaises(PirError) as ctx:
                    parse_pir_config(text, filename="feeds/pirs.json")
                self.assertIn(expected, str(ctx.exception))


class EvaluationTests(unittest.TestCase):
    def test_event_match_yes_no_unknown_and_time_window(self):
        admiralty = (
            ADMIRALTY_HEADER
            + "rss,news,B,2,Wire feed\n"
            + "rss,*,C,3,Any rss source\n"
        )
        config = build_config([pir_config(
            "PIR-1",
            [indicator(
                "IND-1", "cyber", "event_match",
                requires=["news"], domains=["cyber"], window_min=60,
            )],
        )])
        feeds = [feed_row("news", "NEWS WIRE", interval=15)]
        matching_event = event_item(
            "evt-1", "2026-12-23T11:30:00Z", matched_assets=["vpn-hub"])
        old_event = event_item("evt-old", "2026-12-23T10:00:00Z")
        geo_event = event_item("evt-geo", "2026-12-23T11:30:00Z", dom="geo")
        fresh_health = [health_line("rss", "news", "2026-12-23T11:59:00Z", interval_min=15)]
        stale_health = [health_line("rss", "news", "2026-12-23T10:00:00Z", interval_min=15)]

        cases = [
            ("yes", [matching_event], fresh_health, "YES"),
            ("outside-window", [old_event], fresh_health, "NO"),
            ("stale-source", [geo_event], stale_health, "UNKNOWN"),
        ]
        for label, items, health, expected in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = make_root(
                    tmp,
                    config=config,
                    admiralty=admiralty,
                    board=base_board(feeds=feeds, items=items),
                    health_rss=health,
                )
                report = pir_report(root, now=NOW)
                ind = ind_by_id(report, "IND-1")
                pir = pir_result(report, "PIR-1")
                self.assertEqual(ind["status"], expected)
                self.assertEqual(pir["status"], expected)
                self.assertEqual(pir["checked_at"], NOW)
                self.assertEqual(report["caveat"], PIR_CAVEAT)
                if expected == "YES":
                    self.assertEqual(ind["evidence"][0]["id"], "evt-1")
                    self.assertEqual(ind["evidence"][0]["type"], "event")
                    self.assertEqual(ind["evidence"][0]["source"], "news")
                    self.assertEqual(ind["evidence"][0]["collector"], "rss")
                    self.assertEqual(ind["evidence"][0]["grade"]["label"], "B2")
                    self.assertEqual(ind["evidence"][0]["assets"], ["vpn-hub"])
                    self.assertEqual(ind["grade"]["label"], "B2")
                    self.assertEqual(pir["supporting"], ["IND-1"])
                    self.assertEqual(pir["grade"]["label"], "B2")
                    self.assertEqual(ind["collection_gaps"], [])
                elif expected == "NO":
                    self.assertEqual(ind["evidence"], [])
                    self.assertEqual(ind["collection_gaps"], [])
                    self.assertEqual(
                        ind["detail"], "no matching events in the last 60 min")
                    self.assertEqual(ind["grade"]["label"], "B2")
                else:
                    self.assertEqual(ind["evidence"], [])
                    self.assertEqual(len(ind["collection_gaps"]), 1)
                    gap = ind["collection_gaps"][0]
                    self.assertEqual(gap["source"], "news")
                    self.assertEqual(gap["reason"], "stale")
                    self.assertEqual(gap["state"], "stale")
                    self.assertEqual(gap["last_seen"], "2026-12-23T10:00:00Z")
                    self.assertEqual(gap["threshold_min"], 30)
                    self.assertEqual(ind["grade"]["label"], "B2")
                    self.assertEqual(pir["supporting"], [])
                    self.assertIn("collection gaps: news", pir["evidence_line"])

    def test_missing_source_is_unknown_not_no(self):
        config = build_config([pir_config(
            "PIR-1",
            [indicator("IND-1", "cyber", "event_match", requires=["ghost"])],
        )])
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, config=config, board=base_board())
            report = pir_report(root, now=NOW)
            ind = ind_by_id(report, "IND-1")
            self.assertEqual(ind["status"], "UNKNOWN")
            self.assertEqual(pir_result(report, "PIR-1")["status"], "UNKNOWN")
            gap = ind["collection_gaps"][0]
            self.assertEqual((gap["source"], gap["state"], gap["reason"]),
                             ("ghost", "missing", "missing"))

    def test_service_down_and_feed_silence_alerts(self):
        admiralty = (
            ADMIRALTY_HEADER
            + "rss,*,C,3,Any rss source\n"
            + "checks,*,B,3,Direct probe\n"
        )
        config = build_config([
            pir_config("PIR-SVC", [
                indicator(
                    "IND-SVC", "net", "service_down",
                    requires=["mail-relay"], services=["mail-relay"],
                ),
            ], priority=1),
            pir_config("PIR-FEED", [
                indicator("IND-FEED", "feed_health", "feed_silent"),
            ], priority=2),
        ])
        feeds = [
            feed_row("news", interval=15, health="ok", age_min=5),
            feed_row("adv", interval=60, health="err", age_min=180),
        ]
        services = [service_row("mail-relay", state="DOWN", probe="TCP:587")]
        health_rss = [
            health_line("rss", "news", "2026-12-23T11:55:00Z", interval_min=15),
            health_line("rss", "adv", "2026-12-23T09:00:00Z", interval_min=60),
        ]
        health_checks = [health_line(
            "checks", "mail-relay", "2026-12-23T11:59:00Z",
            ok=False, result="down", interval_min=5,
            check={"probe": "TCP", "state": "DOWN", "ms": None},
        )]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=admiralty,
                board=base_board(feeds=feeds, services=services),
                health_rss=health_rss, health_checks=health_checks,
            )
            report = pir_report(root, now=NOW)
            svc = ind_by_id(report, "IND-SVC")
            self.assertEqual(svc["status"], "YES")
            self.assertEqual(svc["grade"]["label"], "B3")
            self.assertEqual(svc["evidence"][0]["id"], "mail-relay")
            self.assertEqual(svc["evidence"][0]["type"], "service")
            self.assertEqual(svc["evidence"][0]["ts"], "2026-12-23T11:59:00Z")
            self.assertEqual(pir_result(report, "PIR-SVC")["status"], "YES")

            feed = ind_by_id(report, "IND-FEED")
            self.assertEqual(feed["status"], "YES")
            self.assertEqual([ref["id"] for ref in feed["evidence"]], ["adv"])
            self.assertEqual(feed["evidence"][0]["grade"]["label"], "C3")
            self.assertEqual(feed["evidence"][0]["state"], "stale")
            self.assertEqual(pir_result(report, "PIR-FEED")["status"], "YES")

            self.assertEqual(len(report["alerts"]), 1)
            alert = report["alerts"][0]
            self.assertEqual(alert["kind"], "SENSOR_SILENT")
            self.assertEqual(alert["status"], "UNKNOWN")
            self.assertEqual(alert["classification"], "INFERRED")
            self.assertEqual(
                (alert["source_type"], alert["source"], alert["state"]),
                ("feed", "adv", "stale"),
            )
            self.assertEqual(alert["last_seen"], "2026-12-23T09:00:00Z")
            self.assertEqual(alert["age_min"], 180)
            self.assertEqual(alert["threshold_min"], 120)
            self.assertEqual(alert["grade"]["label"], "C3")

    def test_offline_feed_uses_last_successful_seen(self):
        admiralty = ADMIRALTY_HEADER + "rss,*,C,3,Any rss source\n"
        config = build_config([pir_config(
            "PIR-1",
            [indicator("IND-1", "cyber", "event_match", requires=["news"])],
        )])
        board = base_board(
            feeds=[feed_row("news", interval=15, health="err", age_min=None)])
        health = [
            health_line("rss", "news", "2026-12-23T11:40:00Z", interval_min=15),
            health_line(
                "rss", "news", "2026-12-23T11:58:00Z",
                ok=False, result="error", interval_min=15),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=admiralty, board=board,
                health_rss=health,
            )
            report = pir_report(root, now=NOW)
            ind = ind_by_id(report, "IND-1")
            self.assertEqual(ind["status"], "UNKNOWN")
            gap = ind["collection_gaps"][0]
            self.assertEqual((gap["state"], gap["last_seen"]), ("offline", "2026-12-23T11:40:00Z"))
            alert = report["alerts"][0]
            self.assertEqual(alert["source"], "news")
            self.assertEqual(alert["state"], "offline")
            self.assertEqual(alert["last_seen"], "2026-12-23T11:40:00Z")

    def test_stale_check_makes_service_indicator_unknown(self):
        admiralty = ADMIRALTY_HEADER + "checks,*,B,3,Direct probe\n"
        config = build_config([pir_config(
            "PIR-1",
            [indicator(
                "IND-1", "net", "service_down",
                requires=["mail-relay"], services=["mail-relay"],
            )],
        )])
        board = base_board(services=[service_row("mail-relay", state="UP")])
        health_checks = [health_line(
            "checks", "mail-relay", "2026-12-23T11:00:00Z",
            interval_min=5, check={"probe": "TCP", "state": "UP", "ms": 4},
        )]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=admiralty, board=board,
                health_checks=health_checks,
            )
            report = pir_report(root, now=NOW)
            ind = ind_by_id(report, "IND-1")
            self.assertEqual(ind["status"], "UNKNOWN")
            self.assertEqual(pir_result(report, "PIR-1")["status"], "UNKNOWN")
            gap = ind["collection_gaps"][0]
            self.assertEqual((gap["source"], gap["state"]), ("mail-relay", "stale"))
            alert = report["alerts"][0]
            self.assertEqual((alert["source_type"], alert["source"], alert["state"]),
                             ("check", "mail-relay", "stale"))
            self.assertEqual(alert["last_seen"], "2026-12-23T11:00:00Z")
            self.assertEqual(alert["threshold_min"], 10)

    def test_verify_and_exposure_indicators(self):
        admiralty = (
            ADMIRALTY_HEADER
            + "exposure,*,B,3,Observed surface\n"
            + "verify,*,B,3,Direct probe\n"
        )
        config = build_config([pir_config(
            "PIR-1",
            [
                indicator("IND-VR", "verify", "verify_reachability", requires=["verify"]),
                indicator(
                    "IND-VTLS", "verify", "verify_tls_status",
                    requires=["verify"], statuses=["expired", "expiring"],
                ),
                indicator(
                    "IND-VF", "verify", "verify_finding",
                    requires=["verify"], levels=["warning"],
                ),
                indicator(
                    "IND-EC", "exposure", "exposure_change",
                    requires=["exposure"], types=["ct_new"],
                ),
                indicator(
                    "IND-EF", "exposure", "exposure_finding",
                    requires=["exposure"], ids=["cert_expired"],
                ),
            ],
        )])
        verify = empty_verify(
            configured=True,
            run_id="VER-abc",
            run_at="2026-12-23T11:55:00Z",
            targets={"count": 1, "ids": ["portal-web"]},
            results=[{
                "target_id": "portal-web",
                "host": "portal.example.invalid",
                "ports": [{"port": 443, "state": "closed", "detail": ""}],
                "tls": {"port": 443, "status": "expiring", "fingerprint": "",
                        "issuer": "", "not_after": None, "days_remaining": 12,
                        "error": ""},
                "http": [{"url": "https://portal.example.invalid/", "status": 200,
                          "headers": {}, "set_cookie_insecure": False, "error": ""}],
            }],
            findings=[{"level": "warning", "target": "portal-web",
                       "detail": "certificate expires in 12 day(s) (threshold 30)"}],
        )
        exposure = empty_exposure(
            configured=True,
            snapshot_id="EXP-1",
            snapshot_at="2026-12-23T11:50:00Z",
            targets={"domains": [], "ips": [], "asns": [],
                     "certs": ["legacy-tls"], "endpoints": ["portal-web"]},
            tls={"legacy-tls": {"host": "legacy.example.invalid", "port": 443,
                                "status": "expired", "days_remaining": -2,
                                "error": None}},
            changes=[{"type": "ct_new", "level": "info",
                      "target": "portal.example.invalid",
                      "detail": "new certificate"}],
            findings=[{"id": "cert_expired", "level": "critical",
                       "target": "legacy-tls", "detail": "Certificate expired"}],
        )
        board = base_board(exposure=exposure, verify=verify)
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, config=config, admiralty=admiralty, board=board)
            report = pir_report(root, now=NOW)
            self.assertEqual(ind_by_id(report, "IND-VR")["status"], "NO")
            vtls = ind_by_id(report, "IND-VTLS")
            self.assertEqual(vtls["status"], "YES")
            self.assertEqual(vtls["evidence"][0]["id"], "VER-abc")
            self.assertEqual(vtls["evidence"][0]["status"], "expiring")
            self.assertEqual(vtls["evidence"][0]["grade"]["label"], "B3")
            vf = ind_by_id(report, "IND-VF")
            self.assertEqual(vf["status"], "YES")
            self.assertEqual(vf["evidence"][0]["ts"], "2026-12-23T11:55:00Z")
            ec = ind_by_id(report, "IND-EC")
            self.assertEqual(ec["status"], "YES")
            self.assertEqual(ec["evidence"][0]["id"], "EXP-1")
            self.assertEqual(ec["evidence"][0]["grade"]["label"], "B3")
            ef = ind_by_id(report, "IND-EF")
            self.assertEqual(ef["status"], "YES")
            self.assertEqual(ef["evidence"][0]["finding"], "cert_expired")
            self.assertEqual(pir_result(report, "PIR-1")["status"], "YES")
            self.assertEqual(report["alerts"], [])

    def test_exposure_target_typo_is_unknown(self):
        config = build_config([pir_config(
            "PIR-1",
            [indicator(
                "IND-1", "exposure", "exposure_finding",
                requires=["exposure"], targets=["missing-target"],
                ids=["cert_expired"],
            )],
        )])
        exposure = empty_exposure(
            configured=True,
            snapshot_id="EXP-1",
            snapshot_at="2026-12-23T11:50:00Z",
            targets={"domains": [], "ips": [], "asns": [],
                     "certs": ["legacy-tls"], "endpoints": []},
            findings=[{"id": "cert_expired", "level": "critical",
                       "target": "legacy-tls", "detail": "Certificate expired"}],
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, config=config, board=base_board(exposure=exposure))
            report = pir_report(root, now=NOW)
            ind = ind_by_id(report, "IND-1")
            self.assertEqual(ind["status"], "UNKNOWN")
            self.assertTrue(any(gap["reason"] == "no_data"
                                for gap in ind["collection_gaps"]))

    def test_unconfigured_collectors_are_unknown(self):
        admiralty = (
            ADMIRALTY_HEADER
            + "exposure,*,B,3,Observed surface\n"
            + "verify,*,B,3,Direct probe\n"
        )
        config = build_config([pir_config(
            "PIR-1",
            [
                indicator("IND-V", "verify", "verify_reachability", requires=["verify"]),
                indicator("IND-E", "exposure", "exposure_change", requires=["exposure"]),
            ],
        )])
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=admiralty, board=base_board())
            report = pir_report(root, now=NOW)
            for ident in ("IND-V", "IND-E"):
                ind = ind_by_id(report, ident)
                self.assertEqual(ind["status"], "UNKNOWN")
                self.assertEqual(ind["collection_gaps"][0]["state"], "unconfigured")
            self.assertEqual(report["alerts"], [])

    def test_seed_config_on_empty_board_gives_unknown_never_no(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, board=base_board())
            write_text(root / "feeds" / "pirs.json",
                       (REPO / "feeds" / "pirs.json").read_text(encoding="utf-8"))
            write_text(root / "feeds" / "admiralty.csv",
                       (REPO / "feeds" / "admiralty.csv").read_text(encoding="utf-8"))
            report = pir_report(root, now=NOW)
            self.assertEqual(report["summary"]["pirs"], 5)
            self.assertEqual(report["summary"]["unknown"], 5)
            self.assertEqual(report["summary"]["yes"], 0)
            self.assertEqual(report["summary"]["no"], 0)
            self.assertEqual(report["alerts"], [])
            for pir in report["pirs"]:
                self.assertEqual(pir["status"], "UNKNOWN")
                self.assertEqual(pir["supporting"], [])
                self.assertTrue(pir["collection_gaps"])

    def test_missing_grade_mapping_defaults_to_f6(self):
        config = build_config([pir_config(
            "PIR-1",
            [indicator(
                "IND-1", "cyber", "event_match",
                requires=["news"], domains=["cyber"], window_min=60,
            )],
        )])
        board = base_board(
            feeds=[feed_row("news", "NEWS WIRE", interval=15)],
            items=[event_item("evt-1", "2026-12-23T11:30:00Z")],
        )
        health = [health_line("rss", "news", "2026-12-23T11:59:00Z", interval_min=15)]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, config=config, board=board, health_rss=health)
            report = pir_report(root, now=NOW)
            ind = ind_by_id(report, "IND-1")
            self.assertEqual(ind["status"], "YES")
            self.assertEqual(ind["evidence"][0]["grade"], {
                "label": "F6", "reliability": "F", "credibility": "6",
                "graded": False, "note": "",
            })
            self.assertEqual(ind["grade"]["label"], "F6")

    def test_pir_report_sorts_by_priority_then_id(self):
        config = build_config([
            pir_config("PIR-B", [
                indicator("IND-B", "feed_health", "feed_silent"),
            ], priority=2),
            pir_config("PIR-A", [
                indicator("IND-A", "feed_health", "feed_silent"),
            ], priority=1),
        ])
        board = base_board(feeds=[feed_row("news", interval=15)])
        health = [health_line("rss", "news", "2026-12-23T11:59:00Z", interval_min=15)]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, config=config, board=board, health_rss=health)
            report = pir_report(root, now=NOW)
            self.assertEqual([pir["id"] for pir in report["pirs"]], ["PIR-A", "PIR-B"])


class ElevationTests(unittest.TestCase):
    ADMIRALTY = (
        ADMIRALTY_HEADER
        + "checks,*,B,3,Direct probe\n"
        + "verify,*,B,3,Direct probe\n"
        + "rss,*,C,3,RSS\n"
    )

    def _verify(self, run_at):
        return empty_verify(
            configured=True,
            run_id="VER-1",
            run_at=run_at,
            targets={"count": 1, "ids": ["portal-web"]},
            results=[{
                "target_id": "portal-web",
                "host": "portal.example.invalid",
                "ports": [],
                "tls": {"port": 443, "status": "expiring", "fingerprint": "",
                        "issuer": "", "not_after": None, "days_remaining": 10,
                        "error": ""},
                "http": [],
            }],
        )

    def _root(self, tmp, indicators, *, elevation_window=30, verify_stale=60,
              verify_run_at="2026-12-23T11:55:00Z"):
        config = build_config(
            [pir_config("PIR-1", indicators)],
            elevation_window=elevation_window,
            verify_stale=verify_stale,
        )
        board = base_board(
            feeds=[feed_row("news", "NEWS WIRE", interval=15)],
            services=[service_row("mail-relay", state="DOWN", probe="TCP:587")],
            items=[event_item("evt-net", "2026-12-23T11:58:00Z", dom="net")],
            verify=self._verify(verify_run_at),
        )
        health_rss = [health_line("rss", "news", "2026-12-23T11:59:00Z", interval_min=15)]
        health_checks = [health_line(
            "checks", "mail-relay", "2026-12-23T11:59:00Z",
            ok=False, result="down", interval_min=5,
            check={"probe": "TCP", "state": "DOWN", "ms": None},
        )]
        return make_root(
            tmp, config=config, admiralty=self.ADMIRALTY, board=board,
            health_rss=health_rss, health_checks=health_checks,
        )

    def test_two_domains_within_window_elevate(self):
        indicators = [
            indicator(
                "IND-NET", "net", "service_down",
                requires=["mail-relay"], services=["mail-relay"],
            ),
            indicator(
                "IND-VER", "verify", "verify_tls_status",
                requires=["verify"], statuses=["expiring"],
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, indicators)
            report = pir_report(root, now=NOW)
            self.assertEqual(len(report["elevations"]), 1)
            elevation = report["elevations"][0]
            self.assertRegex(elevation["id"], r"^ELV-[0-9a-f]{12}$")
            self.assertEqual(elevation["classification"], "CORRELATED")
            self.assertEqual(elevation["domains"], ["net", "verify"])
            self.assertEqual(elevation["indicator_ids"], ["IND-NET", "IND-VER"])
            self.assertEqual(elevation["pir_ids"], ["PIR-1"])
            self.assertEqual(elevation["window_min"], 30)
            self.assertEqual(
                elevation["first_at"], "2026-12-23T11:55:00Z")
            self.assertEqual(
                elevation["last_at"], "2026-12-23T11:59:00Z")
            basis = elevation["basis"]
            self.assertEqual([row["indicator_id"] for row in basis],
                             ["IND-VER", "IND-NET"])
            self.assertEqual(basis[0]["grade"]["label"], "B3")
            self.assertEqual(basis[1]["evidence"][0]["id"], "mail-relay")
            pir = pir_result(report, "PIR-1")
            self.assertTrue(pir["elevated"])
            self.assertEqual(pir["elevation_ids"], [elevation["id"]])

    def test_single_indicator_not_elevated(self):
        indicators = [
            indicator(
                "IND-NET", "net", "service_down",
                requires=["mail-relay"], services=["mail-relay"],
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, indicators)
            report = pir_report(root, now=NOW)
            self.assertEqual(report["elevations"], [])
            self.assertFalse(pir_result(report, "PIR-1")["elevated"])
            self.assertEqual(pir_result(report, "PIR-1")["elevation_ids"], [])

    def test_same_domain_indicators_not_elevated(self):
        indicators = [
            indicator(
                "IND-NET-1", "net", "service_down",
                requires=["mail-relay"], services=["mail-relay"],
            ),
            indicator(
                "IND-NET-2", "net", "service_down",
                requires=["mail-relay"], services=["mail-relay"],
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, indicators)
            report = pir_report(root, now=NOW)
            self.assertEqual(ind_by_id(report, "IND-NET-1")["status"], "YES")
            self.assertEqual(ind_by_id(report, "IND-NET-2")["status"], "YES")
            self.assertEqual(report["elevations"], [])

    def test_elevation_respects_window(self):
        indicators = [
            indicator(
                "IND-NET", "net", "service_down",
                requires=["mail-relay"], services=["mail-relay"],
            ),
            indicator(
                "IND-VER", "verify", "verify_tls_status",
                requires=["verify"], statuses=["expiring"],
            ),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(
                tmp, indicators, elevation_window=30, verify_stale=180,
                verify_run_at="2026-12-23T10:30:00Z",
            )
            report = pir_report(root, now=NOW)
            self.assertEqual(ind_by_id(report, "IND-NET")["status"], "YES")
            self.assertEqual(ind_by_id(report, "IND-VER")["status"], "YES")
            self.assertEqual(report["elevations"], [])
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(
                tmp, indicators, elevation_window=120, verify_stale=180,
                verify_run_at="2026-12-23T10:30:00Z",
            )
            report = pir_report(root, now=NOW)
            self.assertEqual(len(report["elevations"]), 1)
            self.assertEqual(report["elevations"][0]["indicator_ids"],
                             ["IND-NET", "IND-VER"])


class DisagreementTests(unittest.TestCase):
    ADMIRALTY = (
        ADMIRALTY_HEADER
        + "checks,*,B,3,Direct probe\n"
        + "verify,*,B,3,Direct probe\n"
        + "exposure,*,B,3,Observed surface\n"
    )

    def test_check_up_vs_verify_unreachable(self):
        config = build_config([pir_config(
            "PIR-1",
            [indicator("IND-1", "verify", "verify_reachability", requires=["verify"])],
        )])
        verify = empty_verify(
            configured=True,
            run_id="VER-1",
            run_at="2026-12-23T11:55:00Z",
            targets={"count": 1, "ids": ["db-internal"]},
            results=[{
                "target_id": "db-internal",
                "host": "203.0.112.10",
                "ports": [{"port": 5432, "state": "closed", "detail": ""}],
                "tls": {"port": None, "status": "none", "fingerprint": "",
                        "issuer": "", "not_after": None, "days_remaining": None,
                        "error": ""},
                "http": [],
            }],
        )
        board = base_board(verify=verify)
        checks_txt = "db\tdb\tTCP\t203.0.112.10:5432\t5\n"
        health_checks = [health_line(
            "checks", "db", "2026-12-23T11:59:00Z", ok=True, result="ok",
            interval_min=5, check={"probe": "TCP", "state": "UP", "ms": 3},
        )]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=self.ADMIRALTY, board=board,
                checks_txt=checks_txt, health_checks=health_checks,
            )
            report = pir_report(root, now=NOW)
            self.assertEqual(len(report["disagreements"]), 1)
            card = report["disagreements"][0]
            self.assertEqual(set(card), {
                "id", "type", "classification", "subject", "aspect",
                "summary", "sides", "note",
            })
            self.assertRegex(card["id"], r"^DIS-[0-9a-f]{12}$")
            self.assertEqual(card["type"], "DISAGREEMENT")
            self.assertEqual(card["classification"], "CORRELATED")
            self.assertEqual(card["aspect"], "reachability")
            self.assertEqual(card["subject"], "203.0.112.10:5432")
            self.assertEqual(
                card["summary"],
                "203.0.112.10:5432 reachability conflict: "
                "db reports up; verify reports down",
            )
            self.assertEqual(card["note"], (
                "Conflicting claims are shown with both sides and evidence. "
                "No average or resolution is computed."
            ))
            sides = card["sides"]
            self.assertEqual(len(sides), 2)
            for side in sides:
                self.assertEqual(set(side), {
                    "source", "collector", "claim", "observed", "ts",
                    "grade", "evidence",
                })
            self.assertEqual(
                (sides[0]["source"], sides[0]["collector"], sides[0]["claim"]),
                ("db", "checks", "up"),
            )
            self.assertEqual(sides[0]["observed"], "check state UP")
            self.assertEqual(sides[0]["ts"], "2026-12-23T11:59:00Z")
            self.assertEqual(sides[0]["grade"]["label"], "B3")
            self.assertEqual(sides[0]["evidence"]["type"], "health")
            self.assertEqual(sides[0]["evidence"]["id"], "db")
            self.assertEqual(
                (sides[1]["source"], sides[1]["collector"], sides[1]["claim"]),
                ("verify", "verify", "down"),
            )
            self.assertEqual(sides[1]["observed"], "port 5432 closed")
            self.assertEqual(sides[1]["ts"], "2026-12-23T11:55:00Z")
            self.assertEqual(sides[1]["evidence"]["id"], "VER-1")
            self.assertEqual(sides[1]["evidence"]["target"], "db-internal")

    def test_agreeing_check_and_verify_make_no_card(self):
        config = build_config([pir_config(
            "PIR-1",
            [indicator("IND-1", "feed_health", "feed_silent")],
        )])
        verify = empty_verify(
            configured=True,
            run_id="VER-1",
            run_at="2026-12-23T11:55:00Z",
            targets={"count": 1, "ids": ["db-internal"]},
            results=[{
                "target_id": "db-internal",
                "host": "203.0.112.10",
                "ports": [{"port": 5432, "state": "closed", "detail": ""}],
                "tls": {"port": None, "status": "none", "fingerprint": "",
                        "issuer": "", "not_after": None, "days_remaining": None,
                        "error": ""},
                "http": [],
            }],
        )
        checks_txt = "db\tdb\tTCP\t203.0.112.10:5432\t5\n"
        health_checks = [health_line(
            "checks", "db", "2026-12-23T11:59:00Z", ok=False, result="down",
            interval_min=5, check={"probe": "TCP", "state": "DOWN", "ms": None},
        )]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=self.ADMIRALTY,
                board=base_board(verify=verify), checks_txt=checks_txt,
                health_checks=health_checks,
            )
            report = pir_report(root, now=NOW)
            self.assertEqual(report["disagreements"], [])

    def test_exposure_vs_verify_http_and_tls_cards(self):
        config = build_config([pir_config(
            "PIR-1",
            [indicator("IND-1", "verify", "verify_reachability", requires=["verify"])],
        )])
        exposure = empty_exposure(
            configured=True,
            snapshot_id="EXP-2",
            snapshot_at="2026-12-23T11:50:00Z",
            targets={"domains": [], "ips": [], "asns": [],
                     "certs": ["portal-tls"], "endpoints": ["portal-web"]},
            http={"portal-web": {"url": "https://portal.example.invalid/",
                                 "status": 200, "headers": {},
                                 "set_cookie_insecure": False, "error": None}},
            tls={"portal-tls": {"host": "portal.example.invalid", "port": 443,
                                "status": "ok", "days_remaining": 60,
                                "error": None}},
        )
        verify = empty_verify(
            configured=True,
            run_id="VER-2",
            run_at="2026-12-23T11:55:00Z",
            targets={"count": 1, "ids": ["portal-web"]},
            results=[{
                "target_id": "portal-web",
                "host": "portal.example.invalid",
                "ports": [],
                "tls": {"port": 443, "status": "expired", "fingerprint": "",
                        "issuer": "", "not_after": None, "days_remaining": -1,
                        "error": ""},
                "http": [{"url": "https://portal.example.invalid/", "status": None,
                          "headers": {}, "set_cookie_insecure": False,
                          "error": "ConnectionRefusedError"}],
            }],
        )
        board = base_board(exposure=exposure, verify=verify)
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(tmp, config=config, admiralty=self.ADMIRALTY, board=board)
            report = pir_report(root, now=NOW)
            cards = report["disagreements"]
            self.assertEqual(len(cards), 2)
            by_aspect = {card["aspect"]: card for card in cards}
            reach = by_aspect["reachability"]
            self.assertEqual(reach["subject"], "https://portal.example.invalid/")
            self.assertEqual(
                [(side["source"], side["claim"]) for side in reach["sides"]],
                [("exposure", "up"), ("verify", "down")],
            )
            self.assertEqual(reach["sides"][0]["observed"], "HTTP 200")
            self.assertEqual(
                reach["sides"][1]["observed"],
                "HTTP no status error ConnectionRefusedError",
            )
            tls = by_aspect["tls_status"]
            self.assertEqual(tls["subject"], "portal.example.invalid:443")
            self.assertEqual(
                [(side["source"], side["claim"]) for side in tls["sides"]],
                [("exposure", "valid"), ("verify", "invalid")],
            )
            self.assertEqual(tls["sides"][0]["observed"], "tls status ok")
            self.assertEqual(tls["sides"][1]["observed"], "tls expired")

    def test_stale_source_claim_is_skipped(self):
        config = build_config(
            [pir_config("PIR-1", [
                indicator("IND-1", "feed_health", "feed_silent"),
            ])],
            verify_stale=60,
        )
        exposure = empty_exposure(
            configured=True,
            snapshot_id="EXP-2",
            snapshot_at="2026-12-23T11:50:00Z",
            http={"portal-web": {"url": "https://portal.example.invalid/",
                                 "status": 200, "error": None}},
        )
        verify = empty_verify(
            configured=True,
            run_id="VER-2",
            run_at="2026-12-23T09:00:00Z",
            results=[{
                "target_id": "portal-web",
                "host": "portal.example.invalid",
                "ports": [],
                "tls": {"port": None, "status": "none"},
                "http": [{"url": "https://portal.example.invalid/",
                          "status": None, "error": "ConnectionRefusedError"}],
            }],
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=self.ADMIRALTY,
                board=base_board(exposure=exposure, verify=verify),
            )
            report = pir_report(root, now=NOW)
            self.assertEqual(report["disagreements"], [])
            self.assertEqual(
                [(alert["source"], alert["state"]) for alert in report["alerts"]],
                [("verify", "stale")],
            )


class SilenceTests(unittest.TestCase):
    def test_silence_alerts_cover_every_source_type_and_respect_now(self):
        admiralty = (
            ADMIRALTY_HEADER
            + "rss,*,C,3,RSS\n"
            + "checks,*,B,3,Direct probe\n"
            + "exposure,*,B,3,Observed surface\n"
            + "verify,*,B,3,Direct probe\n"
        )
        config = build_config(
            [pir_config("PIR-1", [
                indicator("IND-1", "cyber", "event_match", requires=["news"]),
            ])],
            exposure_stale=120,
            verify_stale=60,
        )
        board = base_board(
            feeds=[feed_row("news", interval=5, age_min=5)],
            services=[
                service_row("build-01", state="UP"),
                service_row("ghost", state="UNKNOWN"),
            ],
            exposure=empty_exposure(configured=True, snapshot_id="EXP-1",
                                    snapshot_at="2026-12-23T09:00:00Z"),
            verify=empty_verify(configured=True, run_id="", run_at=""),
        )
        checks_txt = (
            "build-01\tbuild-01\tTCP\tbuild-01.invalid:22\t5\n"
            "ghost\tghost\tTCP\tghost.invalid:9\t5\n"
        )
        health_rss = [health_line("rss", "news", "2026-12-23T11:00:00Z", interval_min=5)]
        health_checks = [health_line(
            "checks", "build-01", "2026-12-23T10:00:00Z", interval_min=5,
            check={"probe": "TCP", "state": "UP", "ms": 2},
        )]
        with tempfile.TemporaryDirectory() as tmp:
            root = make_root(
                tmp, config=config, admiralty=admiralty, board=board,
                checks_txt=checks_txt, health_rss=health_rss,
                health_checks=health_checks,
            )
            early = pir_report(root, now="2026-12-23T11:05:00Z")
            self.assertEqual(ind_by_id(early, "IND-1")["status"], "NO")
            early_alerts = {(alert["source_type"], alert["source"])
                            for alert in early["alerts"]}
            self.assertNotIn(("feed", "news"), early_alerts)

            report = pir_report(root, now=NOW)
            self.assertEqual(ind_by_id(report, "IND-1")["status"], "UNKNOWN")
            alerts = report["alerts"]
            self.assertEqual(
                [(alert["source_type"], alert["source"], alert["state"])
                 for alert in alerts],
                [
                    ("check", "build-01", "stale"),
                    ("check", "ghost", "offline"),
                    ("exposure", "exposure", "stale"),
                    ("feed", "news", "stale"),
                    ("verify", "verify", "offline"),
                ],
            )
            by_source = {(alert["source_type"], alert["source"]): alert for alert in alerts}
            for alert in alerts:
                self.assertEqual(alert["kind"], "SENSOR_SILENT")
                self.assertEqual(alert["status"], "UNKNOWN")
                self.assertEqual(alert["classification"], "INFERRED")
            build = by_source[("check", "build-01")]
            self.assertEqual(build["last_seen"], "2026-12-23T10:00:00Z")
            self.assertEqual(build["age_min"], 120)
            self.assertEqual(build["threshold_min"], 10)
            self.assertEqual(build["grade"]["label"], "B3")
            ghost = by_source[("check", "ghost")]
            self.assertIsNone(ghost["last_seen"])
            self.assertIsNone(ghost["age_min"])
            exposure_alert = by_source[("exposure", "exposure")]
            self.assertEqual(exposure_alert["last_seen"], "2026-12-23T09:00:00Z")
            self.assertEqual(exposure_alert["threshold_min"], 120)
            verify_alert = by_source[("verify", "verify")]
            self.assertIsNone(verify_alert["last_seen"])
            self.assertEqual(verify_alert["threshold_min"], 60)
            news_alert = by_source[("feed", "news")]
            self.assertEqual(news_alert["last_seen"], "2026-12-23T11:00:00Z")
            self.assertEqual(news_alert["threshold_min"], 10)
            self.assertEqual(news_alert["grade"]["label"], "C3")


class SeedIntegrationTests(unittest.TestCase):
    def test_seed_config_on_demo_board(self):
        from tools import demo_data
        from watchpost.aggregate import build, parse_now

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            web = root / "web"
            web.mkdir()
            for name in ("shell.html", "app.css", "app.js"):
                shutil.copyfile(REPO / "web" / name, web / name)
            demo_data.generate(root, parse_now(NOW), seed=1)
            build(root, now=NOW)
            shutil.copyfile(REPO / "feeds" / "pirs.json", root / "feeds" / "pirs.json")
            shutil.copyfile(
                REPO / "feeds" / "admiralty.csv", root / "feeds" / "admiralty.csv")
            report = pir_report(root, now=NOW)
            self.assertEqual(report["api"], "watchpost-pir/1")
            self.assertEqual(report["summary"]["pirs"], 5)
            self.assertEqual(report["summary"]["alerts"], 1)
            alert = report["alerts"][0]
            self.assertEqual(
                (alert["source_type"], alert["source"], alert["state"]),
                ("feed", "adv", "stale"),
            )
            self.assertEqual(alert["last_seen"], "2026-12-23T02:00:00Z")
            self.assertEqual(alert["grade"]["label"], "C3")
            service_pir = pir_result(report, "PIR-1")
            self.assertEqual(service_pir["status"], "YES")
            service_ind = ind_by_id(report, "IND-1.1.1")
            self.assertEqual(service_ind["status"], "YES")
            self.assertEqual(service_ind["evidence"][0]["id"], "mail-relay")
            self.assertEqual(service_ind["evidence"][0]["grade"]["label"], "B3")
            cyber = ind_by_id(report, "IND-5.1.1")
            self.assertEqual(cyber["status"], "YES")
            self.assertEqual(cyber["evidence"][0]["grade"]["label"], "B2")
            self.assertGreaterEqual(len(report["elevations"]), 1)
            for elevation in report["elevations"]:
                self.assertEqual(elevation["classification"], "CORRELATED")
                self.assertGreaterEqual(len(elevation["domains"]), 2)


class CliTests(unittest.TestCase):
    def _root(self, tmp, *, with_board=True, config=None, admiralty=None):
        config = config if config is not None else build_config([pir_config(
            "PIR-1",
            [indicator(
                "IND-1", "cyber", "event_match",
                requires=["news"], domains=["cyber"], window_min=60,
            )],
        )])
        admiralty = admiralty if admiralty is not None else (
            ADMIRALTY_HEADER + "rss,news,B,2,Wire feed\n")
        board = base_board(
            feeds=[feed_row("news", "NEWS WIRE", interval=15)],
            items=[event_item("evt-1", "2026-12-23T11:30:00Z", src="NEWS WIRE")],
        ) if with_board else None
        health = [health_line("rss", "news", "2026-12-23T11:59:00Z", interval_min=15)]
        return make_root(
            tmp, config=config, admiralty=admiralty, board=board,
            health_rss=health,
        )

    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(PIR_CLI), *args],
            capture_output=True, text=True, cwd=str(REPO), timeout=60,
        )

    def test_validate_report_and_evaluate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            validate = self.run_cli("validate", "--root", str(root), "--json")
            self.assertEqual(validate.returncode, 0, validate.stderr)
            self.assertEqual(json.loads(validate.stdout), {
                "ok": True, "pirs": 1, "sirs": 1,
                "indicators": 1, "grade_rows": 1,
            })
            text = self.run_cli("validate", "--root", str(root))
            self.assertEqual(text.returncode, 0, text.stderr)
            self.assertIn(
                "pir: ok: pirs=1 sirs=1 indicators=1 grade_rows=1", text.stdout)

            report = self.run_cli(
                "report", "--root", str(root), "--now", NOW, "--json")
            self.assertEqual(report.returncode, 0, report.stderr)
            payload = json.loads(report.stdout)
            self.assertEqual(payload["api"], "watchpost-pir/1")
            self.assertEqual(payload["checked_at"], NOW)
            self.assertEqual(payload["pirs"][0]["status"], "YES")

            alias = self.run_cli(
                "evaluate", "--root", str(root), "--now", NOW, "--json")
            self.assertEqual(alias.returncode, 0, alias.stderr)
            self.assertEqual(json.loads(alias.stdout), payload)

            human = self.run_cli("report", "--root", str(root), "--now", NOW)
            self.assertEqual(human.returncode, 0, human.stderr)
            self.assertIn("PIR-1 [YES]", human.stdout)
            self.assertIn("caveat: Deterministic rule evaluation", human.stdout)

    def test_validate_does_not_need_board(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, with_board=False)
            proc = self.run_cli("validate", "--root", str(root))
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_missing_board_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, with_board=False)
            proc = self.run_cli("report", "--root", str(root), "--now", NOW)
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(
                proc.stderr,
                "pir: error: data/board.json: missing; "
                "run python3 board.py --root . first\n",
            )
            self.assertNotIn("Traceback", proc.stderr)

    def test_bad_config_and_bad_grade_file_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_text(root / "feeds" / "pirs.json", "{not json")
            proc = self.run_cli("validate", "--root", str(root))
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(
                proc.stderr, "pir: error: feeds/pirs.json: invalid JSON\n")
            self.assertNotIn("Traceback", proc.stderr)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp, admiralty=ADMIRALTY_HEADER + "rss,news,G,2,bad\n")
            proc = self.run_cli("validate", "--root", str(root))
            self.assertEqual(proc.returncode, 1)
            self.assertIn(
                "pir: error: feeds/admiralty.csv:2: reliability must be A-F",
                proc.stderr,
            )
            self.assertNotIn("Traceback", proc.stderr)

    def test_bad_now_and_arg_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._root(tmp)
            proc = self.run_cli("report", "--root", str(root), "--now", "yesterday")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "pir: error: now: invalid timestamp\n")
            self.assertNotIn("Traceback", proc.stderr)
        misuse = self.run_cli()
        self.assertEqual(misuse.returncode, 2)
        self.assertIn("usage:", misuse.stderr)


if __name__ == "__main__":
    unittest.main()
