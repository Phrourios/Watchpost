"""Rendering and static-safety tests."""
from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from watchpost.render import (
    CSS_TOKEN,
    SCRIPT_TOKEN,
    render_html,
    render_pages,
    script_hashes,
    script_safe_json,
)

REPO = Path(__file__).resolve().parent.parent


class TestRender(unittest.TestCase):
    def test_script_safe_json(self):
        text = script_safe_json({"x": "</script><b>&", "u": "\u2028\u2029"})
        self.assertNotIn("<", text)
        self.assertNotIn(">", text)
        self.assertNotIn("&", text)
        self.assertNotIn("\u2028", text)
        self.assertNotIn("\u2029", text)

    def test_render_html_tokens_and_wall_flag(self):
        shell = f"<html><style>{CSS_TOKEN}</style><script>{SCRIPT_TOKEN}</script></html>"
        out = render_html(shell, "body{color:black}", "console.log(1);", {"a": 1}, wall=False)
        self.assertNotIn(CSS_TOKEN, out)
        self.assertNotIn(SCRIPT_TOKEN, out)
        self.assertIn("body{color:black}", out)
        self.assertIn("window.WP_PAYLOAD", out)
        self.assertNotIn("WP_WALL", out)
        wall = render_html(shell, "body{}", "console.log(1);", {"a": 1}, wall=True)
        self.assertIn("window.WP_WALL = true;", wall)
        self.assertIn("window.WP_PAYLOAD", wall)

    def test_hostile_payload_is_inert(self):
        shell = f"<html><style>{CSS_TOKEN}</style><script>{SCRIPT_TOKEN}</script></html>"
        payload = {"title": "</script><script>alert(1)</script> & <img src=x>"}
        out = render_html(shell, "", "/* app */", payload)
        self.assertEqual(len(re.findall(r"<script>", out)), 1)
        self.assertNotIn("</script><script>alert", out)
        hashes = script_hashes(out)
        self.assertEqual(len(hashes), 1)
        self.assertTrue(hashes[0].startswith("sha256-"))

    def test_render_pages(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            web = root / "web"
            web.mkdir()
            (web / "shell.html").write_text(
                f"<html><style>{CSS_TOKEN}</style><script>{SCRIPT_TOKEN}</script></html>", encoding="utf-8")
            (web / "app.css").write_text("body{}", encoding="utf-8")
            (web / "app.js").write_text('"use strict";', encoding="utf-8")
            index, wall = render_pages(root, {"wall": False}, {"wall": True})
            self.assertTrue(index.exists() and wall.exists())
            self.assertNotEqual(index.read_text(), wall.read_text())
            self.assertIn("window.WP_WALL = true;", wall.read_text())

    def test_static_scans(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        shell = (REPO / "web" / "shell.html").read_text(encoding="utf-8")
        for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                      "eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket"):
            self.assertNotIn(token, js, token)
        self.assertNotIn("DEMO", js)
        self.assertNotIn("url(", css)
        self.assertNotIn("@import", css)
        self.assertIsNone(re.search(r'(?:src|href)\s*=\s*["\']https?://', shell, re.I))
        self.assertIsNone(re.search(r'<link[^>]+href=', shell, re.I))
        self.assertIsNone(re.search(r'<script[^>]+src=', shell, re.I))

    def test_asset_view_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in ("function viewAssets(", '["assets", "ASSETS"', "NO ASSET INVENTORY",
                      "feeds/assets.csv", "feeds/dependencies.csv",
                      "Any monitored asset correlated with active intelligence?",
                      "ASSET MATCH ", "assets: viewAssets", "assetSel"):
            self.assertIn(token, js, token)
        for token in (".asset-kpis", "svg.assetmap", ".asset-card", ".corr-list", ".tag.match", ".critmeter"):
            self.assertIn(token, css, token)

    def test_consequence_view_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in ("function viewConsequence(", '["consequence", "CONSEQUENCE"',
                      'consequence: "CONSEQUENCE"', "consequence: viewConsequence",
                      "NO ATTACK PATHS", "NO COMPOUND INCIDENTS", "NO WHAT-IF SCENARIOS",
                      "feeds/access.csv", "feeds/scenarios/*.json", "tools/whatif.py",
                      "SIMULATED", "INFERRED", "BEST", "assetSel",
                      "function normAttackPath(", "function normIncident(", "function normScenario(",
                      "Array.isArray(WP.attack_paths)", "Array.isArray(WP.incidents)",
                      "Array.isArray(WP.scenarios)", "WP.attack_summary", "WP.incident_summary",
                      "WP.scenario_summary", "attackSummary.paths", "incidentSummary.count",
                      "scenarioSummary.count", "best_intervention", "assetName",
                      "countFromIds(raw.prevented)", "countFromIds(raw.protected)",
                      "ts: msNum(e.ts)"):
            self.assertIn(token, js, token)
        for token in (".consequence-kpis", ".path-row", ".path-chip", ".path-chain",
                      ".tech-badge", ".class-badge", ".incident-card", ".incident-event",
                      ".basis-row", ".scenario-card", ".scenario-baseline", ".whatif-table",
                      ".best-badge", ".assumptions", ".reduction"):
            self.assertIn(token, css, token)
        # Wall scenes must not read the consequence payload fields.
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1)[0]
        for token in ("attack_paths", "attackPaths", "incidents", "scenarios",
                      "assetChip", "incidentSummary", "scenarioSummary"):
            self.assertNotIn(token, wall_block, token)

    def test_recovery_memory_federation_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        # Stage 4 recovery planning wiring and payload guards.
        for token in ("function normVariant(", "function normRecovery(", "function normTimelineRow(",
                      "function normRecoveryIntervention(", "nullableInt", "intOr(sc.duration_min, 720)",
                      "duration_min: durationMin", "recovery: normRecovery(sc.recovery, durationMin)",
                      "intOr(r.horizon_min", "best_downtime_intervention", "function recoveryTable(",
                      "function recoveryBlock(", "RECOVERY PLANNING", "DURATION ", "HORIZON ",
                      "ASSET-HOURS ", "CRITICAL ASSET-HOURS ", "NOT FULLY RECOVERED", "UNRECOVERED ",
                      "NO RECOVERY BASELINE", "NO RECOVERY INTERVENTIONS DEFINED",
                      "BEST-DOWNTIME", "CRITICAL DOWNTIME", "CRITICAL SAVED",
                      "assumptionBlock(rec.assumptions, true)", '"T+" + fmtTimelineMin(row.minute)',
                      "const rb = recoveryBlock(sc)"):
            self.assertIn(token, js, token)
        # Stage 5 Operational Memory wiring, guard banner, review-only labels.
        for token in ("function normMemoryComparison(", "function normMemoryCorrection(",
                      "function memoryGuardBanner(", "function viewMemory(",
                      '["memory", "MEMORY"', 'memory: "OPERATIONAL MEMORY"',
                      "memory: viewMemory", "WP.memory_summary", "memory_summary",
                      "raw.accuracy_claim === true", "NOT A VALIDATED ACCURACY CLAIM",
                      "ACCURACY CLAIM FLAGGED", "validation_status", "min_validation_sample",
                      "NO OPERATIONAL MEMORY", "python3 tools/memory.py snapshot",
                      "REVIEW ONLY / NOT APPLIED", "MISSED IMPACT", "FALSE IMPACT",
                      "review_only: true", "PREDICTION VS OUTCOME", "SUGGESTED CORRECTIONS"):
            self.assertIn(token, js, token)
        # Stage 6 federation inbox wiring, guarded parsing, inbox-only labels.
        for token in ("function normFederationItem(", "function viewFederation(",
                      '["federation", "FEDERATION"', 'federation: "FEDERATION INBOX"',
                      "federation: viewFederation", "WP.federation", "if (!raw) return { present: false",
                      "origin_generated_at", "received_at", "strList(raw.peers)",
                      "NO FEDERATED INBOX", "python3 tools/federation.py import",
                      "INBOX ONLY", "NOTHING IS MERGED INTO EVENTS AUTOMATICALLY",
                      "OPERATOR REVIEW REQUIRED", "FEDERATION PEERS"):
            self.assertIn(token, js, token)
        # No raw HTML sinks, network APIs or external resource loads.
        for token in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
                      "eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket"):
            self.assertNotIn(token, js, token)
        self.assertNotIn("https://", js)
        self.assertEqual(js.count("http://"), js.count("http://www.w3.org/2000/svg"))
        self.assertNotIn("url(", css)
        self.assertNotIn("@import", css)
        for token in (".recovery-block", ".recovery-baseline", ".recovery-timeline", ".recovery-trow",
                      ".recovery-table", ".best-badge.best-downtime", ".memory-guard", ".memory-kpis",
                      ".memory-compare", ".mem-badge", ".memory-correction", ".review-badge",
                      ".mcorr-type", ".federation-notice", ".federation-kpis", ".tag.fed-peer",
                      ".fed-hot", ".path-chip.missed", ".path-chip.false-positive"):
            self.assertIn(token, css, token)

    def test_recovery_memory_federation_wall_boundary(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1)[0]
        for token in ("duration_min", "recovery", "recoveryBlock", "fmtDurMin",
                      "memory", "memorySummary", "memoryComparisons", "memoryCorrections",
                      "memoryGuardBanner", "viewMemory", "federation", "viewFederation",
                      "normVariant", "normRecovery", "best_downtime_intervention",
                      "validation_status", "min_validation_sample", "origin_generated_at"):
            self.assertNotIn(token, wall_block, token)

    def test_backtest_view_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in ("function nullableNum(", "function normBacktestComparison(",
                      "function normBacktestCorrection(", "function normCalibrationBin(",
                      "function normCalibration(", "function normBacktestSummary(",
                      "function backtestEmpty(", "function backtestGuardBanner(",
                      "function backtestCompareCard(", "function backtestCorrectionCard(",
                      "function calibrationPanel(", "function viewBacktest(",
                      '["backtest", "BACKTEST"', 'backtest: "BACKTEST"',
                      "backtest: viewBacktest", "WP.backtest", "WP.backtest_summary",
                      "WP.calibration", "backtestSummaryRaw", "backtestComparisons",
                      "backtestCorrections", "NO BACKTEST RESULTS",
                      "python3 tools/backtest.py", "NOT A VALIDATED ACCURACY CLAIM",
                      "BACKTEST RUN", "BACKTEST COMPARISONS", "NO BACKTEST COMPARISONS",
                      "SKIPPED LOOKAHEAD", "LEAD MINUTES", "ASSET COUNTS",
                      "CONFIDENCE BINS", "NO CALIBRATION BINS", "MIN BIN SAMPLE",
                      "CONFIDENCE MISSING", "accuracy_claim === true",
                      "observed_match_fraction", "INSUFFICIENT DATA", "OBSERVING ONLY",
                      "UPPER INCLUSIVE", "OBSERVED MATCH", "calibration.accuracy_claim",
                      "SUGGESTED CORRECTIONS", "REVIEW ONLY / NOT APPLIED",
                      "NO BACKTEST CORRECTIONS", "cal-row " ):
            self.assertIn(token, js, token)
        for token in (".backtest-guard", ".backtest-guard .guard-badge",
                      ".backtest-guard .guard-caveat", ".backtest-kpis", ".backtest-meta",
                      ".bt-meta", ".bt-chip", ".backtest-list", ".backtest-compare",
                      ".backtest-compare.match", ".backtest-compare.mismatch",
                      ".bt-head", ".bt-badge.match", ".bt-badge.mismatch", ".bt-row",
                      ".bt-chips", ".bt-notes", ".calibration-panel", ".cal-meta",
                      ".cal-claim", ".cal-caveat", ".cal-wrap", ".cal-table",
                      ".cal-row.observing", ".cal-row.insufficient", ".cal-status",
                      ".cal-fraction", ".bt-correction"):
            self.assertIn(token, css, token)

    def test_federation_status_view_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in ("function normFederationKey(", "function normFederationPeer(",
                      "function normFederationStatus(", "function federationStatusPanel(",
                      "WP.federation_status", "federation_status",
                      "v.append(federationStatusPanel())", "PEER KEYS AND STATUS",
                      "REDACTED / NO SECRETS", "NO PEER KEYS CONFIGURED",
                      "LOCAL PEER", "LOCAL KEY ID", "NO KEYS CONFIGURED",
                      "NO PEERS CONFIGURED", "fed-key-row", "fed-peer-row",
                      "fed-key-status", "fed-fingerprint", "fed-file", "fed-url",
                      "fed-token", "fed-key-id", "has_file", "token_configured",
                      "key_ids", "inbox_url", "bundle_url", "fingerprint",
                      "CONFIGURED", "NOT CONFIGURED"):
            self.assertIn(token, js, token)
        self.assertNotIn("token_file", js)
        for token in (".federation-status .fed-local", ".fed-local-item",
                      ".fed-sub-lbl", ".fed-key-table", ".fed-key-status.active",
                      ".fed-key-status.retired", ".fed-key-status.revoked",
                      ".fed-fingerprint", ".fed-file.present", ".fed-file.missing",
                      ".fed-url", ".fed-token.configured", ".fed-token.missing",
                      ".fed-key-id"):
            self.assertIn(token, css, token)

    def test_backtest_federation_status_wall_boundary(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1)[0]
        for token in ("backtest", "backtestId", "backtestSummary", "backtestComparisons",
                      "backtestCorrections", "viewBacktest", "backtestGuardBanner",
                      "calibration", "calibrationPanel", "federationStatus",
                      "federationStatusPanel", "federation_status", "local_peer",
                      "local_key_id", "fingerprint", "has_file", "token_configured",
                      "inbox_url", "bundle_url", "key_ids", "skipped_lookahead",
                      "lead_minutes", "asset_counts", "observed_match_fraction",
                      "confidence_missing", "min_bin_sample", "accuracy_claim"):
            self.assertNotIn(token, wall_block, token)


class TestHitsStatic(unittest.TestCase):
    def test_hits_view_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in ("function normHitMatch(", "function normHitImpacted(",
                      "function normHitBlast(", "function normHit(",
                      "function normHitSummary(", "Array.isArray(WP.hits)",
                      "WP.hit_summary", "function hitCard(", "function viewHits(",
                      'hits: viewHits', '["hits", "HITS"', "hits: \"ASSET HITS\"",
                      "NO HITS", "HITS", "KEV HITS", "MATCHED ASSETS",
                      "CRITICAL AFFECTED", "MATCHED ASSETS", "BLAST RADIUS",
                      "KEV // ", "hitSummary.kev", "hitsSorted.length", "NO HITS"):
            self.assertIn(token, js, token)
        for token in (".hits-kpis", ".hitslist", ".hit-card", ".hit-topline",
                      ".hit-verdict", ".hit-blastsum", ".hit-headline", ".hit-meta",
                      ".hit-matches", ".hit-match", ".hit-rule", ".hit-conf",
                      ".hit-evidence", ".hit-blast", ".hit-impacted", ".hit-path",
                      ".spof-mark"):
            self.assertIn(token, css, token)

    def test_hits_wall_boundary(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1)[0]
        for token in ("hits", "hitSummary", "hitsSorted", "viewHits", "hitCard",
                      "normHit", "hit_summary", "blast_radius", "is_kev"):
            self.assertNotIn(token, wall_block, token)


class TestOpsecStatic(unittest.TestCase):
    def test_opsec_view_static(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        for token in ("function normExposureChange(", "function normExposureFinding(",
                      "function normExposureDnsRow(", "function normExposureCtEntry(",
                      "function normExposureCtRow(", "function normExposureHttpRow(",
                      "function normExposureTlsRow(", "function normExposureAsnRow(",
                      "function normExposureSummary(", "function normExposure(",
                      "WP.exposure", "WP.exposure_summary",
                      "function viewOpsec(", '["opsec", "OPSEC"',
                      'opsec: "OPSEC EXPOSURE"', "opsec: viewOpsec",
                      "OBSERVED // NO RISK SCORE", "feeds/exposure.json", "tools/exposure.py",
                      "NO OPSEC CONFIG", "NO SNAPSHOT YET",
                      "exposureSummary.findings",
                      "exposureSummary.certs_expiring",
                      "DNS / DOMAINS", "CERTIFICATE TRANSPARENTY", "HTTP ENDPOINTS",
                      "CERTIFICATES", "ASN PREFIXES", "CAPPED // SHOWING",
                      "INSECURE COOKIE", "NO RISK SCORE"):
            self.assertIn(token, js, token)
        # The OPSEC badge counts findings only: summary.findings already
        # includes the certificate findings, so certs_expired is not added.
        self.assertIn("const expFind = exposureSummary.findings;", js)
        self.assertNotIn("exposureSummary.findings + exposureSummary.certs_expired", js)
        for token in (".exposure-guard", ".exposure-guard .guard-badge",
                      ".exposure-guard .guard-caveat", ".exposure-kpis", ".exp-list",
                      ".exp-target-row", ".exp-target-lbl", ".exp-none", ".exp-card",
                      ".exp-card-head", ".exp-card-name", ".exp-card-stat", ".exp-card-url",
                      ".exp-card-error", ".exp-card-meta", ".exp-card-changes", ".exp-badge",
                      ".exp-badge-row", ".exp-cert-status.ok", ".exp-cert-status.expiring",
                      ".exp-cert-status.expired", ".exp-change", ".exp-change-level",
                      ".exp-change-type", ".exp-change-target", ".exp-change-detail",
                      ".exp-change-header", ".exp-finding", ".exp-finding-id", ".exp-rec",
                      ".exp-rec-kind", ".exp-delta.add", ".exp-delta.del", ".exp-ct-list",
                      ".exp-ct-entry", ".exp-ct-top", ".exp-ct-cn", ".exp-ct-meta",
                      ".exp-hdr-wrap", ".exp-hdr-table", ".exp-hdr-name", ".exp-hdr-value",
                      ".exp-prefixes", ".exp-fp"):
            self.assertIn(token, css, token)

    def test_opsec_wall_boundary(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1)[0]
        for token in ("exposure", "viewOpsec", "normExposure", "exposureSummary",
                      "snapshot_id", "certs_expiring", "dns_changes"):
            self.assertNotIn(token, wall_block, token)


class TestUiPolishStatic(unittest.TestCase):
    """Lock the layout/craft fixes so a later edit cannot silently regress them."""

    def test_rail_wrapper_and_railfoot(self):
        shell = (REPO / "web" / "shell.html").read_text(encoding="utf-8")
        # brand + nav + railfoot all live inside one #rail column wrapper so the
        # footer is never auto-placed into a phantom grid cell (old railfoot bug).
        self.assertIn('<div id="rail">', shell)
        self.assertIn('<nav id="nav"', shell)
        self.assertIn('<div id="railfoot">', shell)
        self.assertLess(shell.index('<div id="rail">'), shell.index('<nav id="nav"'))
        self.assertLess(shell.index('<nav id="nav"'), shell.index('<div id="railfoot">'))

    def test_craft_rules(self):
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        # visible keyboard focus on every interactive control
        self.assertIn(":focus-visible", css)
        # tabular numerals on readouts and tables
        self.assertIn("font-variant-numeric:tabular-nums", css)
        # reduced-motion honoured
        self.assertIn("@media (prefers-reduced-motion: reduce)", css)
        # desktop rail is a real flex column that never lets the page scroll
        self.assertIn("#rail{grid-column:1;grid-row:1 / -1;display:flex", css)
        # no blanket transition:all anywhere
        self.assertNotIn("transition:all", css)
        self.assertNotIn("transition: all", css)

    def test_mobile_containment(self):
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        mob = css.split("@media (max-width:720px)", 1)[1]
        # rail collapses to contents on mobile (single-column shell)
        self.assertIn("#rail{display:contents}", mob)
        # wide tables/cards scroll inside their panel, never the view
        self.assertIn("#view .panel{overflow-x:auto}", mob)
        # wall type scales down on mobile via classes (no inline font-size wins)
        self.assertIn("#wall .wtop .big{font-size:30px}", mob)
        self.assertIn("#wall .bigrow .txt{font-size:19px}", mob)


if __name__ == "__main__":
    unittest.main()
