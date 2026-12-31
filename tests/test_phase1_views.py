"""Static checks for the PIR / I&W, Footprint and Geospatial / CoT views."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FORBIDDEN_SINKS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
    "fetch(",
    "XMLHttpRequest",
    "WebSocket",
    "EventSource",
    "sendBeacon",
    "importScripts",
)
PIR_TOKENS = (
    "function normPirReport(",
    "function normPirGrade(",
    "function normPirGap(",
    "function normPirIndicator(",
    "function normPirSir(",
    "function normPir(",
    "function normPirElevation(",
    "function normPirAlert(",
    "function normPirDisagreement(",
    "function pirCard(",
    "function pirAlertRow(",
    "function pirElevationCard(",
    "function pirDisagreementCard(",
    "function viewPir(",
    "WP.pir",
    "pirReport.present",
    "summary",
    "grade",
    "evidence_line",
    "supporting",
    "collection_gaps",
    "sirs",
    "indicators",
    "elevations",
    "disagreements",
    "SENSOR_SILENT",
    "NO PIR CONFIG",
    "python3 tools/pir.py validate",
    "feeds/pirs.json",
    "DETERMINISTIC INFERENCE",
    "NO PROBABILITY OR ACCURACY CLAIM",
    "ELEVATED",
    "CROSS-DOMAIN ELEVATIONS",
    "BOTH SIDES SHOWN / NO AVERAGE OR RESOLUTION",
    "NO CROSS-DOMAIN ELEVATIONS",
    "NO DISAGREEMENTS",
)
FP_TOKENS = (
    "function normFootprintPrincipal(",
    "function normFootprintBridge(",
    "function normFootprintObservation(",
    "function normFootprintLens(",
    "function normFootprintSummary(",
    "function normFootprintShareable(",
    "function normFootprintReport(",
    "function fpBridgeRow(",
    "function fpPrincipalRow(",
    "function fpObservationRow(",
    "function fpLensCard(",
    "function viewFootprint(",
    "WP.footprint",
    "footprintReport.present",
    "NO FOOTPRINT PRINCIPALS",
    "feeds/principals.csv",
    "CONSENTED PRINCIPALS ONLY",
    "LOCAL FILES ONLY",
    "declaration_counts",
    "consent_source",
    "observation_count",
    "shareable",
    "bridges",
    "lenses",
    "CORRELATED",
    "RAW GRAPH VALUES ARE NOT RENDERED",
    "DECLARED VALUES ARE OMITTED",
    "NO BRIDGES DETECTED",
    "NO OBSERVATIONS FOR THIS LENS",
    "NO LENSES CONFIGURED",
    "NO SHAREABLE COUNTS",
)
COT_TOKENS = (
    "function normCotAsset(",
    "function normCotItem(",
    "function normCotReport(",
    "function viewCot(",
    "const COT_COMMANDS = [",
    "WP.cot",
    "cotReport.present",
    "public_items",
    "private_items_skipped",
    "source_configured",
    "items_without_coords",
    "assets_without_location",
    "imported_records",
    "exportable_items",
    "exportable_assets",
    "python3 tools/cot.py export --root . --out data/cot.xml",
    "python3 tools/cot.py import --input data/cot.xml --source cot",
    "python3 tools/cot.py export --root . --kind assets --out assets.xml",
    "TEXT ONLY / NO LINKS",
    "Exported CoT files are sensitive. Private items are never exported.",
    "NO MAP OVERLAY",
    "NO PMTILES BASEMAP",
    "NO TAK SERVER",
    "NO MESH TRANSPORT",
    "NO COT SLICE",
    "NO EXPORTABLE ASSETS",
    "NO PUBLIC ITEMS WITH COORDS",
    "NOT CONFIGURED",
)
CSS_TOKENS = (
    ".pir-guard",
    ".pir-badge",
    ".pir-kpis",
    ".pir-cards",
    ".pir-card",
    ".pir-status",
    ".pir-grade",
    ".pir-elevated",
    ".pir-gaps",
    ".pir-gap",
    ".pir-sirs",
    ".pir-ind",
    ".pir-ev-ref",
    ".pir-alert-row",
    ".pir-elevation",
    ".pir-elv-basis",
    ".pir-disagreement",
    ".pir-side",
    ".pir-sides-lbl",
    ".fp-guard",
    ".fp-badge",
    ".fp-kpis",
    ".fp-wrap",
    ".fp-table",
    ".fp-bridge-label",
    ".fp-lens",
    ".fp-lens-head",
    ".fp-obs",
    ".fp-obs-empty",
    ".fp-share-table",
    ".fp-caveat",
    ".cot-guard",
    ".cot-badge",
    ".cot-warning",
    ".cot-kpis",
    ".cot-cmds",
    ".cot-cmd",
    ".cot-cmd-text",
    ".cot-privacy",
    ".cot-scope",
    ".cot-wrap",
    ".cot-table",
    ".cot-label",
    ".cot-coords",
    ".cot-feed",
    ".cot-none",
)


class TestPhase1ViewsStatic(unittest.TestCase):
    def _load(self):
        js = (REPO / "web" / "app.js").read_text(encoding="utf-8")
        css = (REPO / "web" / "app.css").read_text(encoding="utf-8")
        return js, css

    def test_nav_crumb_and_render_mapping(self):
        js, _ = self._load()
        for token in (
            '["pir", "PIR / I&W"',
            '["footprint", "FOOTPRINT"',
            '["cot", "GEOSPATIAL"',
            'pir: "PIR AND I&W"',
            'footprint: "DIGITAL FOOTPRINT"',
            'cot: "GEOSPATIAL AND COT"',
            "pir: viewPir, footprint: viewFootprint, cot: viewCot",
            "function viewPir(",
            "function viewFootprint(",
            "function viewCot(",
        ):
            self.assertIn(token, js, token)

    def test_existing_views_kept(self):
        js, _ = self._load()
        for token in (
            '["ops", "OPS DECK"',
            '["map", "SITUATION"',
            '["assets", "ASSETS"',
            '["memory", "MEMORY"',
            '["federation", "FEDERATION"',
            'ops: "OPS DECK"',
            'federation: "FEDERATION INBOX"',
            "ops: viewOps",
            "federation: viewFederation",
        ):
            self.assertIn(token, js, token)

    def test_nav_badges_guarded(self):
        js, _ = self._load()
        for token in (
            'id === "pir" && pirReport.present',
            "pirReport.summary.alerts",
            "pirReport.summary.elevations",
            "pirReport.summary.disagreements",
            'id === "footprint" && footprintReport.present',
            "footprintReport.summary.bridges",
            "footprintReport.summary.lens_observations",
        ):
            self.assertIn(token, js, token)

    def test_pir_view_tokens(self):
        js, css = self._load()
        for token in PIR_TOKENS:
            self.assertIn(token, js, token)
        self.assertIn(".pir-", css)

    def test_footprint_view_tokens(self):
        js, css = self._load()
        for token in FP_TOKENS:
            self.assertIn(token, js, token)
        self.assertIn(".fp-", css)

    def test_cot_view_tokens(self):
        js, css = self._load()
        for token in COT_TOKENS:
            self.assertIn(token, js, token)
        self.assertIn(".cot-", css)

    def test_caveat_present_in_all_three_views(self):
        js, _ = self._load()
        for token in ("pirReport.caveat", "fp.caveat", "fp.shareable.caveat", "cot.caveat"):
            self.assertIn(token, js, token)

    def test_key_payload_and_privacy_tokens(self):
        js, _ = self._load()
        for token in (
            "WP.pir",
            "WP.footprint",
            "WP.cot",
            "present",
            "summary",
            "grade",
            "collection_gaps",
            "disagreements",
            "bridges",
            "lenses",
            "public_items",
            "private_items_skipped",
            "source_configured",
            "COT_COMMANDS",
            "caveat",
        ):
            self.assertIn(token, js, token)

    def test_forbidden_sinks_and_network_absent(self):
        js, css = self._load()
        for token in FORBIDDEN_SINKS:
            self.assertNotIn(token, js, token)
        self.assertNotIn("https://", js)
        urls = set(re.findall(r"https?://[A-Za-z0-9._/:%-]+", js))
        self.assertEqual(urls, {"http://www.w3.org/2000/svg"})
        for token in ("url(", "@import", "http://", "https://"):
            self.assertNotIn(token, css, token)
        self.assertNotIn("transition:all", css)
        self.assertNotIn("transition: all", css)

    def test_css_classes_present(self):
        _, css = self._load()
        for token in CSS_TOKENS:
            self.assertIn(token, css, token)
        self.assertIn(":focus-visible", css)
        self.assertIn("@media (max-width:720px)", css)
        self.assertIn(".pir-kpis,.fp-kpis,.cot-kpis{grid-template-columns:1fr 1fr}", css)

    def test_no_em_or_en_dash(self):
        js, css = self._load()
        test_src = Path(__file__).read_text(encoding="utf-8")
        for text in (js, css, test_src):
            self.assertNotIn("\u2014", text)
            self.assertNotIn("\u2013", text)

    def test_wall_boundary_clean(self):
        js, _ = self._load()
        wall_block = js.split("/* ---------------- wall ---------------- */", 1)[1].split(
            "/* ---------------- export ---------------- */", 1
        )[0]
        for token in (
            "WP.pir",
            "pirReport",
            "normPir",
            "viewPir",
            "collection_gaps",
            "disagreements",
            "PIR AND I&W",
            "NO PIR CONFIG",
            "feeds/pirs.json",
            "SENSOR_SILENT",
            "CROSS-DOMAIN ELEVATIONS",
            "WP.footprint",
            "footprintReport",
            "normFootprint",
            "viewFootprint",
            "principals",
            "bridges",
            "lenses",
            "declaration_counts",
            "feeds/principals.csv",
            "NO FOOTPRINT PRINCIPALS",
            "CONSENTED PRINCIPALS ONLY",
            "WP.cot",
            "cotReport",
            "normCot",
            "viewCot",
            "public_items",
            "private_items_skipped",
            "source_configured",
            "exportable_items",
            "tools/cot.py",
            "NO COT SLICE",
            "COT_COMMANDS",
            "PMTILES",
            "pir-badge",
            "fp-badge",
            "cot-badge",
        ):
            self.assertNotIn(token, wall_block, token)


if __name__ == "__main__":
    unittest.main()
