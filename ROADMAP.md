# Watchpost roadmap

Direction: `docs/GOALPOST-2026-12.md` (the Living Operational Twin). It supersedes the phase
ordering in `docs/ARCHITECTURE.md` section 7, not the phase 0 contracts.

| Stage | Target | State |
| --- | --- | --- |
| 0 | Local core (ARCHITECTURE phases 2-3): collector contract, JSONL event store, aggregator, loopback auth server, three keyless demo collectors, test suite | Done (2026-12-23); plus SEF 1.0 ingest (`docs/SEF.md`) and offline geospatial helpers with CoT 2.0 XML export and import (`docs/COT.md`) shipped 2026-12-30 |
| 1 | Living Asset Graph: accurate model of assets, relationships, services and dependencies; import existing inventory | Core shipped (2026-12-23): CSV inventory, importer, graph queries, impact and SPOFs; plus optional PACE failover columns in `feeds/dependencies.csv` with `SIMULATED` failover timelines in What-If and recovery (`docs/PACE.md`, 2026-12-30) |
| 2 | Intelligence Correlation: match external intelligence against monitored assets with provenance and confidence | Core shipped (2026-12-23): deterministic rules, evidence, confidence, Assets view; plus PIR and I&W engine over `feeds/pirs.json` and `feeds/admiralty.csv` with Admiralty grades, YES/NO/UNKNOWN answers, silence alerts, cross-domain elevation and disagreement cards (`docs/PIR.md`, 2026-12-30) |
| 3 | Consequence Engine: dependency failures, attack paths, compound incidents | Core shipped (2026-12-23): dependency impact, SPOFs, modeled attack paths over `feeds/access.csv`, compound incidents with basis pairs; deeper attack simulation still research |
| 4 | What-If Laboratory: scenario creation, intervention comparison, recovery planning | Core shipped (2026-12-23): scenario JSON, prevent/protect interventions, reduction comparison, CLI, Consequence view, and deterministic recovery planning over `feeds/recovery.csv` (asset-hours, downtime timeline, restore timing; see `docs/RECOVERY.md`); spread over time over `feeds/access.csv` with hour-by-hour 72-hour SIMULATED timeline (`docs/SPREAD.md`, 2026-12-27), ranked intervention search over the spread model with a responder budget and delay reward (`docs/SPREAD.md`, 2026-12-27), deterministic repair-crew scheduling with a crew limit, per-asset schedule and makespan against unlimited crews (`docs/RECOVERY.md`, 2026-12-28), and deterministic downtime cost arithmetic from optional `feeds/costs.csv` reported per currency with unknown assets listed (`docs/RECOVERY.md`, 2026-12-30); Footprint What-If scenario JSON under `feeds/footprint_scenarios/` with `SIMULATED` bridge-removal deltas over the Footprint report (`docs/FOOTPRINT-WHATIF.md`, 2026-12-30). Probability still not modeled |
| 5 | Operational Memory: compare simulations with outcomes and validate the model | Core shipped (2026-12-23): prediction snapshots, recorded outcomes, comparison, correction proposals and validation guard (`docs/MEMORY.md`); historical backtesting with no-lookahead replay, review-only corrections and deterministic calibration bins (`docs/BACKTEST.md`), and spread predictions snapshotted from board spread results and compared in backtests with null confidence (`docs/MEMORY.md`, `docs/BACKTEST.md`, 2026-12-28). No accuracy claim; probability and time calibration still not modeled |
| 6 | Federated Watchpost: privacy-preserving, user-controlled sharing | Core shipped (2026-12-23): allowlisted sanitized bundle export, checksum and optional HMAC, validated import into a quarantine inbox, Federation view (`docs/FEDERATION.md`); peer key registry with rotation and local revocation, key-id bundle verification (`docs/FEDERATION-KEYS.md`); HTTP push and pull between configured peers with per-peer bearer tokens and a loopback inbox endpoint (`docs/FEDERATION-TRANSPORT.md`); signed local push and pull schedule with key-ring verification and a timer example (`docs/FEDERATION-SCHEDULE.md`). Design note covers discovery, key distribution, schedule and asymmetric signatures. No peer discovery, automatic key distribution or asymmetric signatures |

Capability note, 2026-12-30: the Digital Footprint core is a standalone local graph for consented
principals with catalog and MCC lookups, mobile and purchase imports, compartment bridges and five
adversary lenses (`docs/FOOTPRINT.md`). It does not change the stage meanings above; Footprint What-If
sits under the Stage 4 What-If laboratory.

## Planned work, 2026-12-28

Dated review after the spread, ranked, crew and spread-memory merges (PRs #18 to #21). Next slices
in priority order. Each is useful alone, stays in the Watchpost lane (deterministic, `SIMULATED` or
`OBSERVED` labels, standard library only, no accuracy claim) and has offline tests.

Status 2026-12-30: items 1 to 4 shipped in PRs #23 to #26; item 5 remains open.

1. **Recovery cost model.** (Shipped.) Add an optional `feeds/costs.csv` (`asset_id`, `cost_per_hour`,
   `currency`, `source`, exact rules in `docs/RECOVERY.md`) and report downtime cost for baseline
   and interventions with the existing timeline and crew schedule. Missing cost rows stay `unknown`;
   no currency conversion. Exit test: a seeded scenario reports baseline and intervention cost,
   unknown assets are listed, wall payload stays clean, docs schema matches. Files:
   `watchpost/recovery.py`, `tools/recovery.py`, `web/app.js`, `docs/RECOVERY.md`.
2. **Spread calibration report.** (Shipped.) Use the spread predictions now recorded by Operational Memory
   and recorded outcomes to report observed match rates and modeled-hour coverage in the backtest
   output or a new `watchpost/calibrate.py`. Guard by a minimum sample (`insufficient_data` below
   it), keep calibration bins numeric-confidence only, and never show a probability or accuracy
   claim. Exit test: synthetic predictions and outcomes give a deterministic summary, below
   threshold says `insufficient_data`. Start research question 2 in `research/README.md` from this
   result.
3. **Federation next pieces (design note first).** (Shipped.) `docs/FEDERATION-TRANSPORT.md` still has no peer
   discovery, automatic key distribution, push schedule or asymmetric signatures. Write a design
   note with the privacy and stdlib constraints (asymmetric signatures need an operator decision on
   adding a vetted dependency); then build the smallest slice, likely a signed schedule file plus a
   timer example in `INSTALL.md`.
4. **Research notes.** (Shipped.) `research/README.md` lists three questions with no notes: consequence
   modelling, operational memory calibration and federated intelligence. Each note must use
   existing backtests or rehearsal data and state its falsifier, not a product claim.
5. **Browser and phone check of the new views.** (Still open.) Spread, ranked and crew blocks have static UI
   tests only. Open `python3 board.py --demo` in a browser at desktop and phone width, check
   wording, layout and `SIMULATED` labels, and fix defects with static test updates.

Deeper attack simulation (Stage 3), probability calibration and time calibration (Stages 4 and 5)
stay research until a slice has evidence and tests.

## Shipped work, 2026-12-30

Dated review after the five Phase 1 slices merged in PRs #27-#31 and the
next-pass work merged in PRs #32-#36. All work is offline and deterministic,
standard library only, with offline tests and no accuracy or probability claim.

Phase 1 slices:

1. **PIR and I&W engine.** `feeds/pirs.json` and optional `feeds/admiralty.csv`
   source grades (Admiralty letters and digits, `F6` default) evaluated by
   `watchpost/pir.py` and `tools/pir.py validate|report|evaluate`. Each PIR
   answers `YES`, `NO` or `UNKNOWN`; the report includes sensor-silence alerts,
   cross-domain elevation and disagreement cards (`docs/PIR.md`).
2. **SEF 1.0 ingest.** `watchpost/sef.py` validates SEF 1.0 records with the
   standard library, computes the canonical record hash, stores accepted records
   and rejected labels under `data/sef/` and correlates records to inventory
   assets. `tools/import_sef.py` imports the `data/inbox/sef/` inbox or `--file`
   inputs, and `board.py` exposes `board.sef` (`docs/SEF.md`).
3. **PACE failover.** Optional `pace_group`, `pace_tier`, `switchover_min` and
   `endurance_hours` columns in `feeds/dependencies.csv` model `P`, `A`, `C` and
   `E` tiers per consumer asset. `watchpost/pace.py` adds `SIMULATED` failover
   timelines to What-If and recovery planning (`docs/PACE.md`).
4. **Digital Footprint core.** Consented principals in `feeds/principals.csv`,
   lookup tables in `feeds/rtb_catalog.csv` and `feeds/mcc_rules.csv`, local
   imports under `data/footprint/`, graph bridges and five adversary lenses.
   `watchpost/footprint*.py` and `tools/footprint.py
   validate|report|lenses|summary|import-mobile|import-purchases` cover the
   slice (`docs/FOOTPRINT.md`).
5. **Geospatial and CoT.** `watchpost/geo.py` provides standard-library UTM,
   MGRS, Plus Codes, haversine, azimuth and bounding box helpers.
   `watchpost/cot.py` and `tools/cot.py export|import` convert between board
   data and CoT 2.0 XML (`docs/COT.md`).

Next-pass work shipped in PRs #32-#36:

- Board payload wiring for `board.pir`, the sanitized `board.footprint` report
  with bridges and lenses, and the `board.cot` export summary. Wall payloads
  exclude PIR, Footprint and CoT keys and keep excluding SEF data.
- Three UI views: PIR / I&W, FOOTPRINT and GEOSPATIAL AND COT.
- Docs index update for the new docs and slices.
- Seed a `cot` feed row in `feeds/feeds.txt` (kind `rss`, URL
  `https://example.invalid/cot.xml`, interval 60) so `tools/cot.py import`
  works with `--source cot` by default. The source must still be a configured
  feed id.
- Footprint What-If: `watchpost/footprint_whatif.py` and
  `tools/footprint_whatif.py` over scenario JSON in
  `feeds/footprint_scenarios/`, reporting `SIMULATED` bridge-removal deltas
  over the Footprint report with no probability or accuracy claim
  (`docs/FOOTPRINT-WHATIF.md`).
- Offline map and range rings: `watchpost/mapview.py` and `tools/map.py` render
  a self-contained offline SVG or HTML map from `data/board.json` with monitored
  locations, assets and public geolocated items, range rings in km and UTM,
  MGRS and Plus Code center labels, with no PMTiles or MapLibre basemap
  (`docs/MAP.md`).

Deferred from this pass:

- PMTiles and MapLibre basemap.
- TAK Server, protobuf, live ATAK streaming and mesh multicast.
- SALUTE field-report helper.
- Plus Code short or local codes and 11 to 15 digit grid refinement.
- UPS polar coordinates and datum transformations.
- Ellipsoid geodesic distance and final bearing.
- Persisting CoT height and error values (`hae`, `ce`, `le`).
- Peer discovery, automatic key distribution and asymmetric signatures.
- Probability and time calibration.

Offline tests only; no live network. No accuracy, probability or calibration
claim is added by these slices.

## Candidates

Dated 2026-12-23. No stage or date yet.

- **Spread over time** (shipped 2026-12-27, `docs/SPREAD.md`). What-If shows which assets a failure reaches.
  Added an hour-by-hour view of how far an attack could spread over 72 hours, along `feeds/access.csv`.
  Labelled `SIMULATED`; weights are model hours, not probabilities, and need calibration against recorded
  outcomes before anyone reads them as probabilities.
- **Ranked interventions** (shipped 2026-12-27, `docs/SPREAD.md`). `best_intervention` compares interventions
  one at a time. Added a greedy search (`rank_interventions`) that picks several within a responder budget and
  scores the rest again after each pick, because two interventions can cover the same path. Rewards delay in
  model hours, so the ranking still works when nothing stops the spread. Labelled `SIMULATED`; weights are
  model hours, not probabilities.

Tests to write first:

- Hour 0 equals the current state.
- The affected count never falls from one hour to the next.
- A 24-hour run equals the first 24 hours of a 72-hour run.
- Applying an intervention twice equals applying it once.
- The first pick equals a brute-force search on a small graph.
- Two runs on the same input give the same bytes.
