<!-- phrourios:header:start -->
<p align="center">
  <img src="assets/banner.svg" alt="Watchpost: self-hosted intelligence fusion and operational awareness" width="100%">
</p>

<p align="center">
  <img src="assets/badges.svg" alt="License AGPL-3.0, Python 3.11+, stdlib only, no telemetry, no CDN, status pre-1.0" height="34">
</p>
<!-- phrourios:header:end -->

# Watchpost

A self-hosted intelligence board. It reads feeds on a timer, folds them into one JSON store, and serves a single-page web UI on your own network. Python 3.11+, standard library only, no pip packages, no build step.

<p align="center">
  <img src="assets/screenshots/situation-map.png" alt="Watchpost situation map with a selected intelligence contact" width="100%">
</p>

<!-- phrourios:glance:start -->
## At a glance

| | |
| --- | --- |
| What | Self-hosted intelligence board: feeds, operational picture, PIR and I&W, consequence engine, What-If recovery and PACE failover, digital footprint and lenses, CoT and offline map, operational memory, backtesting and federated sharing |
| Runs on | Python 3.11+, standard library only, no build step |
| Reach | Loopback only (`127.0.0.1`); a VPN or SSH tunnel supplies the perimeter |
| License | AGPL-3.0 |
<!-- phrourios:glance:end -->

Licensed AGPL-3.0, Copyright 2026 Soteria Solutions LLC (see `LICENSE` and `NOTICE`). Open intelligence. No gates: every capability ships to every user. No subscriptions, no cloud account, no telemetry. Part of the Phrourios Security ecosystem (Photophore, PhrourRepograph, ExploitGraph) as an independent product.

## Quick start

### Try it in one command

```bash
python3 board.py --demo
```

Builds a fresh synthetic board in `.watchpost-demo/` (your repo feeds and data
stay untouched), starts a loopback server on `127.0.0.1`, prints the URL and
the demo login, and prints a 5-minute guided tour derived from the board
itself. No network is needed. Ctrl-C stops the server; the demo directory is
git-ignored and safe to delete. Options: `--no-serve` builds without starting
the server, `--port 0` picks a free port, `--demo-dir PATH` builds somewhere
else, and `--now ISO` makes the build deterministic.

### Manual setup

```bash
python3 tools/demo_data.py     # offline demo feeds and config
python3 board.py               # build data/board.json, data/wall.json and the web pages
mkdir -p ~/.config/watchpost
printf 'admin:pick-a-real-password\n' > ~/.config/watchpost/creds
chmod 600 ~/.config/watchpost/creds
WATCHPOST_CREDS=~/.config/watchpost/creds python3 server.py
./bin/watchpost hits --kev      # or query the board from the CLI
```

Open `http://127.0.0.1:8470`. Full setup, timer and kiosk notes: [INSTALL.md](INSTALL.md).

## Views

<p align="center">
  <img src="assets/screenshots/hits.png" alt="Watchpost hits view showing a KEV event matched to assets with its blast radius" width="32%">
  <img src="assets/screenshots/opsec.png" alt="Watchpost OPSEC exposure view showing observed changes and findings" width="32%">
  <img src="assets/screenshots/engagement.png" alt="Watchpost engagement journal showing TTP coverage and a missed technique" width="32%">
</p>
<p align="center">
  <img src="assets/screenshots/asset-graph.png" alt="Watchpost asset graph showing dependencies, single points of failure and correlated assets" width="49%">
  <img src="assets/screenshots/consequence.png" alt="Watchpost consequence view showing attack paths, target criticality and assumptions" width="49%">
  <img src="assets/screenshots/operational-memory.png" alt="Watchpost operational memory comparing predictions with recorded outcomes" width="49%">
  <img src="assets/screenshots/backtest.png" alt="Watchpost backtest view showing comparisons and calibration bins" width="49%">
</p>

Screenshots use the offline demo data from `tools/demo_data.py`.

The board also renders the PIR / I&W, FOOTPRINT and GEOSPATIAL AND COT views.

## Data and functions

- RSS and Atom feeds from a plain-text config
- CISA KEV vulnerability entries
- HTTP, HTTPS and TCP checks against targets you define
- Hand-kept actor table and optional monitored locations
- Living asset inventory and dependencies from `feeds/assets.csv` and `feeds/dependencies.csv`, with `tools/import_inventory.py` for JSON or CSV imports
- Deterministic correlation of events against assets with rule, evidence, confidence and provenance
- Dependency impact and single-points-of-failure analysis from the asset graph; assessments keep their assumptions visible
- Modeled attack paths over `feeds/access.csv` with ATT&CK technique labels, and compound incidents for overlapping correlated events
- What-If scenarios in `feeds/scenarios/*.json`: baseline impact, prevent/protect interventions, reduction comparison and a CLI (`tools/whatif.py`)
- Time-dependent recovery planning from `feeds/recovery.csv`: restore times, asset-hours, downtime timeline, intervention downtime reductions and deterministic repair-crew scheduling with a crew limit and makespan (`tools/recovery.py`); optional per-currency downtime cost arithmetic from `feeds/costs.csv` with unknown assets listed and no currency conversion
- Spread over time over `feeds/access.csv`: hour-by-hour 72-hour `SIMULATED` spread, What-If interventions at a chosen hour and a ranked intervention search within a responder budget (`tools/spread.py`, `tools/ranked.py`, `docs/SPREAD.md`)
- Operational Memory: prediction snapshots (consequence, incident, what-if and spread) and outcomes, comparison with missed and false impact, review-only correction proposals and a validation guard (`tools/memory.py`)
- Historical backtesting and calibration bins over stored predictions and outcomes, including spread predictions, with a no-lookahead guard, review-only corrections and a CLI (`tools/backtest.py`); results never claim accuracy
- Spread calibration report over stored spread predictions and outcomes: observed match fractions and modeled-hour coverage guarded by a minimum sample, with no probability or accuracy claim (`tools/calibrate.py`, `docs/BACKTEST.md`)
- PIR and I&W engine over `feeds/pirs.json` and `feeds/admiralty.csv`: deterministic `YES`, `NO` and `UNKNOWN` answers from stored Watchpost data, Admiralty source grades with `F6` default, sensor-silence alerts, cross-domain elevation, disagreement cards and a CLI (`tools/pir.py validate|report|evaluate`, `docs/PIR.md`)
- SEF 1.0 ingest: standard-library validation, canonical record hashing, accepted and rejected storage under `data/sef/`, inventory correlation and `board.sef` (`watchpost/sef.py`, `tools/import_sef.py`, `docs/SEF.md`)
- PACE failover: optional `pace_group`, `pace_tier`, `switchover_min` and `endurance_hours` columns in `feeds/dependencies.csv`, with `SIMULATED` P, A, C and E failover timelines in What-If and recovery planning (`watchpost/pace.py`, `docs/PACE.md`)
- Digital Footprint: local graph for consented principals in `feeds/principals.csv`, catalog and MCC lookup tables, mobile App Privacy Report and purchase imports, compartment bridges, five adversary lenses, local report and shareable summary under `data/footprint/` (`watchpost/footprint*.py`, `tools/footprint.py validate|report|lenses|summary|import-mobile|import-purchases`, `docs/FOOTPRINT.md`)
- Geospatial and CoT: standard-library offline UTM, MGRS, Plus Codes, haversine, azimuth and bounding box helpers, plus CoT 2.0 XML export and import (`watchpost/geo.py`, `watchpost/cot.py`, `tools/cot.py export|import`, `docs/COT.md`); imported CoT events carry `priv: true` and stay out of wall mode
- Footprint What-If: scenario JSON under `feeds/footprint_scenarios/` and `SIMULATED` bridge-removal deltas over the Footprint report, with no probability or accuracy claim (`watchpost/footprint_whatif.py`, `tools/footprint_whatif.py`, `docs/FOOTPRINT-WHATIF.md`)
- Offline map and range rings: self-contained offline SVG or HTML map from `data/board.json` with monitored locations, assets and public geolocated items, range rings in km and UTM, MGRS and Plus Code center labels, with no PMTiles or MapLibre basemap (`watchpost/mapview.py`, `tools/map.py`, `docs/MAP.md`)
- Board payload wiring: `board.pir`, the sanitized `board.footprint` report with bridges and lenses, and the `board.cot` export summary; wall payloads exclude all three and keep excluding `board.sef`, and `feeds/feeds.txt` seeds a `cot` feed row so `tools/cot.py import --source cot` works by default while the source must still be a configured feed id
- Federated sharing: sanitized allowlisted bundles with checksum or optional HMAC, a validated quarantine inbox and a CLI (`tools/federation.py`); imported bundles never merge into events automatically
- Peer key registry with generated, imported, rotated and revoked shared keys, key-id bundle verification and a redacted status view (`docs/FEDERATION-KEYS.md`)
- HTTP bundle push and pull between configured peers with per-peer bearer tokens and a loopback inbox endpoint (`tools/federation_sync.py`, `docs/FEDERATION-TRANSPORT.md`); records stay in the quarantine inbox
- Signed federation schedule file with ordered push and pull jobs, local key-ring verification, a timer example and offline tests (`docs/FEDERATION-SCHEDULE.md`)
- Push notifications for KEV matches, asset criticality changes and silent feeds through ntfy, Matrix, Discord or Slack webhooks, with per-route dedupe and retry state (`tools/notify.py`, `docs/NOTIFICATIONS.md`)
- OPSEC exposure monitor: self-collected DNS, certificate transparency, HTTP header, TLS certificate and ASN prefix observations, diffed against the previous snapshot with fixed finding levels and no risk score; collector, air-gapped import and the OPSEC view (`tools/exposure.py`, `docs/EXPOSURE.md`)
- Local verify monitor: TCP, TLS and HTTP probes of declared targets only, content-addressed runs and drift against the previous run with fixed finding levels and no risk score; collector and the VERIFY view (`tools/verify.py`, `docs/VERIFY.md`)
- CVE and asset enrichment: cached EPSS scores and Exploit-DB availability for every CVE in the store, plus optional Shodan, GreyNoise and HIBP lookups of declared IPs and domains behind environment keys; the ENRICH view (`tools/enrich.py`, `docs/ENRICH.md`)
- Read-only query API for the Hits view, asset reports and text search over the board (`/api/v1/query`, `/api/v1/assets/<id>`, `/api/v1/hits`) and the `bin/watchpost` CLI that wraps them: `query`, `asset`, `hits`, local board or remote API with Basic auth from the environment (`docs/QUERY-API.md`)
- Engagement journal with ATT&CK technique tagging and a detection backtest that keeps score and says plainly "would have missed this" (`tools/engagement.py`, `docs/ENGAGEMENTS.md`)
- Assets view with dependency map, asset cards, matched intelligence and the impact chain; Consequence view for attack paths, compound incidents, What-If comparisons and recovery planning; Memory, Backtest, Engagement and Federation views (inbox, keys and peer status); PIR / I&W, FOOTPRINT and GEOSPATIAL views
- Timeline, 14-day trends, actors, feed health, service status, archive and wall mode
- Collectors append raw JSONL and health lines; `board.py` upserts the normalized store and rebuilds the payloads and pages
- Wall and kiosk payloads are built from an allowlist; private items and internal fields never enter them
- Loopback server with basic auth, kiosk token, strict headers and hash-only script CSP
- The page renders feed data with `textContent`, loads nothing from a CDN and works air-gapped

## Docs

- [INSTALL.md](INSTALL.md): setup, credentials, timer, kiosk and remote viewing
- `docs/ARCHITECTURE.md`: event model and collector contract
- `docs/INVENTORY.md`: asset and dependency format, importer, correlation rules, impact and assumptions
- `docs/CONSEQUENCE.md`: attack path model, compound incidents, What-If schema and intervention rules
- `docs/SPREAD.md`: simulated spread over time along access paths, ranked interventions, assumptions and CLI
- `docs/RECOVERY.md`: restore-time and cost feeds, time-dependent recovery planning, repair-crew scheduling and cost model rules
- `docs/MEMORY.md`: prediction snapshots, outcome comparison, correction proposals and the validation guard
- `docs/BACKTEST.md`: historical backtesting, no-lookahead rules, comparison schema, calibration bins, spread calibration report and CLI
- `docs/FEDERATION.md`: bundle format, privacy allowlist, checksum and optional HMAC, quarantine inbox
- `docs/FEDERATION-KEYS.md`: peer key registry, key lifecycle, key-id bundle authentication and key distribution
- `docs/FEDERATION-TRANSPORT.md`: peer HTTP push and pull, loopback inbox endpoint and transport boundary
- `docs/FEDERATION-SCHEDULE.md`: federation next-pieces design note and signed schedule file schema, signature rules, failure behavior and CLI
- `docs/NOTIFICATIONS.md`: webhook routes, triggers, state, retries and notification security
- `docs/ENGAGEMENTS.md`: engagement journal schema, authorization boundary, evidence rules, score schema and CLI
- `docs/EXPOSURE.md`: OPSEC exposure monitor config, snapshot shape, analyzer rules, collector, CLI and air-gapped import
- `docs/VERIFY.md`: local verify config, probe rules, run store, drift rules and CLI
- `docs/ENRICH.md`: EPSS and Exploit-DB caches, provider keys, staleness rules and CLI
- `docs/QUERY-API.md`: query, asset report and hits endpoints, auth, parameters, envelopes and error codes
- `docs/PIR.md`: PIR, SIR and indicator config, Admiralty source grades, YES/NO/UNKNOWN evaluation, silence alerts, elevation and disagreement cards
- `docs/SEF.md`: SEF 1.0 validation, canonical hash, inbox and storage, correlation rules, `board.sef` and CLI
- `docs/PACE.md`: PACE tiers and extended dependency columns, failover rules, What-If and recovery schemas, worked examples and limits
- `docs/FOOTPRINT.md`: consented principals, catalogs, mobile and purchase imports, graph and bridges, five adversary lenses, report and shareable summary
- `docs/FOOTPRINT-WHATIF.md`: Footprint What-If scenarios and `SIMULATED` bridge-removal deltas over the Footprint report, with no probability or accuracy claim
- `docs/COT.md`: geospatial helpers, CoT 2.0 XML export and import, CLI and limits
- `docs/MAP.md`: offline map and range rings from board data
- `docs/GOALPOST-2026-12.md`: direction, living operational twin and consequence engine

## Status

Pre-1.0. Stage 0 core with SEF 1.0 ingest and geospatial and CoT helpers, Stage 1 asset graph with PACE failover, Stage 2 correlation with the PIR and I&W engine, Stage 3 consequence engine, Stage 4 What-If, recovery planning with repair-crew scheduling and downtime costs, PACE failover in What-If and recovery, spread over time and ranked interventions, Stage 5 Operational Memory with spread predictions, historical backtesting and calibration bins, and Stage 6 federation with a peer key registry and HTTP transport are shipped, plus context-aware hits matching, webhook push notifications, the engagement journal with detection backtest, the OPSEC exposure monitor, the local verify monitor, CVE and asset enrichment, and the Digital Footprint core with five adversary lenses. The board carries `board.pir`, `board.footprint` and `board.cot` payloads, and the PIR / I&W, FOOTPRINT and GEOSPATIAL AND COT views, Footprint What-If and the offline map with range rings are included; wall payloads exclude SEF, PIR, Footprint and CoT data. No accuracy claim is made and no probability calibration model exists. See `ROADMAP.md` and the docs above.

Publication name check (2026-12-23): no `Phrourios/Watchpost` GitHub repository existed. The PyPI name `watchpost` is used by an unrelated project, so Watchpost does not publish a PyPI package under that name.

## License

AGPL-3.0, Copyright 2026 Soteria Solutions LLC. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

## Origin

Watchpost started as my personal reconnaissance board. It kept me updated on events worldwide and in my own lane.

I built it for myself, then released it so others could have working pipelines and safety. The code is my own work. I did not build it from or fork it from any current public offering.
