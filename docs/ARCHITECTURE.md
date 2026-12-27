# Watchpost architecture

Positioning: an open, self-hosted intelligence fusion platform. It collects,
correlates, contextualizes and visualizes intelligence from any source, and
gives the operator one operational picture. No subscriptions, no feature
gates, no cloud dependency, no telemetry.

Watchpost sits between threat-intelligence platforms, OSINT dashboards,
infrastructure monitoring and local situational-awareness tools. Other tools
are useful benchmarks for capability, not blueprints.

## 1. Fusion core

Every source lands in one event model. A CISA KEV entry, a firewall alert, an
earthquake and a power outage are the same kind of row, correlated by time,
location, entity, confidence and provenance. They are not treated as equal
threats; the classification and scoring carry the difference.

### Event schema (v0)

| Field | Type | Notes |
|---|---|---|
| id | string | source-scoped, stable |
| ts | ISO-8601 | event time, not pull time |
| source | string | collector id |
| domain | enum | cyber, geo, net, sensor |
| category | string | within domain: news, vuln, scene, raw, ... |
| title / body | text | normalized, trimmed |
| tags[] | string[] | free labels from source or enrichment |
| entities[] | string | actors, CVEs, IOCs, orgs, hostnames |
| ll | [lat, lon] or null | where the event happened, not where the server is |
| hot | 0-100 | source-supplied or rule-computed heat |
| confidence | 0-1 | collector trust, not model vibes |
| priv | bool | strips from wall/public views |
| prov | object | collector, run id, fetched_at, raw ref |

The UI payload (`board.json`) is one render of this model plus derived
assessments. Collectors write raw snapshots; the aggregator normalizes.

### Collector contract

A collector is any script or service that drops events (raw or normalized)
plus a health line (last pull, result) on its own schedule. The aggregator
never trusts a collector, it trusts the snapshot: provenance is recorded per
item. Adapters are first-class: RSS, KEV, MISP/STIX-TAXII, Syslog/Zeek/
Suricata files, MQTT, SDR demod notes, anything that can append JSONL.

## 2. Map engine (tiered)

- Tier 0 (default, shipped): embedded dot-matrix world grid in SVG. Zero
  dependencies, zero bytes from the network, works air-gapped. Range rings,
  domain filters, click-to-inspect. This stays forever: it is the fallback
  that always draws.
- Tier 1 (recommended real basemap): MapLibre GL JS (BSD-3) with a single
  Protomaps PMTiles file (BSD/CDLA-licensed data). One file per region or
  world basemap, served from disk by the Watchpost server. No API keys, no
  tile server, no external calls. Vendored, pinned.
- Tier 2 (opt-in light): Leaflet (BSD-2) with local raster tiles or MBTiles,
  for small devices where MapLibre is too heavy.
- Tier 3 (opt-in advanced): CesiumJS (Apache-2.0) globe with satellite.js
  SGP4 propagation, inspired by T-Crypt/worldsimulator (WorldView). Never
  requires Google Maps or Cesium Ion keys; those are vendor-locked and
  against rule one.
- Live signal sources are optional collectors, never required: local
  dump1090/readsb feeds (ADS-B from your own receiver), CelesTrak TLE pulls
  (cached), OpenSky API (rate-limited). The board must render fully with a
  static snapshot.
- Export: CoT (Cursor-on-Target) XML stream per event schema, so TAK/ATAK
  clients can consume the picture (roadmap phase 8).

## 3. Explainable assessment engine

No single universal threat number. Profiles are configurable; every score
answers five questions on screen: what triggered it, which sources support
it, how reliable they are, how recent the evidence is, what would change it.

Profiles: cyber posture, infrastructure, geographic, organizational,
personal readiness. The shipped default (THREATCON chip) is a simple
deterministic composite of hot exploited vulns, down services and stale
collectors. Deterministic first; nothing in the score may come from a model.

## 4. PIR engine

The operator writes standing questions; the board answers continuously:
YES / NO / UNKNOWN. UNKNOWN is a real answer: thin source coverage is
reported as coverage, never as safety. Each answer carries its evidence line
and links to the views that prove it. Later phases add user-defined PIRs in
config, not just built-ins.

## 5. Relationship graph

Signature direction: actor/campaign/malware/infrastructure/vuln/org graph,
where every edge stores provenance, timestamp, confidence and a plain-words
reason. The current actor map in the UI is the preview; the graph becomes
first-class once the entity table exists in the schema.

The living asset graph (assets and dependency edges from `feeds/assets.csv` and
`feeds/dependencies.csv`) is shipped separately; see `INVENTORY.md` for its
format, correlation rules and consequence assumptions. Modeled attack paths
(`feeds/access.csv`), compound incidents and What-If scenarios are described in
`CONSEQUENCE.md`. Time-dependent recovery planning over `feeds/recovery.csv`
is in `RECOVERY.md`, hour-by-hour spread over `feeds/access.csv` and ranked
interventions over it are in `SPREAD.md`, Operational Memory and the validation guard are in
`MEMORY.md`, historical backtesting and calibration bins are in `BACKTEST.md`,
and the sanitized federation bundle and quarantine inbox are in
`FEDERATION.md`. Peer keys and key-id bundles are in `FEDERATION-KEYS.md`, and
HTTP bundle push and pull are in `FEDERATION-TRANSPORT.md`.

## 6. AI rule

Deterministic collection, storage, correlation and assessment work without
AI. Optional local-model analysis (user's own GPU, e.g. an OpenAI-compatible
endpoint on the LAN) may summarize, translate, and assist investigation. AI
never edits event data and never authors a score silently.

## 7. Roadmap

The 2026-12 goalpost (GOALPOST-2026-12.md) restages this list around the
Living Asset Graph and the Consequence Engine; it supersedes the phase
ordering here, not the phase-0 contracts.

| Phase | Target | State |
|---|---|---|
| 1 | Visual identity, ops deck, status, registry, wall | in this build |
| 2 | Universal feed/collector architecture | shipped (Stage 0) |
| 3 | Normalized event schema + aggregator (Python, stdlib) | shipped (Stage 0) |
| 4 | Map tier 1 (MapLibre + PMTiles) + watch zones | planned |
| 5 | Explainable profiles + user PIRs | planned |
| 6 | Entity + relationship graph | planned |
| 7 | Local-AI assist (opt-in) | planned |
| 8 | Sensors + CoT/TAK export | advanced |
| 9 | Community connectors, federation (MISP/TAXII) | advanced; local sanitized bundle export, quarantine inbox, peer key registry and HTTP transport shipped as the Stage 6 foundation |

## 8. Licensing

AGPL-3.0 (operator's call 2026-12-23, replacing the initial MIT). Network
hosted derivatives must publish their changes; direct use stays free and
unconditional. Vendored components stay in the
permissive family (BSD/MIT/Apache) either way. Third-party data sources may
carry their own licenses and quotas; Watchpost never promises data it does
not control.
