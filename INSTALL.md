# Install

Watchpost needs Python 3.11 or newer. Nothing else. No pip packages, no Node, no build step.

## One-command demo

```bash
python3 board.py --demo
```

Builds a fresh synthetic board in `.watchpost-demo/`, starts a loopback server
on `127.0.0.1`, prints the URL and the demo login, and prints a 5-minute
guided tour derived from the board itself. Your repo feeds and data stay
untouched: the demo copies the web shell into its own directory and seeds it
with offline demo data. No network is needed. Ctrl-C stops the server.

Options: `--no-serve` builds without starting the server, `--port 0` picks a
free port, `--demo-dir PATH` builds somewhere other than `.watchpost-demo`,
and `--now ISO` makes the build deterministic. The demo directory is
git-ignored; delete it any time. The rest of this file covers the manual
setup, timers and kiosk notes.

## Quick start

```bash
python3 tools/demo_data.py     # write seed configs and offline demo data
python3 board.py               # build data/board.json, data/wall.json and the web pages
mkdir -p ~/.config/watchpost
printf 'admin:pick-a-real-password\n' > ~/.config/watchpost/creds
chmod 600 ~/.config/watchpost/creds
WATCHPOST_CREDS=~/.config/watchpost/creds python3 server.py
```

Open `http://127.0.0.1:8470`. The first password prompt wants the user and
password from your creds file (see Credentials).

The demo data is offline and deterministic. Use `--now 2026-12-23T12:00:00Z` to
reproduce a build byte for byte. Real runs replace the example feed URLs in
`feeds/feeds.txt` and the targets in `feeds/checks.txt`.

## Layout

| Path | Job |
|---|---|
| `board.py` | aggregator: reads raw JSONL and health lines, writes `data/events.jsonl`, `data/board.json`, `data/wall.json` and the generated pages |
| `server.py` | loopback static server with basic auth, kiosk token, strict headers and the read-only query API (`docs/QUERY-API.md`) |
| `watchpost/` | config, schema, normalization, store, aggregation, inventory, correlation, consequence, incidents, attack paths, What-If, recovery, memory, backtest, calibrate, federation, federation keys, transport, PIR and Admiralty, SEF, PACE, footprint, geospatial, CoT, map view, footprint What-If, rendering and HTTP modules |
| `feeds/` | your config: `feeds.txt`, `checks.txt`, `actors.tsv`, optional `locations.tsv`, `assets.csv`, `dependencies.csv`, `access.csv`, `recovery.csv`, `costs.csv`, `pirs.json`, `admiralty.csv`, `principals.csv`, `rtb_catalog.csv`, `mcc_rules.csv`, `exposure.json`, and `scenarios/*.json`, `footprint_scenarios/*.json`, `engagements/*.json` |
| `bin/watchpost` | thin CLI for board queries: `query`, `asset`, `hits`, local board or remote API (`docs/QUERY-API.md`) |
| `tools/` | `demo_data.py`, `import_inventory.py`, `whatif.py`, `recovery.py`, `spread.py`, `ranked.py`, `memory.py`, `backtest.py`, `calibrate.py`, `federation.py`, `federation_sync.py`, `notify.py`, `engagement.py`, `exposure.py`, `verify.py`, `enrich.py`, `import_sef.py`, `pir.py`, `footprint.py`, `footprint_whatif.py`, `cot.py`, `map.py` and the three keyless collectors: `collect_rss.py`, `collect_kev.py`, `collect_checks.py` |
| `web/` | `shell.html` (source), `app.css`, `app.js`; `index.html` and `wall.html` are generated and ignored |
| `data/` | runtime store and payloads, ignored by git |
| `tests/` | offline test suite (`python3 -m unittest discover -s tests -v`) |

## Collectors

All collectors are standard-library scripts with no API keys. They write raw
events to `data/raw/<collector>.jsonl` and health lines to
`data/health/<collector>.jsonl`. A failed fetch writes a health line and exits
nonzero. Collectors verify TLS, time out, cap response size and reject XML
DTD or entity declarations.

```bash
python3 tools/collect_rss.py     # RSS and Atom feeds from feeds/feeds.txt
python3 tools/collect_kev.py     # CISA KEV JSON feed from feeds/feeds.txt
python3 tools/collect_checks.py  # HTTP, HTTPS and TCP checks from feeds/checks.txt
python3 board.py                 # rebuild after collection
```

All accept `--root DIR`, `--config PATH` and `--timeout SECONDS`.

## Asset inventory

Add monitored assets to `feeds/assets.csv` and dependencies to
`feeds/dependencies.csv`. To bring in an existing JSON or CSV inventory:

```bash
python3 tools/import_inventory.py --input inventory.json --dry-run
python3 tools/import_inventory.py --input inventory.json
python3 board.py                 # rebuild correlations and impact assessments
```

See `docs/INVENTORY.md` for the columns, validation rules, import modes and
correlation and consequence assumptions. The asset inventory is operator-only:
no asset fields enter `wall.json` or the wall page.

## PACE failover

`feeds/dependencies.csv` accepts four optional PACE columns after the core
header:

```
from,to,kind,reason,source,pace_group,pace_tier,switchover_min,endurance_hours
```

Rows with all four PACE cells blank stay plain dependencies. A PACE group lists
`P`, `A`, `C` and `E` tiers for one consumer asset and runs in that order with
no failback and no retry of an exhausted tier. `watchpost/pace.py` adds
`SIMULATED` failover timelines to What-If and recovery results. The numbers are
model arithmetic, not probabilities.

```bash
python3 board.py
python3 tools/whatif.py --root . --json
python3 tools/recovery.py --root . --json
```

See `docs/PACE.md` for validation rules, group consistency, worked examples and
assumptions.

## OPSEC exposure

The exposure monitor observes your own infrastructure: DNS, certificate
transparency entries, HTTP response headers, TLS certificates and announced
ASN prefixes. The config lives in `feeds/exposure.json` and lists authorized
or owned targets only. Collecting is the only step that touches the network;
`board.py` analyzes stored snapshots.

```bash
python3 tools/exposure.py template                 # starter config on stdout
python3 tools/exposure.py status --root .          # latest report, text or --json
python3 tools/exposure.py collect --root .         # fetch and store a snapshot
python3 tools/exposure.py collect --root . --dry-run   # fetch, store nothing
python3 tools/exposure.py import --root . --file snapshot.json  # air-gapped import
python3 board.py                                   # rebuild with the exposure report
```

The board diffs the newest snapshot against the previous one and shows the
changes and header findings in the OPSEC view. There is no risk score and no
accuracy claim. See `docs/EXPOSURE.md`.

## Local verify

The verify monitor probes only the targets you declare in `feeds/verify.json`:
TCP connect, an unverified TLS read and an HTTP header grab. Runs are
content-addressed and stored under `data/verify/`; each run diffs against the
previous one and reports port, certificate, header and reachability changes
plus absolute findings. It never scans and never scores.

```bash
python3 tools/verify.py template                 # starter config on stdout
python3 tools/verify.py status --root .          # latest report, text or --json
python3 tools/verify.py collect --root .         # probe every declared target
python3 tools/verify.py collect --root . --dry-run   # probe, store nothing
python3 board.py                                 # rebuild with the verify report
```

A target with no declared ports but a working HTTP or TLS endpoint counts as
reachable. See `docs/VERIFY.md`.

## CVE and asset enrichment

Enrichment caches public threat data for the CVEs already in your store and,
behind API keys you set in the environment, looks up declared IPs and domains.
Board builds stay offline; only these CLIs touch the network. EPSS scores and
the Exploit-DB availability index need no key and go stale on fixed timers
(EPSS after 7 days, the index after 30). Shodan, GreyNoise and HIBP read keys
from `WATCHPOST_SHODAN_KEY`, `WATCHPOST_GREYNOISE_KEY` and
`WATCHPOST_HIBP_KEY`; keys are never stored or printed and cached lookups go
stale after 24 hours.

```bash
python3 tools/enrich.py status --root .                  # enrichment and provider status
python3 tools/enrich.py epss --root . --bulk             # daily EPSS bulk CSV, no key
python3 tools/enrich.py epss --root . --cve CVE-2021-44228
python3 tools/enrich.py exploits --root .                # rebuild the Exploit-DB index
python3 tools/enrich.py providers --root . --all-subjects
python3 tools/enrich.py run --root .                     # bulk EPSS, index, then providers
python3 board.py                                         # rebuild with the enrichment report
```

EPSS is a probability model, not a risk score, and the board says so. See
`docs/ENRICH.md`.

## Query CLI

`bin/watchpost` answers "does this hit me" from the command line, reading
`data/board.json` locally or a running server with `--url`:

```bash
./bin/watchpost query "kev matching prod"    # text search over hits
./bin/watchpost asset edge-gw-01 --blast     # one asset report
./bin/watchpost hits --kev --json            # KEV hits as JSON
```

Exit codes: 0 success, 1 query or server error, 2 argument misuse. Remote
mode takes Basic auth from `WATCHPOST_USER` and `WATCHPOST_PASS`. Full
reference: `docs/QUERY-API.md`.

## Attack paths and What-If

Modeled attacker movement lives in `feeds/access.csv` (`from,to,technique,reason,source`
with ATT&CK technique ids). What-If scenarios live in `feeds/scenarios/*.json`.

```bash
python3 board.py                                         # builds paths, incidents and scenarios
python3 tools/whatif.py --root .                         # text summary of all scenarios
python3 tools/whatif.py --scenario feeds/scenarios/fiber-cut.json --json
```

See `docs/CONSEQUENCE.md` for attack path semantics, compound incident grouping
rules, scenario schema, intervention rules and limits.

## Engagement journal

Authorized operations live in `feeds/engagements/*.json`, one file per
operation. Each file records the written authorization, the window, the target
assets, the TTP uses tagged with ATT&CK technique ids and any fired detections.
`board.py` scores every TTP use against the board and the ENGAGEMENTS view
says plainly which uses Watchpost would have missed:

```bash
python3 tools/engagement.py list --root .
python3 tools/engagement.py score edge-exercise --root .
python3 tools/engagement.py template          # starter skeleton on stdout
```

See `docs/ENGAGEMENTS.md` for schema, validation, evidence rules, the score
schema and the no-accuracy-claim caveat.

## PIR and indicators

Standing Priority Intelligence Requirements live in `feeds/pirs.json` and
optional source grades in `feeds/admiralty.csv` (header
`collector,source,reliability,credibility,note`; ungraded sources default to
`F6`). `tools/pir.py` validates the files and evaluates stored board data to
`YES`, `NO` or `UNKNOWN`, with sensor-silence alerts, cross-domain elevation and
disagreement cards. It reads the existing board and never rebuilds it.

```bash
python3 tools/pir.py validate --root .
python3 tools/pir.py report --root . --now 2026-12-23T12:00:00Z
python3 tools/pir.py evaluate --root . --json
```

The board carries the report as `board.pir` and renders it in the PIR / I&W
view. The output makes no accuracy or probability claim. See `docs/PIR.md` for
the schema, indicator kinds, Admiralty lookup order and evaluation rules.

## SEF 1.0 ingest

Put SEF 1.0 record JSON files in `data/inbox/sef/` and run the importer. It
validates records with the standard library, stores accepted records in
`data/sef/records.jsonl` (deduplicated by canonical record SHA-256), quarantines
rejected files in `data/sef/rejected.jsonl` and correlates accepted records to
inventory assets. `board.py` adds the summary at `board.sef`.

```bash
python3 tools/import_sef.py --root .
python3 tools/import_sef.py --root . --file exports/record.json
python3 board.py
```

`--file` is repeatable and runs in addition to the inbox. Errors use file
basenames and never echo record contents. SEF data is board-only and never
enters the wall payload or wall page. See `docs/SEF.md` for validation rules,
correlation rules, canonical hashing and limits.

## Digital Footprint and What-If

Only consented principals may appear in `feeds/principals.csv`; every row needs
`consent=granted` and a `consent_source`. Lookup tables live in
`feeds/rtb_catalog.csv` and `feeds/mcc_rules.csv`, and stored mobile and purchase
imports live under `data/footprint/`. Everything runs offline and makes no
network calls.

```bash
python3 tools/footprint.py validate --root .
python3 tools/footprint.py report --root .
python3 tools/footprint.py lenses --root .
python3 tools/footprint.py summary --root .
python3 tools/footprint.py import-mobile --root . --file report.ndjson
python3 tools/footprint.py import-purchases --root . --file statement.csv
```

`report` and `lenses` show local values; `summary` prints only the allowlisted
shareable summary. The board carries the sanitized report as `board.footprint`
and renders it in the FOOTPRINT view. Footprint What-If scenarios live in
`feeds/footprint_scenarios/`; `tools/footprint_whatif.py` reports `SIMULATED`
bridge-removal deltas over the Footprint report with no probability or accuracy
claim. See `docs/FOOTPRINT.md` and `docs/FOOTPRINT-WHATIF.md`.

## Geospatial, CoT and offline map

`watchpost/geo.py` provides offline standard-library conversions for UTM, MGRS,
Plus Codes, haversine distance, azimuth and bounding boxes. `tools/cot.py`
exports CoT 2.0 XML from `data/board.json` and imports CoT XML into
`data/raw/cot.jsonl`. The import `--source` must be a feed id configured in
`feeds/feeds.txt`; the repository seeds a `cot` row so `--source cot` works
by default:

```
cot	COT INGEST	rss	https://example.invalid/cot.xml	60
```

```bash
python3 tools/cot.py export --root . --out data/cot.xml
python3 tools/cot.py export --domain geo --category scene
python3 tools/cot.py export --kind assets --out assets.xml
python3 tools/cot.py import --input data/cot.xml --source cot
python3 tools/cot.py import --input - --source cot --run-id run-1 --fetched-at 2026-12-30T12:00:00Z
```

Imported CoT events are stored with `priv: true` and never enter wall mode;
export reads only public items and never writes private fields. The board
carries the export summary as `board.cot`, and the GEOSPATIAL AND COT view and
an offline map are included: `watchpost/mapview.py` and `tools/map.py` render a
self-contained SVG or HTML map from `data/board.json` with monitored locations,
assets and public geolocated items, range rings in km and UTM, MGRS and Plus Code center
labels, with no PMTiles or MapLibre basemap. Build the board with `board.py`
first and see `docs/MAP.md` for the map command line. See `docs/COT.md` for
CoT export and import rules and limits.

## Recovery, memory and federation

Restore times live in `feeds/recovery.csv` (`asset_id,restore_min,reason,source`).
Scenarios may set `duration_min` (default 720). Optional hourly costs live in
`feeds/costs.csv` (`asset_id,cost_per_hour,currency,source`) and add
per-currency `SIMULATED` cost arithmetic. `board.py` attaches a
`recovery` plan to each scenario and the Consequence view shows the downtime
timeline, comparison and cost. See `docs/RECOVERY.md`.

Operational Memory records predictions and outcomes under `data/memory/`.
`board.py` snapshots predictions on every build; record outcomes and view the
comparison and review-only correction proposals with:

```bash
python3 tools/memory.py outcome --root . --file outcomes.json
python3 tools/memory.py report --root .
python3 tools/memory.py report --root . --json
```

Federated sharing exports only explicitly selected, non-private events after
an allowlist sanitization step. Imported bundles go to a quarantine inbox and
never merge into events automatically:

```bash
python3 tools/federation.py export --root . --peer my-peer --source news --out bundle.json
python3 tools/federation.py inspect bundle.json
python3 tools/federation.py import bundle.json --root .
```

See `docs/MEMORY.md` and `docs/FEDERATION.md` for schemas, guards and limits.

## Backtesting, keys and transport

Historical backtesting replays stored predictions and outcomes without lookahead
and groups compared rows into deterministic confidence bins:

```bash
python3 tools/backtest.py run --root .
python3 tools/backtest.py run --root . --json
python3 tools/backtest.py run --root . --min-sample 20 --min-bin-sample 20 --save
```

`board.py` also runs the backtest at the build timestamp and adds
`backtest`, `backtest_summary` and `calibration` to `board.json`. See
`docs/BACKTEST.md`.

Report observed spread match counts and modeled-hour coverage with the
read-only spread calibration report:

```bash
python3 tools/calibrate.py run --root .
python3 tools/calibrate.py run --root . --json
python3 tools/calibrate.py run --root . --min-sample 20
```

The report stays `insufficient_data` below `--min-sample`, keeps spread rows
out of the numeric-confidence bins and makes no probability or accuracy claim.
See `docs/BACKTEST.md`.

The peer key registry lives in `config/federation/peers.json`. Manage shared
keys through `tools/federation.py`, then check the redacted status:

```bash
python3 tools/federation.py keygen --root . --key-id site-2026 --peer site-a --local
python3 tools/federation.py key-import --root . --key-id peer-2026 --file /secure/peer-2026.key --peer peer-a
python3 tools/federation.py key-rotate --root . --new-key-id site-2027
python3 tools/federation.py keys --root . --json
```

`board.py` includes the redacted key and peer status as
`board.federation_status`. Key bytes and token paths never appear there.

Push and pull signed bundles over HTTP with configured peers:

```bash
python3 tools/federation_sync.py push --root . --peer lab-b --source kev-main --timeout 10
python3 tools/federation_sync.py pull --root . --peer lab-b --timeout 10
python3 tools/federation_sync.py status --root . --json
```

Run ordered push and pull jobs from a signed schedule at
`config/federation/schedule.json`:

```bash
python3 tools/federation_sync.py schedule-sign --root . --file schedule.draft.json
python3 tools/federation_sync.py schedule-validate --root . --json
python3 tools/federation_sync.py schedule-run --root . --dry-run
python3 tools/federation_sync.py schedule-run --root .
```

The schedule is signed and verified with the local peer key in the key ring.
A tampered or invalid schedule is refused before any request runs. The
schedule file is mode 600 in a mode 700 `config/federation/` directory. See
`docs/FEDERATION-SCHEDULE.md` for the schema, draft format and failure rules.

The loopback server accepts `POST /federation/inbox` when a peer token is
configured. Peer URLs must be HTTPS except loopback hosts. Keep key and token
files mode 600 under `config/federation/`. See `docs/FEDERATION-KEYS.md` and
`docs/FEDERATION-TRANSPORT.md`.

## Credentials

`server.py` requires the file named by `WATCHPOST_CREDS`. It must be a regular
file with mode 600 and exactly one `user:password` line. The server refuses to
start if it is missing, loose, empty or malformed.

```bash
mkdir -p ~/.config/watchpost
printf 'admin:pick-a-real-password\n' > ~/.config/watchpost/creds
chmod 600 ~/.config/watchpost/creds
export WATCHPOST_CREDS=~/.config/watchpost/creds
```

## Kiosk wall

`/wall` shows the public wall payload only: private items, provenance,
entities, locations, actors and service names never enter it. The wall payload
also excludes the SEF, PIR, Footprint and CoT keys (`board.sef`, `board.pir`,
`board.footprint`, `board.cot`). Basic auth can
open `/wall`. For a kiosk without a password prompt, set a token of at least 32
characters in `WATCHPOST_KIOSK_TOKEN` or in the mode-600 file named by
`WATCHPOST_KIOSK_TOKEN_FILE`:

```bash
export WATCHPOST_KIOSK_TOKEN_FILE=~/.config/watchpost/kiosk-token
python3 server.py
# open http://127.0.0.1:8470/wall?kiosk=<token> once; it sets an HttpOnly cookie scoped to /wall
```

The token is never logged and the cookie opens `/wall` only, not `/` or
`/board.json`.

## Keeping it local

The server binds to `127.0.0.1` and that is the design. It has no TLS, no rate
limiting, and no account system. Do not port-forward it to the internet.

Remote viewing options, best first:
1. A mesh VPN such as Tailscale, with its `serve` feature pointed at the loopback port.
2. WireGuard with the board host as a peer.
3. An SSH tunnel: `ssh -L 8470:127.0.0.1:8470 host`.

The access layer supplies TLS and the real perimeter. Keep the basic-auth
lock on the door anyway.

## Timer

Rebuild every 15 minutes with a systemd user timer:

```ini
# ~/.config/systemd/user/watchpost.service
[Unit]
Description=Watchpost board build
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 %h/Work/phrourios/security/Watchpost/board.py

# ~/.config/systemd/user/watchpost.timer
[Unit]
Description=Watchpost build every 15 minutes
[Timer]
OnCalendar=*:*/15
Persistent=true
[Install]
WantedBy=timers.target
```

```bash
systemctl --user enable --now watchpost.timer
```

Collectors can run on their own timers. Their configured `interval_min` is the
expected pull period; the board marks a source stale after twice that interval.
For example, a KEV pull every hour:

```ini
# ~/.config/systemd/user/watchpost-kev.service
[Unit]
Description=Watchpost KEV collector
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 %h/Work/phrourios/security/Watchpost/tools/collect_kev.py

# ~/.config/systemd/user/watchpost-kev.timer
[Unit]
Description=Pull CISA KEV hourly
[Timer]
OnCalendar=hourly
Persistent=true
[Install]
WantedBy=timers.target
```

Push notifications run after each board build. Chain them in one unit so the
alerts always reflect the newest board:

```ini
# ~/.config/systemd/user/watchpost-notify.service
[Unit]
Description=Watchpost board build then alert push
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 %h/Work/phrourios/security/Watchpost/board.py
ExecStart=/usr/bin/python3 %h/Work/phrourios/security/Watchpost/tools/notify.py
EnvironmentFile=%h/.config/watchpost/notify.env

# ~/.config/systemd/user/watchpost-notify.timer
[Unit]
Description=Push Watchpost alerts every 15 minutes
[Timer]
OnCalendar=*:*/15
Persistent=true
[Install]
WantedBy=timers.target
```

`notify.env` holds the webhook environment variables (see
docs/NOTIFICATIONS.md). Keep it `chmod 600`; the file is a secret. If the
board timer above already runs, drop the first `ExecStart` line from the
notify unit instead of building twice.

Run the signed federation schedule on a timer. The schedule file is
`config/federation/schedule.json`; show the full path in `--root` so the unit
finds the same root as the board timer:

```ini
# ~/.config/systemd/user/watchpost-federation.service
[Unit]
Description=Watchpost signed federation schedule
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 %h/Work/phrourios/security/Watchpost/tools/federation_sync.py schedule-run --root %h/Work/phrourios/security/Watchpost

# ~/.config/systemd/user/watchpost-federation.timer
[Unit]
Description=Run Watchpost federation schedule hourly
[Timer]
OnCalendar=hourly
Persistent=true
[Install]
WantedBy=timers.target
```

```bash
systemctl --user enable --now watchpost-federation.timer
```

A failed run stops at the failed job and exits nonzero. The next timer firing
validates the schedule again and retries from the first job. See
`docs/FEDERATION-SCHEDULE.md`.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

The suite is offline: collector tests use local loopback servers and parsed
fixtures, and server tests bind loopback ephemeral ports only.

## Repo status

Stage 0 core with SEF 1.0 ingest and geospatial and CoT helpers, Stage 1 asset
graph with PACE failover, Stage 2 correlation with the PIR and I&W engine,
Stage 3 consequence engine, Stage 4 What-If and recovery planning with downtime
costs, PACE failover, spread over time and ranked interventions, Stage 5
Operational Memory with historical backtesting, calibration bins and the spread
calibration report, and Stage 6 federation with peer keys and HTTP transport.
The Digital Footprint core ships with five adversary lenses, the PIR / I&W,
FOOTPRINT and GEOSPATIAL AND COT views, board payload wiring, Footprint What-If
and the offline map. See `docs/FOOTPRINT.md`, `docs/PIR.md`,
`docs/SEF.md`, `docs/PACE.md`, `docs/COT.md`, `docs/FOOTPRINT-WHATIF.md` and
`docs/MAP.md`. Generated files (`data/`, `web/index.html`, `web/wall.html`) are
ignored by git; never commit them.
