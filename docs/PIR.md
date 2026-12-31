# PIR and Indicators & Warnings engine

The PIR engine answers the operator's standing Priority Intelligence
Requirements (PIRs) from stored Watchpost data. It uses deterministic rules
over `data/board.json` and `data/health/*.jsonl`. It never calls the network,
never calls a model and never claims accuracy or probability.

Each PIR reports `YES`, `NO` or `UNKNOWN`. `UNKNOWN` is a real answer: a stale
or offline collector, a missing feed or absent data produces `UNKNOWN` or an
explicit `SENSOR_SILENT` / collection-gap alert, never `NO`.

## Files and inputs

`python3 tools/pir.py report` reads these files from `--root`:

| Path | Required | Use |
|---|---|---|
| `feeds/pirs.json` | yes | PIR, SIR and indicator configuration. Missing or invalid fails with a clean error. |
| `feeds/admiralty.csv` | no | Source grade mapping. Missing means every source is ungraded `F6`. |
| `data/board.json` | yes | Built board payload with `items`, `feeds`, `services`, `exposure`, `verify` and `generated_at`. Missing fails with `data/board.json: missing; run python3 board.py --root . first`. The tool never rebuilds the board by itself. |
| `data/health/*.jsonl` | no | Collector health lines. The latest line per source gives the exact last-seen time and collector id. |
| `feeds/checks.txt` | no | Check ids, names, probes and targets. Used for check source status and disagreement matching. |
| `feeds/feeds.txt` | no | Feed ids and kinds. Used to infer the collector id (`rss` or `kev`) when no health line exists. |

`validate` reads only `feeds/pirs.json` and `feeds/admiralty.csv`. It does not
need `data/board.json`.

Source ids are the Watchpost source identifiers: a feed id from `feeds/feeds.txt`,
a check id from `feeds/checks.txt`, or the reserved ids `exposure` and
`verify`. Source ids share one namespace in `requires`, collection gaps,
alerts and `feeds/admiralty.csv`.

## `feeds/pirs.json` schema

Top-level object keys:

| Key | Type | Default | Meaning |
|---|---|---|---|
| `version` | integer | required | Must be `1`. |
| `name` | string | `Watchpost standing PIRs` | Config label, up to 120 characters. |
| `window_min` | integer 1..43200 | `1440` | Default lookback window for `event_match` indicators. |
| `elevation.window_min` | integer 1..43200 | `60` | Maximum time between tripped indicators from different domains for elevation. |
| `silence.stale_factor` | integer 1..100 | `2` | A feed or check is stale when age exceeds `interval_min * stale_factor`. |
| `silence.exposure_stale_min` | integer 1..43200 | `1440` | Exposure snapshot age that triggers silence. |
| `silence.verify_stale_min` | integer 1..43200 | `360` | Verify run age that triggers silence. |
| `pirs` | array | required | 1 to 64 PIR objects. |

Unknown keys at every level are rejected. IDs match
`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` and are unique across all PIRs, SIRs and
indicators in the file.

A PIR object has:

```json
{
  "id": "PIR-1",
  "priority": 1,
  "title": "Service or network disruption",
  "question": "Is a declared service or network path down or unreachable now?",
  "sirs": []
}
```

- `priority` is an integer 1 to 5. 1 is the highest priority. The report sorts
  PIRs by `priority` then `id`. A PIR has 1 to 32 SIRs.
- A SIR object has `id`, `title` (up to 200 characters), `question` (up to 400
  characters) and `indicators` (1 to 64 indicators).
- An indicator object has `id`, `domain`, `title`, `kind`, optional `requires`
  and the parameter keys allowed for its `kind`.

### Indicator domains

`domain` is one of `cyber`, `geo`, `net`, `sensor`, `exposure`, `verify` or
`feed_health`. The domain must be allowed for the indicator kind:

| Kind | Allowed domains | Meaning |
|---|---|---|
| `event_match` | `cyber`, `geo`, `net`, `sensor` | Match stored normalized events. |
| `service_down` | `net` | A declared service check reports `DOWN`. |
| `feed_silent` | `feed_health` | A configured feed is stale or offline. |
| `exposure_change` | `exposure` | Exposure snapshot change rows match. |
| `exposure_finding` | `exposure` | Exposure finding rows match. |
| `verify_finding` | `verify` | Verify finding rows match. |
| `verify_tls_status` | `verify` | A verify target certificate has a matching status. |
| `verify_reachability` | `verify` | A verify target is unreachable. |

`requires` lists source ids that must have fresh, healthy coverage before a
non-trip result can be `NO`. Kinds other than `feed_silent` must list at least
one source id. A `requires` source that is stale, offline, unconfigured,
missing or unknown produces a collection gap. A tripped indicator stays `YES`
even when another required source has a gap; the gap stays listed.

### Indicator parameters

All list parameters reject empty lists, duplicate values and more than 64
items. Unknown parameter keys are rejected.

| Kind | Parameter | Rule |
|---|---|---|
| `event_match` | `domains` | Any-of filter over event `domain` (`cyber`, `geo`, `net`, `sensor`). |
| | `categories` | Any-of filter over event `category` (`news`, `vuln`, `scene`, `raw`). |
| | `sources` | Any-of feed id filter. Board `src` display names map to feed ids through `board.feeds[].name -> id`. |
| | `tags` | Match when an event tag equals a listed tag, case-insensitive. |
| | `entities` | Match when an event entity equals a listed entity, case-insensitive. |
| | `assets` | Match when `matched_assets` intersects the listed asset ids. |
| | `has_assets` | Boolean. When true, `matched_assets` must be non-empty. |
| | `min_hot` | Integer 0..100. Event `hot` must be at least this value. |
| | `min_count` | Integer 1..1000, default 1. Trip when matching events reach this count. |
| | `window_min` | Integer 1..43200, default top-level `window_min`. Events must fall in `[now - window_min, now]`. |
| `service_down` | `services` | Service names from `board.services` to inspect. Default all rows. A typo or missing rows produce a collection gap. |
| `feed_silent` | `feeds` | Feed ids to inspect. Default all feeds in `board.feeds`. |
| `exposure_change` | `types` | Any-of `dns_change`, `ct_new`, `header_change`, `asn_change`, `cert_status_change`. |
| | `levels` | Any-of `info`, `warning`, `critical`. |
| `exposure_finding` | `ids` | Any-of exposure finding ids, for example `cert_expired`. |
| | `levels` | Any-of `info`, `warning`, `critical`. |
| | `targets` | Any-of exposure target ids. |
| `verify_finding` | `levels` | Any-of `info`, `warning`, `critical`. |
| | `targets` | Any-of verify target ids. |
| `verify_tls_status` | `statuses` | Any-of `ok`, `expiring`, `expired`, `error`, `none`, `unknown`. Default `["expired"]`. |
| | `targets` | Any-of verify target ids. |
| `verify_reachability` | `targets` | Any-of verify target ids. |

`event_match` source resolution uses the board item `src` display name mapped
through `board.feeds` unless the item carries an explicit `source` id. The
event time comes from `iso_ts`, falling back to epoch milliseconds `ts`.
Unparseable times are skipped.

`verify_reachability` uses the verify analyzer reachability rule: a target is
unreachable when it declares at least one probe and has no open port, no HTTP
status below 500 without error, and no valid or expired TLS status.

## NATO Admiralty grading

`feeds/admiralty.csv` is a small CSV mapping file with this header:

```
collector,source,reliability,credibility,note
```

- `collector` is a collector id (`rss`, `kev`, `checks`, `exposure`, `verify`)
  or `*`.
- `source` is a source id (feed id, check id, `exposure`, `verify`) or `*`.
- `reliability` is one letter `A` to `F`: A completely reliable, B usually
  reliable, C fairly reliable, D not usually reliable, E unreliable, F
  reliability cannot be judged.
- `credibility` is one digit `1` to `6`: 1 confirmed, 2 probably true,
  3 possibly true, 4 doubtful, 5 improbable, 6 truth cannot be judged.
- `note` is an optional plain-words source note, up to 200 characters.

Blank lines and lines whose first non-space character is `#` are ignored.
Rows are one physical line each; quote a note that contains a comma. Duplicate
`(collector, source)` rows are rejected. Missing `feeds/admiralty.csv` is valid
and leaves every source ungraded.

Grade lookup order:

1. Exact `(collector, source)`.
2. Source-specific row `(*, source)`.
3. Collector-wide row `(collector, *)`.
4. Global row `(*, *)` if the operator wrote one.
5. Default `F6` with `graded: false`.

An ungraded source is `F6`, never a trusted grade. An explicit `F6` row has
`graded: true` and keeps its note. The event schema is not changed: grades
appear only on evaluation output.

Grade JSON shape:

```json
{
  "label": "B2",
  "reliability": "B",
  "credibility": "2",
  "graded": true,
  "note": "Official CISA KEV catalogue snapshot"
}
```

Every indicator result, PIR result, evidence reference, silence alert,
elevation basis row and disagreement side carries a grade object. An indicator
takes the best grade among its evidence, ordered A before B and 1 before 2;
without evidence it takes the grade of its first required source, or `F6`.
A PIR takes the best grade among its tripped evidence, or among its indicator
grades when nothing tripped.

## Evaluation rules

Each indicator evaluates to one of three states:

| State | Rule |
|---|---|
| `YES` | The indicator rule tripped. Evidence references explain what matched. Collection gaps still appear if another required source is stale. |
| `UNKNOWN` | The rule did not trip and at least one collection gap exists. |
| `NO` | The rule did not trip and every required source has fresh healthy coverage and the data needed by the rule exists. |

Every indicator result has `id`, `title`, `kind`, `domain`, `status`,
`classification: "INFERRED"`, `grade`, `detail`, `requires`, `evidence`,
`evidence_at` and `collection_gaps`.

A collection gap has `source`, `collector`, `state`
(`stale`, `offline`, `unconfigured` or `missing`), `reason` (the state, or
`no_data` for missing rows), `last_seen`, `age_min`, `threshold_min` and
`detail`.

Absent data is handled as a gap:

- A `service_down` filter with no matching board service rows gives `UNKNOWN`.
- A `feed_silent` filter naming a feed missing from `board.feeds` gives
  `UNKNOWN` when nothing else trips.
- `event_match` with no items still gives `NO` when every required feed is
  fresh, because a fresh collector observed no matching events.
- Verify indicators give `UNKNOWN` when the report has no target results or a
  target filter matches no target in the run.
- `exposure_finding` with a target filter that matches no snapshot target
  gives `UNKNOWN`.

### PIR and SIR combination

SIR and PIR status use the same deterministic truth table over their indicator
or SIR results:

| Any YES | Any UNKNOWN | Result |
|---|---|---|
| yes | any | `YES` |
| no | yes | `UNKNOWN` |
| no | no | `NO` |

A PIR result has `id`, `priority`, `title`, `question`, `status`,
`classification: "INFERRED"`, `checked_at`, `grade`, `evidence_line`,
`supporting` (tripped indicator ids), `evidence` (aggregated evidence from
tripped indicators), `collection_gaps`, `elevated`, `elevation_ids` and `sirs`.
Each SIR has `id`, `title`, `question`, `status`,
`classification: "INFERRED"`, `grade` (best grade of its indicators) and
`indicators` with their evidence and gaps. `checked_at` is the evaluation `now`.

### Evidence references

Every evidence reference carries `type`, `id`, `source`, `collector`, `grade`,
`ts` and `detail`:

| Type | `id` | Extra |
|---|---|---|
| `event` | event id | `assets`: sorted `matched_assets` asset ids. |
| `service` | service name | `probe`. |
| `feed` | feed id | `state`, `age_min`, `threshold_min`. |
| `exposure` | snapshot id | `target`, `change_type`, `level` and `finding`. |
| `verify` | run id | `target`, `level` and certificate `status`, `port`. |

The `source` field is the Watchpost source id used for grading. Evidence
references are stored observations or stored analysis records in
`data/board.json`; the engine does not create observations. Evidence lists are
sorted deterministically. `event_match` evidence is capped at 50 references;
its detail names the full match count.

## Time windows and `now`

Every evaluation uses one `now`. The CLI accepts `--now` as an ISO timestamp;
a date-only value means midnight UTC. Without `--now` the current UTC second
is used. `checked_at` and every age calculation use this value, so passing the
same `--now` and files always produces the same report.

- `event_match` keeps events with `now - window_min <= event time <= now`.
- Elevation compares indicator `evidence_at` values, which are the latest
  evidence timestamps. An indicator with evidence but no parseable timestamp
  falls back to `checked_at`.
- Feed and check freshness compare `now` with the last health line time, not
  with board build time. Without health lines, a board feed row `ageMin` is
  converted back to a last-seen time relative to `board.generated_at`.
- Exposure freshness compares `now` with `snapshot_at`. Verify freshness
  compares `now` with `run_at`.

## Cross-domain elevation

Cross-domain elevation looks at every tripped indicator (`YES`) across all
PIRs. Each tripped indicator has a domain and an `evidence_at`. Two tripped
indicators connect when:

- their domains differ, and
- the absolute difference between their `evidence_at` times is at most
  `elevation.window_min` minutes.

Connected components with at least two distinct domains become elevation
rows. A component with one indicator or one domain is not elevated. Two
indicators from different domains outside the window do not elevate. Each
elevation has:

```json
{
  "id": "ELV-669708fd695e",
  "classification": "CORRELATED",
  "window_min": 120,
  "domains": ["net", "verify"],
  "indicator_ids": ["IND-1.1.1", "IND-1.1.2"],
  "pir_ids": ["PIR-1"],
  "first_at": "2026-12-23T11:58:00Z",
  "last_at": "2026-12-23T11:59:00Z",
  "basis": [
    {"indicator_id": "IND-1.1.1", "pir_id": "PIR-1", "domain": "net",
     "evidence_at": "2026-12-23T11:58:00Z", "grade": {}, "evidence": []}
  ],
  "detail": "2 tripped indicator(s) from 2 domain(s) within 120 min"
}
```

`basis` lists each tripped indicator with its PIR, domain, evidence time, grade
and evidence refs, ordered by time then indicator id. The elevation id is
`ELV-` plus 12 hex characters of sha256 over the sorted indicator ids. A PIR
with a basis indicator gets `elevated: true` and the elevation id in
`elevation_ids`. Elevation is labeled `CORRELATED`: it records a time
relationship between observations, not a cause or a probability.

## Silence and UNKNOWN alerts

`sensor-silence` detection runs over feeds, checks, exposure and verify:

- Feed source status comes from the latest health line for the feed id. A
  latest line with `ok: false` or `result` of `error` or `down` is `offline`;
  its `last_seen` is the latest successful health line time when one exists.
  A fresh latest line older than `interval_min * stale_factor` is `stale`.
  Without health lines, the board feed row `health` and `ageMin` decide.
- Check source status comes from the latest health line for the check id. A
  missing line is `offline` with `last_seen: null`. A line older than
  `interval_min * stale_factor` is `stale`. A fresh check line with state
  `DOWN` is healthy coverage: the probe ran and observed the target down, so
  `service_down` can trip. A board service row with state `UNKNOWN` whose check
  source is otherwise fresh is treated as `offline` with detail `no current
  state`.
- Exposure status is `unconfigured` when `board.exposure.configured` is false,
  `offline` when configured without `snapshot_at`, and `stale` when older than
  `exposure_stale_min`.
- Verify status follows the same rule with `verify_stale_min` and `run_at`.

Every stale or offline source produces an alert:

```json
{
  "kind": "SENSOR_SILENT",
  "status": "UNKNOWN",
  "classification": "INFERRED",
  "source_type": "feed",
  "source": "adv",
  "collector": "rss",
  "domain": "feed_health",
  "state": "stale",
  "last_seen": "2026-12-23T02:00:00Z",
  "age_min": 600,
  "threshold_min": 240,
  "detail": "feed adv is 600 min old (threshold 240 min)",
  "grade": {}
}
```

`source_type` is `feed`, `check`, `exposure` or `verify`. `last_seen` is the
last known observation time or `null` when never observed. Alerts sort by
`source_type` then `source`.

## Disagreement and competing hypotheses cards

The engine builds structured claims from fresh sources only. Stale sources
produce `SENSOR_SILENT` alerts instead of claims.

| Source | Claim | Subject | Aspect |
|---|---|---|---|
| Verify port probe | `up` when `open`, else `down` | `host:port` | `reachability` |
| Verify HTTP row | `up` when no error and status below 500, else `down` | normalized URL | `reachability` |
| Verify TLS row | `valid` for `ok` or `expiring`, else `invalid` | `host:port` | `tls_status` |
| Exposure HTTP endpoint | `up` when no error and status below 500, else `down` | normalized URL | `reachability` |
| Exposure TLS certificate | `valid` for `ok` or `expiring`, else `invalid` | `host:port` | `tls_status` |
| Check health row | `up` for `UP`, `down` for `DOWN` | TCP target `host:port` or normalized URL | `reachability` |

A normalized URL lowercases scheme and host, keeps an explicit port, drops a
trailing slash on a non-root path and keeps the query. A card is emitted when
one `(aspect, subject)` pair has claims from at least two distinct sources and
contains at least two distinct claim values. Each card has:

```json
{
  "id": "DIS-1a2b3c4d5e6f",
  "type": "DISAGREEMENT",
  "classification": "CORRELATED",
  "subject": "portal.example.invalid:443",
  "aspect": "reachability",
  "summary": "portal.example.invalid:443 reachability conflict: checks reports up; verify reports down",
  "sides": [
    {"source": "edge-gw-01", "collector": "checks", "claim": "up",
     "observed": "check state UP", "ts": "2026-12-23T11:59:00Z",
     "grade": {}, "evidence": {"type": "health", "id": "edge-gw-01"}},
    {"source": "verify", "collector": "verify", "claim": "down",
     "observed": "port 443 closed", "ts": "2026-12-23T11:55:00Z",
     "grade": {}, "evidence": {"type": "verify", "id": "VER-...", "target": "portal-web"}}
  ],
  "note": "Conflicting claims are shown with both sides and evidence. No average or resolution is computed."
}
```

Sides carry source, collector, claim, observed text, timestamp, grade and
evidence. The engine never averages the sides, never picks a winner and never
converts them into a score. The card id is `DIS-` plus 12 hex characters of
sha256 over aspect, subject and sorted sides.

## Report shape and CLI

`python3 tools/pir.py validate [--root .] [--json]` validates
`feeds/pirs.json` and `feeds/admiralty.csv`. It prints counts and exits 0.

`python3 tools/pir.py report [--root .] [--now ISO] [--json]` prints the
report. `evaluate` is an exact alias for `report`. The JSON report has:

```json
{
  "api": "watchpost-pir/1",
  "checked_at": "2026-12-23T12:00:00Z",
  "board_generated_at": "2026-12-23T12:00:00Z",
  "summary": {"pirs": 5, "yes": 2, "no": 1, "unknown": 2,
              "indicators": 14, "indicators_yes": 4,
              "indicators_no": 3, "indicators_unknown": 7,
              "elevations": 1, "alerts": 1, "disagreements": 1},
  "pirs": [],
  "elevations": [],
  "alerts": [],
  "disagreements": [],
  "caveat": "Deterministic rule evaluation of stored Watchpost data. No accuracy or probability claim."
}
```

Errors print one `pir: error: ...` line on stderr and exit 1 without a
traceback. Argument misuse exits 2. Examples:

```bash
python3 tools/pir.py validate --root .
python3 tools/pir.py report --root . --now 2026-12-23T12:00:00Z
python3 tools/pir.py evaluate --root . --json
```

## Board payload and demo seeds

`python3 board.py` always writes `board["pir"]` as an object. Payload keys are
`present`, `api`, `checked_at`, `board_generated_at`, `summary`, `pirs`,
`elevations`, `alerts`, `disagreements` and `caveat`. `summary` has keys
`pirs`, `yes`, `no`, `unknown`, `indicators`, `indicators_yes`,
`indicators_no`, `indicators_unknown`, `elevations`, `alerts` and
`disagreements`.

- When `feeds/pirs.json` exists and is valid, `board["pir"]` is the full
  `pir_report(root, now=generated, board=board)` report plus `"present": true`.
  The report evaluates the board being built in that run, not the previous
  `data/board.json`. `pir_report(root, now=None, board=None)` accepts a board
  object and validates it with the same required keys, types and
  `generated_at` timestamp rule as the stored board file. Without `board`, the
  CLI reads `data/board.json` as before.
- When `feeds/pirs.json` is missing, the build succeeds and `board["pir"]` is a
  clean empty report: `"present": false`, `api` `watchpost-pir/1`,
  `checked_at` and `board_generated_at` equal to the build `generated_at`,
  every summary counter zero, empty `pirs`, `elevations`, `alerts` and
  `disagreements` lists, and `PIR_CAVEAT`.
- When `feeds/pirs.json` exists but is invalid, the build fails with the clear
  `PirError` message. The build does not hide a PIR configuration error.

`tools/demo_data.py` seeds `feeds/pirs.json` and `feeds/admiralty.csv` into a
temp demo root from the repository seed files when those files are absent, so
the demo board matches the repository seeds. It also writes a fresh `cot` feed
health line in `data/health/cot.jsonl` at the demo timestamp, so the default
`cot` feed does not turn feed health PIRs `UNKNOWN`.

The PIR / I&W UI view will read `board["pir"]`. The wall payload never contains
`pir` keys or data.

## Limits and assumptions

- The engine reads stored Watchpost data only. It does not collect, probe,
  resolve or fetch anything.
- `data/board.json` must exist and be built by `board.py`. The tool does not
  rebuild it and does not infer its state from raw events.
- Indicator rules are explicit finite conditions over stored fields. They do
  not use fuzzy matching, text models or statistical inference.
- `min_hot` and other thresholds are configured by the operator. Hot scores are
  source or rule values from the event schema, not calibrated risk.
- Admiralty grades are operator-maintained configuration. Watchpost does not
  verify a grade and does not derive one.
- Elevation detects co-occurrence inside a window, not causality. It is
  labeled `CORRELATED`.
- Disagreement cards compare current fresh claims only. They show both sides
  and never average or resolve them.
- No accuracy, probability, confidence calibration or predictive claim is
  made. The engine reports rule outcomes and observations only.
