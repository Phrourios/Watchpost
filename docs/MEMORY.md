# Operational Memory

Operational Memory records what Watchpost predicted and what later happened. It compares
consequence assessments, compound incidents, What-If scenarios and spread over time
results with observed outcomes. It proposes review-only corrections for later human
review. It does not edit feeds, the dependency model or the board, and it never claims
predictive accuracy.

## Purpose

The Stage 5 foundation closes the loop between modeling and reality:

- preserve each prediction with its observed inputs, inferred model and stated assumptions;
- record what actually happened after an event or scenario;
- compare predicted affected assets with actual affected assets;
- propose deterministic correction candidates for missed and false impacts;
- keep validation guarded until enough compared outcomes exist.

Observed outcomes are correlation signals. A small number of outcomes does not establish
accuracy. Historical backtesting and calibration are required before any accuracy claim.

## Data files

Memory files live under the Watchpost root:

- `<root>/data/memory/predictions.jsonl`
- `<root>/data/memory/outcomes.jsonl`

Each file is JSON Lines, one JSON object per line, sorted by `id`. Writes use
`watchpost.store.write_text_atomic` and canonical sorted-key JSON. Reads use
`watchpost.store.read_jsonl`. Malformed existing lines and invalid old records are skipped
on load so old bad data never crashes a command. Memory code does not edit `feeds/` or
`data/board.json`.

## Prediction schema

Each prediction record has exactly these fields:

| Field | Meaning |
| --- | --- |
| `id` | `PRED-` plus the first 12 lowercase hex characters of SHA-256 over canonical JSON of `kind`, `subject_id`, `predicted_affected`, `predicted_critical`, `assumptions`, `confidence` |
| `kind` | `consequence`, `incident`, `whatif` or `spread` |
| `subject_id` | Assessment `event_id`, incident `id` or scenario `id` |
| `recorded_at` | Snapshot timestamp from the argument or `board.generated_at`; must be a nonempty ISO-8601 string |
| `classification` | `SIMULATED` for consequence, what-if and spread, `INFERRED` for incident |
| `confidence` | Consequence confidence float, `null` for incident, what-if and spread |
| `observed` | Observed inputs, shape depends on `kind` |
| `inferred` | Inferred model output, shape depends on `kind` |
| `predicted_affected` | Sorted unique list of predicted affected asset ids |
| `predicted_critical` | Integer count of predicted critical affected assets |
| `assumptions` | List of assumption strings |

The id depends only on the prediction content. The same prediction content dedupes and
replaces the existing row. A changed prediction gets a new id, and the previous prediction
row stays as history. `recorded_at` updates when the same content is snapshotted again.

### Consequence (`kind: consequence`)

Source: each item in `board["assessments"]`, subject id is `event_id`.

- `observed`: `{title, ts, source, category, hot, matched_assets}`
- `inferred`: `{impacted, evidence, spofs}`. Each impacted row keeps `asset_id`, `depth`,
  `path` and `criticality`.
- `predicted_affected`: sorted union of `matched_assets` and impacted asset ids.
- `predicted_critical`: assessment `critical_affected`.

### Incident (`kind: incident`)

Source: each item in `board["incidents"]`, subject id is incident `id`.

- `observed`: `{event_ids, events}`. Each event keeps `event_id`, `title`, `ts`, `source`,
  `category` and `hot`.
- `inferred`: `{basis, shared_assets, max_depth, spofs}`.
- `predicted_affected`: sorted `affected_assets`.
- `predicted_critical`: incident `critical_impacted`.

### What-If (`kind: whatif`)

Source: each item in `board["scenarios"]`, subject id is scenario `id`.

- `observed`: `{failures}` plus `duration_min` when present.
- `inferred`: `{best_intervention, interventions}`. Each intervention keeps `id`, `type`,
  `reduction` and `best`.
- `predicted_affected`: sorted baseline `affected` asset ids.
- `predicted_critical`: baseline `critical_affected`.

Missing board sections are skipped. Malformed entries are skipped.

### Spread (`kind: spread`)

Source: each item in `board["scenarios"]` that carries a spread result mapping in
`spread` (or a scenario payload whose `base` carries the snapshots), subject id is
scenario `id`. The model snapshot is taken at the final modeled hour (the stated
`hours` horizon when a snapshot carries it). Spread results are labelled
`SIMULATED` with `confidence: null`; they record model output only and never state
a probability.

- `observed`: `{scenario_id, hours, apply_hour, entries}`. `scenario_id` equals
  `subject_id`, `hours` is the modeled horizon, `apply_hour` is the intervention
  apply hour and `entries` is the sorted unique entry asset list.
- `inferred`: `{hour, final_affected, summary, weights_note}`. `hour` is the final
  modeled hour, `final_affected` is the sorted affected asset set at that hour,
  `summary` carries `entry_count`, `affected_count`, `critical_affected`,
  `new_after_hour_zero` and `first_spread_hour`, and `weights_note` repeats the
  model note that weights are modeled traversal hours, not probabilities.
- `predicted_affected`: sorted final modeled affected asset ids.
- `predicted_critical`: final modeled critical affected count.
- `assumptions`: spread result assumptions, falling back to scenario assumptions.

Scenarios without a valid spread result (or with no valid snapshots) produce no
spread record. Validation of stored spread records also requires null confidence,
`observed.scenario_id == subject_id`, a non-negative integer `hours`,
`inferred.final_affected == predicted_affected`, a `summary` object and a
nonempty `weights_note`. An `id` must match the canonical content hash. Invalid
stored spread records are skipped on load; records of the other kinds still load
unchanged. Snapshot content dedupes to the same `id` under the existing rule.

## Outcome schema

Outcome records allow exactly these fields:

| Field | Required | Rule |
| --- | --- | --- |
| `id` | yes | String matching `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$` |
| `kind` | yes | `consequence`, `incident`, `whatif` or `spread` |
| `subject_id` | yes | Nonempty string, at most 128 characters |
| `observed_at` | yes | ISO-8601 timestamp, normalized to UTC with `Z` suffix |
| `actual_affected` | yes | List of unique nonempty asset id strings, at most 128 characters each; empty list allowed |
| `notes` | no | String at most 1000 characters, default `""` |
| `prediction_id` | no | Nonempty string or `null`, default `null`; pins a prediction by id |

Unknown keys, wrong types, invalid ids, invalid timestamps and duplicate asset ids or
outcome ids raise `MemoryError` with the field path. Record validation completes before
any file write. Upsert is by outcome `id`.

## Report matching and corrections

`report(root, min_sample=20)` matches each outcome:

1. to `prediction_id` when the outcome sets it;
2. otherwise to the latest prediction with the same `kind` and `subject_id`, ordered
   chronologically by the parsed UTC `recorded_at`, then by `id`, descending.
   Timestamp offsets are compared by instant, not as raw strings.

An outcome with no matching prediction counts in `unmatched_outcomes` and produces no
comparison.

Each comparison has exact keys: `outcome_id`, `prediction_id`, `kind`, `subject_id`,
`observed_at`, `predicted_affected`, `actual_affected`, `missed_affected`,
`false_affected`, `status` and `notes`. `missed_affected` is actual minus predicted,
sorted. `false_affected` is predicted minus actual, sorted. `status` is `match` when both
differences are empty, else `mismatch`. Spread outcomes use the same matching and
comparison rules against the predicted final affected set.

Correction proposals are review-only:

- a missed asset produces `type: missed_impact` with a suggestion to review the
  dependency model, correlation rules or actual impact;
- a false asset produces `type: false_impact` with a suggestion to review the dependency
  edge, event scope or whether impact occurred;
- id is `COR-` plus the first 10 lowercase hex characters of SHA-256 over
  `outcome_id + type + asset_id`;
- each proposal has `review_only: true` and exact keys `id`, `outcome_id`, `prediction_id`,
  `kind`, `subject_id`, `type`, `asset_id`, `suggestion`, `review_only`;
- proposals sort by `(outcome_id, type, asset_id)`.

Reports never write files, never edit feeds and never apply corrections.

## Validation guard

The report summary has exact keys: `predictions`, `outcomes`, `compared`, `matched`,
`mismatched`, `unmatched_outcomes`, `corrections`, `min_validation_sample`,
`validation_status`, `accuracy_claim` and `caveat`.

- `min_sample` must be an integer from 1 to 10000; booleans are rejected.
- `validation_status` is `insufficient_data` when `compared < min_sample`, otherwise
  `observing_only`.
- `accuracy_claim` is always `false`.
- `caveat` states that observed outcomes are correlation signals, a handful of outcomes
  does not establish accuracy, and historical backtesting and calibration are required
  before any accuracy claim.
- The summary contains no percentage or accuracy rate.

`observing_only` means the sample passed the minimum threshold for observation. It does
not mean the model is validated or accurate.

`board.py` includes the report summary, comparisons and review-only corrections in
`board.memory` (and repeats the summary in `board.memory_summary`). The authenticated
OPERATIONAL MEMORY view renders them; the wall payload never includes them.

## Historical backtesting and calibration

`watchpost/backtest.py` replays stored predictions and outcomes as of an optional
cutoff without lookahead and groups compared rows into deterministic confidence bins.
The full contract, no-lookahead matching rules, result schema and CLI are in
`BACKTEST.md`.

`board.py` runs the backtest at the build timestamp and adds `board.backtest` (id,
summary, comparisons, corrections and calibration), `board.backtest_summary` and
`board.calibration`. The authenticated BACKTEST view renders the result and its
calibration bins; the wall payload never includes any of these fields.

When `board.py` snapshots an existing prediction id whose predicted content (the
fields that form the id) is unchanged, it keeps the earlier `recorded_at` so the
historical lead stays honest for backtesting, even when observed event details moved.
The standalone `tools/memory.py snapshot` command keeps the snapshot behavior
described above.

## CLI usage

The CLI reads and writes only under the selected root, prints concise counts in text
mode, and exits 1 with `memory: error: ...` on stderr for clean errors. It never prints
secrets.

`board.py` calls the same snapshot step on every build, so predictions from
new assessments, incidents and scenarios are preserved automatically. The CLI
command snapshots from an existing `<root>/data/board.json` on demand:

```sh
python3 tools/memory.py snapshot --root .
```

The board file must exist. A missing or invalid board gives a clean error.

Record one outcome object or an array of outcomes from a JSON file:

```sh
python3 tools/memory.py outcome --root . --file path/to/outcome.json
```

Generate a text or JSON report:

```sh
python3 tools/memory.py report --root .
python3 tools/memory.py report --root . --json --min-sample 20
```

Run a historical backtest from the same memory files:

```sh
python3 tools/backtest.py run --root .
python3 tools/backtest.py run --root . --as-of 2026-12-23T12:00:00Z --json
```

## Guard rules

- Standard library only, Python 3.11 or later, offline.
- No network access and no external services.
- No automatic dependency edits, no feed edits and no board writes from memory code.
- Correction proposals are proposals only; a human reviews them.
- Validation never claims accuracy from a small outcome sample.
- Malformed existing JSONL lines are skipped on load.
- Writes stay deterministic and sorted by id.
- Tests stay offline and deterministic.

## Limits

- Comparison measures correlation between model output and recorded observations, not
  causation.
- Outcomes are supplied manually or by a later collector; missing outcomes do not prove
  the model was right.
- Prediction ids use only the listed prediction fields, so changes to `observed` or
  `inferred` alone do not create a new id when the predicted content is unchanged.
- Suggestions are short review prompts, not automatic model fixes.
- The foundation tracks affected asset sets and critical counts. It has no probability,
  time-to-impact or duration calibration model yet. Spread predictions keep
  `confidence: null`; their model weights stay model hours, not probabilities, until
  calibrated against recorded outcomes.
- Historical backtesting with a no-lookahead guard and calibration bins is built in
  `watchpost/backtest.py` (`BACKTEST.md`). It still makes no accuracy claim and does
  not produce calibrated probabilities or time estimates.
