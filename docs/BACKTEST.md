# Historical Backtesting

Historical backtesting replays stored Operational Memory predictions against
stored outcomes and reports deterministic calibration buckets. It is the Stage 5
foundation for historical replay and calibration. It never claims accuracy and
never edits predictions, outcomes, feeds, the board or the dependency model.

## Purpose

- Replay predictions and outcomes as of an optional cutoff timestamp.
- Match each outcome to a prediction recorded at or before the outcome time.
- Count cases that would need a prediction recorded after the outcome.
- Report affected asset differences and review-only correction proposals.
- Group compared consequences by stated confidence for later calibration work.
- Keep every validation and calibration status guarded by a minimum sample.

Observed outcomes are correlation signals. A small number of outcomes does not
establish accuracy. Historical backtesting and calibration are required before
any accuracy claim.

## Inputs and read-only behavior

A backtest reads two existing files under the Watchpost root:

- `<root>/data/memory/predictions.jsonl`
- `<root>/data/memory/outcomes.jsonl`

The backtest uses `watchpost.memory.load_predictions` and
`watchpost.memory.load_outcomes`, so malformed stored lines are skipped with the
same rules as Operational Memory. `run_backtest` is read-only. It does not create
directories or files. Only `save_backtest` writes a result artifact, under
`<root>/data/memory/backtests/`.

## As-of cutoff

`as_of` is optional. When set, it must be an ISO-8601 timestamp and is parsed to
UTC with a `Z` suffix. Timestamps without an offset are treated as UTC, matching
Operational Memory.

- Keep outcomes with `observed_at <= as_of`.
- Keep predictions with `recorded_at <= as_of`.
- Store the canonical cutoff in `summary.as_of`, or `null` when unset.

The summary counts only kept predictions and outcomes.

## No-lookahead matching rules

Timestamps are compared by UTC instant, not as raw strings. Offsets are
normalized before comparison, and reported timestamps are canonical UTC with a
`Z` suffix. Outcomes are processed in ascending `(observed_at, id)` order.

For each outcome:

1. If `prediction_id` is set, use that prediction only when it exists and its
   `kind` and `subject_id` match the outcome.
   - Missing prediction or kind or subject mismatch counts in
     `unmatched_outcomes`.
   - Existing matching prediction recorded after the outcome counts in
     `skipped_lookahead`.
2. If `prediction_id` is unset, choose the latest prediction with the same
   `kind` and `subject_id` whose parsed `recorded_at` is at or before the
   parsed outcome `observed_at`. Order candidates by parsed `recorded_at`, then
   `id`, descending.
   - If no candidate is eligible and any prediction for that kind and subject
     exists later, count in `skipped_lookahead`.
   - If no prediction exists for that kind and subject, count in
     `unmatched_outcomes`.

An outcome that is skipped or unmatched produces no comparison and no
correction. `lead_minutes` is the floor of the elapsed seconds between
`prediction_recorded_at` and `observed_at`, divided by 60, and is never negative.
These rules apply to every prediction kind, including `spread`. A spread outcome
compares its `actual_affected` list against the prediction's final modeled
affected set (`predicted_affected`), and a spread mismatch produces the same
review-only correction proposals as any other kind.

## Result schema

The result has exact keys: `format`, `id`, `summary`, `comparisons`,
`corrections`, `calibration`.

- `format` is `watchpost-backtest/1`.
- `id` is `BT-` plus the first 12 lowercase hex characters of SHA-256 over
  canonical compact sorted-key JSON of the result without `id`.
- Canonical JSON uses sorted keys, compact separators, UTF-8 text and rejects
  NaN and infinity.

### Summary schema

`summary` has exact keys:

| Key | Meaning |
| --- | --- |
| `predictions` | Kept prediction count |
| `outcomes` | Kept outcome count |
| `compared` | Outcome count with a usable prediction |
| `matched` | Compared rows with empty missed and false sets |
| `mismatched` | Compared rows with a nonempty missed or false set |
| `skipped_lookahead` | Outcomes needing a prediction recorded later |
| `unmatched_outcomes` | Outcomes with no matching prediction |
| `corrections` | Review-only correction proposal count |
| `min_validation_sample` | Requested `min_sample` |
| `validation_status` | `insufficient_data` when `compared < min_sample`, else `observing_only` |
| `calibration_status` | Equal to `calibration.status` |
| `accuracy_claim` | Always `false` |
| `caveat` | Correlation and sample caveat text |
| `as_of` | Canonical UTC cutoff or `null` |
| `asset_counts` | Totals for `true_positive`, `false_positive`, `false_negative` |
| `lead_minutes` | `min`, `median` and `max` over compared rows; all `null` when none |

### Comparison schema

Each comparison has exact keys:

- `outcome_id`, `prediction_id`, `kind`, `subject_id`
- `prediction_recorded_at`, `observed_at`, `lead_minutes`
- `predicted_affected` (sorted)
- `actual_affected` (list order from the outcome)
- `missed_affected` (actual minus predicted, sorted)
- `false_affected` (predicted minus actual, sorted)
- `status`: `match` when both differences are empty, else `mismatch`
- `confidence`: prediction confidence float in 0 to 1, or `null` (what-if,
  incident and spread predictions have `null`)
- `notes`: outcome notes
- `asset_counts`: `true_positive`, `false_positive`, `false_negative`

`true_positive` is the size of the predicted and actual intersection.
`false_positive` is the false set size and `false_negative` is the missed set
size.

### Correction schema

Corrections have the same review-only shape and id rule as `memory.report`:

- A missed asset adds a proposal with `type: missed_impact`.
- A false asset adds a proposal with `type: false_impact`.
- `id` is `COR-` plus the first 10 lowercase hex characters of SHA-256 over
  `outcome_id + type + asset_id`.
- Each proposal has exact keys `id`, `outcome_id`, `prediction_id`, `kind`,
  `subject_id`, `type`, `asset_id`, `suggestion` and `review_only: true`.
- Proposals sort by `(outcome_id, type, asset_id)`.

Corrections are proposals for a human review. A backtest never writes or edits
predictions, outcomes or model data.

### Calibration schema

`calibration` has exact keys: `status`, `min_bin_sample`, `bins`,
`confidence_missing`, `accuracy_claim` and `caveat`.

Fixed confidence bins cover compared rows with a numeric non-boolean
confidence in 0 to 1. Spread predictions carry `confidence: null`, so they do
not enter any confidence bin; each compared spread row increments
`confidence_missing` instead. This counts them for study without treating them
as calibrated probabilities.

| Label | Lower | Upper | Upper inclusive |
| --- | --- | --- | --- |
| `0.00-0.25` | 0.0 | 0.25 | `false` |
| `0.25-0.50` | 0.25 | 0.5 | `false` |
| `0.50-0.75` | 0.5 | 0.75 | `false` |
| `0.75-1.00` | 0.75 | 1.0 | `true` |

Each bin has exact keys: `label`, `lower`, `upper`, `upper_inclusive`,
`compared`, `matched`, `mismatched`, `status` and `observed_match_fraction`.

- `confidence_missing` counts compared rows with null, non-numeric or
  out-of-range confidence.
- A bin status is `insufficient_data` when its `compared` count is below
  `min_bin_sample`, else `observing_only`.
- `observed_match_fraction` is `null` when the bin is insufficient, else
  `matched / compared`.
- Calibration status is `insufficient_data` when the total rows across bins is
  below `min_sample`, else `observing_only`. This threshold count excludes rows
  counted in `confidence_missing`.
- `accuracy_claim` is always `false` and `caveat` repeats the caveat text.

`observing_only` means a sample passed a minimum threshold for observation. It
does not mean the model is validated, calibrated or accurate. No accuracy rate
or percentage is computed.

## Validation parameters

- `min_sample` and `min_bin_sample` are integers from 1 to 10000.
- Booleans, floats, strings, zero and out-of-range values raise
  `BacktestError`.
- An invalid `as_of` raises `BacktestError`.
- `BacktestError` is a `ValueError` subclass.

## Saving an artifact

`save_backtest(root, result)` validates the result shape, format, field sets,
statuses and id. The id must match the canonical JSON hash of the result without
`id`. A valid result is written atomically to:

```
<root>/data/memory/backtests/<id>.json
```

The file contains canonical compact sorted-key JSON with a trailing newline. The
save writes only that file. It never touches predictions, outcomes, feeds or
other data. Saving the same result again writes the same path and content.

## CLI

Run a backtest against a root:

```sh
python3 tools/backtest.py run --root .
python3 tools/backtest.py run --root . --as-of 2026-12-23T12:00:00Z
python3 tools/backtest.py run --root . --min-sample 20 --min-bin-sample 20
python3 tools/backtest.py run --root . --json
python3 tools/backtest.py run --root . --save
```

Options:

- `--root`: Watchpost root directory, default `.`.
- `--as-of`: optional ISO-8601 cutoff timestamp.
- `--min-sample`: minimum total rows across calibration bins, default 20.
- `--min-bin-sample`: minimum compared rows per confidence bin, default 20.
- `--json`: print the full result as JSON.
- `--save`: validate and save the result artifact.

Text mode prints concise counts, statuses, the backtest id and
`accuracy_claim=false`. With `--save` in text mode, a second line gives the
saved path. `--json` prints the full result and does not mix other lines into
the output. Errors print `backtest: error: ...` on stderr and exit 1 without a
traceback.

## Spread calibration report

`watchpost/calibrate.py` and `tools/calibrate.py` build a read-only spread
calibration report from the same memory files. The report uses only stored
predictions with `kind: spread` and stored outcomes with `kind: spread`. It
reuses the backtest matching rules through `backtest.replay_backtest`, so
`as_of` filtering, no-lookahead matching, tie-breaking and `lead_minutes` are
identical to `run_backtest`. Spread predictions keep `confidence: null` and
never enter the numeric-confidence calibration bins in the backtest output.

The report never writes files, never assigns a probability and never claims
accuracy. `accuracy_claim` is always `false`.

### Report schema

The result has exact keys: `format`, `id`, `summary`, `rows`.

- `format` is `watchpost-calibration/1`.
- `id` is `CAL-` plus the first 12 lowercase hex characters of SHA-256 over
  canonical compact sorted-key JSON of the result without `id`. Canonical JSON
  uses sorted keys, compact separators, UTF-8 text and rejects NaN and infinity.

`summary` has exact keys:

| Key | Meaning |
| --- | --- |
| `predictions` | Kept stored spread prediction count |
| `outcomes` | Kept stored spread outcome count |
| `compared` | Spread outcomes matched to a spread prediction without lookahead |
| `matched` | Compared rows with empty missed and false sets |
| `mismatched` | Compared rows with a nonempty missed or false set |
| `skipped_lookahead` | Spread outcomes needing a prediction recorded later |
| `unmatched_outcomes` | Spread outcomes with no matching spread prediction |
| `min_sample` | Requested `min_sample` |
| `status` | `insufficient_data` when `compared < min_sample`, else `observing_only` |
| `observed_match_fraction` | `matched / compared` when `status` is `observing_only`, else `null` |
| `coverage` | Modeled-hour coverage object |
| `accuracy_claim` | Always `false` |
| `caveat` | Correlation and sample caveat text |
| `as_of` | Canonical UTC cutoff or `null` |

`coverage` has exact keys:

| Key | Meaning |
| --- | --- |
| `covered` | Compared rows whose observation time reached the modeled horizon |
| `partial` | Compared rows whose observation time was before the modeled horizon |
| `coverage_fraction` | `covered / compared` when `status` is `observing_only`, else `null` |
| `modeled_hours` | `min`, `median` and `max` of `modeled_hours` over compared rows; all `null` when none |

Each row in `rows` has exact keys:

- `outcome_id`, `prediction_id`, `subject_id`
- `prediction_recorded_at`, `observed_at`, `lead_minutes`
- `modeled_hours`, `coverage` (`covered` or `partial`)
- `predicted_affected`, `actual_affected`, `missed_affected`,
  `false_affected`
- `status` (`match` or `mismatch`)

Rows follow the backtest comparison order: outcomes in ascending
`(observed_at, id)` order. Rows carry no confidence or probability field.

### Modeled-hour coverage rules

The stored outcome schema has no impact-hour field. Coverage therefore uses
the two stored timestamps and the stored spread horizon:

- `modeled_hours` is the prediction's stored `observed.hours` value, a
  non-negative integer. Operational Memory rejects spread records without it.
- `lead_minutes` is the backtest comparison value: the floor of elapsed seconds
  between the prediction's `recorded_at` and the outcome's `observed_at`,
  divided by 60, and never negative. Outcomes observed before the prediction
  are counted in `skipped_lookahead` and produce no row.
- A row is `covered` when `lead_minutes >= modeled_hours * 60`. This means the
  outcome was observed at or after the modeled horizon.
- A row is `partial` when `lead_minutes < modeled_hours * 60`. This means the
  outcome was observed before the modeled horizon.
- A horizon of `0` hours is `covered` for any compared outcome because
  `lead_minutes` is never negative.
- Coverage does not measure intermediate-hour accuracy, spread speed or the
  time of impact. It only records whether the observation timestamp reached
  the stored modeled horizon.

### Guards and validation

- `min_sample` is an integer from 1 to 10000. Booleans, floats, strings, zero
  and out-of-range values raise `CalibrationError`.
- An invalid `as_of` raises `CalibrationError`. `CalibrationError` is a
  `ValueError` subclass.
- `status` is `insufficient_data` when `compared < min_sample`, else
  `observing_only`. When `status` is `insufficient_data`,
  `observed_match_fraction` and `coverage.coverage_fraction` are `null`.
  Counts and rows are still reported.
- `observing_only` means a sample passed a minimum threshold for observation.
  It does not mean the model is validated, calibrated or accurate.
- Malformed stored JSONL lines and invalid stored records are skipped by
  `load_predictions` and `load_outcomes`, as in Operational Memory.
- The report is read-only and deterministic. Two runs on the same input give
  the same bytes with sorted JSON keys.

### CLI

```sh
python3 tools/calibrate.py run --root .
python3 tools/calibrate.py run --root . --as-of 2026-12-23T12:00:00Z
python3 tools/calibrate.py run --root . --min-sample 20
python3 tools/calibrate.py run --root . --json
```

Options:

- `--root`: Watchpost root directory, default `.`.
- `--as-of`: optional ISO-8601 cutoff timestamp.
- `--min-sample`: minimum compared spread rows before rates are reported,
  default 20.
- `--json`: print the full result as JSON.

Text mode prints one line with the report id, counts, statuses,
`observed_match_fraction`, coverage counts, `coverage_fraction` and
`accuracy_claim=false`. `--json` prints the full result and does not mix other
lines into the output. Errors print `calibrate: error: ...` on stderr and exit
1 without a traceback. There is no save option; the command writes no files.

## Limits

- Backtesting measures correlation between stored model output and recorded
  observations, not causation.
- Outcomes are supplied manually or by a later collector. Missing outcomes do
  not prove a prediction was right.
- Calibration bins report observed match fractions for later study. Spread
  predictions carry null confidence and stay in `confidence_missing`, outside the
  bins. There is no probability calibration, time-to-impact model or duration
  model yet.
- Stored predictions already restrict confidence to 0 to 1 or null, so
  out-of-range confidence normally appears only as skipped invalid storage.
- Correction proposals are short review prompts, not automatic model fixes.
- A result id changes when any content in the result changes.
- Tests for this module are offline and deterministic in `tests/test_backtest.py`.
- The spread calibration report measures correlation and timestamp coverage
  only. It has no probability calibration, no impact-hour model and no
  causation claim. A synthetic fixture shows the report mechanics, not
  evidence that the spread model is calibrated.
- Spread calibration tests are offline and deterministic in
  `tests/test_calibrate.py`.
