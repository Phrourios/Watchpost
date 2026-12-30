# Operational memory calibration

Research question 2: under what conditions can recorded outcomes calibrate the
dependency model without confusing correlation with causation?

Date: 2026-12-30. Worktree branch: `feat/spread-calibration`.

## What was built and run

The spread calibration report (`watchpost/calibrate.py`, `tools/calibrate.py`)
reads stored Operational Memory predictions and outcomes, keeps only records
with `kind: spread`, and reuses the backtest matching rules through
`backtest.replay_backtest`. It reports counts, a guarded observed match
fraction and modeled-hour coverage. It is read-only and deterministic.

Coverage uses the stored prediction `observed.hours` horizon and the backtest
`lead_minutes` value, which is the floor of elapsed seconds between the
prediction `recorded_at` and the outcome `observed_at`, divided by 60. A row is
`covered` when `lead_minutes >= modeled_hours * 60`, else `partial`. The stored
outcome schema has no impact-hour field, so coverage only records whether the
observation timestamp reached the modeled horizon.

### Deterministic fixture

The run used a temporary root with synthetic spread records, not real incident
data. The fixture built `spread-01` through `spread-NN`, all recorded at
`2026-12-23T12:00:00Z`. Each prediction had entries `["s"]`, predicted final
affected `["s", "asset-NN"]` and a horizon cycling through 24, 48 and 72 hours.
Even-numbered rows were observed at or after the horizon (covered); odd rows
were observed at half the horizon (partial). Multiples of 3 had a mismatch
outcome `["s", "other-NN"]`; other rows matched the prediction.

Command:

```sh
python3 tools/calibrate.py run --root <temp-root> --json
```

### 24-row run (default minimum sample)

- Report id: `CAL-12bede1445f0`
- `predictions=24`, `outcomes=24`, `compared=24`
- `matched=16`, `mismatched=8`
- `skipped_lookahead=0`, `unmatched_outcomes=0`
- `min_sample=20`, `status=observing_only`
- `observed_match_fraction=0.6666666666666666`
- Coverage: `covered=12`, `partial=12`, `coverage_fraction=0.5`
- Modeled hours: `min=24`, `median=48.0`, `max=72`
- `accuracy_claim=false`

### 19-row run (below the default minimum sample)

The same fixture limited to the first 19 rows produced:

- Report id: `CAL-401b0784b925`
- `predictions=19`, `outcomes=19`, `compared=19`
- `matched=13`, `mismatched=6`
- `min_sample=20`, `status=insufficient_data`
- `observed_match_fraction=null`
- Coverage: `covered=9`, `partial=10`, `coverage_fraction=null`
- Modeled hours: `min=24`, `median=48`, `max=72`
- `accuracy_claim=false`

## What the result shows

The two runs show that the report mechanics are deterministic and guarded.
Counts and rows are still reported below the minimum sample, while the match
fraction and coverage fraction stay `null` and the status stays
`insufficient_data`. At 24 compared rows the report reaches `observing_only`
and reports observed match fraction 16/24 and coverage fraction 12/24. Spread
rows keep null confidence and stay out of the numeric-confidence calibration
bins.

The run does not show that the spread model is calibrated. The records are
synthetic and the match rule is exact set equality against a simple fixture.
The numbers verify the report rules and guard, not the model.

## Conditions for calibration without confusing correlation with causation

1. Match outcomes to predictions with no lookahead. An outcome may use only a
   prediction recorded at or before the outcome time, with the same kind and
   subject. Pinned prediction ids must match kind and subject.
2. Keep a minimum sample guard. Below the threshold, report counts only and
   keep rates `null`.
3. Separate observation timing from the match result. A full-horizon outcome
   can be read against the final-horizon prediction; a partial outcome observed
   before the horizon is recorded but cannot show whether the final-horizon
   set was right. If full-horizon and partial rows behave the same at adequate
   sample, coverage adds no information.
4. Compare against a trivial baseline on the same outcomes before treating a
   match fraction as signal. Useful baselines are predicting only the entry
   assets or repeating the previous observed set.
5. Record outcomes independently of model output and fix asset scope before
   the observation. Exact set equality treats an unrecorded asset as a missed
   asset and an extra asset as a false impact.
6. Keep corrections review-only. A mismatch is a prompt to review dependency
   edges, access weights, correlation rules or outcome completeness, not an
   automatic model edit.
7. Do not infer causation from a match or mismatch. Temporal order and set
   overlap are correlation evidence.

## Falsifier

If, on real recorded outcomes with at least `min_sample` compared spread rows,
the full-horizon observed match fraction does not differ from a trivial
baseline (predict only the entry assets, or repeat the previous observed set)
on the same rows, then recorded outcomes do not calibrate the spread model and
the report must not be read as calibration evidence. A second falsifier: if
outcomes cannot be matched without lookahead at the required sample, the
report stays `insufficient_data` and yields no calibration evidence.

## Limits

- The deterministic run uses synthetic data. It shows report behavior, not
  model quality.
- Outcomes store no impact hour. Coverage compares the outcome timestamp with
  the stored horizon only. It does not measure spread speed, intermediate-hour
  accuracy or time to impact.
- Match means exact equality of predicted and actual affected asset sets. It
  depends on inventory scope and complete outcome recording.
- Outcomes are recorded manually or by a later collector. Missing outcomes do
  not prove a prediction was right, and selection bias is possible.
- The report has no probability calibration, no confidence interval and no
  time-to-impact model. Spread weights remain model traversal hours, not
  probabilities.
- The report is deterministic and content-addressed. Its id changes when any
  reported content changes.
- Offline tests for the rules are in `tests/test_calibrate.py`.
