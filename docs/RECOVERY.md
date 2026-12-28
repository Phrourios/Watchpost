# Recovery planning

Stage 4 time-dependent recovery planning adds a time horizon to What-If
scenarios. It uses the same dependency graph, failure propagation and
intervention rules as the What-If Laboratory, then estimates a deterministic
recovery timeline from operator-supplied restore times. Every output is
labelled `SIMULATED` and lists its assumptions.

The model does not predict probability. It answers when the modeled assets
come back under the stated assumptions. An optional deterministic crew
schedule adds repair-crew sequencing with a crew count setting.

## Scenario horizon

`feeds/scenarios/*.json` accepts an optional integer `duration_min`:

- Range: 15 to 43200 minutes.
- Default: 720 minutes when the field is absent.
- Unknown scenario keys are still rejected.
- `parse_scenario` always returns a canonical `duration_min` field, and
  `evaluate_scenario` includes it in its result.

The seed scenarios set `fiber-cut` to 720 minutes and `vpn-exploit` to 240
minutes. The What-If laboratory still ignores time when it computes affected
counts; `duration_min` is the horizon for recovery planning.

## `feeds/recovery.csv`

Header (exact order):

```
asset_id,restore_min,reason,source
```

| Column | Rule |
|---|---|
| `asset_id` | inventory asset id: `a-z`, `0-9`, `_`, `.`, `-`; 1-64 chars; unique |
| `restore_min` | integer 1..43200; operator estimate of direct restore time in minutes |
| `reason` | plain text, optional, up to 200 characters |
| `source` | provenance label, up to 64 characters; default `manual` when blank |

Blank lines and rows whose first cell starts with `#` are ignored. The header
is the first non-blank, non-comment row. Duplicate `asset_id` rows are
rejected. When `load_recovery(root, inventory)` is given an inventory, every
row must reference a known asset id. Invalid UTF-8, malformed CSV and schema
errors raise `RecoveryError`. A missing `feeds/recovery.csv` returns an empty
mapping.

The seed file estimates all 12 assets in `feeds/assets.csv` with source
`seed`, for example `office-fiber` at 720 minutes and `vpn-hub` at 120 minutes.

## Model rules

`watchpost/recovery.py` exposes `recovery_plan(inventory, scenario,
recovery_times, horizon_min=None, crews=None)`.

1. The horizon is `horizon_min` when given, otherwise the scenario
   `duration_min`, otherwise 720. It must be an integer from 15 to 43200.
2. The baseline and every intervention use the What-If simulation rules:
   `prevent` removes listed failures, `protect` blocks propagation and keeps
   protected assets out of the impacted set.
3. Direct failed assets are down from minute 0. Their recovery time is
   `recovery_times[asset_id].restore_min`.
   - Restore time at or below the horizon gives status `recovered` and
     `recovered_at_min` equal to the restore time.
   - Restore time above the horizon gives status `after_horizon` with
     `recovered_at_min` set to the actual restore time.
   - No restore entry gives status `unknown` with `recovered_at_min` null.
     The asset stays down for the whole horizon.
4. Impacted assets are down from minute 0. They recover when every
   dependency they depend on that is down in this variant has recovered, so
   `recovered_at_min` is the maximum recovery time of those downstream
   direct failures. If any down dependency is unknown, the impacted asset is
   unknown. The fixed point is cycle-safe.
5. A recoverable asset is down on the interval from minute 0 until its
   recovery time. Use the snapshot rule `down = unknown or recovered_at > t`
   at each timeline point. Integrate downtime over intervals using the down
   set at the interval start.
6. Timeline points are the sorted unique set of `0`, the horizon, and every
   `recovered_at_min` from 1 through the horizon for affected assets. An asset
   that recovers exactly at the horizon is up in the horizon snapshot.
7. Criticality comes from `inventory.assets`. Critical means criticality 4 or
   5.

Each recovery variant has these keys:

- `affected` (sorted asset ids), `failed` (sorted active failures)
- `assets`: rows sorted by `asset_id` with `asset_id`, `direct_failed`,
  `criticality`, `recovered_at_min`, `status` (`recovered`, `after_horizon` or
  `unknown`), `downtime_min` and `critical`
- `timeline`: sorted points with `minute`, `down`, `down_count`,
  `critical_down`, `critical_count`
- `downtime_minutes`, `critical_downtime_minutes`, `asset_hours` and
  `critical_asset_hours` (hours rounded to 2 decimals)
- `first_recovery_min`: smallest `recovered_at_min` among recovered assets, or
  null
- `full_recovery_min`: largest `recovered_at_min` when every affected asset is
  recovered within the horizon, otherwise null
- `unrecovered`: sorted ids with status `after_horizon` or `unknown`
- `unknown_recovery`: sorted ids with status `unknown`
- `classification`: `SIMULATED`

`recovery_plan` returns `scenario_id`, `horizon_min`, `baseline`,
`interventions`, `best_downtime_intervention`, `classification` and
`assumptions`. Each intervention row carries `id`, `name`, `type`, `result`
(the variant), `downtime_reduction_minutes` and
`critical_downtime_reduction_minutes`. The best intervention has the largest
critical downtime reduction, then the largest downtime reduction; ties keep
input order. It is null when no intervention has a positive reduction on
either measure.

## Crew scheduling

A deterministic crew schedule is added when recovery runs with a crew count.
The crew count is a setting: an integer `1..16`, default `1`.

- Scenario input: `feeds/scenarios/*.json` accepts an optional integer `crews`.
  `parse_scenario` includes a canonical `crews` field only when the input sets
  it; when absent the board and the recovery CLI use default `1`. Unknown
  scenario keys are still rejected.
- `recovery_plan(..., crews=N)` overrides the scenario value. A scenario
  `crews` field is used when the argument is absent.
- `tools/recovery.py --crews N` and `board.py --crews N` set the crew count.
  `board.py` uses the scenario `crews` field when present, else `1`, unless
  `--crews` overrides it.
- Without a crew setting (no `crews` argument and no scenario `crews` field),
  `recovery_plan` returns the plain result with exactly the keys listed above.
  With a crew setting, the plain `baseline` and `interventions` results stay
  unchanged and the plan adds `crew_schedule`.

Rules:

1. Each direct-failed asset with a known restore time is one task: one crew
   restores that asset for its `restore_min` minutes. One crew restores one
   asset at a time. Crews do not travel. Crews have no skills and no
   probability model.
2. Task priority is deterministic and stable: criticality from high to low,
   then `asset_id` A to Z. Direct-failed assets with unknown restore times are
   listed in `priority` in the same order but are not scheduled: they spend no
   crew time, stay `unknown` and stay down for the whole horizon.
3. Tasks run in priority order. Each task goes to the crew with the earliest
   available minute, with ties to the lowest crew number (`1..N`). The task
   `start_min` is that available minute and `end_min` is
   `start_min + restore_min`.
4. A crew-scheduled direct failure recovers at its scheduled `end_min` and
   uses the same status rules as the plain model (`recovered`,
   `after_horizon` or `unknown`). Impacted assets recover with the existing
   fixed-point rule using the scheduled direct recovery times. If any down
   dependency is unknown, the impacted asset stays unknown.
5. `makespan_min` is the largest scheduled `end_min` when every active direct
   failure has a restore time. It is `0` when no direct failure is active and
   null when any active direct failure has an unknown restore time.
6. Downtime is integrated with the same timeline snapshot rule as the plain
   variant, using the scheduled recovery times.
7. The deltas compare the crew-scheduled variant to the plain unlimited-crew
   variant for the same baseline or intervention: scheduled minus unlimited.

A crew-scheduled variant has every plain variant key plus:

- `crews`: crew count
- `priority`: direct-failed asset ids in scheduling priority order
- `priority_rule`: the documented priority rule text
- `makespan_min`: minutes or null
- `downtime_delta_minutes`, `critical_downtime_delta_minutes`
- `asset_hours_delta`, `critical_asset_hours_delta`

Its `assets` rows have the plain row keys plus `crew` (crew number or null),
`start_min` (minute or null), `end_min` (minute or null) and `restore_min`
(operator restore time or null for impacted or unknown assets).

When a crew setting is active, `recovery_plan` adds:

- `crew_schedule`: `crews`, `priority_rule`, `baseline` (a crew-scheduled
  variant), `interventions` (rows with `id`, `name`, `type` and `result`, a
  crew-scheduled variant), `classification: "SIMULATED"` and `assumptions`
- top-level `assumptions`: the plain assumptions without "No repair sequencing
  or probability is modeled.", plus the crew assumptions below.

## Assumptions

- Failures start at minute 0.
- Direct restore times from `feeds/recovery.csv` are operator estimates.
- Impacted assets recover when all failed upstream dependencies recover.
- Protect interventions hold for the whole horizon.
- Unknown restore times stay down for the whole horizon.
- Plain recovery has no repair sequencing or probability.
- Crew scheduling is `SIMULATED`, not a prediction.
- Crews do not travel; travel time is zero.
- Crews have no skills, tools or probability model; any crew can restore any
  direct-failed asset.
- One direct-failed asset needs one crew for its `restore_min`; one crew
  restores one asset at a time.
- Direct-failed assets are scheduled criticality high first, then asset id;
  unknown restore times stay unknown and down.
- Impacted assets recover when all failed upstream dependencies recover, using
  crew-scheduled direct restore times.

## Limits

- The model has no probability, confidence interval or Monte Carlo range.
- Crew scheduling is a deterministic greedy list schedule, not an optimal
  scheduler. It does not model travel, crew skills, shifts, preemption,
  partial service or shared recovery resources.
- Restore times are operator estimates, not measured incident history.
- Impacted recovery is a dependency rule, not a measurement of real service
  restoration.
- Protected assets stay up for the whole horizon by assumption.
- Crew scheduling assumes one asset needs one crew for its whole `restore_min`
  and a crew is free as soon as its current task ends.

## Example

With the seed inventory, recovery file and `vpn-exploit` scenario (horizon 240
minutes, `vpn-hub` restore time 120 minutes):

- Baseline: `vpn-hub` fails at minute 0 and recovers at 120 minutes.
  `forgejo` depends on `vpn-hub` and recovers at 120 minutes. Both assets are
  critical, so baseline downtime is 240 asset-minutes and critical downtime is
  240 minutes (4.0 critical asset-hours). Timeline points are 0, 120 and 240.
- `patch-vpn` (prevent): no active failure, zero downtime, reductions of 240
  minutes on both measures.
- `cut-path` (protect `forgejo`): only `vpn-hub` is affected, downtime is 120
  minutes and critical downtime is 120 minutes.
- Best intervention: `patch-vpn`.

`fiber-cut` with horizon 720 minutes and `office-fiber` restore time 720
minutes affects 8 assets, all recovered at minute 720. Baseline downtime is
5760 asset-minutes (96.0 asset-hours), critical downtime is 4320 minutes
(72.0 critical asset-hours), and the best intervention is `priority-path`.

## CLI

```bash
python3 tools/recovery.py --root . --json
python3 tools/recovery.py --root . --scenario feeds/scenarios/vpn-exploit.json --crews 2 --json
python3 tools/recovery.py --root . --scenario feeds/scenarios/fiber-cut.json --horizon 480
python3 board.py --root . --crews 2
```

`tools/recovery.py` reads `feeds/assets.csv`, `feeds/dependencies.csv`,
`feeds/recovery.csv` and scenario files. With `--scenario` it plans one
scenario; otherwise it plans every scenario in `feeds/scenarios`. `--crews`
sets the crew count (1..16); when absent it uses the scenario `crews` field or
default `1`. `--horizon` overrides the scenario horizon. `--json` prints the
plan object, or `{"scenarios": [...]}` for all. Invalid input exits 1 with a
clean `recovery: error:` line. `board.py --crews N` overrides the crew count
for every board scenario; without it each scenario uses its `crews` field or
default `1`.

## Board and UI use

The recovery engine returns plain JSON with stable keys and deterministic
ordering. `board.py` attaches the plan to each board scenario as `recovery`,
including `crew_schedule` with the default crew count `1` or the scenario
`crews` value. The authenticated CONSEQUENCE view shows the horizon, baseline
timeline, intervention downtime reductions and the best intervention by
downtime, plus a crew schedule block with the `SIMULATED` label, crew count,
makespan, scheduled critical downtime and asset-hours, the delay against the
unlimited-crew result, per-asset crew/start/end rows and the crew assumptions.
Use the `SIMULATED` label and the assumptions list next to every view. The wall
payload and wall page do not expose recovery plans, crew schedules or asset
recovery rows, because they contain inventory asset ids and criticality. No
new data file is written by the engine; it reads `feeds/recovery.csv` and the
parsed scenario.
