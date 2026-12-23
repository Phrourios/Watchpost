# Recovery planning

Stage 4 time-dependent recovery planning adds a time horizon to What-If
scenarios. It uses the same dependency graph, failure propagation and
intervention rules as the What-If Laboratory, then estimates a deterministic
recovery timeline from operator-supplied restore times. Every output is
labelled `SIMULATED` and lists its assumptions.

The model does not predict probability or model repair crews. It answers when
the modeled assets come back under the stated assumptions.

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
recovery_times, horizon_min=None)`.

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

## Assumptions

- Failures start at minute 0.
- Direct restore times from `feeds/recovery.csv` are operator estimates.
- Impacted assets recover when all failed upstream dependencies recover.
- Protect interventions hold for the whole horizon.
- Unknown restore times stay down for the whole horizon.
- No repair sequencing or probability is modeled.

## Limits

- The model has no probability, confidence interval or Monte Carlo range.
- It does not model repair crews, restore ordering, partial service, or shared
  recovery resources.
- Restore times are operator estimates, not measured incident history.
- Impacted recovery is a dependency rule, not a measurement of real service
  restoration.
- Protected assets stay up for the whole horizon by assumption.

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

## Board and UI use

The recovery engine returns plain JSON with stable keys and deterministic
ordering. `board.py` attaches the plan to each board scenario as `recovery`,
and the authenticated CONSEQUENCE view shows the horizon, baseline timeline,
intervention downtime reductions and the best intervention by downtime. Use
the `SIMULATED` label and the assumptions list next to every view. The wall
payload and wall page do not expose recovery plans or asset recovery rows,
because they contain inventory asset ids and criticality. No new data file is
written by the engine; it reads `feeds/recovery.csv` and the parsed scenario.
