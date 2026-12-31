# PACE failover model

Watchpost models Primary, Alternate, Contingency and Emergency (PACE) tiers
for a consumer asset in the living asset graph, in What-If consequence
evaluation and in recovery planning. Every number in a PACE result is
`SIMULATED` model arithmetic under stated assumptions. It is not a
probability, an accuracy claim or a measured outage duration.

## `feeds/dependencies.csv` PACE columns

The legacy dependency header still loads unchanged:

```
from,to,kind,reason,source
```

The extended header adds four optional columns:

```
from,to,kind,reason,source,pace_group,pace_tier,switchover_min,endurance_hours
```

Headers are parsed by column name like `assets.csv`. The five core columns
`from`, `to`, `kind`, `reason` and `source` are required. Any subset of the
four PACE columns may appear in any order. Duplicate columns, unknown columns
and missing core columns raise `InventoryError` with the file and line number.
`serialize_dependencies_csv` writes the legacy 5-column header when no edge
carries PACE data and the extended header above when at least one edge does.

| Column | Rule |
|---|---|
| `pace_group` | PACE group id: `^[a-z0-9][a-z0-9_.-]{0,63}$`; required when any PACE field is set |
| `pace_tier` | exactly `P`, `A`, `C` or `E` (case-sensitive); required when any PACE field is set |
| `switchover_min` | non-negative integer minutes, digits only, default `0` when blank; group-level value |
| `endurance_hours` | positive decimal number of hours with a whole number of minutes (`hours * 60` is an integer), or blank for unlimited; per tier |

A row is a plain dependency when all four PACE cells are blank (or the
optional columns are absent). A row is a PACE edge when any PACE cell is set.
A PACE row without `pace_group` or `pace_tier` is rejected, and so is a row
that sets only `switchover_min` (other than `0`) or `endurance_hours` without
a group and tier. PACE edges keep the same `from`, `to`, `kind`, `reason`,
`source`, known-asset, self-edge and duplicate `(from, to, kind)` rules as
plain dependencies.

### Group consistency rules

All rows with the same `pace_group` form one failover group for one consumer
asset. Validation rejects, with the file and line number of the offending
row:

1. Rows in the same group with different `from` consumers.
2. Rows in the same group with different dependency `kind` values.
3. Rows in the same group with different `switchover_min` values.
4. A duplicate tier letter in the same group.
5. A group with no primary `P` tier.
6. Any invalid group id, tier, switchover number or endurance number.

Tiers may skip letters, for example `P` and `C` without `A`. Tiers execute in
the fixed order `P`, `A`, `C`, `E`. A group with only `P` is valid: when `P`
fails or exhausts, every tier has failed and the consumer fails. Each tier
carries its own `endurance_hours`; an unlimited later tier is blank.

`Inventory.pace_groups()` returns the validated groups sorted by group name
as `PaceGroup` records with ordered `PaceTier` entries, and
`Inventory.has_pace()` reports whether any PACE edge exists. Plain graph
queries (`dependencies`, `dependents`, `impact`, `single_points_of_failure`,
`cycles`) remain structural queries over all edges, including PACE edges.
Failover timing is computed only by the PACE model.

## Model rules

The rules apply over a scenario horizon in integer minutes (`duration_min`
for What-If, the recovery horizon for recovery planning).

1. Primary tier `P` is active at minute 0. A consumer asset with PACE group G
   is down only when G's PACE timeline is down or when a plain dependency of
   the consumer is down. PACE edges are removed from plain propagation; they
   act only through their group.
2. An active tier ends at the first of these events:
   - its provider becomes down (from `failures`, a plain dependency failure,
     or another PACE group), or
   - its finite `endurance_hours` runs out. The endurance clock starts when
     the tier activates, so exhaustion is `activation_min + endurance_min`.
   A zero endurance is rejected. When both events fall on the same minute the
   provider failure is recorded first.
3. When the active tier ends at minute `f`, later tiers are searched in tier
   order. For each later tier, the earliest minute at or after
   `f + switchover_min` when its provider is healthy is a candidate takeover
   minute. The earliest candidate wins, and ties keep the earlier tier letter.
   The consumer is down from `f` to that takeover minute, so the switchover
   gap is `takeover_min - f`. If the next tier provider is down at
   `f + switchover_min` but recovers later, the gap includes that wait and no
   further switchover delay is added.
4. The active tier's provider may recover before a later tier takes over.
   The same-tier restore minute is the first minute after `f` when the
   provider is healthy. When the same-tier restore minute is earlier than or
   equal to the later-tier takeover minute, the consumer returns to the same
   tier at the restore minute and the tier gets a fresh endurance clock. No
   switchover gap is recorded because the tier letter did not change.
5. Once a later tier takes over, earlier tiers are not retried. A provider
   that restores later does not cause failback. An exhausted tier is never
   retried.
6. If no remaining tier has a known healthy minute, every remaining tier has
   failed or exhausted. The consumer fails at `f` and stays down for the rest
   of the horizon. `failure_min` is `f`.
7. A tier with no finite endurance runs until its provider is down or the
   horizon ends. At the horizon an active tier's timeline row has
   `ended_min` equal to the horizon and `end_reason: "horizon"`;
   `exhausted_at_min` is `null`. When a finite endurance genuinely runs out,
   `end_reason` is `"endurance_exhausted"` and `exhausted_at_min` is that
   minute.
8. A consumer whose PACE switchover completes with zero downtime (for example
   `switchover_min: 0` and a healthy next tier) has no down interval and adds
   no downtime. It is not in `affected` and does not affect its dependents.
9. Plain dependents of a PACE consumer follow the consumer's down intervals.
   With `switchover_min: 0` and a healthy alternate tier the consumer is never
   down, so plain dependents stay up. With a switchover gap the dependents
   share the gap.
10. Dependency cycles are safe. The model recomputes plain closure and PACE
    timelines with deterministic bounded iteration (up to 32 passes over
    sorted asset and group ids). A cycle terminates with the same result on
    every run. Protected assets are treated as up, do not propagate downtime
    and are not in `affected`.
11. `protect` and `prevent` interventions keep their What-If meanings. A
    prevented failure never starts. A protected provider is healthy for the
    whole horizon and a protected consumer is treated as up.

All PACE output carries `classification: "SIMULATED"` and the PACE
assumptions list. No output is a probability.

## What-If result schema

When the inventory has at least one PACE group, each What-If `simulate` result
(baseline and each intervention result) adds a `pace` key. When no PACE group
exists, no PACE key is added and existing result keys and values stay
unchanged. `evaluate_scenario` appends the PACE assumptions to the scenario
`assumptions` list only when PACE groups exist.

`pace` has these keys:

| Key | Meaning |
|---|---|
| `classification` | `"SIMULATED"` |
| `label` | plain label: SIMULATED PACE failover model arithmetic, not probability |
| `horizon_min` | scenario `duration_min` (or the `simulate` `horizon_min`, default 720) |
| `groups` | group rows sorted by group name |
| `affected_consumers` | sorted consumer ids with at least one down interval in the horizon |
| `failed_consumers` | sorted consumer ids with a terminal `failure_min` in the horizon |
| `assumptions` | fixed PACE assumptions list |

Each group row carries:

| Key | Meaning |
|---|---|
| `group`, `consumer`, `kind`, `switchover_min` | group id, consumer asset id, dependency kind and configured switchover minutes |
| `tiers` | tier rows in `P, A, C, E` order with `tier`, `provider`, `endurance_hours` (number or null), `endurance_min` (integer or null) |
| `timeline` | active segments in time order with `tier`, `provider`, `activated_min`, `ended_min`, `end_reason` (`provider_failed`, `endurance_exhausted` or `horizon`) and `exhausted_at_min` (minute or null) |
| `consumer_down` | merged down intervals as `{start_min, end_min}`; `end_min` is null when no known recovery exists and may exceed the horizon when a future restore or takeover is known |
| `failure_min` | minute every remaining tier failed or exhausted, or null |
| `switchover_gaps` | rows with `from_tier`, `to_tier`, `start_min`, `end_min` and `gap_min` for switches to a different tier |
| `total_switchover_gap_min` | switchover gap minutes inside the horizon |
| `downtime_min` | total consumer down minutes inside the horizon, including wait and terminal failure |

The What-If result also uses the PACE downtime intervals to build its existing
keys: `affected` and its counts include a consumer only when it is down at
some minute in the horizon; `impacted` rows use the shortest structural path
from an active failure when one exists (`depth` and `path` from the
dependency graph, including PACE edges) and `path: [consumer]`, `depth: 0`,
`via: []` for a pure endurance failure with no failing provider path.
`spofs` and structural path rules are otherwise unchanged.

## Recovery result schema

When the inventory has at least one PACE group, each recovery variant
(`recovery_plan` baseline and each intervention result, including crew
scheduled variants) adds a `pace` key with the same schema as What-If, using
the recovery horizon. Each variant asset row also adds:

- `down_intervals`: modeled down intervals as `{start_min, end_min}` where
  `end_min` is null when no known recovery exists.

Existing variant keys keep their names. For an asset that is up at the
horizon, `recovered_at_min` is the end of its last down interval and
`status` is `recovered`. For an asset down at the horizon, a known future end
gives `status: "after_horizon"` and that end as `recovered_at_min`; no known
end gives `status: "unknown"` and `recovered_at_min: null`. `downtime_min` is
the sum of the asset's down intervals clipped to the horizon. Timeline points
include every interval start and end inside the horizon, and the snapshot
rule `down = start <= minute < end` (or `end` null) matches the plain
recovery snapshot rule. The plan `assumptions` list appends the PACE
assumptions when PACE groups exist, before any cost assumptions. Recovery
uses the same PACE model, so tier provider restore times interact with
switchover as described in rules 3 and 4 above: a provider direct restore
time inside the switchover window restores the same tier; a restore after a
later tier has taken over does not fail back. Protected assets stay up for
the whole horizon.

## Worked examples

These numbers come from the implementation on the listed fixtures.

### Switchover gap

Group `app-wan` for consumer `app` (criticality 4): `P` provider
`fiber` (criticality 5), `A` provider `backup` (criticality 4),
`switchover_min: 5`, unlimited endurance. Scenario `failures: ["fiber"]`,
horizon 720 minutes, plus plain edge `dep1` depends on `app`.

- `timeline`: `P@fiber` 0 to 0 `provider_failed`; `A@backup` 5 to 720
  `horizon`.
- `consumer_down`: `[{"start_min": 0, "end_min": 5}]`.
- `switchover_gaps`: one gap `P -> A`, `gap_min: 5`; `downtime_min: 5`.
- `failure_min`: null; `failed_consumers: []`; `affected_consumers: ["app"]`.
- `affected: ["app", "dep1", "fiber"]`, with `app` at depth 1 path
  `["fiber", "app"]` and `dep1` at depth 2 path `["fiber", "app", "dep1"]`.

### Endurance exhaustion in a 72-hour cut

Group `rack-power` for consumer `rack`: `P` provider `grid`, `A` provider
`ups` with `endurance_hours: 8` (480 minutes), `switchover_min: 5`.
Scenario `failures: ["grid"]`, horizon 4320 minutes (72 hours).

- `timeline`: `P@grid` 0 to 0 `provider_failed`; `A@ups` 5 to 485
  `endurance_exhausted` with `exhausted_at_min: 485`.
- `consumer_down`: `[{"start_min": 0, "end_min": 5},
  {"start_min": 485, "end_min": null}]`.
- `failure_min: 485`; `downtime_min: 3840` (5 minutes of switchover plus 3835
  minutes from 485 to the 4320-minute horizon).
- `total_switchover_gap_min: 5`; `affected: ["grid", "rack"]`.

### All tiers fail

Group `app-wan` for consumer `app`: `P` provider `p`, `A` provider `a`,
`switchover_min: 0`. Scenario `failures: ["p", "a"]`, horizon 720.

- `timeline`: only `P@p` 0 to 0 `provider_failed` because no later tier ever
  became healthy.
- `consumer_down`: `[{"start_min": 0, "end_min": null}]`; `failure_min: 0`.
- `downtime_min: 720`; `switchover_gaps: []`;
  `total_switchover_gap_min: 0`.

### Recovery provider restore inside and after switchover

Group `app-wan` for consumer `app`: `P` provider `p`, `A` provider `a`,
`switchover_min: 10`, scenario `failures: ["p"]`, horizon 240.

- `p` restore time 4 minutes: `P@p` 0 to 0 `provider_failed`, then `P@p` 4
  to 240 `horizon`; `consumer_down` 0 to 4; `downtime_min: 4`.
- `p` restore time 120 minutes: `P@p` 0 to 0 `provider_failed`, then `A@a`
  10 to 240 `horizon`; `consumer_down` 0 to 10; switchover gap 10;
  `downtime_min: 10`.

## CLI output

`tools/whatif.py` and `tools/recovery.py` print one `pace:` line per result
when a PACE block exists. The line lists the group, consumer, configured
switchover, timeline segments, down minutes, total gap minutes and failure
minute. `--json` carries the full `pace` object. Invalid PACE input raises
`InventoryError` and exits 1 with the clean `whatif: error:` or
`recovery: error:` line and the file and line number.

## Limits

- PACE is model arithmetic only. It has no probability, confidence interval,
  Monte Carlo range or validation against incident history.
- Endurance is a tier-edge input, not measured battery, fuel or provider
  runtime. Providers have one deterministic availability timeline; there is
  no partial service, load, maintenance window or cascading repair crew
  effect inside a tier.
- Tiers fail over strictly forward in `P, A, C, E`; there is no automatic
  failback, no operator-initiated switch and no retry of an exhausted tier.
- The bounded fixed-point iteration makes cycles deterministic and finite; it
  is a model convention, not a claim about how a real cyclic system settles.
- PACE timelines are exposed in What-If and recovery scenario payloads. They
  never enter the wall payload, which keeps its public allowlist.
