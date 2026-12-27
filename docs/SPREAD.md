# Spread over time

Stage 4 adds an hour-by-hour model of how far an attack could spread along
`feeds/access.csv` over 72 hours. Every result is labelled `SIMULATED`. The
weights are modeled traversal hours, not probabilities, and they need
calibration against recorded outcomes before anyone reads them as likelihoods.

## Model

`watchpost/spread.py` exposes `spread_over_time(inventory, edges, entries,
hours=72, interventions=(), apply_hour=0)`.

- `entries` are the starting assets. Hour 0 is the current state: the entry
  assets before any modeled movement. Entries look up known inventory ids;
  unknown ids are ignored.
- Movement follows the operator-defined access edges from `feeds/access.csv`.
  Each edge has a deterministic model weight in whole hours derived from its
  ATT&CK technique label:

| Technique | Weight (model hours) |
| --- | --- |
| `T1190` | 1 |
| `T1021`, `T1021.004`, and other `T1021.*` | 2 |
| `T1072` | 4 |
| `T1133` | 4 |
| `T1078` and other `T1078.*` | 6 |
| other techniques | 8 |

  These are model weights, not probabilities, dwell times or measured speeds.
- An asset reached from a compromised asset becomes affected after the sum of
  edge weights along the route. The earliest arrival hour wins. Cycles are
  safe because an asset is scheduled once.
- An affected asset never leaves the affected set. The affected count never
  falls from one hour to the next.
- A run of `hours` hours returns snapshots at hours `0` through `hours`
  inclusive (`hours + 1` rows). A 24-hour run equals the first 24 hours
  (snapshots `0` through `24`) of a 72-hour run.
- `prevent` and `protect` interventions use the What-If semantics, applied at
  `apply_hour` (default 0) or at the intervention's own `apply_hour` when
  present. From that hour onward the listed assets cannot be newly compromised
  and do not propagate spread. Assets already affected stay in the affected
  set. An intervention applied twice has the same effect as applying it once;
  duplicate effects are collapsed in the result.
- Two runs on the same input produce the same bytes with sorted JSON keys.

Each result carries:

- `classification`: `SIMULATED`
- `hours`, `entries`, `apply_hour`, `interventions` (canonical rows with `id`,
  `name`, `type`, `assets`, `assumption`, `apply_hour`)
- `weights`: `unit` (`hours`), `note` (weights are not probabilities),
  `by_technique` and `default_hours`
- `snapshots`: rows with `hour`, `affected`, `affected_count`,
  `critical_affected` and `new_affected`
- `summary`: `entry_count`, `affected_count`, `critical_affected`,
  `new_after_hour_zero` and `first_spread_hour`
- `assumptions`: fixed model assumptions

`assumptions` repeats that hour 0 is the current state, that weights are model
hours and not probabilities, that affected assets stay affected, and that the
model does not prove a technique works in the environment.

## Ranked interventions

`watchpost/spread.py` also exposes
`rank_interventions(inventory, edges, entries, interventions=(), budget=2, hours=72, apply_hour=0)`.
It searches several interventions within a responder budget instead of
comparing them one at a time.

- `budget` is the responder budget in number of interventions, an integer
  `0..MAX_BUDGET` (`0..12`), default `2`. It counts picks, not hours.
- `interventions` use the What-If `prevent` and `protect` shape with the same
  parsing, deduplication and `apply_hour` semantics as `spread_over_time`.
  Applying an intervention twice equals applying it once.
- The search is greedy. It starts from the no-intervention baseline and uses
  `spread_over_time` for every trial. At each step it adds each unpicked
  intervention to the already chosen set, scores the marginal change and
  picks the highest score. It stops when the budget is reached or no
  remaining intervention has a positive score. The rest are scored again
  after each pick, so two interventions that cover the same path do not both
  get credit.
- Ties keep the canonical intervention order (`apply_hour`, `type`, `id`,
  sorted assets, `name`, `assumption`), so two runs on the same input give the
  same bytes.
- The score order is final critical affected reduction, final affected
  reduction, then delay reward. The delay reward is the sum over the timeline
  of fewer affected assets per hour, which is asset-hours of delayed
  compromise in model hours. A critical delay tie-break is tracked too. The
  delay reward lets the ranking choose when nothing stops the spread inside
  the horizon. `spread_effect(baseline, result)` exposes the same comparison
  as `affected_reduction`, `critical_reduction`, `delay_hours` and
  `critical_delay_hours`. All rewards are model hours and counts, not
  probabilities.

The result carries:

- `classification`: `SIMULATED`, `hours`, `entries`, `apply_hour`, `budget`,
  `picks_count`
- `candidates`: canonical intervention rows
- `baseline`: `affected_count`, `critical_affected`, `new_after_hour_zero`,
  `first_spread_hour`
- `picks`: one row per pick with `rank`, `id`, `name`, `type`, `assets`,
  `assumption`, `apply_hour`, `marginal` and `cumulative` effect objects, and
  `summary` counts
- `outcome`: `selected_ids`, `unpicked_ids`, `remaining_budget` and the final
  summary counts
- `total`: the cumulative effect of the picked set against the baseline
- `weights` and `assumptions` (including the greedy ranking assumption and
  the reminder that rewards are not probabilities)

## Board and UI

`board.py` runs the model over the assets correlated with active intelligence
(entries, 72 hours, no interventions) and adds `spread` and `spread_summary` to
`data/board.json`. `spread_summary` carries `hours`, `entries`, `affected`,
`critical_affected`, `new_after_hour_zero` and `first_spread_hour`.

Each scenario in `data/board.json` also carries `ranked`: the greedy search
over that scenario's failures and interventions with the default budget 2 and
72 hours.

The authenticated CONSEQUENCE view shows a `SPREAD OVER TIME` panel with the
`SIMULATED` label, the `NOT PROBABILITIES` note, `HOUR 0 = CURRENT STATE`, and
the hourly rows for all 72 hours plus hour 0. Each What-If scenario card shows
a `RANKED INTERVENTIONS` block with the budget, the picks in rank order, the
marginal reduction counts and the delay reward in model hours. The wall
payload and wall page do not expose spread or ranked intervention data: they
contain inventory asset ids and criticality.

## CLI

```bash
python3 tools/spread.py --root . --entry vpn-hub --hours 24 --json
python3 tools/spread.py --root . --scenario feeds/scenarios/vpn-exploit.json --apply-hour 0 --json
python3 tools/ranked.py --root . --scenario feeds/scenarios/vpn-exploit.json --budget 2 --json
python3 tools/ranked.py --root . --budget 2
```

Without `--scenario` or `--entry`, `tools/spread.py` reads the entries from a
built `data/board.json`. With `--scenario`, failures are the entries and
`tools/spread.py` prints the baseline plus each intervention variant with no
ranking or best pick; `tools/ranked.py` runs the ranked search instead. With
`--scenario`, `tools/ranked.py` ranks one scenario; without it, the CLI ranks
every JSON scenario in `feeds/scenarios`. It accepts `--budget`, `--hours`
and `--apply-hour`. Invalid input exits 1 with a clean `spread: error:` or
`ranked: error:` line.

## Limits

- The weights need calibration against recorded outcomes before they are read
  as probabilities.
- The ranked search is greedy, not a global optimum search; it stops when the
  budget is spent or no remaining intervention has a positive modeled score.
- It does not prove an attack path works, and it does not model defensive
  resources, detection or partial service.
- Interventions are operator-declared model assumptions, not executed changes.
