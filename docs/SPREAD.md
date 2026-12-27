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

## Board and UI

`board.py` runs the model over the assets correlated with active intelligence
(entries, 72 hours, no interventions) and adds `spread` and `spread_summary` to
`data/board.json`. `spread_summary` carries `hours`, `entries`, `affected`,
`critical_affected`, `new_after_hour_zero` and `first_spread_hour`.

The authenticated CONSEQUENCE view shows a `SPREAD OVER TIME` panel with the
`SIMULATED` label, the `NOT PROBABILITIES` note, `HOUR 0 = CURRENT STATE`, and
the hourly rows for all 72 hours plus hour 0. The wall payload and wall page
do not expose spread data: it contains inventory asset ids and criticality.

## CLI

```bash
python3 tools/spread.py --root . --entry vpn-hub --hours 24 --json
python3 tools/spread.py --root . --scenario feeds/scenarios/vpn-exploit.json --apply-hour 0 --json
```

Without `--scenario` or `--entry`, the CLI reads the entries from a built
`data/board.json`. With `--scenario`, failures are the entries and the CLI
prints the baseline plus each intervention variant with no ranking or best
pick. Invalid input exits 1 with a clean `spread: error:` line.

## Limits

- The weights need calibration against recorded outcomes before they are read
  as probabilities.
- The model does not rank or search interventions. That is a separate roadmap
  candidate.
- It does not prove an attack path works, and it does not model defensive
  resources, detection or partial service.
- Interventions are operator-declared model assumptions, not executed changes.
