# Consequence engine, attack paths, compound incidents and What-If

This document covers the Stage 3 completion and the Stage 4 What-If core. All
of it is deterministic graph reasoning over the asset inventory. It does not
predict time, probability or attacker success; each output labels its
assumptions.

## Attack path model

Watchpost reads modeled attacker movement from `feeds/access.csv`:

```
from,to,technique,reason,source
```

- `from` and `to` are asset ids from `feeds/assets.csv`.
- `technique` is an ATT&CK technique id: `T` plus four digits, with an
  optional three-digit sub-technique (for example `T1190` or `T1021.001`).
- `reason` is plain words up to 240 characters; `source` is provenance up to
  64 characters (default `manual`).

A row means: a modeled movement from `from` to `to` using `technique`. The
file is optional. Blank lines and rows starting with `#` are ignored. Duplicate
`(from, to, technique)` rows are rejected, as are self edges and unknown asset
ids. These are operator-modeled edges over authorized assets, not discovered
attacker capability.

`watchpost/attackpath.py` enumerates simple paths from correlated assets (entry
points) to critical assets (criticality 4 or 5 by default). Paths have no
repeated asset, a configurable maximum depth (default 6, range 1-12) and an
output limit (default 50, range 1-200). Results are deterministic, sorted by
depth, path then techniques.

Each path row carries:

- `entry`, `target`, `path` (asset ids), `techniques` (one per edge),
  `depth`, `target_criticality`
- `classification: "SIMULATED"`
- `assumptions`: movement follows operator-defined edges and a technique label
  is a model tag, not proof that the step works in the environment.

`board.json` adds `attack_paths` and `attack_summary`
(`paths`, `entries`, `targets`, `max_depth`, `techniques`). The CONSEQUENCE view
shows each path and lets the operator jump to the asset cards.

## Compound incidents

`watchpost/incidents.py` groups consequence assessments into compound
incidents. Two assessments connect when:

1. their timestamps are within the window (default 24 hours), and
2. their matched assets or impacted assets overlap.

Connected components with at least two assessments become incidents. A chain
of overlaps connects transitively, and the incident keeps the overlapping
pairs in `basis`.

Each incident carries:

- `id` (`INC-` plus a short deterministic hash of its event ids)
- `classification: "INFERRED"` and `assumptions`
- `event_ids`, `events` (event id, title, time, hot, category, source, matched
  assets, impacted assets)
- `basis`: pairs of events with their `shared_assets`
- `shared_assets`, `affected_assets`, `impacted_assets`
- `critical_impacted`, `max_depth`, `spofs`, `window_hours`

Overlap is a correlation signal, not proof of a common cause. The board adds
`incidents` and `incident_summary` (`count`, `events`, `affected_assets`,
`max_depth`).

## What-If Laboratory

Scenarios live in `feeds/scenarios/*.json`:

```json
{
  "id": "vpn-exploit",
  "name": "VPN appliance exploit",
  "description": "Exploitation of the VPN appliance CVE.",
  "failures": ["vpn-hub"],
  "interventions": [
    {
      "id": "patch-vpn",
      "name": "Patch before exploitation",
      "type": "prevent",
      "assets": ["vpn-hub"],
      "assumption": "Patch is applied and holds."
    },
    {
      "id": "cut-path",
      "name": "Cut the VPN to forgejo path",
      "type": "protect",
      "assets": ["forgejo"],
      "assumption": "The forgejo path is blocked without breaking other services."
    }
  ]
}
```

- `failures`: non-empty list of asset ids that fail in the scenario.
- `prevent` interventions list assets that must be a subset of `failures`; those
  failures do not occur under that intervention (for example a patch).
- `protect` interventions list assets that must not be in `failures`; those
  assets are treated as surviving and propagation stops at them (for example a
  backup link or failover).
- `id` values use lowercase slugs (`a-z`, `0-9`, `_`, `-`).
- `duration_min` is optional (integer 15..43200, default 720) and sets the
  recovery planning horizon; see `docs/RECOVERY.md`.
- `crews` is optional (integer 1..16, default 1 when recovery runs) and sets
  the deterministic repair-crew count; see `docs/RECOVERY.md`.

`watchpost/whatif.py` simulates dependency failure propagation along the
reverse dependency graph. Multi-source failures merge paths; protected assets
block propagation; cycles are safe. Each scenario returns:

- `baseline`: `failed`, `prevented`, `protected`, `impacted` rows (asset id,
  depth, path, criticality, via), `affected`, `affected_count`,
  `impacted_count`, `critical_affected`, `max_depth`, `spofs`,
  `classification: "SIMULATED"`
- `interventions`: each with its `result`, `reduction` (`affected` and
  `critical` counts against the baseline) and `best` flag
- `best_intervention`: the intervention with the largest critical reduction,
  then largest affected reduction, if either is positive; ties keep input order
- `duration_min`: scenario horizon in minutes
- `assumptions`: fixed model assumptions including that interventions hold and
  that no probability is modeled

`watchpost/recovery.py` adds a deterministic minute timeline from
`feeds/recovery.csv` to each scenario as `recovery` (see `docs/RECOVERY.md`).
When recovery runs with a crew count (board default 1, scenario `crews`, or
`--crews`), the plan also carries `crew_schedule`: a deterministic list
schedule with per-asset crew id, start and end minutes, makespan, scheduled
downtime and the delta against the unlimited-crew result. The plain baseline
and intervention results stay unchanged. The board adds `scenarios` and
`scenario_summary` (`count`, `with_improvement`,
`with_downtime_improvement`, `best`).

### CLI

```bash
python3 tools/whatif.py --root .                        # all scenarios, text
python3 tools/whatif.py --scenario feeds/scenarios/fiber-cut.json --json
```

The text output lists the baseline and each intervention reduction; `--json`
prints the scenario object (or `{"scenarios": [...]}` for all). Invalid JSON or
schema exits 1 with a clean `whatif: error:` line.

### Limits

- The base scenario result has no duration, probability range or cost.
  Time-dependent recovery planning is a separate deterministic model over
  `feeds/recovery.csv`, described in `docs/RECOVERY.md`; it adds a minute
  timeline and restore estimates, not calibrated probabilities.
- Interventions are operator-declared assumptions, not executed changes.
- The engine does not prove an attack path works; it shows the modeled route.
- Operational Memory and federation foundations are described in `docs/MEMORY.md`
  and `docs/FEDERATION.md`.

## Spread over time

`watchpost/spread.py` adds hour-by-hour modeled attack spread along
`feeds/access.csv` over 72 hours (see `docs/SPREAD.md`). The model is labelled
`SIMULATED`; its technique weights are modeled traversal hours, not
probabilities, and need calibration against recorded outcomes. Hour 0 equals
the current state (the entry assets), the affected count never falls, a
24-hour run matches the first 24 hours of a 72-hour run, interventions apply at
a chosen hour with What-If `prevent`/`protect` semantics, and applying an
intervention twice equals applying it once. The CONSEQUENCE view shows the
hourly timeline and the `NOT PROBABILITIES` note.

Ranked interventions (`rank_interventions` in `watchpost/spread.py`) add a
greedy search that picks several interventions within a responder budget,
re-scores the remaining candidates after each pick, and rewards delayed
spread in model hours when nothing stops it. Each scenario in `board.json`
carries its `ranked` result, and the What-If card shows a `RANKED
INTERVENTIONS` block. All rewards stay `SIMULATED` model hours, not
probabilities. See `docs/SPREAD.md`.

## Payload and wall boundary

`data/board.json` gains `attack_paths`, `attack_summary`, `spread`,
`spread_summary`, `incidents`, `incident_summary`, `scenarios`,
`scenario_summary`, the per-scenario `recovery` plan with `crew_schedule` and
`ranked` intervention search, and the `memory` and `federation` sections on top
of the asset and correlation fields in `docs/INVENTORY.md`. `data/wall.json`
and the wall page do not gain any of them: asset internals, attack paths,
spread timelines, ranked interventions, incidents, scenarios, recovery, crew
schedules, memory and federation stay behind the authenticated operator page.

## Confidence labels

- `OBSERVED`: raw event from a collector.
- `CORRELATED`: deterministic event-to-asset link with rule and evidence.
- `INFERRED`: compound incident grouping by time and shared impact.
- `SIMULATED`: dependency impact, attack paths and What-If outcomes under the
  stated assumptions.
