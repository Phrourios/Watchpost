# Consequence modelling in a small self-hosted environment

Research note for question 1 in `research/README.md`. This is a research note, not a
product claim.

Question: which dependency chains and failure modes produce useful predictions for a
small self-hosted environment?

## Falsifier

The falsifier from `research/README.md`: modelled consequences do not change a decision
in a backtest or a rehearsal.

A concrete test is to replay recorded scenarios and rehearsals with and without the
dependency and access models. If the intervention pick, protection priority or coverage
verdict is identical in every case, the model adds no decision value. If the model
changes a decision and the changed choice loses on observed affected assets or
downtime, the change is harmful. The evidence below is too small to settle that test.

## Evidence in the repository

The seed environment has 12 assets in `feeds/assets.csv`, 12 dependency edges in
`feeds/dependencies.csv`, 9 access edges in `feeds/access.csv`, 12 recovery rows in
`feeds/recovery.csv`, and 2 scenarios in `feeds/scenarios/`. The demo build reports 12
assets, 15 correlations, 7 single points of failure, 16 attack paths, 1 compound
incident and 2 scenarios.

### What-If comparison

Command:

```sh
python3 tools/whatif.py --root .
```

Output:

```text
fiber-cut: baseline affected=8 critical=6 horizon=720m
  backup-link (protect): reduction affected=2 critical=2
  critical-services (protect): reduction affected=3 critical=3
  priority-path (protect): reduction affected=5 critical=5 [best]
  best: priority-path
vpn-exploit: baseline affected=2 critical=2 horizon=240m
  patch-vpn (prevent): reduction affected=2 critical=2 [best]
  cut-path (protect): reduction affected=1 critical=1
  best: patch-vpn
```

The `fiber-cut` baseline has 8 affected assets, 6 critical assets, 7 impacted assets,
maximum depth 2 and SPOFs `internal-db`, `office-fiber`, `vpn-hub`
(`tests/test_whatif.py`, `SeedScenarioTests`). Its chain starts at `office-fiber`, which
depends on the upstream ISP and is a dependency of VPN, edge, mail, backup and
database assets. The three protect interventions differ by 2, 3 and 5 affected assets, so the
model separates intervention choices on this chain.

The `vpn-exploit` baseline affects only `vpn-hub` and `forgejo`: 2 affected, 2 critical.
In the dependency graph a single VPN failure stops at source control. In the access
graph the same failure spreads.

### Recovery and crew scheduling

Command:

```sh
python3 tools/recovery.py --root .
```

Output:

```text
fiber-cut: horizon=720m crews=1 baseline downtime=5760m critical=4320m makespan=720m delta_critical=0m
  [crew 1] office-fiber start=0m end=720m status=recovered
  backup-link (protect): makespan=720m critical=2880m delta_critical=0m
  critical-services (protect): makespan=720m critical=2160m delta_critical=0m
  priority-path (protect): makespan=720m critical=720m delta_critical=0m
  best: priority-path
vpn-exploit: horizon=240m crews=1 baseline downtime=240m critical=240m makespan=120m delta_critical=0m
  [crew 1] vpn-hub start=0m end=120m status=recovered
  patch-vpn (prevent): makespan=0m critical=0m delta_critical=0m
  cut-path (protect): makespan=120m critical=120m delta_critical=0m
  best: patch-vpn
```

`fiber-cut` baseline downtime is 5760 asset-minutes (96.0 asset-hours) and 4320
critical asset-minutes (72.0 critical asset-hours). `priority-path` cuts critical
downtime to 720 minutes. Both scenarios have one direct failure task, so the crew
schedule delta is 0 minutes in both. These seed scenarios do not exercise crew
contention.

### Spread and ranked interventions

Commands:

```sh
python3 tools/ranked.py --root . --budget 2
python3 tools/spread.py --root . --scenario feeds/scenarios/fiber-cut.json --hours 72
python3 tools/spread.py --root . --scenario feeds/scenarios/vpn-exploit.json --hours 72
```

Output:

```text
ranked fiber-cut: budget=2 picks=0 hours=72
  baseline: affected=1 critical=1 first_spread=none
  no improving intervention within budget

ranked vpn-exploit: budget=2 picks=1 hours=72
  baseline: affected=5 critical=4 first_spread=6
  1. patch-vpn (prevent): affected=0 critical=0 marginal reduction affected=5 critical=4 delay=325h
  outcome: affected=0 critical=0 delay=325h

spread scenario fiber-cut: hours=72 apply_hour=0
  base: entries=1 affected=1 critical=1 first_spread=none
  backup-link (protect): affected=1 critical=1 first_spread=none
  critical-services (protect): affected=1 critical=1 first_spread=none
  priority-path (protect): affected=1 critical=1 first_spread=none

spread scenario vpn-exploit: hours=72 apply_hour=0
  base: entries=1 affected=5 critical=4 first_spread=6
  patch-vpn (prevent): affected=0 critical=0 first_spread=none
  cut-path (protect): affected=1 critical=1 first_spread=none
```

A dependency failure that is not an access edge gets no spread: `office-fiber` has no
outgoing row in `feeds/access.csv`, so the spread model stays at 1 affected asset and
`rank_interventions` finds no improving pick. The VPN failure is an access entry and
spreads to 5 affected and 4 critical assets, first at hour 6, with a 325 model-hour
delay reward for `patch-vpn`. This split matters: dependency chains answer infrastructure
loss and access chains answer adversarial movement.

### Demo backtest

Commands:

```sh
rm -rf /tmp/wp-demo-research && python3 board.py --demo --no-serve \
  --demo-dir /tmp/wp-demo-research --now 2026-12-23T12:00:00Z
python3 tools/backtest.py run --root /tmp/wp-demo-research --json
```

The demo tour reports 11 hits, 3 KEV, 7 matched assets, 9 critical assets, 16 attack
paths, 1 compound incident and 2 What-If scenarios.

Backtest summary:

```text
predictions 14, outcomes 2, compared 2, matched 1, mismatched 1,
corrections 1, validation_status insufficient_data,
calibration_status insufficient_data, accuracy_claim false,
asset_counts true_positive 11, false_positive 0, false_negative 1,
lead_minutes min 30 median 35.0 max 40
```

The mismatched comparison is `OUT-DEMO-001` on `demo-fiber-cut`. It predicted 10
affected assets and the recorded outcome had 11. The missed asset is `build-01`; the
outcome note says CI builds also stalled while replication recovered over the WAN.
The model has no dependency edge from `build-01` to the WAN or source control, so the
miss is a missing dependency, not a wrong edge. The backtest produced one review-only
`missed_impact` correction for `build-01`. The other comparison, `CVE-2026-11002`,
matched on `edge-gw-01` with a 40 minute lead. `validation_status` is
`insufficient_data` because 2 compared outcomes are below the default minimum sample of
20.

### Rehearsal engagement

Command:

```sh
python3 tools/engagement.py score edge-exercise --root /tmp/wp-demo-research --json
```

Result:

```text
ttp_uses 3, covered 2, missed 1, coverage_fraction 0.6667,
fired_recorded 3, fired_verified 1, fired_unverified 2,
accuracy_claim false
```

Per use:

- `T1133` on `vpn-hub`: covered, `OBSERVED`, evidence counts observed_event 1,
  verified_fired 1, modeled_path 6.
- `T1190` on `internal-app`: covered, `SIMULATED`, evidence counts modeled_path 3,
  observed_event 0, verified_fired 0. Without the modeled paths this use would be
  missed, so the model changes the rehearsal coverage verdict on 1 of 3 uses.
- `T1566` on `mail-relay`: missed, all evidence counts 0. `mail-relay` has criticality
  3 and modeled attack paths target criticality 4 and 5, so this low-criticality target
  gets no modeled path.

## What the data shows

Shared infrastructure dependencies produce the widest dependency propagation in the
seed data. A WAN circuit failure reaches 8 assets and 6 critical assets through one
chain, exposes three SPOFs, and sorts three candidate protections by 2, 3 and 5 affected
assets. Recovery planning picks the same best intervention.

Narrow service failures can look small in the dependency graph and large in the access
graph. A VPN failure affects 2 assets in What-If and 5 assets (4 critical) by hour 72 in
spread. Ranking follows the access spread and picks `patch-vpn`.

The model changes a rehearsal coverage verdict for an access-path use (`T1190` on
`internal-app`), but the evidence is `SIMULATED` only. The model misses a real-looking
side effect in the demo backtest (`build-01` CI stall) because the dependency graph
lacks that edge. That miss is the useful signal: the backtest found a missing
dependency through the expected review path.

## Limits and what remains unknown

All demo data is synthetic and small: 12 assets, 2 scenarios, 1 engagement with 3 TTP
uses, 1 compound incident, and 2 compared outcomes. The validation threshold is 20 and
was not met. There is no real incident history, no operator decision log that records
choices before and after model output, no measured restore times, and no scenario with
multiple direct failures to exercise crew contention. The model still has no
probability or cost calibration; those belong to other research questions.

Data that would settle the question:

- At least 20 real recorded outcomes matched to predictions, with affected sets checked
  against the dependency graph and the missed edges reviewed.
- Rehearsals with ground truth that separates observed events from modeled paths, and
  enough uses to compare coverage with and without the model.
- A scenario set with multiple simultaneous failures and measured restore times, so
  crew scheduling and SPOF interactions produce non-zero decisions.
- A decision log that records the intervention or priority chosen before and after the
  model output, so a change in decision can be attributed to the model.

## Falsifier

The question's falsifier stands: modelled consequences do not change a decision in a
backtest or a rehearsal. On the present evidence, the model changes one rehearsal
verdict and ranks interventions in two seed scenarios, but the sample is too small to
claim usefulness. A replay over recorded scenarios and rehearsals falsifies the claim
if removing the model leaves every decision unchanged, or if the decisions it changes
do worse on observed affected assets or downtime.
