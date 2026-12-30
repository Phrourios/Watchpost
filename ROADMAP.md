# Watchpost roadmap

Direction: `docs/GOALPOST-2026-12.md` (the Living Operational Twin). It supersedes the phase
ordering in `docs/ARCHITECTURE.md` section 7, not the phase 0 contracts.

| Stage | Target | State |
| --- | --- | --- |
| 0 | Local core (ARCHITECTURE phases 2-3): collector contract, JSONL event store, aggregator, loopback auth server, three keyless demo collectors, test suite | Done (2026-12-23) |
| 1 | Living Asset Graph: accurate model of assets, relationships, services and dependencies; import existing inventory | Core shipped (2026-12-23): CSV inventory, importer, graph queries, impact and SPOFs |
| 2 | Intelligence Correlation: match external intelligence against monitored assets with provenance and confidence | Core shipped (2026-12-23): deterministic rules, evidence, confidence, Assets view |
| 3 | Consequence Engine: dependency failures, attack paths, compound incidents | Core shipped (2026-12-23): dependency impact, SPOFs, modeled attack paths over `feeds/access.csv`, compound incidents with basis pairs; deeper attack simulation still research |
| 4 | What-If Laboratory: scenario creation, intervention comparison, recovery planning | Core shipped (2026-12-23): scenario JSON, prevent/protect interventions, reduction comparison, CLI, Consequence view, and deterministic recovery planning over `feeds/recovery.csv` (asset-hours, downtime timeline, restore timing; see `docs/RECOVERY.md`); spread over time over `feeds/access.csv` with hour-by-hour 72-hour SIMULATED timeline (`docs/SPREAD.md`, 2026-12-27), ranked intervention search over the spread model with a responder budget and delay reward (`docs/SPREAD.md`, 2026-12-27), deterministic repair-crew scheduling with a crew limit, per-asset schedule and makespan against unlimited crews (`docs/RECOVERY.md`, 2026-12-28), and deterministic downtime cost arithmetic from optional `feeds/costs.csv` reported per currency with unknown assets listed (`docs/RECOVERY.md`, 2026-12-30). Probability still not modeled |
| 5 | Operational Memory: compare simulations with outcomes and validate the model | Core shipped (2026-12-23): prediction snapshots, recorded outcomes, comparison, correction proposals and validation guard (`docs/MEMORY.md`); historical backtesting with no-lookahead replay, review-only corrections and deterministic calibration bins (`docs/BACKTEST.md`), and spread predictions snapshotted from board spread results and compared in backtests with null confidence (`docs/MEMORY.md`, `docs/BACKTEST.md`, 2026-12-28). No accuracy claim; probability and time calibration still not modeled |
| 6 | Federated Watchpost: privacy-preserving, user-controlled sharing | Core shipped (2026-12-23): allowlisted sanitized bundle export, checksum and optional HMAC, validated import into a quarantine inbox, Federation view (`docs/FEDERATION.md`); peer key registry with rotation and local revocation, key-id bundle verification (`docs/FEDERATION-KEYS.md`); HTTP push and pull between configured peers with per-peer bearer tokens and a loopback inbox endpoint (`docs/FEDERATION-TRANSPORT.md`); signed local push and pull schedule with key-ring verification and a timer example (`docs/FEDERATION-SCHEDULE.md`). Design note covers discovery, key distribution, schedule and asymmetric signatures. No peer discovery, automatic key distribution or asymmetric signatures |

## Planned work, 2026-12-28

Dated review after the spread, ranked, crew and spread-memory merges (PRs #18 to #21). Next slices
in priority order. Each is useful alone, stays in the Watchpost lane (deterministic, `SIMULATED` or
`OBSERVED` labels, standard library only, no accuracy claim) and has offline tests.

1. **Recovery cost model.** Add an optional `feeds/costs.csv` (`asset_id`, `cost_per_hour`,
   `currency`, `source`, exact rules in `docs/RECOVERY.md`) and report downtime cost for baseline
   and interventions with the existing timeline and crew schedule. Missing cost rows stay `unknown`;
   no currency conversion. Exit test: a seeded scenario reports baseline and intervention cost,
   unknown assets are listed, wall payload stays clean, docs schema matches. Files:
   `watchpost/recovery.py`, `tools/recovery.py`, `web/app.js`, `docs/RECOVERY.md`.
2. **Spread calibration report.** Use the spread predictions now recorded by Operational Memory
   and recorded outcomes to report observed match rates and modeled-hour coverage in the backtest
   output or a new `watchpost/calibrate.py`. Guard by a minimum sample (`insufficient_data` below
   it), keep calibration bins numeric-confidence only, and never show a probability or accuracy
   claim. Exit test: synthetic predictions and outcomes give a deterministic summary, below
   threshold says `insufficient_data`. Start research question 2 in `research/README.md` from this
   result.
3. **Federation next pieces (design note first).** `docs/FEDERATION-TRANSPORT.md` still has no peer
   discovery, automatic key distribution, push schedule or asymmetric signatures. Write a design
   note with the privacy and stdlib constraints (asymmetric signatures need an operator decision on
   adding a vetted dependency); then build the smallest slice, likely a signed schedule file plus a
   timer example in `INSTALL.md`.
4. **Research notes.** `research/README.md` lists three questions with no notes: consequence
   modelling, operational memory calibration and federated intelligence. Each note must use
   existing backtests or rehearsal data and state its falsifier, not a product claim.
5. **Browser and phone check of the new views.** Spread, ranked and crew blocks have static UI
   tests only. Open `python3 board.py --demo` in a browser at desktop and phone width, check
   wording, layout and `SIMULATED` labels, and fix defects with static test updates.

Deeper attack simulation (Stage 3), probability calibration and time calibration (Stages 4 and 5)
stay research until a slice has evidence and tests.

## Candidates

Dated 2026-12-23. No stage or date yet.

- **Spread over time** (shipped 2026-12-27, `docs/SPREAD.md`). What-If shows which assets a failure reaches.
  Added an hour-by-hour view of how far an attack could spread over 72 hours, along `feeds/access.csv`.
  Labelled `SIMULATED`; weights are model hours, not probabilities, and need calibration against recorded
  outcomes before anyone reads them as probabilities.
- **Ranked interventions** (shipped 2026-12-27, `docs/SPREAD.md`). `best_intervention` compares interventions
  one at a time. Added a greedy search (`rank_interventions`) that picks several within a responder budget and
  scores the rest again after each pick, because two interventions can cover the same path. Rewards delay in
  model hours, so the ranking still works when nothing stops the spread. Labelled `SIMULATED`; weights are
  model hours, not probabilities.

Tests to write first:

- Hour 0 equals the current state.
- The affected count never falls from one hour to the next.
- A 24-hour run equals the first 24 hours of a 72-hour run.
- Applying an intervention twice equals applying it once.
- The first pick equals a brute-force search on a small graph.
- Two runs on the same input give the same bytes.
