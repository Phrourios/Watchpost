# Watchpost roadmap

Direction: `docs/GOALPOST-2026-12.md` (the Living Operational Twin). It supersedes the phase
ordering in `docs/ARCHITECTURE.md` section 7, not the phase 0 contracts.

| Stage | Target | State |
| --- | --- | --- |
| 0 | Local core (ARCHITECTURE phases 2-3): collector contract, JSONL event store, aggregator, loopback auth server, three keyless demo collectors, test suite | Done (2026-12-23) |
| 1 | Living Asset Graph: accurate model of assets, relationships, services and dependencies; import existing inventory | Core shipped (2026-12-23): CSV inventory, importer, graph queries, impact and SPOFs |
| 2 | Intelligence Correlation: match external intelligence against monitored assets with provenance and confidence | Core shipped (2026-12-23): deterministic rules, evidence, confidence, Assets view |
| 3 | Consequence Engine: dependency failures, attack paths, compound incidents | Core shipped (2026-12-23): dependency impact, SPOFs, modeled attack paths over `feeds/access.csv`, compound incidents with basis pairs; deeper attack simulation still research |
| 4 | What-If Laboratory: scenario creation, intervention comparison, recovery planning | Core shipped (2026-12-23): scenario JSON, prevent/protect interventions, reduction comparison, CLI, Consequence view, and deterministic recovery planning over `feeds/recovery.csv` (asset-hours, downtime timeline, restore timing; see `docs/RECOVERY.md`); spread over time over `feeds/access.csv` with hour-by-hour 72-hour SIMULATED timeline (`docs/SPREAD.md`, 2026-12-27), and ranked intervention search over the spread model with a responder budget and delay reward (`docs/SPREAD.md`, 2026-12-27). Probability, cost and repair-crew scheduling still not modeled |
| 5 | Operational Memory: compare simulations with outcomes and validate the model | Core shipped (2026-12-23): prediction snapshots, recorded outcomes, comparison, correction proposals and validation guard (`docs/MEMORY.md`); historical backtesting with no-lookahead replay, review-only corrections and deterministic calibration bins (`docs/BACKTEST.md`). No accuracy claim; probability and time calibration still not modeled |
| 6 | Federated Watchpost: privacy-preserving, user-controlled sharing | Core shipped (2026-12-23): allowlisted sanitized bundle export, checksum and optional HMAC, validated import into a quarantine inbox, Federation view (`docs/FEDERATION.md`); peer key registry with rotation and local revocation, key-id bundle verification (`docs/FEDERATION-KEYS.md`); HTTP push and pull between configured peers with per-peer bearer tokens and a loopback inbox endpoint (`docs/FEDERATION-TRANSPORT.md`). No peer discovery, automatic key distribution, asymmetric signatures or push schedule |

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
