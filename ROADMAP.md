# Watchpost roadmap

Direction: `docs/GOALPOST-2026-12.md` (the Living Operational Twin). It supersedes the phase
ordering in `docs/ARCHITECTURE.md` section 7, not the phase 0 contracts.

| Stage | Target | State |
| --- | --- | --- |
| 0 | Local core (ARCHITECTURE phases 2-3): collector contract, JSONL event store, aggregator, loopback auth server, three keyless demo collectors, test suite | Done (2026-12-23) |
| 1 | Living Asset Graph: accurate model of assets, relationships, services and dependencies; import existing inventory | Core shipped (2026-12-23): CSV inventory, importer, graph queries, impact and SPOFs |
| 2 | Intelligence Correlation: match external intelligence against monitored assets with provenance and confidence | Core shipped (2026-12-23): deterministic rules, evidence, confidence, Assets view |
| 3 | Consequence Engine: dependency failures, attack paths, compound incidents | Core shipped (2026-12-23): dependency impact, SPOFs, modeled attack paths over `feeds/access.csv`, compound incidents with basis pairs; deeper attack simulation still research |
| 4 | What-If Laboratory: scenario creation, intervention comparison, recovery planning | Core shipped (2026-12-23): scenario JSON, prevent/protect interventions, reduction comparison, CLI, Consequence view, and deterministic recovery planning over `feeds/recovery.csv` (asset-hours, downtime timeline, restore timing; see `docs/RECOVERY.md`); probability, cost and repair-crew scheduling still not modeled |
| 5 | Operational Memory: compare simulations with outcomes and validate the model | Core shipped (2026-12-23): prediction snapshots, recorded outcomes, comparison, correction proposals and validation guard (`docs/MEMORY.md`); historical backtesting with no-lookahead replay, review-only corrections and deterministic calibration bins (`docs/BACKTEST.md`). No accuracy claim; probability and time calibration still not modeled |
| 6 | Federated Watchpost: privacy-preserving, user-controlled sharing | Core shipped (2026-12-23): allowlisted sanitized bundle export, checksum and optional HMAC, validated import into a quarantine inbox, Federation view (`docs/FEDERATION.md`); peer key registry with rotation and local revocation, key-id bundle verification (`docs/FEDERATION-KEYS.md`); HTTP push and pull between configured peers with per-peer bearer tokens and a loopback inbox endpoint (`docs/FEDERATION-TRANSPORT.md`). No peer discovery, automatic key distribution, asymmetric signatures or push schedule |
