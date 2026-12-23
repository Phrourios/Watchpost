# Watchpost agent rules

## Scope

Watchpost owns external intelligence collection and fusion, the geospatial operational picture,
correlation against monitored assets, scenario simulation, operational memory and multi-site
aggregation. Host observation, reachability assessment and the code and infrastructure graph are
separate companion projects. Keep changes inside Watchpost's scope.

## Direction

`docs/GOALPOST-2026-12.md` sets the direction and supersedes the phase ordering in
`docs/ARCHITECTURE.md`.

## Rules

- Python 3.11 or later, standard library only. No pip packages, no Node, no build step.
- The server binds to `127.0.0.1` only. Do not port-forward, expose publicly or add TLS in the
  app; a VPN or SSH tunnel supplies the perimeter. See `INSTALL.md`.
- No CDN and no third-party script, font or style load. Render feed data with `textContent`,
  never feed text to `innerHTML`. The page must work air-gapped.
- No telemetry, no account system, no feature gates. License: AGPL-3.0.
- Collectors are untrusted. Record provenance (collector, run id, fetched_at, raw ref) on every
  item; the aggregator normalizes raw snapshots.
- Wall mode strips every item with `priv: true` before the payload leaves the server.
- Local AI explains and investigates. It never edits event data, invents facts or probabilities,
  or authors a score silently.
- Tests stay offline and deterministic; no live network in tests.
