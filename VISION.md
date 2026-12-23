# Watchpost vision

A self-hosted intelligence board for one operational picture: what is happening around an
organization, how it connects to the assets, what could happen next, and what to do now.

Status: pre-1.0. `README.md` lists what exists today. `docs/GOALPOST-2026-12.md` sets the
direction: the Living Operational Twin, the Consequence Engine and the What-If laboratory.

## The focus

Threat feeds, OSINT dashboards and infrastructure monitors each show part of the picture.
Watchpost connects external events to the user's own dependencies and models the consequence. It
combines external intelligence with an environment model and a consequence engine.

## Principles

- Open intelligence: every capability ships to every user. No subscriptions, no cloud account, no
  telemetry, no feature gates. AGPL-3.0.
- Self-hosted by default: loopback server, no CDN, no external script loads, works on your own
  network.
- Provenance and confidence on every item: OBSERVED, CORRELATED, INFERRED, SIMULATED. When
  sources disagree, show the disagreement.
- Local AI explains evidence and investigates relationships. It never manufactures facts or
  probabilities and never edits event data.
- One engine for personal, enterprise and infrastructure profiles; no artificial paywall between
  them.

## Out of scope

Host observation (Photophore), vulnerability reachability (ExploitGraph), declared code and
infrastructure structure (PhrourRepograph), and endpoint EDR (MalCap) are separate products.
This repository does not implement those capabilities.
