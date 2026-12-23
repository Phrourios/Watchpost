# Goalpost 2026-12: the Living Operational Twin

Direction brief updated 2026-12-23. This file is the goal, not a commitment. Where it describes
scenarios, they are conceptual: dependency chains and consequences must come from inventory,
telemetry and validated models, never from assumption.

The defining question for every major decision:

> Can Watchpost tell someone something important about their environment that
> they could not reasonably discover from their existing monitoring tools
> individually?

## 1. The goal

Watchpost becomes a continuously updated model of the world around an
organization, its infrastructure, its digital assets and its dependencies,
capable of simulating what happens when something goes wrong.

It answers four things in order: what is happening, what does it affect, what
happens next, what can I do now.

That moves Watchpost from passive observation to an intelligence-driven
decision-support system. Everything else (feeds, maps, widgets, AI summaries)
supports this objective.

## 2. Design focus

The focus is consequence analysis over an environment model, not more feeds, a
prettier map or another AI assistant. Watchpost relates external events to the
user's own dependencies and shows what follows from them.

## 3. The differentiator: a consequence engine

Model the user's environment as interconnected systems: servers depend on
power and networking; networking on switches, routers, DNS, upstream; a
business on cloud providers, vendors, employees, facilities, telecom.

Ingestion: network topology and device inventory, cloud and on-prem
infrastructure, critical applications, internet/telecom dependencies, physical
locations, external feeds, regional infrastructure information, business and
operational dependencies. Watchpost builds an interconnected graph and
calculates consequences of events against it.

Worked example: a VPN appliance appears in CISA KEV at the same time the local
ISP reports an outage. Conventional tools report two events. Watchpost relates
them: remote access degraded, internal services possibly unreachable remotely,
remediation required, evaluate alternative connectivity; mitigations: patch or
isolate, alternate ISP path, validate out-of-band management.

## 4. Signature feature: WHAT-IF

A dedicated simulation environment. Example asks: ISP gone 12 hours; this
vulnerability exploited; power and cellular fail together; a wildfire
disrupts transport and electricity; a cloud provider outage; three critical
dependencies fail together; patch instead of isolate.

Scenario comparison: no intervention vs patch vs isolate vs backup connection
vs full contingency, against the same initial conditions.

The engine calculates: affected assets and services, downstream failures,
time-dependent degradation, single points of failure, recovery requirements,
disruption duration where the model supports it, probability ranges where
calibrated data exists, and which intervention gives the greatest modeled
risk reduction.

## 5. Learning from reality (Operational Memory)

Every assessment preserves: what was observed, inferred, predicted;
confidence and assumptions; what actually happened; where the prediction was
wrong. Discrepancies correct the dependency model.

Guard: observing a handful of incidents does not establish predictive
accuracy. Historical backtesting, calibration, validation, and protection
against correlation-vs-causation are required before any accuracy claim.

## 6. Intelligence confidence system

Every item is classified and carries source, timestamp, provenance,
confidence, supporting evidence:

- OBSERVED: direct evidence from a sensor, source, API or system.
- CORRELATED: documented relationship between two or more observations.
- INFERRED: reasoned conclusion from available evidence.
- SIMULATED: modeled outcome under stated assumptions.

When sources disagree, show the disagreement. Local AI may explain evidence
and investigate relationships; it must not manufacture facts or probabilities
(existing rule in ARCHITECTURE.md).

## 7. Research capabilities (unscheduled)

1. Continuous adversarial twin: modeled attacker movement through authorized
   asset topology; ATT&CK mapping. Boundary: authorized, owned or synthetic
   assets only. Never test third-party systems without written permission.
2. Critical infrastructure dependency explorer: electricity, telecom, water,
   transport, digital; common points of failure; public datasets with coverage
   and source-quality indicators.
3. Federated intelligence network: independent installations exchange
   selected, sanitized intelligence without surrendering telemetry or
   inventory.
4. Autonomous intelligence research: local agents work standing intelligence
   requirements and produce evidence-backed briefs; human approval for
   consequential actions.
5. Resilience rehearsal laboratory: rehearse scenarios against the modeled
   infrastructure; measure recovery time, find missing dependencies.

## 8. Architecture stance

The intelligence engine is independent of the presentation layer:
ingestion -> normalization (schema, dedup, entity resolution, provenance) ->
unified intelligence graph (assets, events, dependencies, locations, threats)
-> consequence / assessment / forecast engines + AI research layer ->
operational interface (dashboard, map, timeline, graph, simulation, API,
wall).

Candidates, not commitments: STIX 2.1 / TAXII, MISP, PostgreSQL + Apache AGE
or Neo4j Community, NATS JetStream, TimescaleDB, PostGIS, NetworkX, SimPy,
Ollama / vLLM, MapLibre GL / Cytoscape.js. Stay modular; avoid infrastructure
overhead.

## 9. Roadmap (supersedes the phase list in ARCHITECTURE.md section 7 for ordering)

1. Living Asset Graph - accurate model of assets, relationships, services,
   dependencies; import existing infrastructure data. Foundation.
2. Intelligence Correlation - match external intelligence against real
   monitored assets; provenance and confidence.
3. Consequence Engine - dependency failures, attack paths, compound
   incidents. Signature feature.
4. What-If Laboratory - scenario creation, intervention comparison, recovery
   planning.
5. Operational Memory - compare simulations with outcomes; validate.
6. Federated Watchpost - privacy-preserving, user-controlled sharing.

## 10. Deployment profiles

Same engine everywhere; no artificial paywall between profiles.

| Profile | Target |
| --- | --- |
| Personal | Homelabs, individuals, preparedness |
| Enterprise | MSPs, businesses, security teams |
| Infrastructure | Municipalities, campuses, critical-infrastructure research |

## 11. Demo standard

A user opens Watchpost. It identifies an emerging issue, matches it against
their actual infrastructure, exposes a previously overlooked dependency,
simulates consequences, compares mitigations, and explains its reasoning with
verifiable evidence. That is the product demo.
