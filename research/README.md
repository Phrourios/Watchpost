# Watchpost research

Watchpost is a product. Research that supports the roadmap lives here when a question needs
evidence before the roadmap can commit to it.

## Questions named by the goalpost

1. Consequence modelling: which dependency chains and failure modes produce useful predictions
   for a small self-hosted environment? Falsifier: modelled consequences do not change a decision
   in a backtest or a rehearsal. Note: [consequence-modelling.md](consequence-modelling.md).
2. Operational memory: under what conditions can recorded outcomes calibrate the dependency model
   without confusing correlation with causation? Note:
   [operational-memory-calibration.md](operational-memory-calibration.md). The deterministic synthetic
   run shows the report and guard: 24 spread comparisons gave 16 matches and 12 covered horizons at
   `observing_only`, while 19 comparisons stayed `insufficient_data` with null rates. The run does
   not establish calibration; real outcomes must still separate from a trivial baseline before any
   calibration claim.
3. Federated intelligence: can independent installations exchange selected, sanitized intelligence
   without surrendering telemetry or inventory? Note:
   [federated-intelligence.md](federated-intelligence.md).

All three questions have research notes: questions 1 and 3 use repository tests, demo data and
rehearsal runs, and question 2 uses a deterministic synthetic calibration run. None is a product
claim.
