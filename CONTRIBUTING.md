# Contributing to Watchpost

## Before a change

Read `README.md`, `docs/ARCHITECTURE.md` and `docs/GOALPOST-2026-12.md`. Keep the change inside
Watchpost's scope: intelligence context, not host observation, vulnerability reachability or code
and infrastructure graphing.

## Code and tests

- Python 3.11 or later, standard library only.
- The page works with no network: no CDN, no external fonts or scripts. Feed text is data, not
  markup.
- Tests are offline and deterministic and use fixture feeds. No real credentials or live targets.
- Run the test suite before you open a pull request, and state what you did not run.

## Documents and commits

- Plain words, active voice, no em dashes, no AI vocabulary.
- Imperative subject under 72 characters; the body explains why and names the test or evidence.
- No AI attribution in commits, pull requests or issues.
- Contributions are licensed under AGPL-3.0.
