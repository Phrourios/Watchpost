# Engagement journal

An engagement journal records authorized operations per engagement, tags each
TTP use with an ATT&CK technique, and backtests detection against the board.
For every recorded use it answers one question plainly: would Watchpost have
seen this, or would it have missed it. Scores never claim detection accuracy.

The journal is an offline record. It never runs tools and never touches
targets. The authorization boundary is authorized or owned assets and
synthetic data only.

## Files

One JSON file per operation under `feeds/engagements/<id>.json`, the same
directory pattern as `feeds/scenarios`. Files load against the inventory at
build time. A malformed file fails the build loudly, exactly like a malformed
scenario. `load_engagements(root, inventory=None)` returns `[]` when the
directory is missing and sorts results by id. Engagement ids must be unique
across files.

## Schema

```json
{
  "id": "edge-exercise",
  "name": "Edge gateway exercise",
  "status": "closed",
  "authorization": "Written authorization: internal red-team exercise 2026-12-20",
  "started_at": "2026-12-22T12:00:00Z",
  "ended_at": "2026-12-23T11:30:00Z",
  "targets": ["vpn-hub", "internal-app", "mail-relay"],
  "notes": "Demo journal: synthetic exercise against the seed inventory.",
  "ttps": [
    {
      "technique": "T1133",
      "name": "External Remote Services",
      "target": "vpn-hub",
      "used_at": "2026-12-22T16:00:00Z",
      "description": "Remote support tool session against the VPN hub."
    }
  ],
  "fired": [
    {
      "technique": "T1133",
      "target": "vpn-hub",
      "at": "2026-12-22T16:00:00Z",
      "event_id": "demo-xexercise-1",
      "source": "exercise telemetry",
      "note": "Correlated by indicator match."
    }
  ]
}
```

Validation rules, all enforced with `EngagementError` and filename context:

| Field | Rule |
|---|---|
| `id` | required, `^[a-z0-9][a-z0-9_.-]{0,63}$`, unique across files |
| `name` | required, 1..120 characters |
| `status` | required, `planned`, `active` or `closed`; `closed` requires `ended_at` |
| `authorization` | required non-empty, at most 500 characters |
| `started_at` | required ISO-8601, normalized to UTC `Z` seconds |
| `ended_at` | optional ISO-8601, must not be before `started_at` |
| `targets` | non-empty unique asset ids, validated against the inventory; at most 128 |
| `notes` | optional, at most 1000 characters |
| `ttps` | optional list (may be empty), at most 256 items, exact keys below |
| `fired` | optional list (default `[]`), at most 512 items, exact keys below |

TTP rows accept exactly `technique`, `name`, `target`, `used_at`,
`description`. `technique` is required, case-folded to uppercase, and must
match `^T[0-9]{4}(\.[0-9]{3})?$`. `target` is required and must appear in
`targets`. `name` is optional (at most 120 characters). `used_at` is optional;
when set it must fall inside `started_at..ended_at` (open-ended when `ended_at`
is absent) and not be before `started_at`. `description` is optional (at most
500 characters).

Fired rows accept exactly `technique`, `target`, `at`, `event_id`, `source`,
`note`. `technique` and `target` follow the TTP rules. `at` is optional and
must fall inside the operation window. `event_id` is an optional string (at
most 128 characters) naming a Watchpost event. `source` is optional (at most
64 characters) and `note` is optional (at most 500 characters).

Unknown keys, wrong types (booleans where strings belong) and duplicate
targets raise `EngagementError` with the file name and field path.

## Detection backtest

`score_engagement(engagement, board)` and `score_engagements(engagements,
board)` are pure functions. The board supplies `items`, `correlations`,
`attack_paths` and `generated_at`. Each TTP use is scored against three
evidence types:

1. **observed_event** (classification OBSERVED): a board item whose `iso_ts`
   falls inside the use window, correlated to the target asset in
   `board["correlations"]`, and carrying the technique code as a whole token
   in title, body, tags or entities. Matching is case-insensitive with token
   boundaries. A parent technique such as `T1021` matches a `T1021.004`
   token; a sub-technique `T1021.004` requires the exact token. Multiple
   matching events are allowed, sorted deterministically by timestamp then
   event id. Evidence detail is capped at 5 rows per type while counts stay
   intact in `evidence_counts`.
2. **modeled_path** (classification SIMULATED): a board attack path whose
   `path` includes the target asset and whose `techniques` include the
   technique code. A parent technique also matches sub-technique path steps.
3. **verified_fired** (classification OBSERVED): a fired journal entry for
   the same technique and target whose `event_id` exists in `board["items"]`,
   the event is correlated to the target, and the event timestamp falls inside
   the operation window. When `at` is set and later than `started_at`, it
   raises the window lower bound. Fired entries without a verifiable event id
   are reported as unverified (journal only) and never count as coverage.

The use window is `[used_at or started_at, ended_at or generated_at]`,
inclusive on both ends.

Each TTP row keeps its original fields plus:

- `status`: `covered` when any evidence exists, otherwise `missed`
- `classification`: OBSERVED when any OBSERVED evidence exists, SIMULATED
  when only modeled paths exist, otherwise NONE
- `evidence`: up to 5 rows, deterministically sorted by type order, then
  timestamp or path order
- `evidence_counts`: full counts per evidence type
- `would_have_missed` and `miss_reason`: the plain-text reason
  "no correlated event, verified fired entry or modeled path covered
  <technique> on <target> in the window"

TTP rows keep input order. The `missed` list repeats missed rows as compact
objects. Fired rows gain `verified`, `matched_ttp_indexes` (indexes into the
TTP list) and `verification_reason`.

### Score schema

Per engagement:

```json
{
  "score": {
    "ttp_uses": 3,
    "covered": 2,
    "missed": 1,
    "coverage_fraction": 0.6667,
    "fired_recorded": 3,
    "fired_verified": 1,
    "fired_unverified": 2,
    "accuracy_claim": false,
    "caveat": "Journal coverage counts correlated events, ..."
  },
  "headline": "Would have missed 1 of 3 TTP uses"
}
```

`coverage_fraction` is `null` when there are no TTP uses, otherwise rounded
to 4 decimal places. The summary across operations carries the same shape
plus `by_technique` rows (`technique`, `uses`, `covered`, `missed`, sorted by
technique) and `operations_with_missed`. `accuracy_claim` is always `false`
and the caveat states that coverage is a review signal, not a detection
accuracy claim. Historical backtesting and calibration are required before
any accuracy claim.

## Board integration

`board.py` loads engagements against the inventory, scores them and adds
`board["engagements"]` and `board["engagement_summary"]`. The build summary
prints `engagements=<n> engagement_missed=<n>`. The wall payload is unchanged:
engagements are internal and never reach the wall.

## CLI

```bash
python3 tools/engagement.py list [--root DIR]
python3 tools/engagement.py score <id> [--json] [--root DIR]
python3 tools/engagement.py template [--json]
```

`list` prints one line per engagement: id, name, status, coverage and
headline. `score` prints the full story for one engagement, including
"would have missed this: Txxxx on asset" lines, or the scored result as JSON
with `--json`. `template` prints a valid starter skeleton to stdout and
writes nothing. All subcommands read the scored board payload
(`data/board.json`), so run `board.py` first. Exit code is 0 on success and 1
on errors with a sanitized `engagement: error: ...` message.

## UI

The ENGAGEMENTS view shows a KPI strip (OPERATIONS, TTP USES, COVERED, MISSED,
FIRED VERIFIED) under a NO ACCURACY CLAIM guard banner with the caveat text.
Each operation is a card with the name, id, status badge, authorization
indicator and text, window, target chips and a headline. TTP rows show the
technique and name, the target asset chip, a COVERED or MISSED badge, the
classification and evidence rows for observed events, modeled paths and
verified fired entries. Missed rows show WOULD HAVE MISSED THIS with the
reason in critical color. Fired entries list verified and unverified state
with the verification reason and note. The empty state points at
`feeds/engagements/*.json`. The nav badge shows "<n> MISSED" when the summary
has misses. All rendering uses `textContent` and element helpers; no CDN.

## Demo

`tools/demo_data.py` writes `feeds/engagements/edge-exercise.json` with
timestamps relative to the demo clock, plus the private telemetry event
`demo-xexercise-1` (tag `T1133`, indicator entity for `vpn-hub`). The repo
copy of the file carries fixed timestamps for the canonical demo clock
`2026-12-23T12:00:00Z` and matches generator output byte for byte at that
clock. The demo story covers one TTP use by observed event (`T1133` on
`vpn-hub`, also modeled and fired-verified), one by modeled path only (`T1190`
on `internal-app`), one missed (`T1566` on `mail-relay`), one verified fired
entry and two unverified ones.