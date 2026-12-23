# Asset graph, correlation and consequence foundation

This document describes the Stage 1 and Stage 2 contracts and the first
deterministic Consequence Engine slice. Everything here is standard-library
Python, offline and explainable. The model never asserts a probability or a
time estimate it cannot support.

## Asset inventory

Watchpost reads two operator-maintained CSV files under `feeds/`:

- `feeds/assets.csv`
- `feeds/dependencies.csv`

Blank lines and rows whose first cell starts with `#` are ignored. Header names
must match the headers below. Quote cells with commas in the normal CSV way.
Multi-value cells use `|` as the separator.

### `assets.csv`

Header:

```
id,name,kind,criticality,owner,location,software,indicators,tags,cves,source
```

| Column | Rule |
|---|---|
| `id` | lowercase slug: `a-z`, `0-9`, `_`, `.`, `-`; 1-64 chars; unique |
| `name` | required, up to 120 chars |
| `kind` | `server`, `network`, `service`, `cloud`, `endpoint`, `application`, `facility`, `vendor` or `other` |
| `criticality` | integer 1-5; 5 is the most critical; 4-5 count as critical |
| `owner` | free text, up to 120 chars |
| `location` | free text or a location id from `feeds/locations.tsv`, up to 120 chars |
| `software` | `|` list, up to 32 items; product and version names |
| `indicators` | `|` list, up to 32 items; hostnames, IPs or domains |
| `tags` | `|` list, up to 32 items; free labels |
| `cves` | `|` list of `CVE-YYYY-NNNN+`, stored uppercase; up to 32 items |
| `source` | provenance label, up to 64 chars; default `manual` |

Example:

```
id,name,kind,criticality,owner,location,software,indicators,tags,cves,source
vpn-hub,VPN hub,network,5,IT Ops,home,Ivanti Secure Workspace 22.7,vpn-hub.invalid|203.0.113.10,remote-access|edge,CVE-2026-12034,manual
```

### `dependencies.csv`

Header:

```
from,to,kind,reason,source
```

Every row means "`from` depends on `to`". Allowed `kind` values are
`depends_on`, `runs_on`, `hosted_on`, `connects_via`, `powered_by`,
`supplied_by` and `managed_by`. `from` and `to` must exist in the asset file.
Self edges are rejected. A duplicate `(from, to, kind)` row is rejected.
`reason` is plain words up to 240 chars; `source` is provenance up to 64 chars.

Both files are optional. An empty or missing inventory is valid; the board
shows an empty asset view. A dependency row pointing at an unknown asset is an
error, not a silent skip.

### Graph queries

`watchpost/inventory.py` builds a deterministic graph:

- `dependencies(id, transitive=...)`: what the asset relies on.
- `dependents(id, transitive=...)`: what relies on the asset.
- `impact(id)`: assets impacted when `id` fails, as
  `{asset_id, depth, path, criticality}`. Reverse breadth-first walk, sorted by
  depth then id. `path` starts at the failed asset and ends at the impacted
  asset.
- `single_points_of_failure()`: assets whose failure impacts at least two other
  assets, or at least one asset of criticality 4 or 5. Each row carries
  `asset_id`, `impacted`, `max_criticality` and a plain-words reason.
- `cycles()`: dependency cycles, each rotated to its smallest id.

These are structural queries. They do not claim that an asset failure is
certain; the consequence layer states its assumptions.

## Importing an existing inventory

`tools/import_inventory.py` converts an existing JSON or canonical CSV file
into the two feed files:

```bash
python3 tools/import_inventory.py --input inventory.json
python3 tools/import_inventory.py --input assets.csv --source ansible --dry-run
python3 tools/import_inventory.py --input inventory.json --replace
```

JSON shape:

```json
{
  "assets": [
    {
      "id": "vpn-hub",
      "name": "VPN hub",
      "kind": "network",
      "criticality": 5,
      "owner": "IT Ops",
      "location": "home",
      "software": ["Ivanti Secure Workspace 22.7"],
      "indicators": ["vpn-hub.invalid"],
      "tags": ["remote-access"],
      "cves": ["CVE-2026-12034"],
      "source": "ansible"
    }
  ],
  "dependencies": [
    {"from": "vpn-hub", "to": "office-fiber", "kind": "depends_on", "reason": "remote access path"}
  ]
}
```

Multi-value JSON fields accept a list or a `|` separated string. CSV input must
match the canonical `assets.csv` or `dependencies.csv` header.

The default merge mode appends new assets and edges, skips identical rows, and
refuses a conflict on the same id or `(from, to, kind)` instead of overwriting
operator edits. `--replace` replaces the corresponding set after validation.
`--dry-run` validates the merged result and prints counts without writing. The
final merged inventory is always validated before either file changes.

## Correlation rules

`watchpost/correlate.py` matches normalized events against assets. Each match
is one `CORRELATED` record with evidence, a rule, confidence and the event
provenance. One record per asset and event pair: the highest-confidence rule
wins, with `cve_explicit` ahead of `indicator_match` ahead of
`kev_vendor_product` on a tie.

| Rule | Match | Confidence |
|---|---|---|
| `cve_explicit` | a CVE in `asset.cves` appears in the event title, body, tags or entities | 0.95 |
| `indicator_match` | an asset indicator of 3+ chars appears whole in event title, body, entities or tags | 0.80 |
| `kev_vendor_product` | a CISA KEV event tag (not `KEV`, 4+ chars) matches the asset name, software or tags; one tag 0.65, two or more 0.80 | 0.65 / 0.80 |

Matching is case-insensitive and respects token and phrase boundaries. Short
tokens inside longer words do not match. Generic vulnerability tags such as
`code execution` or `privilege escalation` are ignored.

Rules are deterministic. They match on explicit identifiers, known CVEs or KEV
vendor/product tags. They do not use fuzzy model inference.

## Board payload

`board.py` adds these fields to `data/board.json`:

- `assets`: each asset with direct `dependencies`, `dependents`, transitive
  `impact` rows and its `correlations`.
- `asset_edges`: the dependency edges with `from`, `to`, `kind`, `reason`,
  `source`.
- `correlations`: the full deterministic correlation list.
- `asset_summary`: counts (`total`, `critical`, `correlated_assets`,
  `correlations`, `by_kind`) and `spofs` ids.
- `assessments`: consequence rows (below).
- `consequence_summary`: counts from the consequence layer.
- Each item also has `classification: "OBSERVED"` and `matched_assets`: sorted
  asset ids correlated with that event.

Later stages add these top-level fields:

- `memory`, `memory_summary`: Operational Memory report and summary
  (`MEMORY.md`).
- `backtest`, `backtest_summary`, `calibration`: historical backtest result,
  summary and calibration bins at the build timestamp (`BACKTEST.md`).
- `federation`: quarantine inbox report (`FEDERATION.md`).
- `federation_status`: redacted peer key and peer status report
  (`FEDERATION-KEYS.md`); it never contains key bytes or token paths.

`data/wall.json` does not gain any of these fields. The wall allowlist stays
unchanged: no asset ids, names, owners, locations, indicators, dependencies,
correlations, assessments, backtest results, calibration bins, federation
inbox records or key status ever leave the server in a wall payload.

## Consequence foundation

`watchpost/consequence.py` produces one assessment for every event that matches
at least one asset:

- `matched_assets`: assets directly matched to the event.
- `impacted`: downstream dependents reached through `inventory.impact`, merged
  when several matched assets reach the same target. Each row carries
  `asset_id`, `depth`, `path`, `criticality` and `via`.
- `affected_count`, `max_depth`, `critical_affected`, `spofs`.
- `evidence`: the correlation rows that triggered the assessment.
- `classification: "SIMULATED"` and `confidence`: the highest correlation
  confidence.
- `assumptions`: plain-words model assumptions.

The assumptions are fixed and visible: dependency edges are accurate, failure
of a dependency affects every asset that depends on it directly or
transitively, and depth is graph distance, not time or probability. This is the
first slice of Stage 3. Attack paths, compound incidents and What-If
interventions are in `CONSEQUENCE.md`; recovery planning is in `RECOVERY.md`.
Calibrated probabilities are not implemented.

## What is not claimed

- Automatic network discovery is not part of this release. Inventory comes from
  operator files or the importer.
- Correlation confidence is a deterministic rule weight, not a statistical
  probability.
- No predictive accuracy claim is made from a handful of incidents. Operational
  Memory records predictions and outcomes with a validation guard
  (`MEMORY.md`), and historical backtesting reports guarded calibration bins
  (`BACKTEST.md`). No probability, time-to-impact or duration calibration model
  is implemented.
