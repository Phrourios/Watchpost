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

Legacy header (still supported, loads unchanged):

```
id,name,kind,criticality,owner,location,software,indicators,tags,cves,source
```

Extended header with the optional matching columns:

```
id,name,kind,criticality,owner,location,software,packages,cpes,indicators,tags,cves,asns,source
```

Headers are parsed by column name. The core columns must all be present; the
three optional columns may appear in any order and may be omitted. Duplicate
columns, unknown columns and missing core columns are a clean error with the
file and line number. When Watchpost writes the file back it always uses the
extended header above.

| Column | Rule |
|---|---|
| `id` | lowercase slug: `a-z`, `0-9`, `_`, `.`, `-`; 1-64 chars; unique |
| `name` | required, up to 120 chars |
| `kind` | `server`, `network`, `service`, `cloud`, `endpoint`, `application`, `facility`, `vendor` or `other` |
| `criticality` | integer 1-5; 5 is the most critical; 4-5 count as critical |
| `owner` | free text, up to 120 chars |
| `location` | free text or a location id from `feeds/locations.tsv`, up to 120 chars |
| `software` | `|` list, up to 32 items; product and version names |
| `packages` | optional `|` list, up to 32 items of up to 120 chars; bare package names such as `openssl` or `openssh-server` |
| `cpes` | optional `|` list of CPE strings, up to 32 items of up to 255 chars; CPE 2.2 `cpe:/` or CPE 2.3 `cpe:2.3:` prefix, checked case-insensitively, stored as written |
| `indicators` | `|` list, up to 32 items; hostnames, IPs or domains |
| `tags` | `|` list, up to 32 items; free labels |
| `cves` | `|` list of `CVE-YYYY-NNNN+`, stored uppercase; up to 32 items |
| `asns` | optional `|` list, up to 32 items; `AS<number>` or bare digits 1-10, normalized to `AS<number>` |
| `source` | provenance label, up to 64 chars; default `manual` |

Example (extended header):

```
id,name,kind,criticality,owner,location,software,packages,cpes,indicators,tags,cves,asns,source
vpn-hub,VPN hub,network,5,IT Ops,home,Ivanti Secure Workspace 22.7,ivanti-secure-workspace,cpe:2.3:a:ivanti:secure_workspace:*:*:*:*:*:*:*:*:,vpn-hub.invalid|203.0.113.10,remote-access|edge,CVE-2026-12034,AS64512,manual
```

Example (legacy header, no matching columns):

```
id,name,kind,criticality,owner,location,software,indicators,tags,cves,source
vpn-hub,VPN hub,network,5,IT Ops,home,Ivanti Secure Workspace 22.7,vpn-hub.invalid|203.0.113.10,remote-access|edge,CVE-2026-12034,manual
```

### `dependencies.csv`

Legacy header (still supported, loads unchanged):

```
from,to,kind,reason,source
```

Extended header with the optional PACE failover columns:

```
from,to,kind,reason,source,pace_group,pace_tier,switchover_min,endurance_hours
```

The core columns `from`, `to`, `kind`, `reason` and `source` are required.
Headers are parsed by column name like `assets.csv`. Any subset of the four
PACE columns may appear in any order. Duplicate columns, unknown columns and
missing core columns raise `InventoryError` with the file and line number.
`serialize_dependencies_csv` keeps the legacy 5-column header when no edge has
PACE data.

Every row means "`from` depends on `to`". Allowed `kind` values are
`depends_on`, `runs_on`, `hosted_on`, `connects_via`, `powered_by`,
`supplied_by` and `managed_by`. `from` and `to` must exist in the asset file.
Self edges are rejected. A duplicate `(from, to, kind)` row is rejected.
`reason` is plain words up to 240 chars; `source` is provenance up to 64 chars.

Optional PACE columns:

| Column | Rule |
|---|---|
| `pace_group` | group id `^[a-z0-9][a-z0-9_.-]{0,63}$`; a group belongs to one consumer `from` |
| `pace_tier` | `P`, `A`, `C` or `E` in failover order |
| `switchover_min` | non-negative integer minutes, default `0` when blank; one value per group |
| `endurance_hours` | positive number of hours in whole minutes, or blank for unlimited; per tier |

A row is a plain dependency when all four PACE cells are blank. A PACE row
needs both `pace_group` and `pace_tier`. Validation rejects invalid tiers,
duplicate tiers in a group, a group without a `P` tier, and inconsistent
groups (different consumer, kind or `switchover_min` within one group).
`Inventory.pace_groups()` returns the groups and `Inventory.has_pace()` reports
whether any PACE edge exists. Failover timing, cycles and result schemas are
specified in `docs/PACE.md`; plain graph queries stay structural over all
edges.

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

Multi-value JSON fields accept a list or a `|` separated string. JSON assets
also accept `packages`, `cpes` and `asns` lists. CSV input must match the
legacy or extended `assets.csv` header or the canonical `dependencies.csv`
header.

The default merge mode appends new assets and edges, skips identical rows, and
refuses a conflict on the same id or `(from, to, kind)` instead of overwriting
operator edits. `--replace` replaces the corresponding set after validation.
`--dry-run` validates the merged result and prints counts without writing. The
final merged inventory is always validated before either file changes.

## Correlation rules

`watchpost/correlate.py` matches normalized events against assets. Each match
is one `CORRELATED` record with evidence, a rule, confidence and the event
provenance. One record per asset and event pair: the highest-confidence rule
wins. Ties break by rule priority: `cve_explicit` > `cpe_match` > `asn_match`
> `indicator_match` > `package_match` > `kev_vendor_product` >
`host_tag_match`.

| Rule | Match | Confidence |
|---|---|---|
| `cve_explicit` | a CVE in `asset.cves` appears in the event title, body, tags or entities | 0.95 |
| `cpe_match` | an asset CPE matches a CPE token in event text by vendor and product; versions must agree when both are concrete; wildcards `*` or `-` match anything | 0.90 |
| `asn_match` | an asset ASN (`AS<number>` form) appears in event text as `AS<number>`, `ASN <number>` or `asn:<number>`, with token boundaries | 0.85 |
| `indicator_match` | an asset indicator of 3+ chars appears whole in event title, body, entities or tags | 0.80 |
| `package_match` | an asset package of 3+ chars appears as a `package:` or `pkg:` marker, as an exact tag or entity token, or as a whole phrase in title or body | 0.75 |
| `kev_vendor_product` | a CISA KEV event tag (not `KEV`, 4+ chars) matches the asset name, software or tags; one tag 0.65, two or more 0.80 | 0.65 / 0.80 |
| `host_tag_match` | an asset tag (not generic, 3+ chars) equals an event tag or entity after trimming and case-folding; one tag 0.60, two or more 0.75 | 0.60 / 0.75 |

Matching is case-insensitive and respects token and phrase boundaries. Short
tokens inside longer words do not match. Generic vulnerability tags such as
`code execution` or `privilege escalation` are ignored.

Rules are deterministic. They match on explicit identifiers, known CVEs or KEV
vendor/product tags. They do not use fuzzy model inference.

## Board payload

`board.py` adds these fields to `data/board.json`:

- `assets`: each asset with direct `dependencies`, `dependents`, transitive
  `impact` rows and its `correlations`. Asset rows also carry `packages`,
  `cpes` and `asns`.
- `asset_edges`: the dependency edges with `from`, `to`, `kind`, `reason`,
  `source`.
- `correlations`: the full deterministic correlation list.
- `asset_summary`: counts (`total`, `critical`, `correlated_assets`,
  `correlations`, `by_kind`) and `spofs` ids.
- `assessments`: consequence rows (below).
- `consequence_summary`: counts from the consequence layer.
- `hits`: one row per event with at least one correlation, sorted KEV first,
  then by critical_affected, affected_count, hot and event id. Each hit carries
  the event `id`, `title`, `ts`, `category`, `source`, `hot`, `tags`,
  `entities`, `matched_count`, `is_kev`, `headline`, `matches` and
  `blast_radius`.
- `hit_summary`: counts (`total`, `kev`, `matched_assets`,
  `critical_assets`, `affected_assets`) and the top event id and title.
- Each item also has `classification: "OBSERVED"` and `matched_assets`: sorted
  asset ids correlated with that event.

### Hits and blast radius

`watchpost/hits.py` builds the hits payload from events, correlations,
consequence assessments and the inventory. A hit is an event with at least one
correlation. Each hit has:

- `matches`: one row per matched asset, sorted by confidence then asset id,
  with the asset `name`, `kind`, `criticality`, `owner`, `location`, `tags`,
  the winning `rule`, `confidence`, `evidence` and `impact_count` (how many
  assets the inventory says depend on it).
- `blast_radius`: the consequence assessment for that event when it exists,
  with `affected_count`, `critical_affected`, `max_depth`, `impacted` rows
  (`asset_id`, `depth`, `criticality`, `path`, `via`) and `spofs`. Impacted
  rows exclude matched assets, so nothing is double-counted. Without an
  assessment the blast radius is the matched set itself.
- `headline`: a plain sentence, for example "KEV event matches 2 assets; blast
  radius reaches 4 assets (2 critical)".

`is_kev` is true when the event source is `kev` or the event is a `vuln`
category event tagged `KEV` (case-insensitive).

The board HITS view renders these fields with `textContent` only. The wall
payload gains none of them.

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
correlations, assessments, hits, blast radii, backtest results, calibration
bins, federation inbox records or key status ever leave the server in a wall
payload.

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
- PACE failover timelines are `SIMULATED` model arithmetic over the optional
  dependency columns described in `docs/PACE.md`; they are not probabilities.
