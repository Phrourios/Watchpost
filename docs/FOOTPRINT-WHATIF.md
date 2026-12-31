# Footprint What-If simulation

Footprint What-If evaluates local removal scenarios against the Footprint
report. It reads the same local files as `tools/footprint.py report` and adds
no collection, no network call and no write to existing data. Every scenario
result is labelled `SIMULATED`.

The baseline report is built once with `build_report(root, now=...)` from
`watchpost/footprint.py`. Each scenario removes selected compartment bridges
from that baseline and recomputes the five adversary lens observation lists and
counts. The simulation models local declaration and link arithmetic only.

## Caveat and claim boundary

Every scenario result and the top-level report carry this fixed caveat:

> Simulated removal models local declaration and link arithmetic only. It does
> not remove any external value, does not prove provider deletion, may overstate
> real-world reduction, and makes no probability or accuracy claim.

A what-if result is arithmetic over the local report. It is not a measurement
of provider deletion or of real-world exposure. The rules emit no confidence
score, probability or accuracy claim.

## Scenario files

Scenario files live in `feeds/footprint_scenarios/*.json`. Files are read in
sorted filename order. A missing `feeds/footprint_scenarios` directory means no
scenarios: validation succeeds and the report lists none. Non-JSON files and
subdirectories are ignored. A path that exists as a file instead of a directory
fails validation.

The scenario files are operator local data. Unknown fields are rejected.

### Top-level object

Exact keys. Required keys are `version`, `id`, `title` and `actions`.
`assumptions` is optional.

| Key | Rule |
|---|---|
| `version` | Integer `1`. Booleans, strings and other numbers fail. |
| `id` | Lowercase slug, `a-z`, `0-9`, `_`, `.` or `-`, 1-64 characters starting with a letter or digit. Unique across all scenario files. |
| `title` | Non-empty string, trimmed, 1-200 characters. |
| `assumptions` | Optional list of up to 8 plain strings. Each item is trimmed, 1-200 characters. Omitted becomes `[]`. |
| `actions` | List of 1-32 action objects. |

### Actions

Each action object has exact keys for its type. A missing key, an extra key,
a wrong type or an invalid value fails validation.

| Action `type` | Required keys | Rule |
|---|---|---|
| `remove_bridge` | `type`, `bridge_id` | `bridge_id` must match `BR-<10 lowercase hex characters>` and must exist in the baseline report bridge list. An unknown id fails validation. |
| `remove_subtype` | `type`, `subtype` | `subtype` must be one of the nine canonical bridge subtypes below. Any other string fails validation. |
| `remove_compartment_links` | `type`, `compartment` | `compartment` must be a valid compartment id: 1-32 characters of `a-z`, `0-9`, `_`, `-`, starting with a letter or digit. A valid id that matches no bridge and is not declared in the baseline is a valid no-op. A shape-invalid id fails validation. |

Canonical bridge subtypes are the node subtypes emitted by the bridge detector:

`account`, `device`, `domain`, `email`, `handle`, `identifier`, `location`,
`nameserver`, `phone`.

A shared domain node that carries the nameserver role reports subtype
`nameserver`, matching `detect_bridges` in `watchpost/footprint.py`.

Errors name the scenario file and JSON path, for example
`feeds/footprint_scenarios/bad.json: actions[0].subtype: unknown bridge subtype: passport`.
Duplicate ids fail with both file names, for example
`feeds/footprint_scenarios/b.json: id: duplicate scenario id: rotate (also in feeds/footprint_scenarios/a.json)`.
Invalid JSON fails with the file name, line and column.

## Evaluation rules

1. Build the baseline report once for the given `now`.
2. Validate every scenario file against the baseline bridge ids.
3. For each action, find the baseline bridges it matches:
   - `remove_bridge` matches the baseline bridge with that `bridge_id`.
   - `remove_subtype` matches all baseline bridges with that `subtype`.
   - `remove_compartment_links` matches all baseline bridges whose
     `compartments` list includes that compartment.
4. Union and deduplicate matched bridge ids across all actions. An action that
   matches no baseline bridge is a valid no-op and reports `matched: 0`.
   Repeating a bridge id through two actions removes it once.
5. Removed bridge ids are sorted in ascending string order. Remaining bridges
   keep the baseline bridge order (`subtype`, then `node_id`).
6. For each of the five lens results, keep the lens definition fields
   (`id`, `name`, `description`, `scope`, `authority`, `limits`) and filter
   observations. A lens observation is removed when any item in its `evidence`
   list equals a removed bridge id. Bridge observations use evidence
   `[bridge id, node id]`. Mobile and purchase observations use their own row
   ids, so they remain. Recompute `observation_count` as the length of the
   remaining observations list.
7. Recompute remaining counts by kind and subtype and the per-lens observation
   counts. The simulation filters bridge and lens output only. It does not
   rebuild the graph, so `remaining_summary` holds the recomputed bridge and
   lens counts and does not restate graph node or edge counts.

## Report shape

`build_whatif_report(root, now=None, scenario_id=None)` returns this object.
There is no separate report id. The same inputs produce the same dict and the
same JSON bytes; the CLI prints JSON with sorted keys and two-space indent.

Top-level keys:

| Key | Meaning |
|---|---|
| `format` | Fixed string `watchpost-footprint-whatif/1`. |
| `generated_at` | `generated_at` copied from the baseline report. |
| `caveat` | Fixed what-if caveat text above. |
| `baseline_summary` | `summary` from the baseline Footprint report. |
| `scenarios` | Scenario results sorted by `id`. A `--scenario` filter keeps only the named scenario. |

Each scenario result has these keys:

| Key | Meaning |
|---|---|
| `id` | Scenario id. |
| `title` | Scenario title. |
| `classification` | Fixed string `SIMULATED`. |
| `caveat` | Fixed what-if caveat text. |
| `assumptions` | List of assumption strings, `[]` when omitted. |
| `actions` | Normalized action objects in input order. |
| `matched` | One row per action in input order: `action`, `matched` count and sorted `bridge_ids`. |
| `removed` | `count`, sorted `bridge_ids`, `by_subtype` counts and full `bridges` rows sorted by id. |
| `remaining_summary` | `bridges`, `bridge_by_subtype`, `lens_observations` and `lens_by_id` for the remaining bridges and lenses. |
| `lenses` | All five lens results with definitions, filtered observations and recomputed `observation_count`. |
| `deltas` | Baseline versus scenario comparison, described below. |

`deltas` contains:

- `bridge_count`: `before`, `after` and `removed` counts.
- `removed_by_subtype`: removed bridge count by subtype. Empty object when none.
- `lens_observation_count`: `before`, `after` and `removed` totals across all five lenses.
- `lens_by_id`: `before` and `after` per-lens observation counts for all five lens ids.
- `remaining_bridges`: full baseline bridge rows that remain, in baseline bridge order.

`bridge_by_subtype` and `removed_by_subtype` list only subtypes with a nonzero
count, sorted by subtype name.

## CLI

```bash
python3 tools/footprint_whatif.py validate --root . [--now ISO] [--json]
python3 tools/footprint_whatif.py list --root . [--now ISO] [--json]
python3 tools/footprint_whatif.py report --root . [--now ISO] [--scenario ID] [--json]
```

- `validate` builds the baseline and validates every scenario file. JSON output
  has `scenarios`, `actions`, `baseline_bridges` and `scenario_ids`.
- `list` prints the parsed scenarios. JSON output is `{"scenarios": [...]}` with
  the normalized scenario objects.
- `report` prints the What-If report. `--scenario ID` keeps only that scenario
  id and fails cleanly when the id is unknown.

Text output prints scenario metadata, counts and deltas, with the `SIMULATED`
label and the caveat. It does not print bridge values, lens observation
summaries or raw local records. JSON output carries the full local report
fragments, including bridge values and lens summaries, like the local Footprint
report.

Exit codes are 0 on success, 1 on validation, read, parse or unknown scenario
error, and 2 on argument misuse. Errors print one line on stderr as
`footprint_whatif: error: <message>` with no traceback.

## Example

`feeds/footprint_scenarios/rotate-shared-handles.json`:

```json
{
  "version": 1,
  "id": "rotate-shared-handles",
  "title": "Rotate shared handles and device labels",
  "assumptions": [
    "Handles and device labels that repeat across compartments are replaced with unique values in each compartment."
  ],
  "actions": [
    {"type": "remove_subtype", "subtype": "handle"},
    {"type": "remove_subtype", "subtype": "device"}
  ]
}
```

On the default seed `feeds/principals.csv`, which has no compartment bridges,
both actions match zero bridges and the scenario reports `matched: 0` for each
action with no changes to lens counts.

## Privacy and wall isolation

What-If uses the local operator report only. It adds no file to the wall
payload, `board.py`, `web/app.js` or `web/shell.html`, and it does not emit or
change the Footprint `shareable` summary. Wall mode strips private data before
any payload leaves the server; this module neither changes that rule nor copies
What-If output into a wall payload. Text output prints counts only. JSON output
holds local bridge rows and lens summaries and must stay local, like the local
Footprint report. Scenario files are local operator data and never leave the
machine.

## Limits and assumptions

- Removal models local declaration and link arithmetic only. It does not remove
  any external value and does not prove provider deletion.
- Removing a bridge can overstate real-world reduction because a provider or
  third party may still hold the value. The report makes no probability or
  accuracy claim.
- Only baseline bridges can be removed. The simulation does not add or edit
  declarations, domains, accounts, devices or other values.
- `remove_bridge` ids are checked against the baseline report. A scenario file
  with a `remove_bridge` action fails validation on a root whose baseline has
  no bridge with that id, such as the default minimal seed.
- Actions that match zero baseline bridges are valid no-ops, so subtype and
  compartment scenarios still validate on roots with no bridges.
- `remove_compartment_links` needs only a valid compartment id. An undeclared
  compartment id of valid shape is a no-op, not a validation error.
- Non-bridge lens observations from mobile and purchase analyzers are never
  removed. Only observations whose evidence references a removed bridge id are
  dropped.
- The graph is not rebuilt and graph node, edge and finding counts stay as in
  the baseline summary. `remaining_summary` reports the recomputed bridge and
  lens counts only.
- Tests are offline and deterministic and use temporary roots with literal
  fixtures.
