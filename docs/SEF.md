# SEF 1.0 in Watchpost

Watchpost imports SEF 1.0 records from a local inbox, validates them with the
standard library, stores accepted records, quarantines rejected files and
correlates accepted records to inventory assets. The board exposes a summary
at `board.sef`. The wall payload and wall page never contain SEF data.

The code is `watchpost/sef.py` for validation, canonical hashing, correlation
and the board report, and `tools/import_sef.py` for ingestion and the CLI.

## Record validation

Only SEF `1.0` records are accepted. A dataset manifest, a non-object
document or an object without `schema_version` is rejected cleanly with a
short message. A record with another `1.x` minor version or a different major
version is rejected because this validator ships only the `1.0` schema.

The stdlib validator checks the record schema and the three semantic rules:

- Exact top-level fields: `schema_version`, `record_id`, `project`,
  `analysis`, `subject`, `findings`, `evidence`, `limitations`,
  `reproduction`, and optional `details`. Unknown fields are rejected at every
  object level.
- Top-level patterns: `record_id`, `project`, RFC 3339 `analysis.timestamp`
  with a real calendar check, semantic `analysis.engine_version`, optional
  `analysis.environment_hash` with an optional `sha256:` prefix, bare SHA-256
  digests for `subject.sha256`, pair components and evidence `sha256`.
- Subject shapes: an artifact subject with the schema type enum and exact
  fields, or an `artifact-pair` subject with 2 to 8 components, each with a
  role enum, SHA-256, optional name, format and non-negative integer size.
- Finding shapes: 1 to 256 findings with `rule_id`, title, severity enum,
  finite confidence from 0 to 1, status enum, optional description, evidence
  id list (at most 64), MITRE ATT&CK ids (at most 16) and details object.
- Evidence shapes: 0 to 1024 evidence items with `id`, type enum, location,
  description, optional SHA-256 and optional excerpt.
- Limitations: 1 to 64 strings, each 8 to 500 characters.
- Reproduction: required `command` of 3 to 1000 characters and optional
  inputs (at most 64 non-empty strings), expected output, non-negative finite
  runtime and notes.
- At least one finding is required. A clean run uses one `no_finding` item.
- Evidence ids are unique within a record.
- Every evidence id cited by a finding resolves to an evidence item.
- A `confirmed` or `likely` finding cites at least one evidence id.

The validator deliberately does not:

- Validate dataset manifests. They are not records.
- Check whether a `reproduction.command` runs, exists or matches an input.
- Check `analysis.environment_hash` beyond its format.
- Redact secrets or personal identifiers inside a valid record.
- Enforce uniqueness of `record_id` across records. Storage identity is the
  canonical record SHA-256.
- Verify signatures, attestations or provenance claims.
- Restrict arbitrary JSON inside `config`, `details` or finding details.
- Enforce JSON Schema's full `oneOf` diagnostic wording. The same accepted and
  rejected shapes are enforced with field-level error paths.

## Canonical hash

`record_sha256` returns the lowercase hex SHA-256 of the UTF-8 RFC 8785
canonical JSON of the record. Canonicalization sorts object keys by UTF-16
code units, emits no whitespace, uses shortest string escapes and formats
numbers as ECMAScript doubles. Key order, whitespace and number spelling do
not change the digest. The digest identifies record content, not file bytes,
and it is not a signature.

Limits and unsupported JSON edges:

- Non-finite numbers (`NaN`, `Infinity`, `-Infinity`) raise `ValueError`.
  `parse_json` also rejects those constants at parse time.
- Lone UTF-16 surrogates in strings or object keys raise `ValueError`.
- Object keys must be strings.
- Integers that cannot be represented exactly as IEEE 754 doubles raise
  `ValueError`, for example `2**60 + 1` or any integer above `2**53` that
  loses low bits. Integers that are exactly representable, including some
  above `2**53`, are hashed through their double value as in the SEF
  reference. Do not put integers above `2**53` in record details when an exact
  integer identity matters.
- Other non-JSON Python values raise `TypeError`.

`watchpost.sef.record_sha256` matches the SEF reference hashes for every
shipped record example.

## Data paths

Paths are relative to the Watchpost root:

| Path | Purpose |
| --- | --- |
| `data/inbox/sef/*.json` | Collector inbox. Sorted regular `.json` files, hidden files ignored. |
| `data/sef/records.jsonl` | Accepted records, sorted by `(record_id, sha256)`. |
| `data/sef/rejected.jsonl` | Rejected file labels and reasons, sorted by `(file, reason)`. |

Directories are created only when a write occurs. An empty import creates no
directories or files. `--file PATH` is repeatable and imports explicit files
in addition to the inbox.

Stored record row:

```json
{
  "sha256": "64 lowercase hex",
  "source": "basename.json",
  "record": { "schema_version": "1.0", "...": "exact validated record" },
  "correlations": [
    {
      "asset_id": "web-01",
      "rule": "details_asset_id",
      "basis": "details.asset_id matches asset web-01",
      "classification": "CORRELATED"
    }
  ]
}
```

Stored rejection row:

```json
{"file": "basename.json", "reason": "sef findings/0/severity: must be one of ..."}
```

Rows are deduplicated by `sha256`. A repeat import of the same content is a
duplicate and leaves storage unchanged. Rejection rows are deduplicated by
`(file, reason)`. Malformed stored lines are skipped on read and dropped on
the next write.

## Correlation rules

Correlation uses only inventory assets and runs deterministically in sorted
asset id order. For each record and asset, the rules are tried in this order
and the first match records the correlation:

1. `details_asset_id`: `details.asset_id` in the record or in a finding's
   details equals the asset id exactly.
2. `subject_asset_id`: `subject.name` equals the asset id exactly.
3. `subject_indicator`: `subject.name` equals a known asset indicator after
   trimming and case folding. Indicators shorter than 3 characters are
   ignored.
4. `evidence_asset_id`: an evidence `location` contains the asset id as a
   whole token, case-sensitive. Token boundaries are characters outside
   `[A-Za-z0-9_.-]`, so `/hosts/web-01/config` matches and `my-web-01` does
   not.
5. `evidence_indicator`: an evidence `location` contains a known asset
   indicator of at least 3 characters as a whole token, case-insensitive,
   with the same token boundaries.

Each match records `asset_id`, `rule`, `basis` and `classification:
"CORRELATED"`. One correlation row is kept per asset and record. Evidence
items whose location matches no asset id or indicator through rules 4 and 5
are counted in `unresolved_evidence`.

Correlation never changes a finding. The original status, severity,
confidence, evidence ids, details and limitations stay in the stored record
and in the report item. A `no_finding` or `unverified` finding is never
upgraded, and Watchpost never adds a finding from a correlation.

## Board field

`board.sef` has this deterministic shape. With no stored records and no
rejected rows it is:

```json
{
  "records": 0,
  "findings": 0,
  "correlations": 0,
  "unresolved_evidence": 0,
  "limitations": 0,
  "rejected": 0,
  "statuses": {},
  "items": []
}
```

With data, the counts are totals over accepted records and rejected rows.
`statuses` maps each finding status to its count. Each item contains `sha256`,
`record_id`, `project`, `engine`, `engine_version`, `timestamp`,
`subject_type`, `subject_name`, `findings` (exact finding objects),
`limitations`, `correlations` and `unresolved_evidence`. Items are sorted by
`(record_id, sha256)`.

The report is computed against the inventory at build time. The wall payload
is built from an allowlist and does not read `board.sef`; the wall page renders
only the wall payload, so no SEF record, finding, limitation, correlation or
digest enters either one.

## CLI

```sh
python3 tools/import_sef.py --root .
python3 tools/import_sef.py --root /srv/watchpost --file exports/record.json
```

The command prints a deterministic JSON summary to stdout. It includes the
board fields above plus `files`, `new_records`, `duplicates` and
`rejected_this_run`. Exit code `0` means the import completed, including when
files were quarantined in `rejected.jsonl`. Exit code `1` means a usage or
input error such as a missing `--file` path, a directory passed to `--file` or
an invalid inventory; errors print `import_sef: error: ...` to stderr without
a traceback.

## Reproducibility and privacy

- All work is local and offline. No code path makes a network call.
- No wall-clock time is stored, so repeat imports of the same inputs produce
  the same files and summary counts.
- Error messages and rejected rows use the file basename, never an absolute or
  personal path, and never echo record field values or file contents.
- Rejected files are not copied into storage; only the basename and reason are
  kept.
- Accepted records are stored in full because the record is the evidence.
  Remove anything sensitive before writing a record, following the SEF
  redaction rules. Watchpost does not redact record fields.
- SEF data is board-only. It never enters the wall payload or wall page.
