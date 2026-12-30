# Federated Watchpost foundation

Stage 6 adds a local, file-based federation format. A Watchpost installation can export a
sanitized bundle of selected public events, another installation can inspect and validate it,
and an operator can import validated records into a quarantine inbox. This document covers
the bundle format, privacy allowlist and quarantine inbox. Peer keys and key-id bundle
authentication are in `FEDERATION-KEYS.md`; HTTP push, pull and the inbox endpoint are in
`FEDERATION-TRANSPORT.md`.

The code is standard-library Python in `watchpost/federation.py` and the command line wrapper
`tools/federation.py`. The format identifier is `watchpost-federation/0.1`.

## Privacy boundary

Export is allowlist based. The builder creates each record from scratch and copies only the
approved fields. Private events never leave the installation: an event is included only when
its stored `priv` field is the boolean `false`. Missing, null, zero, string or truthy values
are excluded.

The bundle never contains event source names, bodies, provenance, collector identifiers, raw
references, asset identifiers or the private flag. Optional fields are off by default and
must be enabled by the exporter:

- `title`: stripped text, at most 200 characters (`--include-titles`).
- `tags`: unique sorted strings of at most 32 characters, at most 32 items (`--include-tags`).
- `ll`: valid `[latitude, longitude]` coordinates (`--include-location`).

A title, tag list or coordinate that is empty or invalid is omitted. Export still requires a
selector unless `--all-public` is given, so an operator can deliberately choose a narrow
slice of events.

## Bundle format

A bundle is a JSON object with these keys:

| Key | Rule |
|---|---|
| `format` | Exactly `watchpost-federation/0.1` |
| `peer` | 1 to 48 characters matching `[A-Za-z0-9][A-Za-z0-9._-]{0,47}` |
| `generated_at` | UTC timestamp in `YYYY-MM-DDTHH:MM:SSZ` form |
| `count` | Integer equal to the number of records, maximum 10000 |
| `records` | Array sorted by `(ts, id)` |
| `checksum` | Lowercase hex SHA-256 of the canonical core |
| `auth` | Optional object `{"scheme": "hmac-sha256", "value": "<hex>"}` with optional `key_id` |

Each record has exact keys:

| Key | Rule |
|---|---|
| `id` | `FED-` plus the first 16 lowercase hex characters of SHA-256 over `peer + NUL + event id` |
| `ts` | Event timestamp in UTC `YYYY-MM-DDTHH:MM:SSZ` form |
| `domain` | `cyber`, `geo`, `net` or `sensor` |
| `category` | Non-empty stripped string of at most 32 characters |
| `hot` | Finite number from 0 to 100 |
| `confidence` | Finite number from 0 to 1 |
| `entities` | Sorted unique list of normalized entities of allowed types |
| `title` | Optional stripped string of 1 to 200 characters |
| `tags` | Optional sorted unique list of strings of 1 to 32 characters, at most 32 items |
| `ll` | Optional `[latitude, longitude]` with finite ranges -90 to 90 and -180 to 180 |

Record ids must be unique in a bundle. Any other record or bundle key is rejected, including
internal fields such as `source`, `body`, `prov`, `priv`, `collector` and `raw_ref`.

### Canonical checksum and optional HMAC

The checksum covers the canonical JSON of the core object
`{format, peer, generated_at, records}` with sorted keys, compact separators
`,` and `:`, UTF-8 encoding and no ASCII escaping. `count` and `auth` are not in the hashed
object.

`checksum` detects accidental corruption and simple edits. It is not authentication: anyone
can change a record and recompute the checksum. When a key is supplied, export adds `auth`,
an HMAC-SHA256 value over the same canonical core bytes with an optional `key_id`. Validation
enforces both directions: a bundle with `auth` requires a key and a key requires a bundle with
`auth`. A shared key is symmetric, so every holder can create valid bundles. There is no PKI
and no per-record signatures. Key distribution, rotation and local revocation use the local
key registry described in `FEDERATION-KEYS.md`. Trust depends on how the shared secret is
delivered outside this tool. Error messages never include key material.

`validate_bundle` checks exact keys, types, ranges, patterns, record sorting, unique ids,
entity normalization, the checksum with a constant-time compare and the HMAC when present. It
returns a fresh validated copy and does not mutate the input.

## Entity types and allowlist

`DEFAULT_ENTITY_TYPES` is `("cve",)`. Allowed types are:

| Type | Normalization and rule |
|---|---|
| `cve` | Matches `CVE-[0-9]{4}-[0-9]{4,}` case-insensitively, stored uppercase |
| `domain` | Lowercase FQDN with at least one dot, at most 253 characters, no trailing dot, valid labels, last label not all digits and not an IP literal |
| `ip` | Valid IPv4 or IPv6 literal via `ipaddress.ip_address`, stored in canonical string form without a zone id |
| `hash` | Hex string of length 32, 40 or 64, stored lowercase |
| `url` | `http` or `https` URL, valid host, no userinfo, no whitespace, at most 300 characters |

Entities not matching a selected type are dropped. Unknown type names in `entity_types` raise
`FederationError`. The CLI accepts repeated `--entity-type` flags and passes the list through
the same validation.

## Quarantine inbox and no auto-ingest

`import_bundle` validates a bundle first, then upserts its records into
`data/federation/inbox.jsonl`. Each stored row has the keys `id`, `peer`, `received_at`,
`origin_generated_at` and `record`, where `record` is the sanitized bundle record. Rows are
written atomically, sorted by `(peer, id)`. Malformed lines and invalid rows are skipped when
reading and dropped on the next write. An existing row with the same record id is replaced and
counted as updated; new ids are counted as added. Concurrent imports serialize on an
exclusive lock of the inbox directory, so parallel peer pushes cannot overwrite each other
and no lock file is added.

The inbox is quarantine, not an event feed. Import never modifies `data/events.jsonl` or
anything under `feeds/`. There is no automatic promotion of inbox rows into stored events or
graph inputs; a person or a separate reviewed process must decide what to ingest.

`inbox_report` returns the valid row count, the sorted unique peer names and up to `limit`
items (1 to 500, newest first by `(received_at, id)`). Each item exposes only `id`, `peer`,
`received_at`, `origin_generated_at`, `ts`, `domain`, `category` and `hot`.
`board.py` includes that report as `board.federation`, and the authenticated FEDERATION
view shows the inbox as read-only context. It is never copied into the wall payload.
`board.py` also includes the redacted peer and key status report as
`board.federation_status`; the FEDERATION view renders it under the inbox and it never enters
the wall payload.

## CLI examples

Run from the repository root with a Watchpost root directory:

```sh
python3 tools/federation.py export \
  --root . --peer lab-a --out exports/lab-a.json \
  --source kev-main --since 2026-12-01 --until 2026-12-31 \
  --entity-type cve --include-titles --key-file ~/.config/watchpost/fed.key
```

```sh
python3 tools/federation.py inspect exports/lab-a.json --json
python3 tools/federation.py inspect exports/lab-a.json --key-file ~/.config/watchpost/fed.key
python3 tools/federation.py import exports/lab-a.json --root /srv/watchpost
python3 tools/federation.py import exports/lab-a.json --root /srv/watchpost \
  --key-file ~/.config/watchpost/fed.key
```

`export` requires at least one of `--source`, `--since`, `--until`, `--category`, `--domain`
or `--all-public`. Date bounds accept `YYYY-MM-DD` or ISO-8601 with `Z` or an offset and
compare inclusively in UTC. `--out` is written atomically with mode `0600`. The key file is
read as bytes and must be non-empty. Errors print `federation: error: ...` to stderr and exit
1 without a traceback. `inspect` reports whether authentication verified; it never prints the
key.

## Limits

- Peer keys, key-id verification and HTTP push and pull are built (`FEDERATION-KEYS.md`,
  `FEDERATION-TRANSPORT.md`). A signed local push and pull schedule runs from an external
  timer (`FEDERATION-SCHEDULE.md`). There is no peer discovery, automatic key distribution or
  signing service.
- No PKI, automatic key exchange or asymmetric signatures exist. Key rotation and local
  revocation are manual registry operations. HMAC is a shared secret.
- Bundles are plaintext JSON. Sanitization limits what leaves the installation; it is not
  encryption or access control.
- Maximum 10000 records per bundle; no size limit on individual event text beyond field caps.
- Import does not merge records into events, feeds, assets or the board.
- The inbox report is read-only and does not verify bundle signatures again after import.
