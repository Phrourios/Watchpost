# Query API

Read-only JSON endpoints for the Hits view, asset reports and text search.
They run on the same loopback server as the board pages and require HTTP
Basic auth; the kiosk cookie does not grant API access.

All endpoints live under `/api/v1/` and answer with
`application/json; charset=utf-8`.

## Errors

Failures return a small envelope and never leak paths or stack traces:

```json
{"api": "watchpost-api/1", "error": "not_found", "message": "unknown asset"}
```

| Status | `error` | Meaning |
|---|---|---|
| 401 | `unauthorized` | Missing or wrong Basic credentials |
| 400 | `invalid_parameter` | Missing `q`, bad `limit`, bad `kev` value |
| 400 | `invalid_query` | Query text the parser rejects |
| 404 | `not_found` | Unknown endpoint or asset id |
| 503 | `board_unavailable` | `data/board.json` missing or malformed |

## GET /api/v1/query

Text search over the board: hit titles, bodies, match rows and the board
records of matched and impacted assets (software, packages, cpes, asns,
cves, indicators, tags, names).

```
GET /api/v1/query?q=<text>&limit=<1..200>
```

- `q` is required. Words are ANDed together; each word must appear
  somewhere in a hit's searchable text. Double quotes mark an exact
  substring phrase. Stopwords (for example `the`, `match`, `with`) are
  ignored.
- `limit` defaults to 20 and must be an integer 1..200.
- Results are ranked: KEV hits first, then by `matched_count` descending,
  `critical_affected` descending, `hot` descending and `id` ascending.

Response envelope:

```json
{
  "api": "watchpost-query/1",
  "generated_at": "2026-12-23T12:00:00Z",
  "node": "POST-01",
  "build": 3,
  "query": "auth bypass",
  "tokens": ["auth", "bypass"],
  "limit": 20,
  "total": 1,
  "results": [ ...trimmed hits... ]
}
```

`total` is the number of matching hits before the limit.

## GET /api/v1/assets/<asset_id>

Full report for one asset. `asset_id` must match
`[a-z0-9][a-z0-9_.-]{0,63}`; anything else, and any unknown id, is a 404.

```
GET /api/v1/assets/edge-gw-01
```

Response:

```json
{
  "api": "watchpost-asset/1",
  "generated_at": "...", "node": "...", "build": 3,
  "asset": { ...full board record incl. packages, cpes, asns... },
  "blast": {
    "affected_count": 2, "critical_affected": 1, "max_depth": 2,
    "spofs": [], "impacted": [ ... ]
  },
  "hits": [ ...hit rows that matched this asset... ],
  "attack_paths": [ ...paths that include this asset... ]
}
```

Each hit row carries `id`, `title`, `ts`, `source`, `is_kev`, `rule`,
`confidence` and `evidence` for the match against this asset.

## GET /api/v1/hits

The hit list backing the Hits view.

```
GET /api/v1/hits?kev=<0|1|true|false>&limit=<1..200>
```

- `kev=1` (or `true`) keeps only hits where `is_kev` is true. Default is
  all hits.
- `limit` defaults to 100.

Response:

```json
{
  "api": "watchpost-hits/1",
  "generated_at": "...", "node": "...", "build": 3,
  "summary": {
    "total": 11, "kev": 3, "affected_assets": 11,
    "critical_assets": 9, "matched_assets": 7,
    "top_event_id": "CVE-2026-13001", "top_title": "..."
  },
  "results": [ ...trimmed hits... ]
}
```

`summary` comes from the board's `hit_summary` when present, otherwise it
is computed from the hits.

## CLI

`bin/watchpost` is a thin CLI over the same query module. Local mode reads
`<root>/data/board.json` through `watchpost.query`; remote mode calls a
running Watchpost server over HTTP.

```bash
./bin/watchpost query "kev matching prod"      # search terms, quotes for phrases
./bin/watchpost asset edge-gw-01 --blast       # one asset report
./bin/watchpost hits --kev --json              # KEV hits as JSON
```

Put it on your PATH with a symlink:

```bash
ln -s "$PWD/bin/watchpost" ~/.local/bin/watchpost
```

### Local and remote mode

Local mode (default) reads the board from `--root DIR`, which defaults to
`$WATCHPOST_ROOT` or the current directory. Remote mode replaces the local
board with `--url BASE`, for example `--url http://127.0.0.1:8787`. Add
Basic auth for the server with the environment variables
`WATCHPOST_USER` and `WATCHPOST_PASS`; they must be set together and are
never printed.

### Subcommands

| Command | Purpose | Flags |
|---|---|---|
| `query <terms...>` | Text search over hits and matched asset records | `--json`, `--limit 1..200`, `--root`, `--url` |
| `asset <id>` | Full report for one asset | `--blast`, `--json`, `--root`, `--url` |
| `hits` | List correlated hits | `--kev`, `--limit 1..200`, `--json`, `--root`, `--url` |

### Exit codes and output

- `0`: success. `--json` prints the endpoint envelope
  (`watchpost-query/1`, `watchpost-asset/1`, `watchpost-hits/1`), identical
  to the HTTP responses above.
- `1`: query or server error; one `watchpost: error: ...` line on stderr.
  Covers empty queries, queries with no searchable terms, limits outside
  1..200, unknown asset ids, missing board files and failed requests.
- `2`: argument misuse from argparse, for example a missing subcommand or
  an unknown flag.

Human output (without `--json`) prints matches, blast counts, matched hits
and attack paths as plain text lines.

## Trimmed hit shape

Both `/query` and `/hits` return the same trimmed hit:

```json
{
  "id": "CVE-2026-11002",
  "title": "...", "ts": "...", "source": "kev", "category": "vulnerability",
  "is_kev": true, "hot": 0.82, "matched_count": 2,
  "matches": [
    {"asset_id": "edge-gw-01", "name": "...", "criticality": 5,
     "rule": "cpe_match", "confidence": 0.9, "evidence": "..."}
  ],
  "blast_radius": {
    "affected_count": 2, "critical_affected": 1, "max_depth": 2,
    "impacted": [
      {"asset_id": "internal-db", "name": "...", "criticality": 5,
       "depth": 2, "path": ["edge-gw-01", "internal-db"]}
    ]
  },
  "headline": "..."
}
```

The board itself stays the source of truth; these endpoints are read-only
views over `data/board.json`.