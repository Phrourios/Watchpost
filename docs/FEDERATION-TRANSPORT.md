# Federation transport and peer inbox

Stage 6 network transport moves signed federation bundles between Watchpost
installations over HTTP. `watchpost/transport.py` pushes and pulls bundles,
`tools/federation_sync.py` is the command line wrapper, and the loopback server
adds `POST /federation/inbox`. Records still land in the quarantine inbox only.
Transport never modifies `data/events.jsonl` or `feeds/`.

## Configuration

Peers and keys live in `<root>/config/federation/peers.json`, managed by
`watchpost/federation_keys.py`. The registry has:

- `version`: registry version, `1`.
- `local_peer`: peer name this installation signs bundles as.
- `local_key_id`: active key id used to sign exported bundles.
- `keys`: map of key id to `status` (`active`, `retired` or `revoked`),
  `created_at` and `peer`. Key bytes live beside the registry at
  `config/federation/keys/<key_id>.key`.
- `peers`: map of remote peer name to `inbox_url`, `bundle_url`, `token_file`
  and `key_ids`.

`token_file` is a relative path under `config/federation/` with no `..` or
leading slash, and holds the bearer token bytes for that peer. Key files,
token files and `peers.json` must have mode `0600`; the config and key
directories use `0700`. A `null` or omitted `token_file` makes pull send no
bearer token; push always needs a token and inbound inbox requests need at
least one peer with a `token_file`.

The local export key must be `active`. Revoked keys fail validation on pull
and inbound requests. Retired keys can still verify bundles signed before a
rotation. A peer entry's `key_ids` lists the key ids allowed from that peer;
when the list is empty, key ring validation accepts any active or retired key
for that peer, so list the allowed ids explicitly.

URLs must use `https`. Plain `http` is accepted only for loopback hosts
(`localhost`, `127.0.0.0/8`, `::1`) because the server binds to `127.0.0.1`
only. URLs with user information or control characters, and redirects, are
refused. TLS certificates are verified with the standard library default
context. No proxy from the environment is used.

## HTTP contract

### Push: `POST /federation/inbox`

The sender resolves `inbox_url` and its peer token, then sends the canonical
compact JSON bundle with:

```
Authorization: Bearer <token>
Content-Type: application/json
Accept: application/json
```

The server handles only `POST /federation/inbox`. Other POST paths, including
`/`, still return `405` with `Allow: GET, HEAD`. Existing GET and HEAD routes
are unchanged. GET or HEAD on `/federation/inbox` returns `404`.

Inbound checks run in this order:

| Condition | Status |
|---|---|
| No peer in the registry has a `token_file` | `404` (endpoint disabled) |
| Missing or unknown bearer token | `401` with `WWW-Authenticate: Bearer` |
| `Content-Type` is not `application/json` | `415` |
| Missing `Content-Length` | `411` |
| `Content-Length` is not a positive integer | `400` |
| `Content-Length` is over 16 MiB (`MAX_BUNDLE_BYTES`) | `413` |
| Body is not valid JSON or not a JSON object | `400` |
| Body `peer` differs from the authenticated peer | `403` |
| Bundle fails key ring validation | `400` |
| Bundle has no auth key id or key resolution fails | `400` |

Key ring validation covers format, schema, checksum, required HMAC, the
bundle peer matching the authenticated peer and the signing key id being
listed and not revoked for that peer. A revoked key, an unknown key, an
unsigned bundle, a bad checksum or a bad HMAC all return `400`.

Success returns `200` with `Content-Type: application/json; charset=utf-8` and
a JSON object:

```json
{"added": 2, "count": 2, "inbox_total": 5, "updated": 0}
```

Records go to `data/federation/inbox.jsonl` through `federation.import_bundle`.
The handler reads the exact declared body, caps it, and closes the connection
on errors so an unread body cannot be parsed as a new request. Every response
carries the common security headers and `Cache-Control: no-store`. Logging
keeps the existing sanitized method and path line. The body, bearer token and
`Authorization` header are never logged.

### Push response

`transport.push_bundle` requires a `2xx` status, `Content-Type:
application/json` and a JSON object response capped at 128 KiB
(`MAX_RESPONSE_BYTES`). Redirects are refused and never followed, so the
`Authorization` header cannot be forwarded to another location. Any failure
becomes a `TransportError` with the status or a short reason.

### Pull: `GET bundle_url`

`transport.fetch_bundle` sends the bearer token when the peer has a
`token_file`. The response must be `2xx`, `application/json`, at most 16 MiB
and valid JSON. The bundle is validated with
`federation_keys.validate_bundle_with_ring(root, bundle, expected_peer=peer)`,
the signing key id is resolved from the registry, and
`federation.import_bundle` verifies the HMAC again before writing the
quarantine inbox. The result has `peer`, `count`, `added`, `updated`,
`inbox_total` and `authenticated: true`. Unsigned bundles are rejected.

## Python API

`watchpost/transport.py` exports:

- `TransportError(ValueError)`: all transport, URL, size and response errors.
- `MAX_BUNDLE_BYTES = 16 * 1024 * 1024`, `MAX_RESPONSE_BYTES = 128 * 1024`,
  `DEFAULT_TIMEOUT = 10.0`.
- `push_bundle(root, peer, bundle, *, timeout=10.0, now=None)` returns
  `{"status", "response"}`.
- `fetch_bundle(root, peer, *, timeout=10.0, now=None)` returns the pull
  result.
- `export_and_push(root, peer, *, source=None, since=None, until=None,
  category=None, domain=None, all_public=False, entity_type=None,
  include_tags=False, include_titles=False, include_location=False,
  timeout=10.0, generated_at=None)` reads `data/events.jsonl`, applies the
  same selectors as `tools/federation.py`, signs with `local_peer` and
  `local_key_id`, pushes and returns `{"peer", "count", "status", "response",
  "key_id"}`.
- `status_summary(root)` returns the key ring status report plus
  `local_key_active`. It includes no key or token material.

Timeouts are bounded to 0.1 through 60 seconds. Error messages never include
token bytes or the `Authorization` header.

## CLI

```sh
python3 tools/federation_sync.py push --root . --peer lab-b \
  --source kev-main --since 2026-12-01 --until 2026-12-31 \
  --entity-type cve --include-titles --timeout 10
```

```sh
python3 tools/federation_sync.py pull --root . --peer lab-b --timeout 10
python3 tools/federation_sync.py status --root .
python3 tools/federation_sync.py status --root . --json
```

`push` requires at least one of `--source`, `--since`, `--until`,
`--category`, `--domain` or `--all-public`, like `tools/federation.py`. Date
bounds accept `YYYY-MM-DD` or ISO-8601 and compare inclusively in UTC.
`--entity-type` repeats and `--include-tags`, `--include-titles` and
`--include-location` match the local export tool.

Runtime errors print `federation-sync: error: ...` to stderr and exit 1 with no
traceback. Output is one short line per command, or JSON for `status --json`.
The CLI never prints tokens or keys.

## Security boundary

- The server stays on `127.0.0.1`. A VPN or SSH tunnel supplies the network
  perimeter for remote peers. The application adds no TLS listener and no
  public bind.
- Transport authentication is a per-peer bearer token sent over loopback or
  HTTPS. It is separate from bundle authentication: the shared HMAC key signs
  the bundle content and ties `bundle.peer` and the signing key id to the
  authenticated token peer. A token leak alone cannot forge a valid bundle,
  and a shared key leak alone still needs a token to reach the inbox.
- HMAC is symmetric shared secret authentication, not asymmetric signatures.
  There is no PKI, key exchange, revocation list beyond the registry or
  encryption. Bundles are plaintext JSON sanitized by the bundle builder.
- Redirects are refused on both push and pull so bearer tokens and bundle
  data never follow a `Location` header.
- The inbox is quarantine. Nothing is promoted into events, feeds, assets or
  the board automatically, and pull never touches local events or feeds.

## Limits

- Request and pulled bundle size: 16 MiB. Push response size: 128 KiB.
- Up to 10000 records per bundle (bundle format limit).
- Default timeout 10 seconds, allowed range 0.1 to 60 seconds.
- One request per command or schedule job. Ordered push and pull jobs can run
  from a signed schedule file with an external timer (`docs/FEDERATION-SCHEDULE.md`).
  There is no retry loop, background daemon, peer discovery, automatic key
  distribution or asymmetric signature.
- No TLS termination in Watchpost, no outbound IP allowlist beyond URL
  validation, and no rate limiting.
