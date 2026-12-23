# Peer key registry and key-id bundles

Stage 6 adds shared peer keys, key rotation and revocation, and a `key_id` field on
bundle authentication. The registry is local files under `config/federation/`. No
network key exchange or automatic distribution exists.

The code is in `watchpost/federation_keys.py`, with small bundle format additions in
`watchpost/federation.py` and CLI commands in `tools/federation.py`.

## Registry file

The registry lives at `<root>/config/federation/peers.json`. A missing file is the
empty registry:

```json
{
  "version": 1,
  "local_peer": null,
  "local_key_id": null,
  "keys": {},
  "peers": {}
}
```

The file is strict JSON with exact fields at every level. Unknown fields, missing
fields and wrong types raise `KeyRingError`. `load_registry` never requires key files
to exist. `save_registry` validates the object and writes atomically with mode `0600`
inside a `0700` directory.

Top-level fields:

| Field | Rule |
|---|---|
| `version` | Integer `1` |
| `local_peer` | Peer name or `null`; peer names match `[A-Za-z0-9][A-Za-z0-9._-]{0,47}` |
| `local_key_id` | Key id of an existing `active` key, or `null` |
| `keys` | Object keyed by key id |
| `peers` | Object keyed by peer name |

Each `keys[key_id]` entry has exact fields:

| Field | Rule |
|---|---|
| `status` | `active`, `retired` or `revoked` |
| `created_at` | UTC timestamp in `YYYY-MM-DDTHH:MM:SSZ` form |
| `peer` | Peer name or `null` |

Each `peers[peer_name]` entry has exact fields:

| Field | Rule |
|---|---|
| `inbox_url` | `null` or a URL |
| `bundle_url` | `null` or a URL |
| `token_file` | `null` or a relative path under `config/federation/` |
| `key_ids` | Array of unique registered key ids, possibly empty |

URLs must be `https://` anywhere, or `http://` only for `127.0.0.1`, `localhost` and
`[::1]`. URLs reject userinfo, credentials, whitespace, control characters, invalid
ports and malformed hosts. Error messages never echo URL values, so a mistaken URL
with credentials cannot leak through an error.

`token_file` rejects absolute paths, `.` and `..` segments, backslashes, duplicate
slashes and control characters. On read, the path resolves under
`config/federation/`, must stay inside that directory, and must be a regular file
with mode `0600` and non-empty content.

## Key files

A key file is `<root>/config/federation/keys/<key_id>.key`. Key ids use the same
pattern as peer names. Files are regular files with mode `0600` in a `0700` key
directory. Secrets are never returned in summaries, status reports, logs or error
messages.

The fingerprint is `sha256:` plus the first 16 lowercase hex characters of SHA-256
over the exact key bytes. Fingerprints identify a key without revealing it.

Generation writes 64 lowercase hex ASCII bytes from `secrets.token_hex(32)`.
Import copies an external key file byte for byte, including any trailing newline,
with a limit of 4096 bytes. Import rejects empty files, missing files, directories
and symbolic links. Neither generation nor import overwrites an existing key id or
key file.

## Key lifecycle

- `active`: usable for signing exports and for inbound verification.
- `retired`: accepted for inbound verification, refused for new exports. Rotation
  marks the old local key as retired.
- `revoked`: rejected by `resolve_key`, ring verification and the CLI. Revocation
  applies to non-local keys only.

`local_key_id` is authoritative for the local signing key. `rotate_key` requires a
local key, creates a new local key with the `local_peer` name, retires the old local
key, and sets `local_key_id` to the new id. Rotation does not edit peer `key_ids`
lists. Keep receiving peers' lists updated by importing the new key id where needed.
Old bundles signed by a retired key still verify.

`generate_key` and `import_key` accept `peer` to add a key id to that peer's
`key_ids` list, creating an empty peer entry when needed. With `local=True`, the key
becomes `local_key_id`; a `peer` value sets `local_peer` when it is empty, and a
conflicting peer raises `KeyRingError`. When `local=True` has no `peer`, an existing
`local_peer` is used for the key entry without editing peer `key_ids`. When neither
is set, the key entry and `local_peer` stay `null`.

## Bundle authentication with key_id

`build_bundle(..., key=..., key_id="key-one")` adds `key_id` to the `auth` object:

```json
{"scheme": "hmac-sha256", "value": "<64 hex>", "key_id": "key-one"}
```

`key_id` requires a key and must match the key id pattern. The HMAC covers the same
canonical core as before; adding `key_id` does not change the checksum or HMAC input.
Bundles without `key_id` keep the old unsigned and signed behavior. Validation allows
`auth` fields `scheme`, `value` and optional `key_id`, rejects any other field, and
returns `key_id` when it was present.

`validate_bundle_with_ring(root, bundle, expected_peer=...)` requires `auth.key_id`,
looks up the registry, rejects unknown or revoked keys, optionally requires
`bundle.peer == expected_peer`, and, when that peer has a non-empty `key_ids` list,
requires the key id to be listed. An empty `key_ids` list accepts any active or
retired registered key id. The function then resolves the key and calls
`validate_bundle`. Ring and configuration problems raise `KeyRingError`; malformed
bundles and failed checksums or HMACs raise `FederationError`.

## Key distribution

Key distribution is out of band. Both peers must hold the same secret bytes.

1. On the sending installation, generate a local key with `keygen --local`. Record
   the key id and fingerprint.
2. Compare the fingerprint with the receiving operator over a separate trusted
   channel.
3. Move the key file itself over a secure channel, such as an encrypted transfer or
   removable media. Do not send it in a bundle, issue tracker or chat message.
4. On the receiving installation, import the file with `key-import --key-id` and the
   sending peer's name, then check that the printed fingerprint matches.
5. Set the peer's URLs and optional `token_file` in `peers.json`, and keep `key_ids`
   to the accepted ids for that peer.
6. Verify with `inspect --root` or `import --root` before enabling regular exchange.

To rotate, generate the new key on one side, deliver it out of band, import it on the
other side and add it to the peer `key_ids` list. Rotate locally so the old key is
retired. Old bundles still verify; new exports use the new key. Remove the retired
key id from peer lists when all old bundles have expired. Revoke a compromised key
locally and tell the peer operator to do the same; no revocation is propagated
automatically.

## CLI

```sh
python3 tools/federation.py keygen --root . --key-id site-2026 --peer site-a --local
python3 tools/federation.py key-import --root . --key-id peer-2026 \
  --file /secure/peer-2026.key --peer peer-a
python3 tools/federation.py key-rotate --root . --new-key-id site-2027
python3 tools/federation.py key-revoke --root . --key-id peer-2026
python3 tools/federation.py keys --root . --json
```

`keygen`, `key-import`, `key-rotate` and `key-revoke` print only the key id, status and
fingerprint, never key bytes. `keys` prints registry status. The `--json` report has
exact top-level keys `local_peer`, `local_key_id`, `keys` and `peers`. Each key item
shows `id`, `status`, `created_at`, `peer`, `fingerprint` and `has_file`. Each peer
item shows `name`, `inbox_url`, `bundle_url`, `token_configured` and sorted `key_ids`.
The report omits token paths and key bytes.

`export` accepts `--key-id` in place of `--key-file`; the two flags are mutually
exclusive. A key must be `active` to sign exports. `inspect` and `import` use
`--key-file` when given; otherwise a bundle with `auth.key_id` resolves the key from
the keyring under `--root`, and an unsigned bundle keeps the old behavior. `inspect`
accepts `--root`, defaulting to the current directory.

Errors print `federation: error: ...` to stderr and exit 1. Existing key-file export,
inspect and import commands keep working, including bundles signed without `key_id`.

## Limits

- HMAC is symmetric. Every holder of a key can sign and verify; there is no
  asymmetric signature, certificate authority or PKI.
- Keys and registry files are plaintext on disk, protected by file modes and host
  access control, not encryption.
- Key distribution, rotation coordination, revocation and peer lists are manual.
- Revocation is local. A peer that has not imported the revocation still accepts the
  key.
- No automatic key generation schedule, expiry check or key version negotiation
  exists.
- A key id is an identifier, not proof of a peer identity. Use `expected_peer` and a
  non-empty peer `key_ids` list to bind accepted keys to a peer.
- Imported key files are capped at 4096 bytes. Generated keys are 64 ASCII hex
  characters.
- Token files are bearer secrets. The module returns them only to callers that need
  outbound requests; status reports disclose only whether a token is configured.
