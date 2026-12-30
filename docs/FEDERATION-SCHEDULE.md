# Federation next pieces and signed schedule

Stage 6 already has sanitized bundles, a local peer key registry, a quarantine inbox and HTTP
push and pull with per-peer bearer tokens (`docs/FEDERATION.md`, `docs/FEDERATION-KEYS.md`,
`docs/FEDERATION-TRANSPORT.md`). This document records the design for the next federation
pieces and specifies the first slice: a signed local schedule file run by the existing CLI.

## Design note

Constraints for every piece:

- Python 3.11 or later, standard library only. No new dependency without an operator decision.
- The server binds to `127.0.0.1` only. Remote peers use HTTPS. Plain HTTP is allowed only on
  loopback hosts. Redirects stay refused.
- Tests stay offline and deterministic. No live network in tests.
- Secrets stay out of output, logs, errors, bundles and schedules. Name key and token paths,
  never their values.
- Records remain in the quarantine inbox. No piece promotes records into events or feeds.

### Peer discovery

Watchpost keeps peers in the operator-managed registry at `config/federation/peers.json`.
There is no discovery broadcast, multicast, mDNS or central directory in this design. Discovery
would expose the peer list, host names and URLs to the local network and would invite automatic
trust. A later deliberate exchange can carry a signed peer card over an existing authenticated
peer connection, but it still requires the operator to confirm the peer name, URL and key
fingerprint out of band. Until then, add peers by editing the registry through the key tools.

### Automatic key distribution

There is no automatic key distribution in this slice. HMAC keys are symmetric: a peer that
receives a key can sign bundles as the sender. Sending key files over federation would expand
what a compromised peer can forge. Keep the existing out-of-band procedure: compare the
fingerprint over a separate trusted channel, move the key file over a secure channel, import it
locally, then list the allowed key id for that peer. Key files never travel in a bundle or a
schedule and never appear in output or logs.

Automatic exchange needs a way to wrap or derive a per-peer secret without giving away the
sender signing key. That depends on the asymmetric signature decision below or on a pinned
channel design, and it needs its own threat review.

### Push schedule

The slice adds a signed schedule file at `config/federation/schedule.json`. The file lists an
ordered set of push and pull jobs with the same selectors as `tools/federation_sync.py`. The
existing HMAC key registry signs and verifies it. A systemd user timer in `INSTALL.md` runs
`tools/federation_sync.py schedule-run`. Watchpost starts no daemon, has no retry loop and
keeps no background process. A schedule error or job failure stops the run before later jobs.
The schedule contains peer names, selectors and timeouts only. It never contains tokens, URLs or
keys.

### Asymmetric signatures

HMAC verification and signing use the same secret, so every verifier can forge bundles and
schedules. Asymmetric signatures would remove that property. Python 3.11 has no public-key
signature in the standard library. Adding a vetted dependency such as an Ed25519 implementation
needs an operator decision on the dependency, review, packaging and key format. Until that
decision, bundles and schedules keep HMAC-SHA256 with the existing key ring. The `auth` objects
carry a `scheme` field (`hmac-sha256` now) so a later scheme can be added without changing the
core object or the checksum rule.

## Signed schedule file

The code is `watchpost/federation_schedule.py`, with commands in
`tools/federation_sync.py`. The schedule format identifier is
`watchpost-federation-schedule/0.1`.

The file path is fixed at `<root>/config/federation/schedule.json`. On write,
`config/federation` is mode `0700` and the file is mode `0600`, written
atomically through a temporary file in the same directory. On read, the file
must be a regular file, not a symbolic link, mode `0600`, no larger than
256 KiB, valid UTF-8 JSON. The `config/federation` directory must be a real
directory with mode `0700`. A violation is an error before any job runs.

### Top-level schema

Exact fields, with no others allowed:

| Field | Rule |
|---|---|
| `format` | Exactly `watchpost-federation-schedule/0.1` |
| `generated_at` | UTC timestamp in `YYYY-MM-DDTHH:MM:SSZ` form |
| `count` | Integer equal to the number of jobs, 1 to 256 |
| `jobs` | Non-empty array of 1 to 256 job objects, in execution order |
| `checksum` | 64 lowercase hex characters, SHA-256 of the canonical core |
| `auth` | Object with exact fields `scheme`, `value`, `key_id` |

`auth` rules:

| Field | Rule |
|---|---|
| `scheme` | Exactly `hmac-sha256` |
| `value` | 64 lowercase hex characters, HMAC-SHA256 of the canonical core |
| `key_id` | Key id pattern `[A-Za-z0-9][A-Za-z0-9._-]{0,47}` |

### Job schema

Every job has exact required fields `id`, `action` and `peer`, and optional
`timeout`. Unknown fields are refused.

| Field | Rule |
|---|---|
| `id` | Unique per schedule, pattern `[A-Za-z0-9][A-Za-z0-9._-]{0,47}` |
| `action` | `push` or `pull` |
| `peer` | Configured peer name, pattern `[A-Za-z0-9][A-Za-z0-9._-]{0,47}` |
| `timeout` | Optional finite number from 0.1 to 60 seconds, not a boolean; default 10 |

A `push` job also accepts these exact optional fields from the existing
`push` CLI:

| Field | Rule |
|---|---|
| `source` | Non-empty, non-blank string |
| `since`, `until` | `YYYY-MM-DD` or ISO-8601 timestamp with `Z` or offset |
| `category` | Non-empty, non-blank string |
| `domain` | `cyber`, `geo`, `net` or `sensor` |
| `all_public` | Boolean |
| `entity_types` | Non-empty array of unique values from `cve`, `domain`, `ip`, `hash`, `url` |
| `include_tags`, `include_titles`, `include_location` | Boolean |

A `push` job needs at least one of `source`, `since`, `until`, `category`,
`domain` or `all_public: true`, like the existing push command. A `pull` job
accepts only `id`, `action`, `peer` and `timeout`; selector fields are refused.
`entity_types` absent keeps the existing default `["cve"]`. Job ids must be
unique.

### Draft schema

`schedule-sign` reads a draft file anywhere on disk with exact fields
`format`, `generated_at` and `jobs`. The draft has no `count`, `checksum` or
`auth`; those fields are refused in a draft. Job rules are the same as above.

### Canonical core, checksum and signature

The canonical core is the JSON object `{format, generated_at, jobs}` encoded
with sorted keys, compact separators `,` and `:`, UTF-8 and no ASCII escaping,
the same canonical JSON rule as federation bundles. `count`, `checksum` and
`auth` are outside the core.

- `checksum` is the lowercase hex SHA-256 of the canonical core bytes.
- `auth.value` is the lowercase hex HMAC-SHA256 over the same canonical core
  bytes with the resolved key bytes.
- `auth.key_id` selects the key from `config/federation/peers.json` and the
  key file `config/federation/keys/<key_id>.key`. Like bundles, `key_id` is
  not part of the HMAC input; the key resolved by id must produce the matching
  HMAC.

Validation checks schema, count, checksum with a constant-time compare, auth
shape and HMAC with a constant-time compare. It returns a fresh normalized copy
and never mutates the input.

### Key ring rules

Signing uses `local_key_id` from the registry. It must exist, have status
`active`, and its key entry `peer` must equal registry `local_peer`. The key
file is resolved through `watchpost/federation_keys.py`, so key file and key
directory modes follow the existing `0600` file and `0700` directory rules.

Verification resolves `auth.key_id` in the local registry and refuses:

- a missing `local_peer` or unknown key id;
- a key with status `revoked`;
- a key whose `peer` does not equal `local_peer`, so a remote peer key cannot
  sign the local schedule;
- a key file that is missing, loose, a symbolic link or otherwise rejected by
  the key ring;
- a checksum or HMAC mismatch.

Active and retired local peer keys verify. After `key-rotate`, an old schedule
signed by the retired key still verifies, while `schedule-sign` signs new
schedules with the new active `local_key_id`. A changed `key_id` resolves a
different key and fails the HMAC check. Error messages name no key bytes or
tokens.

### Failure behavior

`schedule-validate`, `schedule-run` and `schedule-sign` validate the full
schedule before any network request. Any file, mode, JSON, schema, checksum,
signature or key ring error prints `federation-sync: error: ...` to stderr,
exits 1 without a traceback and runs no job. `schedule-sign` writes nothing on
error and replaces an existing schedule atomically only after a successful
sign.

`schedule-run` executes jobs in listed order. Each push job calls the existing
`export_and_push` path and each pull job calls the existing `fetch_bundle`
path. A job failure stops the run immediately: earlier jobs stay done, later
jobs do not run, the error names the job id and reason, and the command exits
1. There is no retry, backoff, lock or background process. `--dry-run`
validates the signature and lists jobs with no network request.

Output and logs never contain key bytes or bearer tokens. The schedule itself
contains no tokens, URLs or keys; those stay in the registry and token files.

## CLI commands

```sh
python3 tools/federation_sync.py schedule-sign --root . --file schedule.draft.json
python3 tools/federation_sync.py schedule-validate --root .
python3 tools/federation_sync.py schedule-validate --root . --json
python3 tools/federation_sync.py schedule-run --root .
python3 tools/federation_sync.py schedule-run --root . --dry-run
```

Example draft:

```json
{
  "format": "watchpost-federation-schedule/0.1",
  "generated_at": "2026-12-30T12:00:00Z",
  "jobs": [
    {
      "id": "push-lab-b",
      "action": "push",
      "peer": "lab-b",
      "source": "kev-main",
      "entity_types": ["cve"],
      "include_titles": true,
      "timeout": 10
    },
    {
      "id": "pull-lab-b",
      "action": "pull",
      "peer": "lab-b",
      "timeout": 10
    }
  ]
}
```

`schedule-sign` prints the job count, signing key id and checksum, never key
bytes. `schedule-validate` text output prints format, generated_at, count,
checksum, authenticated, key_id and one line per job. `schedule-validate
--json` prints exact keys `format`, `generated_at`, `count`, `checksum`,
`authenticated`, `key_id` and `jobs`; each job item has exact keys `id`,
`action` and `peer`. `schedule-run` prints one line per successful job, then
`federation-sync: schedule complete: jobs=<n> key_id=<id>`, or `schedule
dry-run` for `--dry-run`. Existing `push`, `pull` and `status` commands keep
their behavior.

The timer example in `INSTALL.md` runs `schedule-run` with a systemd user
timer. The schedule file itself holds no cron expression.

## Limits

- No peer discovery, automatic key distribution or asymmetric signatures.
  The design keeps HMAC with the existing key ring until an operator decides
  on an asymmetric dependency.
- No retry, quarantine of failed runs, run history, overlap lock, per-job
  conditions or partial resume. A failed run is retried by the next timer
  firing, and jobs that succeeded run again if listed.
- Schedule jobs are 1 to 256; file size is at most 256 KiB. One request per
  job, using the existing transport timeout and size limits.
- Schedule files are plaintext JSON on disk, protected by file modes and host
  access control, not encryption.
