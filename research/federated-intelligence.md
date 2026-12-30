# Federated intelligence without telemetry or inventory

Research note for question 3 in `research/README.md`. This is a research note, not a
product claim.

Question: can independent installations exchange selected, sanitized intelligence
without surrendering telemetry or inventory?

## Falsifier

A bundle exported from an installation with a private sentinel event and a named
inventory contains any private event, raw body, source or collector or provenance field,
or monitored asset id. Or a receiving installation cannot validate, import or use
selected records without access to the sender's telemetry or inventory, or import
changes local events, feeds, assets or the board. A two-site trial also falsifies the
claim if the receiver needs non-exported fields to act on any received record, or if any
sentinel or inventory identifier appears outside the quarantine inbox.

## Evidence in the repository

The foundation documents are `docs/FEDERATION.md`, `docs/FEDERATION-KEYS.md` and
`docs/FEDERATION-TRANSPORT.md`. The code is in `watchpost/federation.py`,
`watchpost/federation_keys.py` and `watchpost/transport.py`. The model is:

- Export is allowlist based and builds each record from scratch.
- Only events whose stored `priv` field is the boolean `false` can leave.
- Required record fields are `id`, `ts`, `domain`, `category`, `hot`, `confidence` and
  `entities`. Optional `title`, `tags` and `ll` are off by default and enabled per
  export.
- The bundle rejects unknown keys, including `source`, `body`, `prov`, `priv`,
  `collector`, `raw_ref` and `asset_id`.
- Import writes only to `data/federation/inbox.jsonl` in a quarantine inbox. It never
  changes `data/events.jsonl`, `feeds/`, assets or the board.
- Integrity uses a canonical SHA-256 checksum plus optional HMAC-SHA256 with a key id.
  Transport uses a per-peer bearer token, loopback or HTTPS URLs, 16 MiB bundle limit
  and no redirects.

### Demo export and sanitization check

Commands:

```sh
rm -rf /tmp/wp-demo-research && python3 board.py --demo --no-serve \
  --demo-dir /tmp/wp-demo-research --now 2026-12-23T12:00:00Z
python3 tools/federation.py export --root /tmp/wp-demo-research --peer lab-a \
  --out /tmp/wp-fed-all.json --all-public --entity-type cve \
  --include-titles --include-tags --include-location
python3 tools/federation.py inspect /tmp/wp-fed-all.json --json
```

The demo root has 19 stored events. 14 have `priv` false and 5 are private. The export
wrote 14 records and `inspect` reported:

```text
authenticated false
count 14
format watchpost-federation/0.1
peer lab-a
```

A source filter works as well:

```sh
python3 tools/federation.py export --root /tmp/wp-demo-research --peer lab-a \
  --out /tmp/wp-fed-kev.json --source kev --entity-type cve --include-titles
python3 tools/federation.py inspect /tmp/wp-fed-kev.json --json
```

This wrote 3 records, with titles `Ivanti Secure Workspace auth bypass`, `OpenSSL
provider memory corruption actively exploited` and `Edge appliance auth bypass`.

A field check on the 14-record bundle:

```sh
python3 -c '
import json
b=json.load(open("/tmp/wp-fed-all.json"))
text=open("/tmp/wp-fed-all.json").read()
keys=sorted({k for r in b["records"] for k in r})
print("count", b["count"])
print("record_keys", keys)
print("forbidden_fields", [f for f in ("source","body","prov","priv","collector","raw_ref","asset_id") if f in keys])
print("sentinel_hits", [m for m in ("WPSENTINEL-7f3a9c","WPASSET-9c4e2b","vpn-hub","office-fiber","internal-db","build-01") if m in text])
'
```

Output:

```text
count 14
record_keys ['category', 'confidence', 'domain', 'entities', 'hot', 'id', 'll', 'tags', 'title', 'ts']
forbidden_fields []
sentinel_hits []
```

A fixed timestamp check on the same events:

```sh
python3 -c '
import json
from pathlib import Path
from watchpost.federation import build_bundle
ev=[json.loads(l) for l in Path("/tmp/wp-demo-research/data/events.jsonl").read_text().splitlines() if l.strip()]
b=build_bundle(ev,peer="lab-a",generated_at="2026-12-23T12:00:00Z",include_tags=True,include_titles=True,include_location=True)
t=json.dumps(b,sort_keys=True,separators=(",",":"))
print(b["count"], len(t.encode()), sum("title" in r for r in b["records"]), sum("tags" in r for r in b["records"]), sum("ll" in r for r in b["records"]))
'
```

Output:

```text
14 3499 14 14 3
```

The bundle has 14 records, 3499 canonical bytes, 14 titles, 14 tag lists and 3
coordinate pairs. No asset id from `feeds/assets.csv` appeared.

### Import and quarantine check

Command:

```sh
rm -rf /tmp/wp-fed-recv && mkdir -p /tmp/wp-fed-recv
python3 tools/federation.py import /tmp/wp-fed-all.json --root /tmp/wp-fed-recv
find /tmp/wp-fed-recv -type f | sort
```

Output:

```text
federation: imported 14 records (added=14 updated=0 inbox=14)
/tmp/wp-fed-recv/data/federation/inbox.jsonl
```

The receiver did not receive or need an inventory, and import created only the
quarantine inbox file. The receiver file has 14 rows with keys `id`, `peer`,
`received_at`, `origin_generated_at` and `record`; the record keeps the sanitized bundle
fields.

### Tests and transport boundary

Command:

```sh
python3 -m unittest tests.test_federation tests.test_federation_keys tests.test_transport
```

Result: 72 tests, OK.

These tests cover private event exclusion with sentinels (including missing, null, zero,
one and string `priv` values), forbidden record keys, checksum and HMAC tamper,
allowlisted entity normalization, key rotation and local revocation, import quarantine,
bearer token checks, body size and content type errors, redirect refusal and the
loopback inbox endpoint.

## What the data shows

At the field and record level, the tested exchange meets the question for selected
public records. The exporter selects by source, time, category, domain or all public
events. In the demo, 14 of 19 events were exportable and a source selector narrowed
that to 3 records. The bundle carried no private event, no raw body, no source,
collector or provenance field and no monitored asset id. The receiving installation used only
the bundle to validate and import 14 records into quarantine; it did not need the
sender's inventory or telemetry.

The exchange is not anonymous and not a trust system on its own:

- Bundles are plaintext JSON, not encryption or access control.
- Required fields still reveal time, domain, category, hot and confidence, and the
  optional flags add title, tags and exact coordinates. Titles are stripped and capped
  at 200 characters, not scrubbed for sensitive text.
- Record ids are `FED-` plus a hash of `peer + NUL + event id`. The same peer and event
  id give the same record id across bundles, so records are linkable over time.
- HMAC is symmetric. Any key holder can sign a bundle. There is no asymmetric
  signature, certificate authority, peer discovery, automatic key distribution, push
  schedule or remote revocation.
- The inbox is quarantine. Nothing is promoted into local events, feeds, assets or the
  board automatically. `inbox_report` is read-only and does not re-verify signatures
  after import.

## Limits and what remains unknown

The evidence is one host, synthetic demo events and offline tests. There is no real
two-installation trial with separate inventories and separate operators. The tests
show that sentinel private data and asset ids stay out of exported bundles, but they do
not measure whether an operator can make a useful decision from a bundle alone, or
whether metadata such as timestamps, tags and coordinates leaks sensitive context by
inference. There is no test of behavior under a hostile peer, key compromise or long
exchange history, and no measured scale beyond the documented 10000 record and 16 MiB
limits.

Data that would settle the question:

- A two-site trial with different inventories, private sentinel records and a signed
  bundle each way, checking both directions for leaked sentinels, asset ids, telemetry
  and metadata inference.
- A decision log showing whether the receiver matched received entities (for example
  CVEs) to its own assets and took an action without asking the sender for non-exported
  fields.
- Adversarial tests for forged or replayed bundles, revoked keys that a peer has not
  imported, and metadata correlation across repeated bundles.
- Operational measurements of key distribution, rotation and revocation between
  independent operators.

## Falsifier

The falsifier is stated above. The current tests and demo support the field-level
claim: a bundle can carry selected, sanitized records without sender telemetry or
inventory. They do not yet show that independent installations can use the exchange in
practice, and a leak of any sentinel, private field or asset id, or a receiver that
requires the sender's non-exported data, falsifies the claim.
