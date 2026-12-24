# OPSEC exposure monitor

The exposure monitor answers one question for your own infrastructure: has
anything about how you are observed changed? It stores point-in-time
observations of your DNS, certificate transparency entries, HTTP response
headers, TLS certificates and announced ASN prefixes, diffs each new
observation against the previous one, and lists the changes and header
findings in the OPSEC view.

Two rules shape the feature:

- **Authorized or owned targets only.** The config lists addresses and domains
  you own or have written authorization to observe. Watchpost never discovers
  targets on its own.
- **No risk score, no accuracy claim.** The board shows observed signals with
  fixed finding levels. It never computes a score, a probability or a trend
  forecast, and the docs and UI repeat the caveat.

Outbound network traffic happens only when you run the collector. `board.py`
analyzes stored snapshots and never reaches the network.

## Configuration

`feeds/exposure.json` is the config. A missing file means an unconfigured
board: the OPSEC view then shows the empty state. Unknown keys, bad types and
duplicate values fail the load with a clear error instead of being ignored.

```json
{
  "domains": ["portal.example.com", "vpn.example.com"],
  "ips": ["203.0.113.10"],
  "asns": ["AS64512"],
  "certs": [
    {"id": "portal-tls", "host": "portal.example.com", "port": 443},
    {"id": "legacy-tls", "host": "legacy.example.com", "port": 8443}
  ],
  "endpoints": [
    {"id": "portal-web", "url": "https://portal.example.com/"},
    {"id": "portal-api", "url": "https://portal.example.com/api/"}
  ],
  "auto_probe": true,
  "thresholds": {"cert_expiry_days": 30, "ct_max_entries": 200}
}
```

| Field | Default | Meaning |
|---|---|---|
| `domains` | `[]` | Domains to resolve and query for CT entries. Validated hostnames, at most 128, no duplicates. |
| `ips` | `[]` | IPv4 or IPv6 addresses for PTR lookups only. |
| `asns` | `[]` | AS numbers in `ASnnn` or plain number form, queried against RIPEstat announced prefixes. |
| `certs` | `[]` | Explicit certificate targets with unique `id`, `host` and `port` (1 to 65535). |
| `endpoints` | `[]` | Explicit HTTP(S) targets with unique `id` and `url`. |
| `auto_probe` | `true` | When true, every domain also gets a TLS target on port 443 (id `tls:<domain>:443`) and an HTTPS endpoint (id `http:<domain>`) unless a cert or endpoint already covers that host, port or URL. Set it to false to observe exactly what you listed. |
| `thresholds.cert_expiry_days` | `30` | Certificates with at most this many days left are `expiring`. Integer 1 to 3650. |
| `thresholds.ct_max_entries` | `200` | Per-domain cap on stored and analyzed CT entries. Integer 1 to 5000. |

Validation rejects unknown top-level or threshold keys, non-list target fields,
more than 128 items per list, duplicate values, invalid domains, invalid IPs,
invalid ASN formats, duplicate cert or endpoint ids, and non-integer or
out-of-range thresholds. `python3 tools/exposure.py template` prints a starter
config on stdout; the demo config in `feeds/exposure.json` uses reserved
documentation ranges (`example.invalid`, `203.0.113.0/24`, `198.51.100.0/24`,
`192.0.2.0/24`, `AS64512`) so a fresh install never collects by accident.

## Observation snapshots

A snapshot is one observation of the whole config. The collector writes them to
`data/exposure/snapshots.jsonl` through `save_snapshot`, which recomputes a
content-addressed id (`EXP-` plus 12 hex of sha256 over the canonical JSON),
deduplicates by id, and keeps the latest 200. Shape:

```json
{
  "id": "EXP-ae42c249b0f1",
  "observed_at": "2026-12-23T11:50:00Z",
  "dns": {
    "portal.example.com": {
      "a": ["203.0.113.10"],
      "aaaa": [],
      "ptr": {"203.0.113.10": "portal-a.example.com"},
      "error": null
    }
  },
  "ct": {
    "portal.example.com": {
      "entries": [
        {
          "id": "9f2c1a7b3d4e5f60",
          "common_name": "portal.example.com",
          "name_value": ["portal.example.com", "*.portal.example.com"],
          "issuer_name": "Let's Encrypt",
          "not_before": "2026-09-01T00:00:00Z",
          "not_after": "2026-11-30T23:59:59Z"
        }
      ],
      "error": null
    }
  },
  "http": {
    "portal-web": {
      "url": "https://portal.example.com/",
      "status": 200,
      "headers": {"strict-transport-security": "max-age=31536000"},
      "set_cookie_insecure": false,
      "error": null
    }
  },
  "tls": {
    "portal-tls": {
      "host": "portal.example.com",
      "port": 443,
      "fingerprint": "sha256:0000...",
      "subject": "CN=portal.example.com",
      "issuer": "Let's Encrypt",
      "not_before": "2026-09-01T00:00:00Z",
      "not_after": "2026-11-30T23:59:59Z",
      "days_remaining": 60,
      "error": null
    }
  },
  "asns": {
    "AS64512": {"prefixes": ["198.51.100.0/24"], "error": null}
  }
}
```

Notes on the stored shape:

- `dns` keys are domains and config IPs. Config IPs carry PTR results only.
  `ptr` maps an address to the name it resolved to; an empty string means
  "no name".
- `http.headers` keeps only the nine selected response headers, lowercased and
  sorted: `strict-transport-security`, `content-security-policy`,
  `x-frame-options`, `x-content-type-options`, `referrer-policy`,
  `permissions-policy`, `access-control-allow-origin`, `server`,
  `x-powered-by`. Body bytes are not stored. `set-cookie` values are never
  stored either; only the boolean `set_cookie_insecure` (a cookie seen without
  the `Secure` flag) survives.
- Timestamps normalize to UTC `Z` form or stay `null` when unparseable.
- Certificate fingerprints are DER sha256 in `sha256:<hex>` form.

## Analyzer

`watchpost/exposure.py` builds a report from the two newest stored snapshots.
The newest is `current`; the one before it is `previous`. On the first
snapshot (the baseline) there is no previous observation, so diffs are skipped
and everything is marked as first-seen. A section that errored on either side
is not diffed for that side.

Report key order: `api`, `generated_at`, `configured`, `snapshot_id`,
`snapshot_at`, `targets`, `dns`, `ct`, `http`, `tls`, `asn`, `changes`,
`findings`, `summary`, `caveat`. `api` is `watchpost-exposure/1`.

### Changes

Change rows carry `type`, `level`, `target` and `detail`; header changes also
carry `header`, `before` and `after` (null for added or removed). Types, in
report order:

| Type | When |
|---|---|
| `dns_change` | An A, AAAA or PTR record was added or removed for a domain or config IP. |
| `ct_new` | A CT certificate id appears in the current snapshot that was not in the previous one. The detail names the common name and `not_after`. |
| `header_change` | A selected HTTP header changed, was added or was removed between snapshots. |
| `asn_change` | An announced prefix was added or removed for a configured ASN. |
| `cert_status_change` | A certificate moved between `ok`, `expiring`, `expired` or `error`; the row level reflects the new status. |

### CT handling

Current CT entries are sorted newest-first by `not_after` (null `not_after`
last, id as tie-break) and capped at `thresholds.ct_max_entries`. `new_count`
counts current entry ids absent from the previous snapshot, and `removed`
lists previous ids that are gone. On the baseline snapshot every entry is
marked not new and no removed list is produced.

### HTTP findings

Findings are computed against the current snapshot only, per endpoint, sorted
by id. Nine fixed rules:

| Id | Level | Rule |
|---|---|---|
| `missing_hsts` | warning | HTTPS endpoint without `strict-transport-security`. |
| `missing_csp` | warning | Endpoint without `content-security-policy`. |
| `missing_x_content_type_options` | info | `x-content-type-options` does not contain `nosniff`. |
| `missing_x_frame_options` | info | Endpoint without `x-frame-options`. |
| `missing_referrer_policy` | info | Endpoint without `referrer-policy`. |
| `cors_wildcard` | warning | `access-control-allow-origin` is exactly `*` after trimming. |
| `exposed_server_banner` | warning | A non-empty `server` header. |
| `x_powered_by` | info | A non-empty `x-powered-by` header. |
| `insecure_cookie` | warning | A `Set-Cookie` was seen without the `Secure` flag. |

### TLS handling

Days remaining are recomputed by flooring `(not_after - report now) / 86400`
whenever `not_after` parses; otherwise the stored value stands. Status is
`expired` when days remaining is below zero, `expiring` when at most
`cert_expiry_days`, `ok` above that, and `error` when the row carries a fetch
error. Findings per certificate: `cert_error` (warning), `cert_expired`
(critical) and `cert_expiring` (warning, naming the threshold). A status
change against the previous snapshot adds a `cert_status_change` change row
and marks the row `status_changed` with the `previous_status`.

Certificates are inspected with verification off, so self-signed, expired and
internal certificates are readable and reported, not skipped.

### ASN handling

Prefix lists are stored sorted and unique. The diff reports added and removed
prefixes per ASN.

### Errors

Every fetch failure is recorded as a sanitized error string on the affected
row and counted in `summary.errors`. Error strings carry only an exception
class name or an HTTP status (`HTTPError:403`); they never carry URLs, query
strings, tokens or raw exception messages. A target that errors still appears
in its section with the error set, and its diffs are skipped. An HTTP
endpoint error row carries no header findings: its headers are empty, so a
missing-HSTS or similar finding would be false, and the analyzer emits none
for that endpoint.

### Summary and caveat

`summary` counts: `targets`, `domains`, `ips`, `asns`, `endpoints`, `certs`,
`ct_entries`, `new_ct`, `dns_changes`, `header_changes`, `certs_ok`,
`certs_expiring`, `certs_expired`, `certs_error`, `asn_changes`, `changes`,
`findings`, `errors`. `caveat` is fixed text: "Observed exposure signals from
stored snapshots. No risk score or accuracy claim." The UI shows it next to
the `OBSERVED // NO RISK SCORE` guard badge.

## Collector

`tools/exposure.py collect` runs the network collectors. All fetchers share a
10 second timeout, the `watchpost-exposure` user agent, and capped reads:
4 MB for CT payloads, 2 MB for RIPEstat payloads, 1024 bytes for HTTP bodies
(headers only; the rest is discarded and the connection closed).

| Fetcher | Source | Notes |
|---|---|---|
| `dns_fetch` | system resolver | `getaddrinfo` over TCP, A and AAAA filtered through `ipaddress`, sorted and unique. |
| `ptr_fetch` | system resolver | Reverse DNS; unknown or failed lookups store an empty string. |
| `ct_fetch` | crt.sh by default | Template `https://crt.sh/?q=%25.{domain}&output=json`. The fetcher takes a template argument, so an operator can point it at another CT log API mirror; the template must be http or https and contain `{domain}`. Entries normalize to the stored shape with a sha256-based id when the payload has none. |
| `http_fetch` | your endpoints | GET with redirect following; captures the selected headers and the cookie `Secure` flag. On an HTTP error the status and headers are kept when available. |
| `tls_fetch` | your cert targets | Unverified TLS connection, DER fingerprint, subject, issuer and validity dates. |
| `asn_fetch` | RIPEstat | `announced-prefixes` data for each configured ASN. |

Only the collector touches the network. Building the board reads the stored
snapshot file. Public CT and RIPEstat endpoints have rate limits; keep the
collection interval reasonable (the board timer model in INSTALL.md applies)
and no credentials are sent anywhere: the requests carry no auth headers.
Note that crt.sh and RIPEstat see the queried domains and ASNs when you
collect, which is inherent to using public sources.

## CLI

```bash
python3 tools/exposure.py template                 # starter config on stdout
python3 tools/exposure.py status --root .          # latest report, text
python3 tools/exposure.py status --root . --json   # latest report, JSON
python3 tools/exposure.py collect --root .         # fetch and store a snapshot
python3 tools/exposure.py collect --root . --dry-run   # fetch, print, store nothing
python3 tools/exposure.py import --root . --file snapshot.json  # store an imported snapshot
```

Exit codes: 0 success, 1 a config or store error (`exposure: error: ...` on
stderr), 2 argument misuse. `status --now` overrides the report timestamp,
which matters when `not_after` dates drive the day counts.

## Air-gapped import

Collect where you have network, then move the snapshot file. `import` accepts
one snapshot JSON object (the same shape the collector stores) and writes it
through the same validation and dedupe path:

```bash
# on the connected machine
python3 tools/exposure.py collect --root . --json > snapshot.json
# on the isolated board host
python3 tools/exposure.py import --root . --file snapshot.json
python3 board.py
```

The next `board.py` build diffs the imported snapshot against the stored
previous one, so the first build after import shows changes instead of a bare
baseline.

## UI

The OPSEC view (nav key 11, crumb `OPSEC EXPOSURE`) shows:

- Six KPIs: targets, changes, findings, certificate status counts, CT entry
  count with new-since-previous, and fetch or parse errors.
- The `OBSERVED // NO RISK SCORE` guard banner with the report caveat.
- Target chips per section with the snapshot id and time.
- Panels for changes, findings, DNS, certificate transparency, HTTP
  endpoints, certificates and ASN prefixes, each row labeled with its fixed
  level (`info`, `warning`, `critical`).

The nav badge shows `N FIND` (critical) when exposure findings exist,
otherwise `N WARN` (amber) when certificates are expiring. Findings already
include the certificate findings, so the badge does not add expired
certificates on top of the findings count.
The wall payload never carries exposure data: no domains, targets, snapshots
or certificate values enter `wall.json` or the wall page.

## Demo data

`tools/demo_data.py` seeds a synthetic exposure config (written only when
`feeds/exposure.json` is missing) and rebuilds
`data/exposure/snapshots.jsonl` on every run with two deterministic
snapshots: a baseline one day back and a current one ten minutes back. The
demo observation shows one new CT certificate, one added DNS A record, one
changed HTTP header, one added ASN prefix, one expiring and one expired
certificate, and a full set of header findings on the portal endpoint. The
same `--now` always produces byte-identical snapshots. Operator edits to
`feeds/exposure.json` are never overwritten.

## Security and privacy notes

- Outbound queries are limited to the configured targets and the public
  sources above; nothing is sent for targets you did not list.
- crt.sh and RIPEstat are public: your domains and ASNs are visible to them
  when you collect, and both rate limit. Batch your collection and expect
  occasional `HTTPError:429` rows in the snapshot.
- TLS inspection uses an unverified context, so expired, self-signed and
  internal certificates are observed and reported. The stored fingerprint is
  a hash of the DER certificate, not a secret.
- No credentials are stored or sent. Cookie values are never stored; only the
  `Secure` flag state is.
- HTTP bodies are capped at 1024 bytes and headers at the nine selected names;
  a chatty endpoint cannot inflate the snapshot file.
- The snapshot file is operator data on the board host. It contains your
  targets and their observed values; treat `data/` with the same care as the
  rest of the store.