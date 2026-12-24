# Local verify monitor

The verify monitor answers one question about your own estate: do the targets
you declared still behave the way you declared them? It probes only the
targets listed in `feeds/verify.json`, stores each run, compares the newest
run with the previous one, and lists drift and findings in the VERIFY view.

Two rules shape the feature:

- **Declared targets only.** Watchpost connects to the hosts, ports and URLs
  you list. It never scans, never discovers and never touches anything else.
- **No risk score.** The board shows observed probe states with fixed finding
  levels. It never computes a score, a probability or a forecast.

Outbound network traffic happens only when you run the collector.
`board.py` analyzes stored runs and never reaches the network.

## Configuration

`feeds/verify.json` is the config. A missing file means an unconfigured
board: the VERIFY view then shows the empty state. Unknown keys, bad types
and duplicate target ids fail the load with a clear error.

```json
{
  "targets": [
    {"id": "edge-web", "host": "portal.example.com", "ports": [443, 80],
     "tls": true, "http": true},
    {"id": "db-internal", "host": "203.0.113.10", "ports": [5432],
     "tls": false, "http": false}
  ],
  "thresholds": {"cert_expiry_days": 30, "probe_timeout_seconds": 2.0}
}
```

| Field | Default | Meaning |
|---|---|---|
| `targets` | `[]` | Declared targets, at most 64, each with a unique lowercase id. |
| `targets[].host` | required | Hostname or IP, validated and normalized. |
| `targets[].ports` | `[]` | TCP ports to connect to, 1 to 65535, at most 16 per target. Deduplicated and sorted. |
| `targets[].tls` | `false` | Read the peer certificate on port 443 (or the first declared port). |
| `targets[].http` | `false` | Fetch `https://<host>/` and `http://<host>/` for status and headers. |
| `thresholds.cert_expiry_days` | `30` | Certificates with at most this many days left are `expiring`. Integer 1 to 3650. |
| `thresholds.probe_timeout_seconds` | `2.0` | Per-probe timeout. Number 0.1 to 30. |

`python3 tools/verify.py template` prints a starter config using the
reserved documentation range and the `.invalid` TLD, so a fresh config never
probes by accident.

## Probes

One run performs, per target:

- a TCP connect on every declared port; state is `open`, `closed` or `error`
- one unverified TLS certificate read when `tls` is true, with expiry status
  `ok`, `expiring`, `expired`, `error` or `none`
- an HTTP fetch of `https://<host>/` and `http://<host>/` when `http` is
  true; status, selected response headers and an insecure Set-Cookie flag

A single failing target becomes an error field and the run continues. The
collector stores no cookie values; it records only whether the Secure flag
was missing.

## Run store

The collector stores runs as content-addressed records under
`data/verify/observations.jsonl`. The run id is `VER-` plus 12 hex
characters of sha256 over the canonical run JSON, so two identical runs at
the same second dedupe to one record. It keeps the newest 50 runs and
prunes older records on the next write.

## Drift rules

The board compares the newest run with the previous one and reports four
change types:

| Change | Level | When |
|---|---|---|
| `port_state_change` | `warning` when a port went from open to closed, else `info` | A declared port changed state. |
| `cert_status_change` | `critical` for expired, `warning` for expiring, else `info` | A certificate status changed between runs. |
| `header_change` | `info` | A URL's HTTP status or response headers changed. |
| `reachability_change` | `warning` when a target became unreachable, else `info` | All declared probes of a target failed or recovered. |

The report lists absolute findings from the newest run alone: expired or
expiring certificates, closed declared ports, unreachable URLs, server
errors, cookies without the Secure flag, fully unreachable targets and
targets that declare TLS but returned no certificate.

## CLI

```bash
python3 tools/verify.py template              # print a starter config
python3 tools/verify.py collect               # probe every declared target
python3 tools/verify.py collect --dry-run     # probe without storing
python3 tools/verify.py status                # latest run, changes, findings
python3 tools/verify.py status --json         # the report as JSON
```

`collect` accepts `--now` for deterministic timestamps. Every subcommand
takes `--root`. Exit codes are 0 on success, 1 on a verify or store error,
2 on bad arguments.

## Board integration

`board.py` embeds the report as `verify` and `verify_summary` on every
build. The VERIFY view shows target chips, per-target probe results, changes
against the previous run and open findings. The view loads nothing from a
CDN and works air-gapped.