# CVE and asset enrichment

Enrichment adds two kinds of external knowledge to the board without
turning Watchpost into a scanner:

- **CVE exploitability.** EPSS exploitation probability and Exploit-DB
  availability for every CVE the board already knows about, from inventory
  assets and stored events.
- **Asset API lookups.** Optional Shodan, GreyNoise and Have I Been Pwned
  answers for your declared IPs and domains, behind your own API keys.

Both are caches of public sources. `board.py` reads the caches and never
fetches; only the CLI tools under `tools/enrich.py` touch the network. No
API key is required for EPSS or Exploit-DB. The board repeats the caveat
that EPSS is a probability model, not a risk score.

## CVE enrichment

CVEs come from `feeds/assets.csv` (the `cves` column) and from stored
events whose id or entities are CVE ids. Two stores live under
`data/enrich/`:

| Store | Source | Refresh |
|---|---|---|
| `epss.json` | FIRST EPSS API, one CVE per request, or the daily bulk CSV | The report marks entries older than 7 days stale. |
| `exploits.json` | The Exploit-DB CSV export on GitLab (`files_exploits.csv`) | The collector rebuilds the index whole; the report marks it stale after 30 days. |

The Exploit-DB site's live search endpoint is unreliable (it returns 500s
under load), so the project's bulk CSV export is the source of record. Its
`codes` column carries CVE mappings; entries keep the exploit id,
description, publish date, type, platform and whether Exploit-DB verified
them. Verified exploits sort first.

The board report (`enrich` and `enrich_summary` on every build) lists one
entry per CVE: EPSS score and percentile with a stale flag, exploit count,
verified count and up to five exploit entries. The report caps tracked CVEs
at 500 per board and says when it truncated.

## Asset providers

Three providers run over declared subjects, the exposure config's IPs and
domains plus anything you pass on the command line:

| Provider | Subject | Key environment variable | Notes |
|---|---|---|---|
| Shodan | IP | `WATCHPOST_SHODAN_KEY` | Credit-based host lookup: org, hostnames, ports, CVEs. A free account works. |
| GreyNoise | IP | `WATCHPOST_GREYNOISE_KEY` | Optional key. 10 lookups per day without one, 50 per week free. |
| HIBP | Domain | `WATCHPOST_HIBP_KEY` | Core or Pro subscription; the domain must be verified in HIBP. |

Keys come from the environment. The collector reads them at run time, sends
each one only to the matching provider, and never stores, prints or caches
them. GreyNoise runs without a key; Shodan and HIBP record a `no_key`
status instead of fetching. A provider failure records an error status and
the run continues. The collector caches answers per subject and provider
under `data/enrich/assets.json`; the report marks records older than
24 hours stale.

## CLI

```bash
python3 tools/enrich.py status               # enrichment and provider status
python3 tools/enrich.py epss                 # per-CVE EPSS for store CVEs
python3 tools/enrich.py epss --bulk          # the daily bulk CSV instead
python3 tools/enrich.py epss --cve CVE-2021-44228
python3 tools/enrich.py exploits             # rebuild the Exploit-DB index
python3 tools/enrich.py providers --status   # key configuration, no fetching
python3 tools/enrich.py providers --all-subjects
python3 tools/enrich.py providers --ip 203.0.113.10 --provider shodan
python3 tools/enrich.py run                  # bulk EPSS + exploit index + providers
```

Every subcommand takes `--root`, `--json` and `--now` for deterministic
timestamps. Provider runs cap at 32 subjects. Exit codes are 0 on success,
1 on a fetch or store error, 2 on bad arguments.

## Board integration

The ENRICH view shows CVE exploitability rows (EPSS band, exploit counts,
top exploit) and the provider panel (key state, cached lookups, staleness).
Wall payloads carry none of it: enrichment stays on the authenticated board.