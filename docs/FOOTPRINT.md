# Digital footprint and adversary lens

Footprint models one consented principal's declared digital surface as a local
graph, adds local analyzer findings, and evaluates five adversary lenses against
the result. It is offline. It reads local files under `feeds/` and
`data/footprint/`, writes only under `data/footprint/`, and makes no network
calls.

## Consent and authorized boundary

Only consented principals appear in `feeds/principals.csv`. The file lists the
operator's own principal (`self`), household or family principals (`household`)
and organization principals (`organization`). Every row must carry
`consent=granted` and a non-empty `consent_source`. Any other consent value
fails validation with the file and line. Unknown columns fail validation, so the
file cannot declare a third-party target list.

Imported analyzer records also carry `principal` and `compartment` fields. The
parser rejects a row whose principal is not declared, whose compartment is not
declared for that principal, or whose optional mobile `device` is not declared
for that principal and compartment. Watchpost never discovers targets, never
contacts a service and never profiles an undeclared person or organization. The
catalog files classify known domain and merchant category strings; they are
lookup tables, not targets.

Compartment ids are global. Two principals that both declare compartment `home`
share that compartment. A value declared in `home` by one row and in `llc` by
another row is attached to two distinct compartment nodes and becomes a
compartment bridge.

## Epistemic labels

Every graph edge carries exactly one label from this fixed set.

| Label | Meaning in Footprint |
|---|---|
| `OBSERVED` | Direct record from a declaration, a mobile contact row or a purchase row. |
| `CORRELATED` | Determined match between records, such as a catalog domain match or a shared declared value across compartments. |
| `INFERRED` | Derived by a fixed rule, such as repeated background contacts, a travel window, a purchase cadence or a security-stack purchase. |
| `SIMULATED` | Reserved for modeled outcomes under stated assumptions. No current rule emits it. |

The rules never output a confidence score, probability or accuracy claim.

## Principals CSV

Path: `feeds/principals.csv`. UTF-8 CSV. Blank rows and rows whose first cell
starts with `#` are skipped. The header must be the first non-comment row and
must match this order exactly.

```
id,kind,role,name,compartments,emails,phones,handles,domains,identifiers,accounts,devices,locations,nameservers,consent,consent_source,declared_at,source
```

Multi-valued columns use `|` between items. Quote a cell with commas in the
normal CSV way.

| Column | Rule |
|---|---|
| `id` | Lowercase slug, `a-z`, `0-9`, `_`, `.`, `-`, 1-64 characters, unique. |
| `kind` | `self`, `household` or `organization`. |
| `role` | `executive`, `owner`, `family`, `member` or `staff`. |
| `name` | Display name, 1-120 characters. |
| `compartments` | `|` list of 1-8 compartment ids. Each id is `a-z`, `0-9`, `_`, `-`, 1-32 characters, unique. Stored sorted. |
| `emails` | `|` list of `<compartment>:<email>` items. At most 32 items. Email is lowercased and validated, up to 254 characters. |
| `phones` | `|` list of `<compartment>:<phone>` items. At most 32 items. Spaces, dots, parentheses and hyphens are removed. Digits are 7-15 with an optional leading `+`. |
| `handles` | `|` list of `<compartment>:<handle>` items. At most 32 items. A leading `@` is removed and the value is lowercased, 1-64 characters of `a-z`, `0-9`, `_`, `.`, `-`. |
| `domains` | `|` list of `<compartment>:<domain>` items. At most 32 items. Normalized lowercase hostname, up to 253 characters, not an IP address. |
| `identifiers` | `|` list of `<compartment>:<identifier>` items. At most 32 items. Lowercase, 1-120 characters of `a-z`, `0-9`, `_`, `.`, `:`, `@`, `/`, `-`. |
| `accounts` | `|` list of `<compartment>:<service>:<account>` items. At most 32 items. Lowercase `service:account`, service 1-32 characters, account 1-64 characters. |
| `devices` | `|` list of `<compartment>:<device>` items. At most 32 items. Lowercase label, 1-64 characters of `a-z`, `0-9`, `_`, `.`, `-`. |
| `locations` | `|` list of `<compartment>:<location>` items. At most 32 items. Lowercase label, 1-64 characters. |
| `nameservers` | `|` list of `<compartment>:<nameserver>` items. At most 32 items. Normalized lowercase hostname. |
| `consent` | Must be `granted`. Any other value is rejected. |
| `consent_source` | Required plain text, up to 120 characters. |
| `declared_at` | Required ISO timestamp or date, normalized to UTC `YYYY-MM-DDTHH:MM:SSZ`. |
| `source` | Provenance label, up to 64 characters, default `manual`. |

For every value column, an item must start with `<compartment>:` and that
compartment must appear in the row's `compartments` cell. Duplicate
`(compartment, value)` items in one field fail validation. The parser reports
`feeds/principals.csv:<line>: <message>`. A missing file yields an empty
principal set. Several nameserver or domain declarations of the same host merge
into one domain node with combined roles.

Seed entries use reserved `.invalid` domains and synthetic values. They are
examples, not live identities.

## Domain catalog CSV

Path: `feeds/rtb_catalog.csv`. Header:

```
category,domain,note,source
```

| Column | Rule |
|---|---|
| `category` | `ad-tech`, `location-broker` or `telemetry`. |
| `domain` | Normalized lowercase domain, unique in the file. |
| `note` | Plain note, 1-240 characters. |
| `source` | Provenance label, 1-64 characters. |

Seed entries are marked `source=seed-example` and their notes say they are seed
examples. The catalog is local operator data. A missing catalog file yields no
entries. A contact domain matches the longest catalog domain that equals it or
is a suffix with a dot boundary. An exact match reports `exact`, a suffix match
reports `subdomain`. A match is `CORRELATED` and never proves that a service
sells, tracks or brokers data.

## App privacy report NDJSON

Path: `data/footprint/mobile_privacy.ndjson`. One JSON object per line. Blank
lines are skipped. Malformed JSON, non-objects, unknown keys, missing required
fields, invalid values, undeclared principals and undeclared compartments fail
with `<file>:<line>: <message>`.

Record shape:

```json
{"ts":"2026-12-01T10:15:00Z","app":"com.example.news","domain":"ads.example.invalid","contact":"background","principal":"self","compartment":"home","device":"laptop-home"}
```

| Key | Required | Rule |
|---|---|---|
| `ts` | yes | ISO timestamp, normalized to UTC `YYYY-MM-DDTHH:MM:SSZ`. |
| `app` | yes | App identifier or name string, 1-120 characters. Preserved for local grouping. |
| `domain` | yes | Valid domain, normalized lowercase. |
| `contact` | yes | `background` or `foreground`. |
| `principal` | yes | Declared principal id. |
| `compartment` | yes | Compartment declared on that principal row. |
| `device` | no | If present, a device declared for that principal in that compartment. |

The parser accepts at most 50000 records. Unknown keys are rejected.

The analyzer aggregates:

- `by_app`: per app contact counts, background and foreground splits, domains, first and last timestamps. Label `OBSERVED`.
- `by_domain`: per domain contact counts, apps, timestamps and matched catalog categories. Label `OBSERVED`.
- `by_category`: per catalog category contact count, background and foreground splits, apps, domains, matched catalog domains and UTC-day windows. Label `CORRELATED`.
- `by_compartment`: per principal and compartment contact counts, apps, domains and categories. Label `OBSERVED`.
- `windows`: per UTC date (`YYYY-MM-DD`) contact counts, apps and domains. Label `OBSERVED`.
- `app_domains`: per app and domain contact counts, timestamps, UTC-day windows, principals, compartments and categories. Label `OBSERVED`.
- `catalog_matches`: per app, domain and catalog category row with contact count, background and foreground splits, windows, principals, compartments, match kind, note and source. Label `CORRELATED`.
- `background_repeats`: an app and domain pair with at least 2 background contacts in at least 2 distinct UTC-day windows. The row carries counts, windows, principals, compartments and evidence lines. Label `INFERRED`.

Catalog match and background repeat evidence uses line references into the
stored NDJSON file. Import writes normalized records sorted by timestamp,
principal, compartment, app, domain, contact and device.

## Purchase CSV and OFX-like input

Stored path: `data/footprint/purchases.csv`. The import command accepts local
CSV or the defined OFX-like subset and writes the canonical CSV header below.

```
ts,amount,currency,mcc,merchant,location,principal,compartment,source
```

| Column | Rule |
|---|---|
| `ts` | Required ISO timestamp or date, normalized to UTC. |
| `amount` | Required plain decimal string `^-?[0-9]+(\.[0-9]{1,4})?$`. Stored as a string. Watchpost never converts currency and never does arithmetic on amounts. |
| `currency` | Required 3-letter code, normalized uppercase. No conversion is done. |
| `mcc` | Required 4 digits. |
| `merchant` | Required local text, 1-120 characters. |
| `location` | Optional lowercase location label, 1-64 characters. |
| `principal` | Required declared principal id. |
| `compartment` | Required compartment declared on that principal. |
| `source` | Provenance label, up to 64 characters, default `manual`. |

Blank rows and rows whose first cell starts with `#` are skipped. A malformed
row fails with `<file>:<line>: <message>`.

The OFX-like subset auto-detects when the first non-comment line starts with
`<`, starts with `OFXHEADER`, or the file contains `<STMTTRN>`. It accepts
`<STMTTRN>...</STMTTRN>` blocks with these tags.

| Tag | Rule |
|---|---|
| `DTPOSTED` | Required. `YYYYMMDD` or `YYYYMMDDHHMMSS`. Other OFX timezone suffixes are rejected. |
| `TRNAMT` | Required. Same plain decimal string rule as `amount`. |
| `NAME` | Required. Merchant string. |
| `MCC` | Required. Four digits. |
| `LOCATION` | Optional location label. |
| `PRINCIPAL` | Required declared principal id. |
| `COMPARTMENT` | Required declared compartment. |
| `CURRENCY` | Optional per-transaction 3-letter code. Falls back to statement `CURDEF`. |
| `TRNTYPE`, `FITID`, `MEMO` | Optional and ignored. Other tags are ignored. |

`CURDEF` supplies the statement currency. A missing currency fails validation.
Malformed block, missing tags, duplicate recognized tags and invalid values fail
with file and line. Import stores canonical CSV sorted by timestamp, principal,
compartment, MCC, merchant, amount, currency, location and source.

### MCC rulebook

Path: `feeds/mcc_rules.csv`. Header:

```
mcc,label,tags,note,source
```

`mcc` is 4 digits and unique. `label` is 1-120 characters. `tags` is a non-empty
`|` list from this fixed set: `household`, `health`, `travel`, `security-stack`,
`dining`, `other`. `note` is 1-240 characters. `source` is 1-64 characters.
Seed rows carry `source=seed-example`. A missing rulebook file yields no rules,
so every purchase row is counted as unmatched. Operators must review MCC
mappings against their own statements.

### Purchase observations

Raw parsed rows stay local as `rows` with `label=OBSERVED`. They include raw
merchant and amount strings. The analyzer emits these `INFERRED` observations
with fixed temporal thresholds.

| Rule | Condition | Observation |
|---|---|---|
| `travel_window` | Rows whose MCC tags include `travel`, grouped by principal and compartment. A window is a run of at least 2 rows where consecutive UTC dates are at most 2 days apart. | Start and end timestamps, UTC days, purchase count, sorted locations and MCC labels. |
| `household_health_cadence` | Rows tagged `household` or `health`, grouped by principal, compartment, tag, MCC and normalized merchant. Needs at least 3 distinct UTC purchase dates, each consecutive gap between 2 and 45 days, and first to last span at most 120 days. | Group, merchant, MCC, purchase count, date count, first and last timestamps, gap list. |
| `security_stack_purchase` | Each row whose MCC tags include `security-stack`. | Timestamp, MCC, label, merchant, location. |

Rows with an MCC missing from the rulebook are counted in `unmatched_mcc` and
produce no derived observation. Report observations are sorted by rule, then
principal, compartment, time, merchant and line. The caveat is fixed:
"Derived from local purchase records with fixed MCC and temporal rules. No
currency conversion, no financial advice, no probability claim."

## Graph schema

A node has these keys: `id`, `kind`, `name`, `subtype`, `roles`, `attributes`.
Node kinds are fixed: `principal`, `compartment`, `identity`, `account`,
`domain`, `device`, `location`, `finding`.

| Node id | Kind | Source |
|---|---|---|
| `principal:<id>` | `principal` | `feeds/principals.csv`, subtype is kind, roles contains role. |
| `compartment:<name>` | `compartment` | Declared compartments. |
| `identity:<subtype>:<value>` | `identity` | Subtypes `email`, `phone`, `handle`, `identifier`. |
| `account:<service>:<account>` | `account` | Attribute `service`. |
| `domain:<host>` | `domain` | Declared domains have role `domain`; declared nameservers have role `nameserver`; contacted domains have role `contacted`. Roles merge for the same host. |
| `device:<id>` | `device` | Declared devices and observed devices. |
| `location:<id>` | `location` | Declared locations and observations with roles `declared` or `observed`. |
| `FN-<hash>` | `finding` | Analyzer and bridge findings carry attributes with `rule`, `epistemic_label`, `basis`, `source` and `source_ref`. |

An edge has these keys: `id`, `from`, `to`, `kind`, `label`, `source`,
`source_ref`, `observed_at`, `principal`, `reason`. `id` is deterministic from
the edge fields. `label` is one of the four epistemic labels. `source` names the
origin (`principals.csv`, `mobile_privacy`, `purchases` or `bridge_detector`).
`source_ref` is a `file:line`, a stored file line, or `bridge_detector`.
`observed_at` is a UTC timestamp from the declaration or latest underlying
record. `principal` is the declaring or attributed principal id when one applies.
`reason` is plain words.

Edge kinds:

| Kind | Meaning | Label |
|---|---|---|
| `has_compartment` | Principal declares a compartment. | `OBSERVED` |
| `holds` | Compartment holds a declared value node from a principal row. The edge `principal` is the row owner. | `OBSERVED` |
| `has_finding` | Compartment has an analyzer or bridge finding. | Finding label |
| `involves_domain` | Mobile finding references a contacted domain node. | Finding label |
| `observed_location` | Purchase finding references an observed location node. | Finding label |
| `bridge_value` | Shared value node backs a bridge finding. | `CORRELATED` |

Graph query methods are deterministic: `nodes_of_kind`, `edges_for` with node,
kind and label filters, `neighbors` with an optional edge kind, `compartments_of`,
`compartment_values`, `compartment_findings`, `findings` with an optional label,
and `to_dict` with sorted nodes and edges. `build_graph(principals, mobile_report,
purchase_report)` does not reach the network. `detect_bridges(graph)` returns
bridge rows and adds bridge findings to the graph.

## Compartment bridges

The bridge rule is exact. Take every `holds` edge from a `compartment:` node to
a value node. Group edges by target node. A target with edges from at least two
distinct compartment nodes is a bridge. A value declared twice in the same
compartment by different principals is not a bridge. A value declared in two
different compartments of the same principal is a bridge. Findings are not
bridge targets.

Bridge row keys: `id`, `node_id`, `node_kind`, `subtype`, `value`,
`compartments`, `principals`, `label`, `basis`, `evidence`. `subtype` is the
node subtype, or `nameserver` when the domain node has the nameserver role.
`basis` is `Shared <subtype> declared in compartments <list>`. `evidence` rows
carry `compartment`, `principal`, `edge_id`, `source`, `source_ref` and
`observed_at`. The bridge label is `CORRELATED`. Bridge rows sort by subtype
then node id.

The detector reports shared values as candidate bridges. It does not decide
operator intent automatically. A reported shared value can be intentional.

## Adversary lens catalog

`watchpost/footprint.py` defines five declarative lenses. Each lens has explicit
`scope`, `authority` and `limits` text. Each rule names a source, a match filter,
an epistemic label, a title and a summary template. The evaluator reads bridges
and analyzer outputs, never the network.

| Lens id | Name | Rules and labels |
|---|---|---|
| `opportunistic_doxxer` | Opportunistic doxxer | Shared handle (`CORRELATED`), shared email, phone, domain, nameserver, device, account, identifier or location (`CORRELATED`). Scope limits the lens to declared values; it does not search public records. |
| `commercial_broker_adint` | Commercial data broker and ADINT | Catalog category contacts (`CORRELATED`), repeated background contacts (`INFERRED`), travel-tagged purchase windows (`INFERRED`), recurring purchase cadence (`INFERRED`). ADINT here means commercial advertising intelligence visible in local records, not attribution to a buyer. |
| `legal_custodianship` | Legal and third-party custodianship surface | Organization bridge, shared nameserver, shared account and shared domain (`CORRELATED`). The lens makes no claim about legal control or compellability. |
| `foreign_intelligence` | Foreign intelligence and nation-state | Cross-compartment identifiers (`CORRELATED`), telemetry and location category contacts (`CORRELATED`), repeated background contacts (`INFERRED`), travel-tagged purchase windows (`INFERRED`). The lens makes no attribution and no targeting claim. |
| `executive_opsec` | Organizational and executive OPSEC | Executive principal bridge (`CORRELATED`), organization bridge (`CORRELATED`), security-stack purchase visibility (`INFERRED`). A purchase is one record, not a statement about defenses. |

Each observation has `id`, `lens`, `rule`, `label`, `title`, `summary`, `basis`
and `evidence`. One bridge can produce observations under more than one rule in
the same lens when it meets both rule filters. Lens results carry `id`, `name`,
`description`, `scope`, `authority`, `limits`, `observation_count` and
`observations`. The catalog does not cite external studies or statistics and
does not assert that any pattern is likely, active or malicious.

## Report, local storage and wall isolation

`tools/footprint.py report` builds this object:

- `api`: `watchpost-footprint/1`.
- `generated_at`: the `--now` timestamp or the latest local record timestamp.
- `caveat`: fixed local-only caveat text.
- `principals`: local principal metadata and declaration counts.
- `graph`: sorted nodes and edges.
- `bridges`: bridge rows and evidence.
- `mobile`: mobile analyzer report with aggregates and local rows.
- `purchases`: purchase analyzer report with raw local rows and observations.
- `lenses`: five lens results.
- `summary`: counts by kind, bridge subtype, mobile category, purchase rule and lens.
- `shareable`: allowlisted summary safe to show outside the local report.

The local report holds raw values, including merchant names and amounts under
`purchases.rows`. The `shareable` object uses an allowlist and contains only
counts, fixed node kind keys, bridge subtype counts, mobile category contact
counts, purchase rule counts, lens counts and the fixed caveat. It contains no
principal names, email values, phone values, handle values, domain values,
identifier values, account values, device values, location values, nameserver
values, app names, contacted domains, merchants or amounts.
`shareable_summary(report)` builds the same allowlist from a report.

## Board payload and demo seeds

`python3 board.py` always writes `board["footprint"]` as an object with exactly
these keys: `present`, `api`, `generated_at`, `caveat`, `summary`, `shareable`,
`principals`, `bridges`, `lenses`.

- `present` is `true` when `feeds/principals.csv` exists and `false` when it is
  missing.
- `api` is `watchpost-footprint/1`; `caveat` is `FOOTPRINT_CAVEAT`;
  `generated_at` is the build `generated_at`.
- `principals` holds principal metadata only: id, kind, role, name,
  compartments, consent, consent_source, declared_at, source and declaration
  counts. Raw declared email, phone, handle, domain, identifier, account,
  device, location and nameserver values are omitted.
- `bridges` holds the bridge rows with `id`, `value`, `compartments`,
  `principals`, `basis` and `evidence`.
- `lenses` holds the five lens dicts with their observations.
- `summary` and `shareable` hold the allowlisted counts from `build_report`.
- The full `graph`, raw `mobile` detail and raw `purchases` detail are not
  copied into the board payload.

When `feeds/principals.csv` is missing, the build succeeds with `present: false`
and valid empty structures: empty `principals` and `bridges` lists, five lens
dicts with zero observations, zeroed summary counts, a valid shareable summary
and the fixed caveat. When Footprint data is invalid (for example bad
principals, catalog, rulebook or stored analyzer data), the build fails with
`FootprintError`.

`tools/demo_data.py` seeds `feeds/principals.csv`, `feeds/rtb_catalog.csv` and
`feeds/mcc_rules.csv` into a temp demo root from the repository seed files when
those files are absent, so the demo board matches the repository seeds.

`board["footprint"]` is operator-only data in `data/board.json` and the board
page. The FOOTPRINT UI view will read `board["footprint"]`. Wall mode never
contains `footprint` keys or data.

## Wall isolation

`wall_payload` does not copy `board["footprint"]`, `board["pir"]` or
`board["cot"]`. `data/wall.json` and `web/wall.html` contain no Footprint keys
or values. Footprint data lives in `feeds/principals.csv`,
`feeds/rtb_catalog.csv`, `feeds/mcc_rules.csv`,
`data/footprint/mobile_privacy.ndjson` and `data/footprint/purchases.csv`.
`data/` is ignored by git. Import writes use atomic file replacement and do not
write elsewhere.

## CLI

```bash
python3 tools/footprint.py validate --root . [--json]
python3 tools/footprint.py report --root . [--now ISO] [--json]
python3 tools/footprint.py lenses --root . [--now ISO] [--json]
python3 tools/footprint.py summary --root . [--now ISO] [--json]
python3 tools/footprint.py import-mobile --root . --file report.ndjson [--json]
python3 tools/footprint.py import-purchases --root . --file statement.csv [--json]
```

`validate` checks principals, both catalogs and any stored local imports.
`report` prints the local report or its JSON. `lenses` prints the five lens
results with scope and authority notes. `summary` prints only the shareable
summary. Import commands validate a local file against declared principals and
store normalized records under `data/footprint/`; their output prints counts
only, never raw identifiers, merchants or amounts.

Exit codes are 0 on success, 1 on a validation, read or parse error, and 2 on
argument misuse. Errors print one line on stderr as `footprint: error: <message>`
with no traceback.

## Limits and falsifiers

- The model does not resolve identities beyond exact normalized declared values
  and exact catalog domain matching. Two spellings are different nodes.
- A compartment bridge shows a shared declared value only. It is false when the
  value belongs to one compartment, or when the operator confirms the shared
  value is intended. A true bridge needs at least two distinct compartment ids
  in declarations.
- A catalog category match proves a domain string match against a local catalog
  entry. It does not prove tracking, sale or a broker relationship. Removing the
  catalog entry or correcting its note falsifies the match.
- A repeated background contact is an inference from the fixed threshold of at
  least 2 background contacts in at least 2 UTC-day windows. One contact, one
  window or a shorter export falsifies it.
- A travel window is an inference from at least 2 travel-tagged MCC rows within
  2 days. It is not a location fix or proof of travel. An MCC mapping change or
  a gap above 2 days falsifies it.
- A household or health cadence is an inference from at least 3 dates with gaps
  of 2 to 45 days in at most 120 days. It is not a medical or household claim.
- A security-stack purchase is a local MCC tag match on one row. It is not a
  claim about defenses.
- Purchase parsing keeps raw amounts as strings and never converts currencies.
  It gives no financial advice.
- The OFX-like parser accepts only the documented subset. Other OFX exports fail
  instead of being guessed.
- Seed catalog and MCC files are examples marked `seed-example`. Operators must
  review them before relying on any classification.
- No live network check, no statistical measurement, no probability, no
  attribution and no legal conclusion is part of this slice.
- The App Privacy Report export shape is the declared NDJSON record above. A
  file with another shape fails with file and line.
- Tests are offline and deterministic and use temporary roots with literal
  fixtures.
