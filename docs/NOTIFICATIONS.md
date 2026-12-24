# Push notifications

Watchpost builds a pull-only board. This layer turns selected board results
into push alerts so an operator hears about a KEV match, a criticality change
or a silent feed without watching the page.

Standard library only, offline between runs, one HTTPS POST per route and
alert. Routes speak ntfy, Matrix, Discord and Slack webhooks.

## Quick start

```bash
# 1. Configure routes (optional; env auto-detection works without a file)
cp feeds/notify.example.json feeds/notify.json

# 2. Put the webhook values in environment variables, never in the config
printf 'WATCHPOST_NTFY_URL=https://ntfy.sh/your-topic\n' > ~/.config/watchpost/notify.env
chmod 600 ~/.config/watchpost/notify.env

# 3. Dry run, then a real run
set -a; . ~/.config/watchpost/notify.env; set +a
python3 tools/notify.py --dry-run
python3 tools/notify.py
```

`feeds/notify.json` may be absent. Then routes are auto-detected from the
standard environment variables below and reported in the run status.

## Triggers

| Trigger | Fires when | Notes |
|---|---|---|
| `new_kev_match` | a board hit is a KEV hit with at least one matched asset | private events (`priv` true) never leave the box; only events with a parseable `ts` inside the lookback window count (default 168 hours) |
| `asset_criticality_changed` | an inventory asset's criticality differs from the state baseline | first run seeds the baseline silently; added and removed assets update the baseline without alerts |
| `feed_silent` | a feed row's `ageMin` is at or past the threshold (default 360 minutes) or `ageMin` is null (never pulled) | one alert per silence episode; recovery clears the state so a later silence alerts again |

Alert ids are stable so the same alert does not repeat to the same route, but
a change re-alerts. A KEV alert id covers the event id and the sorted matched
asset ids: when a later run matches new assets, the alert fires again.

## Configuration: `feeds/notify.json`

```json
{
  "routes": [
    {
      "id": "ops-ntfy",
      "kind": "ntfy",
      "url_env": "WATCHPOST_NTFY_URL",
      "token_env": "WATCHPOST_NTFY_TOKEN",
      "events": ["new_kev_match", "asset_criticality_changed", "feed_silent"],
      "enabled": true
    }
  ],
  "lookback_hours": 168,
  "silent_minutes": 360
}
```

Rules, all validated with a clean error and a line reference:

- `routes` is required. `lookback_hours` (1-8760, default 168) and
  `silent_minutes` (1-43200, default 360) are optional. Unknown keys are an
  error.
- `id`: lowercase slug, unique across routes.
- `kind`: `ntfy`, `matrix`, `discord` or `slack`.
- `url_env`: environment variable NAME holding the webhook URL. Required for
  ntfy, Discord and Slack.
- `token_env`: optional for ntfy; the Matrix access token for matrix.
- `homeserver_env`, `room_env`, `token_env`: matrix route fields. They default
  to `WATCHPOST_MATRIX_HOMESERVER`, `WATCHPOST_MATRIX_ROOM` and
  `WATCHPOST_MATRIX_TOKEN` when omitted.
- `events`: optional list of triggers; default all three.
- `enabled`: default true. A disabled route never receives alerts.
- Env var names must be safe identifiers (`[A-Za-z_][A-Za-z0-9_]*`). The file
  holds variable names, never secret values.

### Auto-detection without a config file

When `feeds/notify.json` is absent, these standard variables each create one
route:

| Variable | Route |
|---|---|
| `WATCHPOST_NTFY_URL` (plus optional `WATCHPOST_NTFY_TOKEN`) | `env-ntfy` |
| `WATCHPOST_MATRIX_HOMESERVER` + `WATCHPOST_MATRIX_ROOM` + `WATCHPOST_MATRIX_TOKEN` | `env-matrix` |
| `WATCHPOST_DISCORD_WEBHOOK` | `env-discord` |
| `WATCHPOST_SLACK_WEBHOOK` | `env-slack` |

A route whose required variables are missing is inactive and reported in the
run status with the missing names. It never crashes the run. A normal run
with no active routes exits non-zero and leaves state untouched.

## Delivery formats

| Kind | Request |
|---|---|
| ntfy | POST plain text body, `Title` header (ASCII safe), `Priority` header (5 critical, 4 warning), optional `Authorization: Bearer <token>` |
| Discord | POST JSON `{"content": text, "allowed_mentions": {"parse": []}}`, capped at 2000 chars. `parse: []` keeps `@everyone`, `@here` and role/user mentions in untrusted titles from pinging anyone; the text is kept verbatim. |
| Slack | POST JSON `{"text": text}`, capped at 4000 chars. `&`, `<` and `>` are escaped as `&amp;`, `&lt;` and `&gt;` before the cap is applied, so `<!channel>` and `<!here>` in a feed title stay literal text, not mentions, and the sent text never exceeds the limit. |
| Matrix | POST JSON `{"msgtype": "m.text", "body": text}` to `{homeserver}/_matrix/client/v3/rooms/{urlquoted roomId}/send/m.room.message/{txnId}` with `Authorization: Bearer <token>`; `txnId` is deterministic per alert id |

Messages are plain short text: one alert per message, no HTML, no private
data. Each includes the trigger, the headline and the trigger details (matched
assets with criticality, rule and confidence plus blast radius counts and top
impacted names for KEV; old and new values for criticality; age and threshold
for feed silence).

## State: `data/notifications/state.json`

Written atomically after each run that changes anything. Tolerates missing,
corrupt or old-shape files by starting fresh.

| Field | Meaning |
|---|---|
| `version` | state shape version, currently 1 |
| `sent` | alert id to route id to ISO timestamp; per-route dedupe |
| `asset_baseline` | asset id to criticality; the comparison baseline |
| `silent_active` | feed ids currently in a silence episode |
| `asset_names` | asset id to name, for message rendering |

`sent` entries older than 90 days are pruned on load. Dry runs never deliver
and never write state.

## Retries and partial delivery

Each route is attempted once per alert per run. A route that already received
an alert is skipped through the `sent` state, so a retry carries the same
alert id and the same content.

Baseline and silence state advance per subscribed route, not per delivery. For
each trigger the subscribers are the active routes whose `events` include it:

- An `asset_criticality_changed` baseline advances only when every subscriber
  holds that alert in `sent` (already sent or delivered this run). If one of
  several routes fails the baseline is held, and the next run retries only the
  failed route while the delivered route is skipped. When no route subscribes
  to the trigger the baseline advances silently so the change does not repeat
  forever.
- A `feed_silent` feed becomes active, and stops re-alerting, only when every
  subscriber holds the alert in `sent`, or when no route subscribes to
  `feed_silent` (it then activates silently). A subscribed route that failed
  leaves the feed inactive, so the next run retries only that route.
- `new_kev_match` alerts have no baseline; they rely only on per-route `sent`
  dedupe, so each route gets each alert once and a failed route retries.

Because the advance condition is "every subscriber sent", a partial delivery
never strands a failed route: the state simply does not move forward until all
subscribed routes hold the alert.

## CLI

```bash
python3 tools/notify.py [--root DIR] [--now TS] [--dry-run] [--json] [--config PATH]
```

- Default run sends. `--dry-run` reports alerts and route status without
  sending or writing state and always exits 0.
- `--json` prints the result object with schema `watchpost-notify/1`:
  `routes` (id, kind, enabled, active, events, missing), `alerts`,
  `deliveries`, `skipped`, `failures`, `state_path`, `state_changed`,
  `status`.
- Exit 0 on success and dry run, 1 on a config, board or no-active-routes
  error.

## Security

- Webhook URLs and tokens are secrets. Keep them in environment variables or
  a `chmod 600` env file, never in `feeds/notify.json`, never in commits.
- Errors are sanitized to exception class names and HTTP status codes. URLs
  and tokens never appear in output, results or state.
- Private events (`priv` true) are skipped for KEV alerts; private
  intelligence never leaves the box through notifications.
- Egress is operator-controlled: only the routes you configure receive data,
  and only the alert fields listed above.
- The board payload itself stays deterministic and offline; notifications are
  a separate run.
