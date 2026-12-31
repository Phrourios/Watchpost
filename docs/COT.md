# Cursor-on-Target export, CoT import and geospatial helpers

This document describes the first complete slice of the tactical geospatial
and CoT primitive: `watchpost/geo.py`, `watchpost/cot.py` and `tools/cot.py`.
Everything uses the Python standard library only, runs offline and makes no
network calls. The code never resolves remote links or contacts a TAK server.

## Geospatial helpers

`watchpost/geo.py` provides deterministic conversions on the WGS84 ellipsoid:

- `latlon_to_utm(lat, lon)` returns `Utm(zone, hemisphere, easting, northing)`.
- `utm_to_latlon(zone, hemisphere, easting, northing)` returns `(lat, lon)`.
- `latlon_to_mgrs(lat, lon, accuracy=5)` returns an MGRS string with zone,
  latitude band, two-letter 100 km square and equal-length easting and northing
  digits.
- `parse_mgrs(text)` returns
  `Mgrs(zone, band, square, easting, northing, accuracy)`.
- `format_mgrs(mgrs)` rebuilds the MGRS string.
- `mgrs_to_latlon(text)` returns the WGS84 centre of the grid square.
- `encode_plus_code(lat, lon, length=10)` returns a full Open Location Code.
- `decode_plus_code(code)` returns
  `PlusCodeArea(lat_lo, lon_lo, lat_hi, lon_hi, lat_center, lon_center, length)`.
- `haversine_m(lat1, lon1, lat2, lon2)` returns metres on a sphere of radius
  6371008.8 m.
- `forward_azimuth_deg(lat1, lon1, lat2, lon2)` returns the initial azimuth
  in degrees from 0 to 360. Coincident points return 0.0.
- `back_bearing_deg(azimuth)` returns `(azimuth + 180) % 360`.
- `bounding_box(lat, lon, radius_m)` returns
  `BoundingBox(min_lat, min_lon, max_lat, max_lon)`.

All functions raise `GeoError` for out-of-range coordinates, non-finite
numbers, invalid zones, invalid precision or malformed references.

### Accuracy and precision limits

- **UTM** uses the Transverse Mercator series on WGS84 (a = 6378137 m,
  f = 1 / 298.257223563) with scale 0.9996. Within a zone the forward and
  inverse series agree with WGS84 reference implementations to millimetres or
  centimetres. Latitudes outside -80 to 84 degrees are rejected because
  standard UTM is replaced by UPS there. No datum transformation is applied:
  input must already be WGS84. Norway and Svalbard grid-zone exceptions used
  by MGRS are implemented in `latlon_to_mgrs` and `_mgrs_zone`.
- **MGRS** accuracy is the number of digits per axis from 0 to 5, covering
  100 km down to 1 m. Encoding truncates instead of rounding, so a point stays
  inside its reported square. Decoding returns the centre of the grid square.
  For coarse accuracy near a latitude band edge or the antimeridian, that
  centre can sit slightly outside the band or normalize across ±180 degrees.
  Decoding checks the band latitude range and the zone column-letter set.
- **Plus Codes** support full Open Location Code values with 2, 4, 6, 8 or 10
  digits (up to 0.000125 degrees, about 14 m at the equator). Short local
  codes and 11 to 15 digit grid refinement are not implemented. Decoding
  returns both the south-west corner and the centre, as the specification
  defines. Longitude 180 is normalized to -180 on encode. Out-of-range
  coordinates are rejected instead of clipped.
- **Haversine, azimuth and bounding box** use a spherical Earth model.
  Great-circle distances can differ from a WGS84 ellipsoid geodesic by up to
  about 0.5 percent. Bounding boxes clamp to -180 to 180 degrees, do not split
  across the antimeridian, and use full longitude range when the radius
  reaches a pole.

## CoT XML export

`tools/cot.py export` reads `data/board.json` and emits one complete `<event>`
XML document per line. Order is deterministic: public items sorted by
`(time, uid)`, then located assets sorted by `uid`. Records without a valid
coordinate or timestamp are skipped. Every emitted record has:

| CoT field | Source | Value |
|---|---|---|
| `event/@version` | fixed | `2.0` |
| `event/@uid` (item) | item | `watchpost:event:<src>:<id>` |
| `event/@uid` (asset) | asset | `watchpost:asset:<id>` |
| `event/@type` (item) | fixed | `a-u-G` (unknown affiliation, ground) |
| `event/@type` (asset) | fixed | `a-f-G` (friendly ground) |
| `event/@how` (item) | fixed | `m-r` (machine generated, relayed report) |
| `event/@how` (asset) | fixed | `h-e` (human entered, estimated) |
| `event/@time` | item `iso_ts` or `ts`; asset `board.generated_at` | UTC with milliseconds |
| `event/@start` | same as `time` | UTC with milliseconds |
| `event/@stale` | `time` + 24 hours | UTC with milliseconds |
| `point/@lat`, `point/@lon` | item `ll`; asset location coordinate | 6 decimal places |
| `point/@hae` | fixed | `9999999.0` (unknown) |
| `point/@ce` | fixed | `9999999.0` (unknown, not an accuracy claim) |
| `point/@le` | fixed | `9999999.0` (unknown, not an accuracy claim) |
| `detail/contact/@callsign` (item) | item `id` | event id |
| `detail/contact/@callsign` (asset) | asset `name`, else asset `id` | human label |
| `detail/remarks` (item) | built | `OBSERVED event_id=... source=... domain=... category=... title=...`, plus ` CORRELATED assets=...` when `matched_assets` is non-empty |
| `detail/remarks` (asset) | built | `OBSERVED asset_id=... name=... kind=... criticality=... location=...` |

Items export only when `priv` is exactly `false`; missing `priv` is treated as
private and skipped. Items with `priv: true` never export. Item `body`,
`tags`, `entities`, `prov` and private fields are not placed in the XML. Asset
coordinates come from matching `asset.location` to a board `locations` entry
by `id`, then by `name`. Locations and assets marked `priv: true` are skipped.
All text is passed to ElementTree, which escapes XML markup in attributes and
remarks.

Example line:

```xml
<event version="2.0" uid="watchpost:event:SEC NEWS WIRE:demo-news-sensor" type="a-u-G" how="m-r" time="2026-12-23T05:10:00.000Z" start="2026-12-23T05:10:00.000Z" stale="2026-12-24T05:10:00.000Z"><point lat="39.730000" lon="-104.980000" hae="9999999.0" ce="9999999.0" le="9999999.0" /><detail><contact callsign="demo-news-sensor" /><remarks>OBSERVED event_id=demo-news-sensor source=SEC NEWS WIRE domain=sensor category=scene title=AQI 168 at the operations site, wildfire smoke band</remarks></detail></event>
```

## CoT XML import

`tools/cot.py import` reads a local file or stdin. It accepts:

- a single `<event>` document,
- an `<events>` wrapper with `<event>` children,
- a stream of concatenated `<event>` documents, with optional XML
  declarations between them.

Validation runs before any write. The importer rejects input over 2,000,000
bytes, more than 10,000 events, DTD or entity declarations, malformed XML,
missing or empty required attributes, a version other than `2.0`, an invalid
`type` or `how` shape, invalid timestamps, `stale` not later than `start`,
missing or multiple `point` elements, out-of-range latitude or longitude,
non-finite point numbers and negative `ce` or `le`. No link or reference in
`detail` is fetched.

Each valid event becomes one raw collector record in
`data/raw/cot.jsonl`:

```json
{
  "v": 0,
  "kind": "event",
  "collector": "cot",
  "source": "<source>",
  "id": "cot-<16 hex>",
  "run_id": "<run id>",
  "fetched_at": "<UTC time>",
  "raw": {
    "id": "cot-<16 hex>",
    "source": "<source>",
    "ts": "<UTC event time>",
    "domain": "geo",
    "category": "scene",
    "title": "<callsign, else uid>",
    "body": "<remarks>",
    "tags": ["cot", "<type>"],
    "entities": ["<uid>"],
    "ll": [<lat>, <lon>],
    "confidence": 0.5,
    "priv": true
  }
}
```

The event id is `cot-` plus the first 16 hex characters of SHA-256 over
`uid`, separator, normalized `time`. Re-importing the same file adds no
duplicate records. Two different CoT reports for the same UID in the same
second also collapse because the event id uses the same normalized time.

`raw` has both `domain` and `category`, so the existing aggregator normalizer
takes the already-normalized path and builds provenance from the envelope:
`collector` is `cot`, and `run_id`, `fetched_at` and `raw_ref` come from the
envelope. `raw_ref` is `cot:<source>:<id>`. Confidence `0.5` is the collector
trust weight, not a probability.

The source must still be a feed id in `feeds/feeds.txt`, or the next build
rejects the records. The CLI checks that file when it exists and fails with a
clean error when the source is missing. The repository seed `feeds/feeds.txt`
now carries the default `cot` feed row:

```
cot	COT INGEST	rss	https://example.invalid/cot.xml	60
```

`tools/demo_data.py` writes the same row into its temp demo root. For a custom
source, add its own row to `feeds/feeds.txt`; the source id must match a
configured feed id. The import command appends one health line to
`data/health/cot.jsonl` with collector `cot`, the source, run id, fetched time
and result.

### Privacy

CoT coordinates can be sensitive. Imported events are written with
`priv: true`, so the wall payload and wall page never include them. Export
only reads items with `priv: false`, and it never reads `body` or `prov`. The
wall payload never contains `board["cot"]` keys or data, and wall views do not
show CoT markers, range rings or shape overlays.
`board["cot"]["public_items"]` lists only exportable items with `priv: false`;
private items never appear there. Treat exported CoT files as sensitive
because they contain asset locations and public event coordinates.

## Board payload and demo seeds

`python3 board.py` always writes `board["cot"]` as an object with exactly these
keys: `present`, `api`, `generated_at`, `exportable_items`, `exportable_assets`,
`private_items_skipped`, `items_without_coords`, `assets_without_location`,
`imported_records`, `source_configured`, `source_id`, `assets`, `public_items`
and `caveat`.

- `present` is `true`, `api` is `watchpost-cot/1` and `source_id` is `cot`.
- `generated_at` is the board build `generated_at`.
- `exportable_items` and `public_items` come from the CoT export rules: item
  `priv` must be exactly `false`, coordinates must be valid latitude and
  longitude, and item time must be valid. Rows are sorted by `time` then
  `uid`. Each public item row has `uid`, `id`, `src`, `dom`, `cat`, `title`,
  `time`, `lat`, `lon` and `classification`.
- `exportable_assets` and `assets` come from the same asset export rules:
  located assets matched to a non-private board location with valid
  coordinates, sorted by `uid`. Each asset row has `uid`, `asset_id`, `name`,
  `kind`, `criticality`, `location`, `lat` and `lon`.
- `private_items_skipped` counts items whose `priv` is not exactly `false`.
  `items_without_coords` counts public items with missing or invalid
  coordinates. `assets_without_location` counts non-private assets whose
  location does not match a non-private board location.
- Counts and lists match `board_to_cot(board)` exactly: the number of exported
  events equals `exportable_items + exportable_assets`.
- `imported_records` counts valid JSON object lines in `data/raw/cot.jsonl`; a
  missing file counts as `0`. Imported record details are not copied into the
  board payload.
- `source_configured` is `true` when feed id `cot` is in the board feeds.
- `caveat` is a fixed text that states private items and private locations are
  excluded and coordinates carry no accuracy claim.

`watchpost/cot.py` provides `board_cot_payload(board, imported_records=...)`
and `count_imported_records(root)` for this payload. Existing export, import
and CLI output are unchanged.

`tools/demo_data.py` seeds the `cot` feed row in `feeds/feeds.txt` and writes a
fresh `cot` health line in `data/health/cot.jsonl` at the demo timestamp, so
the new default feed does not turn PIR feed health `UNKNOWN`. It also seeds
`feeds/pirs.json`, `feeds/admiralty.csv`, `feeds/principals.csv`,
`feeds/rtb_catalog.csv` and `feeds/mcc_rules.csv` from the repository seed
files when absent.

The GEOSPATIAL UI view will read `board["cot"]`. `board["cot"]` is
operator-only board data and never appears in `wall.json` or `wall.html`.

## CLI

```bash
python3 tools/cot.py export --root . --out data/cot.xml
python3 tools/cot.py export --domain geo --category scene
python3 tools/cot.py export --kind assets --out assets.xml
python3 tools/cot.py import --input data/cot.xml --source cot
python3 tools/cot.py import --input - --source cot --run-id run-1 --fetched-at 2026-12-30T12:00:00Z
```

Export options:

- `--root`: Watchpost root directory.
- `--board`: board JSON path, relative to the root by default
  (`data/board.json`).
- `--out`: output file path, or `-` for stdout (default).
- `--kind`: `all`, `items` or `assets` (default `all`).
- `--domain` and `--category`: repeatable item filters. They do not filter
  assets.

Import options:

- `--root`: Watchpost root directory.
- `--input`: CoT XML file path, or `-` for stdin (default).
- `--source`: Watchpost feed id (default `cot`).
- `--run-id`: collector run id, generated when omitted.
- `--fetched-at`: UTC fetched time, current time when omitted.

Both commands print `cot: error: <message>` to stderr and exit 1 on failure.
Import prints one summary line with parsed, new and duplicate counts.

## Limits and deferred work

Deferred from this slice:

- Map UI integration in the GEOSPATIAL view: PMTiles and MapLibre basemap,
  range-ring rendering and wall map markers. The board payload keys are ready
  for the view to read.
- CoT protobuf (TAK Protocol v1), TAK Server, mesh multicast transport and
  live ATAK streaming.
- SALUTE field-report validation helper.
- Plus Code short local codes and 11 to 15 digit grid refinement.
- UPS polar coordinates and datum transformations.
- Ellipsoid geodesic distance and final-bearing calculations.
- Persisting CoT height and error values (`hae`, `ce`, `le`) in the Watchpost
  event schema; the importer validates them and does not store them.

No accuracy or probability claim is made for any exported coordinate, point
marker, import confidence or collector trust value.
