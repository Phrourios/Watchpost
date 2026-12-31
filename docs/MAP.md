# Offline map and range rings

`watchpost/mapview.py` and `tools/map.py` render a self-contained map from a
local Watchpost board payload. Output is one standalone SVG document or one
standalone HTML page with the SVG inline. Everything uses the Python standard
library only. The renderer makes no network calls, loads no external resource
and runs offline.

## Purpose

The map gives an operator a local view of the area around one monitored
location. It draws range rings, public item markers, located asset markers,
other monitored locations inside the view and the center grid references. The
default extent is the largest ring radius times 1.15. A caller can set a
larger view extent with `max_radius_km` to include markers outside the rings.

## Board fields read

The renderer accepts a board object such as `data/board.json` from
`watchpost/aggregate.py`.

- `locations`: list of `{id, name, lat, lon}` objects, plus optional `priv`.
- `assets`: list of `{id, name, location}` objects, plus optional `priv`.
- `items`: list of `{id, title, cat, ll, iso_ts, ts, priv}` objects.
- `generated_at`, `node`, `build`: shown in the SVG footer and HTML meta line.

Rows without valid coordinates or without a usable identifier are skipped.
Locations and assets with `priv: true` are skipped. An asset is placed at the
board location whose `id` or `name` matches `asset.location`; a location `id`
match wins over a name match. Unknown asset locations are skipped.

The `cat` value selects the item marker color. The four known categories are
`news`, `vuln`, `scene` and `raw`. An unknown category is drawn as `raw`.

## Privacy

Items render only when `priv` is exactly `false`. A missing `priv` field or any
other value counts as private. The renderer never reads the title, source,
identifier or coordinates of a private item for output, and private items
never appear in the SVG or HTML, even escaped. The footer shows only the
number of private items skipped.

Locations and assets with `priv: true` are excluded before they are read for
display. Map output contains asset inventory names, monitored location names
and coordinates, and public item coordinates. Treat map files as local and
sensitive. Wall mode does not load these pages and the wall payload is
unchanged.

Markers outside the view extent are not drawn and not listed. The footer counts
them as `OUTSIDE VIEW N` with a per-kind breakdown.

## Projection and range rings

The map uses a local equirectangular projection centered on the selected
center `(lat0, lon0)`:

- `x_km = radians(wrapped(lon - lon0)) * cos(radians(lat0)) * 6371`
- `y_km = radians(lat - lat0) * 6371`

North points up. The longitude difference wraps to the range -180 to 180
degrees. The fixed viewBox is 960 by 680 with the map center at (360, 310) and
a plot radius of 236 px for the view extent.

Each entry in `radii_km` draws one ring circle at `radius * 236 / extent_km`
pixels. Radius values must be finite numbers from 1 to 500 km. Input is sorted
and duplicates are removed. The extent is `max_radius_km` when given, else the
largest radius times 1.15. `max_radius_km` must be finite, at most 500 km and
at least the largest ring radius.

Marker inclusion uses spherical haversine distance from
`watchpost.geo.haversine_m`. A marker is drawn when that distance is at most
the view extent. Ring geometry is approximate away from the center because the
plane projection and the spherical distance use different formulas.

The center footer shows three grid references from `watchpost.geo`:

- UTM from `latlon_to_utm`, formatted with zone, hemisphere, easting and
  northing rounded to whole metres.
- MGRS from `latlon_to_mgrs` with full 5 digit accuracy, about 1 m.
- Plus Code from `encode_plus_code` with 10 digits, about 14 m at the equator.

UTM and MGRS are marked not applicable when the center latitude is outside
-80 to 84 degrees. The Plus Code is still shown.

### Accuracy limits

- The plane projection is local. Shape and scale error grow with the view
  extent and with distance from the center latitude. It is a display aid, not
  a geodetic map projection.
- Distance and clipping use a spherical Earth of radius 6371 km. Great-circle
  distance can differ from a WGS84 ellipsoid geodesic by up to about 0.5
  percent.
- Ring radii are approximate display geometry. The map makes no accuracy or
  probability claim. The footer always includes `OBSERVED map // local
  coordinate arithmetic, no accuracy claim`.
- No datum transformation is applied. Input coordinates must already be WGS84.
- The view does not cross the antimeridian as a split map. Longitude
  differences wrap for projection, so markers near the opposite side of the
  world can project inside the extent while the haversine distance clips them.
  The haversine result decides inclusion.

## CLI

```bash
python3 tools/map.py build --root . --out data/map.svg
python3 tools/map.py build --root . --out data/map.html
python3 tools/map.py build --root . --out - > map.svg
python3 tools/map.py build --root . --location home --radii 5,10,25
python3 tools/map.py build --root . --center 39.73,-104.98 --max-radius-km 60
python3 tools/map.py build --root . --out data/map.svg --json
```

Options for `build`:

- `--root`: Watchpost root directory. Defaults to the repository root.
- `--board`: board JSON path, relative to the root by default
  (`data/board.json`).
- `--out`: output file path, or `-` for stdout (default).
- `--format`: `svg` or `html`. When omitted, a file path uses `.svg`, `.html`
  or `.htm`; stdout defaults to `svg`.
- `--location ID`: center on a location id or name. Unknown names and
  ambiguous names fail cleanly.
- `--center LAT,LON`: center on explicit WGS84 coordinates. This option and
  `--location` are mutually exclusive.
- `--radii`: comma separated ring radii in km. Default `5,10,25`.
- `--max-radius-km`: view extent radius in km. Default is the largest ring
  radius times 1.15.
- `--json`: print one JSON summary object instead of one summary line.

When no center option is given, the map centers on the first location sorted
by id. When the board has no usable location and no center option is given,
the command fails cleanly.

The CLI writes files with `watchpost.store.write_text_atomic`. It prints one
summary line with out, format, center, radii, shown item, asset and location
counts, clipped count, private count and byte size. With `--out -` the summary
goes to stderr so stdout holds only the map document. `--json` fields are
`out`, `format`, `center`, `radii`, `extent_km`, `items`, `assets`,
`locations`, `clipped`, `clipped_items`, `clipped_assets`,
`clipped_locations`, `private_skipped` and `bytes`.

Errors print `map: error: <message>` to stderr and exit 1. Argument parser
misuse exits 2.

## Escaping and offline guarantees

- The SVG is built with `xml.etree.ElementTree` and declares the SVG namespace
  once. ElementTree escapes markup in all text and attributes.
- The HTML wrapper escapes board strings with `html.escape` and embeds static
  inline CSS. It contains no script, link, image, frame, remote font or URL.
- The only `http://` text in rendered output is the SVG namespace. The
  renderer never emits `https://`. Board text is inert text and never becomes a
  link or resource reference.
- Output is deterministic. Items sort by time and id, assets by id, and
  locations by id. Identical input gives identical bytes, also when input
  lists arrive in a different order.

Tests are offline and deterministic:

```bash
python3 -m unittest tests.test_map
```

## Deferred

- PMTiles or MapLibre basemap tiles.
- Interactive map UI integration and wall map markers. Wall mode does not load
  the map output.
- TAK or mesh transport and live map updates.
- Ellipsoidal projection, datum transforms and UPS polar coordinates.
- Pan, zoom and tiled output.
