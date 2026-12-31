"""Deterministic WGS84 geospatial conversions and helpers (standard library only).

Accuracy and precision limits:

- UTM uses the Transverse Mercator series on the WGS84 ellipsoid
  (a = 6378137 m, f = 1 / 298.257223563). It implements standard UTM zones and
  the MGRS Norway and Svalbard grid-zone exceptions. It does not convert
  between datums: the input must already be WGS84. It rejects latitudes
  outside -80 to 84 degrees, where standard UTM is replaced by UPS.
- MGRS strings encode WGS84 UTM coordinates. Accuracy is the number of
  digits per axis, 0 to 5: 100 km at 0 digits down to 1 m at 5 digits.
  Truncation is used, never rounding, so a point stays inside its square.
  Decoding returns the centre of the grid square.
- Plus Codes implement full Open Location Code values with 2, 4, 6, 8 or 10
  digits (up to 0.000125 degrees, about 14 m at the equator). Short local
  codes and 11 to 15 digit grid refinement are not implemented. Longitude
  180 is normalized to -180, matching the Open Location Code specification.
- Haversine distance and azimuth treat Earth as a sphere of radius
  6371008.8 m. Great-circle distances can differ from a WGS84 ellipsoid
  geodesic by up to about 0.5 percent.
- Bounding boxes clamp to the -180 to 180 longitude range and do not split
  across the antimeridian. A box that reaches a pole uses full longitude
  range.
"""

from __future__ import annotations

import math
import re
from typing import NamedTuple

WGS84_A = 6378137.0
WGS84_F = 1.0 / 298.257223563
WGS84_E2 = WGS84_F * (2.0 - WGS84_F)
WGS84_EP2 = WGS84_E2 / (1.0 - WGS84_E2)
EARTH_RADIUS_M = 6371008.8

UTM_SCALE = 0.9996
UTM_FALSE_EASTING = 500000.0
UTM_FALSE_NORTHING_SOUTH = 10000000.0
UTM_MIN_LAT = -80.0
UTM_MAX_LAT = 84.0

MGRS_BANDS = "CDEFGHJKLMNPQRSTUVWX"
MGRS_ROW_LETTERS = "ABCDEFGHJKLMNPQRSTUV"
MGRS_COLUMN_SETS = {
    1: "ABCDEFGH",
    2: "JKLMNPQR",
    0: "STUVWXYZ",
}
MGRS_MAX_ACCURACY = 5

OLC_ALPHABET = "23456789CFGHJMPQRVWX"
OLC_BASE = len(OLC_ALPHABET)
OLC_MAX_LENGTH = 10
OLC_ENCODE_SCALE = 8000.0


class GeoError(ValueError):
    """Raised when a coordinate, grid reference or code is invalid."""


class Utm(NamedTuple):
    zone: int
    hemisphere: str
    easting: float
    northing: float


class Mgrs(NamedTuple):
    zone: int
    band: str
    square: str
    easting: str
    northing: str
    accuracy: int


class PlusCodeArea(NamedTuple):
    lat_lo: float
    lon_lo: float
    lat_hi: float
    lon_hi: float
    lat_center: float
    lon_center: float
    length: int


class BoundingBox(NamedTuple):
    min_lat: float
    min_lon: float
    max_lat: float
    max_lon: float


def _finite(value, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GeoError(f"{name} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise GeoError(f"{name} must be finite")
    return number


def validate_latlon(lat, lon) -> tuple[float, float]:
    """Validate and return (lat, lon) in WGS84 decimal degrees."""
    lat_f = _finite(lat, "latitude")
    lon_f = _finite(lon, "longitude")
    if not -90.0 <= lat_f <= 90.0:
        raise GeoError("latitude must be between -90 and 90")
    if not -180.0 <= lon_f <= 180.0:
        raise GeoError("longitude must be between -180 and 180")
    return lat_f, lon_f


def _check_utm_lat(lat_f: float) -> None:
    if not UTM_MIN_LAT <= lat_f <= UTM_MAX_LAT:
        raise GeoError("latitude outside UTM/MGRS coverage (-80 to 84)")


def _plain_zone(lon: float) -> int:
    zone = int(math.floor((lon + 180.0) / 6.0)) + 1
    if zone < 1:
        zone = 1
    elif zone > 60:
        zone = 60
    return zone


def _central_meridian(zone: int) -> float:
    return (zone - 1) * 6.0 - 180.0 + 3.0


def _meridional_arc(phi: float) -> float:
    e2 = WGS84_E2
    e4 = e2 * e2
    e6 = e4 * e2
    return WGS84_A * (
        (1.0 - e2 / 4.0 - 3.0 * e4 / 64.0 - 5.0 * e6 / 256.0) * phi
        - (3.0 * e2 / 8.0 + 3.0 * e4 / 32.0 + 45.0 * e6 / 1024.0) * math.sin(2.0 * phi)
        + (15.0 * e4 / 256.0 + 45.0 * e6 / 1024.0) * math.sin(4.0 * phi)
        - (35.0 * e6 / 3072.0) * math.sin(6.0 * phi)
    )


def _forward(lat: float, lon: float, zone: int) -> tuple[float, float]:
    phi = math.radians(lat)
    lam = math.radians(lon)
    lam0 = math.radians(_central_meridian(zone))
    e2 = WGS84_E2
    ep2 = WGS84_EP2
    sin_phi = math.sin(phi)
    cos_phi = math.cos(phi)
    tan_phi = math.tan(phi)
    n = WGS84_A / math.sqrt(1.0 - e2 * sin_phi * sin_phi)
    t = tan_phi * tan_phi
    c = ep2 * cos_phi * cos_phi
    a = cos_phi * (lam - lam0)
    m = _meridional_arc(phi)

    a2 = a * a
    a3 = a2 * a
    a4 = a2 * a2
    a5 = a4 * a
    a6 = a4 * a2
    easting = UTM_SCALE * n * (
        a
        + (1.0 - t + c) * a3 / 6.0
        + (5.0 - 18.0 * t + t * t + 72.0 * c - 58.0 * ep2) * a5 / 120.0
    ) + UTM_FALSE_EASTING
    northing = UTM_SCALE * (
        m
        + n * tan_phi * (
            a2 / 2.0
            + (5.0 - t + 9.0 * c + 4.0 * c * c) * a4 / 24.0
            + (61.0 - 58.0 * t + t * t + 600.0 * c - 330.0 * ep2) * a6 / 720.0
        )
    )
    if lat < 0.0:
        northing += UTM_FALSE_NORTHING_SOUTH
    return easting, northing


def latlon_to_utm(lat, lon) -> Utm:
    """Convert WGS84 latitude and longitude to a plain UTM coordinate."""
    lat_f, lon_f = validate_latlon(lat, lon)
    _check_utm_lat(lat_f)
    zone = _plain_zone(lon_f)
    easting, northing = _forward(lat_f, lon_f, zone)
    hemisphere = "N" if lat_f >= 0.0 else "S"
    return Utm(zone, hemisphere, easting, northing)


def utm_to_latlon(zone, hemisphere, easting, northing) -> tuple[float, float]:
    """Convert a UTM coordinate to WGS84 (lat, lon) in decimal degrees."""
    if isinstance(zone, bool) or not isinstance(zone, int) or not 1 <= zone <= 60:
        raise GeoError("UTM zone must be an integer from 1 to 60")
    if not isinstance(hemisphere, str) or hemisphere.upper() not in ("N", "S"):
        raise GeoError("UTM hemisphere must be N or S")
    hemisphere = hemisphere.upper()
    easting_f = _finite(easting, "easting")
    northing_f = _finite(northing, "northing")
    if not 0.0 <= easting_f <= 1000000.0:
        raise GeoError("UTM easting must be between 0 and 1000000")
    if not 0.0 <= northing_f <= 10000000.0:
        raise GeoError("UTM northing must be between 0 and 10000000")

    x = easting_f - UTM_FALSE_EASTING
    y = northing_f
    if hemisphere == "S":
        y -= UTM_FALSE_NORTHING_SOUTH

    e2 = WGS84_E2
    e4 = e2 * e2
    e6 = e4 * e2
    m = y / UTM_SCALE
    mu = m / (WGS84_A * (1.0 - e2 / 4.0 - 3.0 * e4 / 64.0 - 5.0 * e6 / 256.0))
    root = math.sqrt(1.0 - e2)
    e1 = (1.0 - root) / (1.0 + root)
    e1_2 = e1 * e1
    e1_3 = e1_2 * e1
    e1_4 = e1_2 * e1_2
    phi1 = (
        mu
        + (3.0 * e1 / 2.0 - 27.0 * e1_3 / 32.0) * math.sin(2.0 * mu)
        + (21.0 * e1_2 / 16.0 - 55.0 * e1_4 / 32.0) * math.sin(4.0 * mu)
        + (151.0 * e1_3 / 96.0) * math.sin(6.0 * mu)
        + (1097.0 * e1_4 / 512.0) * math.sin(8.0 * mu)
    )
    sin_phi1 = math.sin(phi1)
    cos_phi1 = math.cos(phi1)
    tan_phi1 = math.tan(phi1)
    c1 = WGS84_EP2 * cos_phi1 * cos_phi1
    t1 = tan_phi1 * tan_phi1
    denom = 1.0 - e2 * sin_phi1 * sin_phi1
    n1 = WGS84_A / math.sqrt(denom)
    r1 = WGS84_A * (1.0 - e2) / (denom * math.sqrt(denom))
    d = x / (n1 * UTM_SCALE)
    d2 = d * d
    d3 = d2 * d
    d4 = d2 * d2
    d5 = d4 * d
    d6 = d4 * d2
    lat_rad = phi1 - (n1 * tan_phi1 / r1) * (
        d2 / 2.0
        - (5.0 + 3.0 * t1 + 10.0 * c1 - 4.0 * c1 * c1 - 9.0 * WGS84_EP2) * d4 / 24.0
        + (
            61.0
            + 90.0 * t1
            + 298.0 * c1
            + 45.0 * t1 * t1
            - 252.0 * WGS84_EP2
            - 3.0 * c1 * c1
        ) * d6 / 720.0
    )
    lon_rad = math.radians(_central_meridian(zone)) + (
        d
        - (1.0 + 2.0 * t1 + c1) * d3 / 6.0
        + (5.0 - 2.0 * c1 + 28.0 * t1 - 3.0 * c1 * c1 + 8.0 * WGS84_EP2 + 24.0 * t1 * t1)
        * d5 / 120.0
    ) / cos_phi1
    lat = math.degrees(lat_rad)
    lon = math.degrees(lon_rad)
    if lon > 180.0:
        lon -= 360.0
    elif lon < -180.0:
        lon += 360.0
    return lat, lon


def _band_index(lat: float) -> int:
    index = int(math.floor((lat + 80.0) / 8.0))
    if index < 0:
        index = 0
    elif index >= len(MGRS_BANDS):
        index = len(MGRS_BANDS) - 1
    return index


def _band_lat_range(index: int) -> tuple[float, float]:
    low = -80.0 + 8.0 * index
    high = 84.0 if index == len(MGRS_BANDS) - 1 else low + 8.0
    return low, high


def _mgrs_zone(lat: float, lon: float, band: str) -> int:
    zone = _plain_zone(lon)
    if band == "V" and 3.0 <= lon < 12.0:
        return 32
    if band == "X":
        if 0.0 <= lon < 9.0:
            return 31
        if 9.0 <= lon < 21.0:
            return 33
        if 21.0 <= lon < 33.0:
            return 35
        if 33.0 <= lon < 42.0:
            return 37
    return zone


def _format_mgrs_digits(value: float, accuracy: int, square_m: float) -> str:
    if accuracy == 0:
        return ""
    scale = 10 ** (MGRS_MAX_ACCURACY - accuracy)
    truncated = int(math.floor(value / scale))
    width = accuracy
    return f"{truncated:0{width}d}"


def latlon_to_mgrs(lat, lon, accuracy=MGRS_MAX_ACCURACY) -> str:
    """Convert WGS84 latitude and longitude to an MGRS string."""
    lat_f, lon_f = validate_latlon(lat, lon)
    _check_utm_lat(lat_f)
    if isinstance(accuracy, bool) or not isinstance(accuracy, int):
        raise GeoError("MGRS accuracy must be an integer from 0 to 5")
    if not 0 <= accuracy <= MGRS_MAX_ACCURACY:
        raise GeoError("MGRS accuracy must be an integer from 0 to 5")

    band = MGRS_BANDS[_band_index(lat_f)]
    zone = _mgrs_zone(lat_f, lon_f, band)
    easting, northing = _forward(lat_f, lon_f, zone)

    col_num = int(math.floor(easting / 100000.0))
    if not 1 <= col_num <= 8:
        raise GeoError("easting outside MGRS 100 km column range")
    column_letters = MGRS_COLUMN_SETS[zone % 3]
    column = column_letters[col_num - 1]
    offset = 5 if zone % 2 == 0 else 0
    row_index = (int(math.floor(northing / 100000.0)) + offset) % 20
    row = MGRS_ROW_LETTERS[row_index]

    easting_digits = _format_mgrs_digits(easting % 100000.0, accuracy, 1.0)
    northing_digits = _format_mgrs_digits(northing % 100000.0, accuracy, 1.0)
    return f"{zone}{band}{column}{row}{easting_digits}{northing_digits}"


_MGRS_RE = re.compile(r"^([0-9]{1,2})([A-Z])([A-Z])([A-Z])([0-9]*)$")


def parse_mgrs(text) -> Mgrs:
    """Parse an MGRS string into its components."""
    if not isinstance(text, str):
        raise GeoError("MGRS must be a string")
    compact = "".join(text.split()).upper()
    match = _MGRS_RE.match(compact)
    if match is None:
        raise GeoError("invalid MGRS string")
    zone_text, band, col, row, digits = match.groups()
    zone = int(zone_text)
    if not 1 <= zone <= 60:
        raise GeoError("MGRS zone must be from 1 to 60")
    if band not in MGRS_BANDS:
        raise GeoError("invalid MGRS latitude band")
    if col not in MGRS_COLUMN_SETS[zone % 3]:
        raise GeoError("MGRS 100 km square column letter does not match zone")
    if row not in MGRS_ROW_LETTERS:
        raise GeoError("invalid MGRS 100 km square row letter")
    if len(digits) % 2 != 0:
        raise GeoError("MGRS easting and northing digits must be equal length")
    accuracy = len(digits) // 2
    if accuracy > MGRS_MAX_ACCURACY:
        raise GeoError("MGRS accuracy must be 0 to 5 digits per axis")
    easting = digits[:accuracy]
    northing = digits[accuracy:]
    return Mgrs(zone, band, col + row, easting, northing, accuracy)


def format_mgrs(mgrs: Mgrs) -> str:
    """Format an Mgrs tuple as an MGRS string."""
    if not isinstance(mgrs, Mgrs):
        raise GeoError("MGRS value must be an Mgrs tuple")
    parsed = parse_mgrs(
        f"{mgrs.zone}{mgrs.band}{mgrs.square}{mgrs.easting}{mgrs.northing}"
    )
    return f"{parsed.zone}{parsed.band}{parsed.square}{parsed.easting}{parsed.northing}"


def mgrs_to_latlon(text) -> tuple[float, float]:
    """Decode an MGRS string to the WGS84 centre of its grid square."""
    mgrs = parse_mgrs(text)
    band_index = MGRS_BANDS.index(mgrs.band)
    low_lat, high_lat = _band_lat_range(band_index)
    hemisphere = "S" if band_index < 10 else "N"

    column_letters = MGRS_COLUMN_SETS[mgrs.zone % 3]
    col_index = column_letters.index(mgrs.square[0])
    row_index = MGRS_ROW_LETTERS.index(mgrs.square[1])
    offset = 5 if mgrs.zone % 2 == 0 else 0
    q0 = (row_index - offset) % 20

    unit = 10 ** (MGRS_MAX_ACCURACY - mgrs.accuracy)
    easting_digits = int(mgrs.easting) if mgrs.easting else 0
    northing_digits = int(mgrs.northing) if mgrs.northing else 0
    easting = (col_index + 1) * 100000.0 + easting_digits * unit + unit / 2.0

    # The centre of a coarse square can sit just outside its latitude band.
    tolerance = (unit * 0.75) / 111000.0 + 1e-6
    for cycle in range(5):
        northing = (q0 + 20 * cycle) * 100000.0 + northing_digits * unit + unit / 2.0
        if northing > UTM_FALSE_NORTHING_SOUTH:
            break
        lat, lon = utm_to_latlon(mgrs.zone, hemisphere, easting, northing)
        if low_lat - tolerance <= lat <= high_lat + tolerance:
            return lat, lon
    raise GeoError("MGRS grid reference does not fall in its latitude band")


def _validate_plus_length(length) -> int:
    if isinstance(length, bool) or not isinstance(length, int):
        raise GeoError("plus code length must be an integer")
    if length < 2 or length > OLC_MAX_LENGTH or length % 2 != 0:
        raise GeoError("plus code length must be an even number from 2 to 10")
    return length


def encode_plus_code(lat, lon, length=OLC_MAX_LENGTH) -> str:
    """Encode WGS84 latitude and longitude as a full Open Location Code."""
    lat_f, lon_f = validate_latlon(lat, lon)
    length = _validate_plus_length(length)

    lat_scaled = int(math.floor((lat_f + 90.0) * OLC_ENCODE_SCALE))
    max_lat = 2 * 90 * int(OLC_ENCODE_SCALE) - 1
    if lat_scaled < 0:
        lat_scaled = 0
    elif lat_scaled > max_lat:
        lat_scaled = max_lat
    lon_scaled = int(math.floor((lon_f + 180.0) * OLC_ENCODE_SCALE))
    lon_scaled %= 2 * 180 * int(OLC_ENCODE_SCALE)

    lat_digits = []
    lon_digits = []
    for _ in range(OLC_MAX_LENGTH // 2):
        lat_digits.append(OLC_ALPHABET[lat_scaled % OLC_BASE])
        lon_digits.append(OLC_ALPHABET[lon_scaled % OLC_BASE])
        lat_scaled //= OLC_BASE
        lon_scaled //= OLC_BASE
    lat_digits.reverse()
    lon_digits.reverse()
    code = "".join(a + b for a, b in zip(lat_digits, lon_digits))[:length]
    if length < 8:
        return code + "0" * (8 - length) + "+"
    if length == 8:
        return code + "+"
    return code[:8] + "+" + code[8:]


def decode_plus_code(code) -> PlusCodeArea:
    """Decode a full Open Location Code into its area bounds and centre."""
    if not isinstance(code, str):
        raise GeoError("plus code must be a string")
    text = code.strip().upper()
    if not text or text.count("+") != 1:
        raise GeoError("plus code must contain one '+' separator")
    sep = text.index("+")
    if sep != 8 or len(text) < 9:
        raise GeoError("full plus code must have '+' after eight characters")
    before = text[:8]
    after = text[9:]
    if len(after) == 1:
        raise GeoError("plus code must not have one character after '+'")
    if "0" in after:
        raise GeoError("plus code padding is only allowed before '+'")
    significant_before = before.rstrip("0")
    padding = len(before) - len(significant_before)
    if padding:
        if padding % 2 != 0:
            raise GeoError("plus code padding must have even length")
        if after:
            raise GeoError("padded plus code must not have characters after '+'")
    digits = significant_before + after
    if not digits or len(digits) % 2 != 0:
        raise GeoError("plus code must have an even number of significant digits")
    if len(digits) > OLC_MAX_LENGTH:
        raise GeoError("plus code beyond 10 digits is not supported")
    if any(ch not in OLC_ALPHABET for ch in digits):
        raise GeoError("plus code contains an invalid character")
    first_lat = OLC_ALPHABET.index(digits[0]) * OLC_BASE
    first_lon = OLC_ALPHABET.index(digits[1]) * OLC_BASE
    if first_lat >= 90 * 2:
        raise GeoError("plus code latitude is out of range")
    if first_lon >= 180 * 2:
        raise GeoError("plus code longitude is out of range")

    pair_precision = OLC_BASE ** 3
    normal_lat = -90 * pair_precision
    normal_lon = -180 * pair_precision
    place = OLC_BASE ** (OLC_MAX_LENGTH // 2 - 1)
    for i in range(0, len(digits), 2):
        normal_lat += OLC_ALPHABET.index(digits[i]) * place
        normal_lon += OLC_ALPHABET.index(digits[i + 1]) * place
        if i < len(digits) - 2:
            place //= OLC_BASE
    precision = place / pair_precision
    lat_lo = round(normal_lat / pair_precision, 14)
    lon_lo = round(normal_lon / pair_precision, 14)
    lat_hi = round(lat_lo + precision, 14)
    lon_hi = round(lon_lo + precision, 14)
    lat_center = min(round(lat_lo + precision / 2.0, 14), 90.0)
    lon_center = min(round(lon_lo + precision / 2.0, 14), 180.0)
    return PlusCodeArea(lat_lo, lon_lo, lat_hi, lon_hi, lat_center, lon_center, len(digits))


def haversine_m(lat1, lon1, lat2, lon2) -> float:
    """Great-circle distance in metres on a sphere of radius 6371008.8 m."""
    lat1_f, lon1_f = validate_latlon(lat1, lon1)
    lat2_f, lon2_f = validate_latlon(lat2, lon2)
    phi1 = math.radians(lat1_f)
    phi2 = math.radians(lat2_f)
    dphi = math.radians(lat2_f - lat1_f)
    dlambda = math.radians(lon2_f - lon1_f)
    a = (
        math.sin(dphi / 2.0) ** 2
        + math.cos(phi1) * math.cos(phi2) * math.sin(dlambda / 2.0) ** 2
    )
    a = min(1.0, max(0.0, a))
    return 2.0 * EARTH_RADIUS_M * math.asin(math.sqrt(a))


def forward_azimuth_deg(lat1, lon1, lat2, lon2) -> float:
    """Initial great-circle azimuth from point 1 to point 2 in degrees [0, 360)."""
    lat1_f, lon1_f = validate_latlon(lat1, lon1)
    lat2_f, lon2_f = validate_latlon(lat2, lon2)
    phi1 = math.radians(lat1_f)
    phi2 = math.radians(lat2_f)
    dlambda = math.radians(lon2_f - lon1_f)
    y = math.sin(dlambda) * math.cos(phi2)
    x = (
        math.cos(phi1) * math.sin(phi2)
        - math.sin(phi1) * math.cos(phi2) * math.cos(dlambda)
    )
    if x == 0.0 and y == 0.0:
        return 0.0
    return math.degrees(math.atan2(y, x)) % 360.0


def back_bearing_deg(azimuth) -> float:
    """Reciprocal bearing of an azimuth in degrees [0, 360)."""
    value = _finite(azimuth, "azimuth")
    return (value + 180.0) % 360.0


def bounding_box(lat, lon, radius_m) -> BoundingBox:
    """Approximate WGS84 bounding box around a point for a radius in metres."""
    lat_f, lon_f = validate_latlon(lat, lon)
    radius = _finite(radius_m, "radius_m")
    if radius < 0.0:
        raise GeoError("radius_m must not be negative")
    if radius == 0.0:
        return BoundingBox(lat_f, lon_f, lat_f, lon_f)
    angular = radius / EARTH_RADIUS_M
    dlat = math.degrees(angular)
    min_lat = lat_f - dlat
    max_lat = lat_f + dlat
    if min_lat <= -90.0 or max_lat >= 90.0:
        return BoundingBox(max(-90.0, min_lat), -180.0, min(90.0, max_lat), 180.0)
    cos_lat = math.cos(math.radians(lat_f))
    if cos_lat <= 1e-12:
        min_lon, max_lon = -180.0, 180.0
    else:
        dlon = math.degrees(angular / cos_lat)
        if dlon >= 180.0:
            min_lon, max_lon = -180.0, 180.0
        else:
            min_lon = lon_f - dlon
            max_lon = lon_f + dlon
            if min_lon < -180.0:
                min_lon = -180.0
            if max_lon > 180.0:
                max_lon = 180.0
    return BoundingBox(min_lat, min_lon, max_lat, max_lon)


__all__ = [
    "GeoError",
    "Utm",
    "Mgrs",
    "PlusCodeArea",
    "BoundingBox",
    "validate_latlon",
    "latlon_to_utm",
    "utm_to_latlon",
    "latlon_to_mgrs",
    "parse_mgrs",
    "format_mgrs",
    "mgrs_to_latlon",
    "encode_plus_code",
    "decode_plus_code",
    "haversine_m",
    "forward_azimuth_deg",
    "back_bearing_deg",
    "bounding_box",
]
