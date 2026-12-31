import unittest

from watchpost.geo import (
    BoundingBox,
    GeoError,
    Mgrs,
    PlusCodeArea,
    Utm,
    back_bearing_deg,
    bounding_box,
    decode_plus_code,
    encode_plus_code,
    forward_azimuth_deg,
    format_mgrs,
    haversine_m,
    latlon_to_mgrs,
    latlon_to_utm,
    mgrs_to_latlon,
    parse_mgrs,
    utm_to_latlon,
    validate_latlon,
)

DEGREE_M = 6371008.8 * 3.141592653589793 / 180.0


class ValidateTests(unittest.TestCase):
    def test_bounds_and_types(self):
        self.assertEqual(validate_latlon(0, 0), (0.0, 0.0))
        self.assertEqual(validate_latlon(-90, 180), (-90.0, 180.0))
        self.assertEqual(validate_latlon(90, -180), (90.0, -180.0))
        for bad in (
            (90.1, 0),
            (-90.1, 0),
            (0, 180.1),
            (0, -180.1),
            (float("nan"), 0),
            (0, float("inf")),
            ("1", 0),
            (True, 0),
            (0, None),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(GeoError):
                    validate_latlon(*bad)


class UtmTests(unittest.TestCase):
    def test_null_island_reference(self):
        self.assertEqual(
            latlon_to_utm(0, 0),
            Utm(31, "N", 166021.44317933184, 0.0),
        )

    def test_white_house_reference(self):
        result = latlon_to_utm(38.8977, -77.0365)
        self.assertEqual(result.zone, 18)
        self.assertEqual(result.hemisphere, "N")
        self.assertAlmostEqual(result.easting, 323394.296, places=3)
        self.assertAlmostEqual(result.northing, 4307395.634, places=3)

    def test_sydney_southern_hemisphere_reference(self):
        result = latlon_to_utm(-33.8678, 151.2073)
        self.assertEqual(result.zone, 56)
        self.assertEqual(result.hemisphere, "S")
        self.assertAlmostEqual(result.easting, 334181.686, places=3)
        self.assertAlmostEqual(result.northing, 6251056.016, places=3)

    def test_central_meridian_scale_and_northing(self):
        result = latlon_to_utm(45.0, 3.0)
        self.assertEqual(result, Utm(31, "N", 500000.0, 4982950.400480594))

    def test_zone_edges(self):
        self.assertEqual(latlon_to_utm(0, -180).zone, 1)
        self.assertEqual(latlon_to_utm(0, 180).zone, 60)
        self.assertEqual(latlon_to_utm(0, 179.999).zone, 60)
        self.assertEqual(latlon_to_utm(0, -179.999).zone, 1)

    def test_inverse_reference(self):
        lat, lon = utm_to_latlon(31, "N", 500000.0, 4982950.400480594)
        self.assertAlmostEqual(lat, 45.0, places=7)
        self.assertAlmostEqual(lon, 3.0, places=7)
        lat, lon = utm_to_latlon(56, "S", 334181.6856713496, 6251056.016377923)
        self.assertAlmostEqual(lat, -33.8678, places=7)
        self.assertAlmostEqual(lon, 151.2073, places=7)

    def test_round_trips(self):
        for lat, lon in (
            (0.0, 0.0),
            (38.8977, -77.0365),
            (-33.8678, 151.2073),
            (51.5074, -0.1278),
            (39.7392, -104.9903),
            (-79.5, 0.0),
            (83.5, 20.0),
        ):
            with self.subTest(lat=lat, lon=lon):
                utm = latlon_to_utm(lat, lon)
                back = utm_to_latlon(
                    utm.zone, utm.hemisphere, utm.easting, utm.northing
                )
                self.assertAlmostEqual(back[0], lat, places=7)
                self.assertAlmostEqual(back[1], lon, places=7)

    def test_invalid_inputs(self):
        for lat, lon in ((-80.1, 0), (84.1, 0)):
            with self.subTest(lat=lat):
                with self.assertRaises(GeoError):
                    latlon_to_utm(lat, lon)
        for args in (
            (0, "N", 500000, 0),
            (61, "N", 500000, 0),
            (31, "X", 500000, 0),
            (31, "N", -1, 0),
            (31, "N", 1000001, 0),
            (31, "N", 500000, -1),
            (31, "N", 500000, 10000001),
            (31, "N", float("nan"), 0),
            (True, "N", 500000, 0),
        ):
            with self.subTest(args=args):
                with self.assertRaises(GeoError):
                    utm_to_latlon(*args)


class MgrsTests(unittest.TestCase):
    def test_null_island_accuracy_levels(self):
        self.assertEqual(latlon_to_mgrs(0, 0, 0), "31NAA")
        self.assertEqual(latlon_to_mgrs(0, 0, 2), "31NAA6600")
        self.assertEqual(latlon_to_mgrs(0, 0, 4), "31NAA66020000")
        self.assertEqual(latlon_to_mgrs(0, 0, 5), "31NAA6602100000")

    def test_white_house_reference(self):
        self.assertEqual(latlon_to_mgrs(38.8977, -77.0365, 4), "18SUJ23390739")
        self.assertEqual(latlon_to_mgrs(38.8977, -77.0365, 5), "18SUJ2339407395")

    def test_sydney_reference_matches_published_grid(self):
        # Published reference: 56H LH 34181 51056 at 1 m digits.
        self.assertEqual(latlon_to_mgrs(-33.8678, 151.2073, 5), "56HLH3418151056")

    def test_usng_reference_decodes_to_centre(self):
        lat, lon = mgrs_to_latlon("18SUJ23480647")
        self.assertAlmostEqual(lat, 38.889427, places=5)
        self.assertAlmostEqual(lon, -77.035218, places=5)
        self.assertEqual(latlon_to_mgrs(lat, lon, 4), "18SUJ23480647")

    def test_parse_and_format(self):
        parsed = parse_mgrs("18S UJ 2348 0647")
        self.assertEqual(parsed, Mgrs(18, "S", "UJ", "2348", "0647", 4))
        self.assertEqual(format_mgrs(parsed), "18SUJ23480647")
        self.assertEqual(
            parse_mgrs("31naa6602100000"),
            Mgrs(31, "N", "AA", "66021", "00000", 5),
        )
        self.assertEqual(parse_mgrs("31NAA"), Mgrs(31, "N", "AA", "", "", 0))

    def test_norway_and_svalbard_grid_zones(self):
        self.assertEqual(parse_mgrs(latlon_to_mgrs(60.0, 5.0, 5)).zone, 32)
        self.assertEqual(parse_mgrs(latlon_to_mgrs(60.0, 5.0, 5)).band, "V")
        self.assertEqual(parse_mgrs(latlon_to_mgrs(78.0, 15.0, 5)).zone, 33)
        self.assertEqual(latlon_to_mgrs(60.0, 5.0, 5), "32VKM7697958157")
        self.assertEqual(latlon_to_mgrs(78.0, 15.0, 5), "33XWG0000058369")
        self.assertEqual(latlon_to_utm(60.0, 5.0).zone, 31)

    def test_round_trips_within_grid_resolution(self):
        points = (
            (0.0, 0.0),
            (38.8977, -77.0365),
            (-33.8678, 151.2073),
            (-79.9, -179.9),
            (83.9, 179.9),
            (56.0, 4.0),
            (0.0, 179.9),
        )
        for lat, lon in points:
            for accuracy in range(6):
                with self.subTest(lat=lat, lon=lon, accuracy=accuracy):
                    text = latlon_to_mgrs(lat, lon, accuracy)
                    back = mgrs_to_latlon(text)
                    limit = (10 ** (5 - accuracy)) * 1.5
                    self.assertLessEqual(
                        haversine_m(lat, lon, back[0], back[1]), limit
                    )

    def test_invalid_mgrs(self):
        for bad in (
            "",
            "not mgrs",
            "0SUJ23480647",
            "61SUJ23480647",
            "18IUJ23480647",
            "18SAU23480647",
            "18SUW23480647",
            "18SUJ23480",
            "18SUJ123456789012",
            "31XAA00000000",
            12345,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(GeoError):
                    parse_mgrs(bad) if bad != "31XAA00000000" else mgrs_to_latlon(bad)
        with self.assertRaises(GeoError):
            mgrs_to_latlon("31XAA00000000")
        for bad in (-1, 6, 2.5, True):
            with self.subTest(accuracy=bad):
                with self.assertRaises(GeoError):
                    latlon_to_mgrs(0, 0, bad)
        for lat, lon in ((-80.1, 0), (84.1, 0)):
            with self.assertRaises(GeoError):
                latlon_to_mgrs(lat, lon)


class PlusCodeTests(unittest.TestCase):
    def test_spec_reference_encodes(self):
        self.assertEqual(encode_plus_code(0, 0), "6FG22222+22")
        self.assertEqual(encode_plus_code(47.0, 8.0), "8FVC2222+22")
        self.assertEqual(encode_plus_code(47.365590, 8.524997), "8FVC9G8F+6X")
        self.assertEqual(encode_plus_code(47.365590, 8.524997, 8), "8FVC9G8F+")
        self.assertEqual(encode_plus_code(47.365590, 8.524997, 4), "8FVC0000+")
        self.assertEqual(encode_plus_code(47.365590, 8.524997, 2), "8F000000+")

    def test_spec_reference_decode(self):
        # Specification example: 8FVC9G8F+6W centre is 47.365562, 8.524813.
        area = decode_plus_code("8FVC9G8F+6W")
        self.assertIsInstance(area, PlusCodeArea)
        self.assertAlmostEqual(area.lat_lo, 47.3655, places=9)
        self.assertAlmostEqual(area.lon_lo, 8.52475, places=9)
        self.assertAlmostEqual(area.lat_hi, 47.365625, places=9)
        self.assertAlmostEqual(area.lon_hi, 8.524875, places=9)
        self.assertAlmostEqual(area.lat_center, 47.3655625, places=9)
        self.assertAlmostEqual(area.lon_center, 8.5248125, places=9)
        self.assertEqual(area.length, 10)

    def test_decode_second_spec_example_and_lowercase(self):
        area = decode_plus_code("8fvc9g8f+6x")
        self.assertAlmostEqual(area.lat_lo, 47.3655, places=9)
        self.assertAlmostEqual(area.lon_lo, 8.524875, places=9)
        self.assertAlmostEqual(area.lon_center, 8.5249375, places=9)
        self.assertEqual(area.length, 10)
        self.assertEqual(encode_plus_code(area.lat_center, area.lon_center), "8FVC9G8F+6X")

    def test_padded_decode(self):
        area = decode_plus_code("8FVC0000+")
        self.assertAlmostEqual(area.lat_lo, 47.0, places=9)
        self.assertAlmostEqual(area.lon_lo, 8.0, places=9)
        self.assertAlmostEqual(area.lat_hi, 48.0, places=9)
        self.assertAlmostEqual(area.lon_hi, 9.0, places=9)
        self.assertAlmostEqual(area.lat_center, 47.5, places=9)
        self.assertAlmostEqual(area.lon_center, 8.5, places=9)
        self.assertEqual(area.length, 4)

    def test_longitude_180_matches_minus_180(self):
        self.assertEqual(encode_plus_code(0, 180), encode_plus_code(0, -180))
        self.assertEqual(encode_plus_code(0, 180), "62G22222+22")

    def test_encode_decode_round_trips(self):
        for lat, lon in ((0, 0), (47.365590, 8.524997), (-33.8678, 151.2073), (90, -180)):
            with self.subTest(lat=lat, lon=lon):
                code = encode_plus_code(lat, lon)
                area = decode_plus_code(code)
                self.assertLessEqual(area.lat_lo, lat + 1e-9)
                self.assertLessEqual(lat, area.lat_hi + 1e-9)
                self.assertLessEqual(area.lon_lo, lon + 1e-9)
                self.assertLessEqual(lon, area.lon_hi + 1e-9)

    def test_invalid_codes_and_precision(self):
        for length in (0, 1, 3, 9, 11, 12, -2, True, 4.0):
            with self.subTest(length=length):
                with self.assertRaises(GeoError):
                    encode_plus_code(47, 8, length)
        for lat, lon in ((90.1, 0), (0, 180.1), (float("nan"), 0)):
            with self.assertRaises(GeoError):
                encode_plus_code(lat, lon)
        for bad in (
            "",
            "8FVC9G8F6W",
            "8FVC9G8F+6",
            "8FVC9G8F+6W0",
            "8FVC0000+22",
            "8FVC000+",
            "8FVC9G8F+6I",
            "8WVC2222+22",
            "8FVC9G8F+6W+",
            123,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(GeoError):
                    decode_plus_code(bad)


class DistanceAndAzimuthTests(unittest.TestCase):
    def test_haversine_reference_values(self):
        self.assertEqual(haversine_m(10, 20, 10, 20), 0.0)
        self.assertAlmostEqual(haversine_m(0, 0, 0, 1), 111195.080, places=2)
        self.assertAlmostEqual(haversine_m(0, 0, 0, 180), 20015114.442, places=2)
        self.assertAlmostEqual(
            haversine_m(39.7392, -104.9903, 40.7128, -74.0060),
            2619059.041,
            places=2,
        )
        self.assertAlmostEqual(
            haversine_m(51.5074, -0.1278, 48.8566, 2.3522),
            343556.535,
            places=2,
        )

    def test_forward_azimuth_reference_values(self):
        self.assertEqual(forward_azimuth_deg(0, 0, 0, 1), 90.0)
        self.assertEqual(forward_azimuth_deg(0, 0, 1, 0), 0.0)
        self.assertEqual(forward_azimuth_deg(0, 0, -1, 0), 180.0)
        self.assertEqual(forward_azimuth_deg(0, 0, 0, -1), 270.0)
        self.assertEqual(forward_azimuth_deg(5, 5, 5, 5), 0.0)
        self.assertAlmostEqual(
            forward_azimuth_deg(39.7392, -104.9903, 40.7128, -74.0060),
            77.55203177,
            places=6,
        )
        self.assertAlmostEqual(
            forward_azimuth_deg(51.5074, -0.1278, 48.8566, 2.3522),
            148.11561687,
            places=6,
        )

    def test_back_bearing(self):
        self.assertEqual(back_bearing_deg(0), 180.0)
        self.assertEqual(back_bearing_deg(90), 270.0)
        self.assertEqual(back_bearing_deg(180), 0.0)
        self.assertEqual(back_bearing_deg(270), 90.0)
        self.assertEqual(back_bearing_deg(450), 270.0)
        self.assertEqual(back_bearing_deg(-90), 90.0)
        with self.assertRaises(GeoError):
            back_bearing_deg(float("nan"))
        with self.assertRaises(GeoError):
            back_bearing_deg(True)


class BoundingBoxTests(unittest.TestCase):
    def test_equator_one_degree_radius(self):
        box = bounding_box(0, 0, DEGREE_M)
        self.assertIsInstance(box, BoundingBox)
        self.assertAlmostEqual(box.min_lat, -1.0, places=9)
        self.assertAlmostEqual(box.max_lat, 1.0, places=9)
        self.assertAlmostEqual(box.min_lon, -1.0, places=9)
        self.assertAlmostEqual(box.max_lon, 1.0, places=9)

    def test_longitude_scales_with_latitude(self):
        box = bounding_box(60, 0, DEGREE_M)
        self.assertAlmostEqual(box.min_lat, 59.0, places=9)
        self.assertAlmostEqual(box.max_lat, 61.0, places=9)
        self.assertAlmostEqual(box.min_lon, -2.0, places=9)
        self.assertAlmostEqual(box.max_lon, 2.0, places=9)

    def test_zero_radius_and_pole_and_dateline(self):
        self.assertEqual(bounding_box(39.73, -104.98, 0), BoundingBox(39.73, -104.98, 39.73, -104.98))
        pole = bounding_box(89, 0, DEGREE_M)
        self.assertAlmostEqual(pole.min_lat, 88.0, places=9)
        self.assertEqual(pole.max_lat, 90.0)
        self.assertEqual(pole.min_lon, -180.0)
        self.assertEqual(pole.max_lon, 180.0)
        edge = bounding_box(0, 179.5, DEGREE_M)
        self.assertAlmostEqual(edge.min_lon, 178.5, places=9)
        self.assertEqual(edge.max_lon, 180.0)
        huge = bounding_box(0, 0, 25_000_000)
        self.assertEqual(huge, BoundingBox(-90.0, -180.0, 90.0, 180.0))

    def test_invalid_inputs(self):
        with self.assertRaises(GeoError):
            bounding_box(0, 0, -1)
        with self.assertRaises(GeoError):
            bounding_box(95, 0, 100)
        with self.assertRaises(GeoError):
            bounding_box(0, 0, float("inf"))


if __name__ == "__main__":
    unittest.main()
