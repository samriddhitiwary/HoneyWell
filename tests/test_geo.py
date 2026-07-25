import unittest
from cyversec.preprocessing.geo_features import haversine_np

class TestGeoFeatures(unittest.TestCase):
    def test_haversine_zero_distance(self):
        # Same coordinates (SF) passed as (lon, lat)
        dist = haversine_np(-122.4194, 37.7749, -122.4194, 37.7749)
        self.assertAlmostEqual(dist, 0.0, places=2)
        
    def test_haversine_known_distance(self):
        # Distance SF (-122.4194, 37.7749) to NY (-74.0060, 40.7128)
        dist = haversine_np(-122.4194, 37.7749, -74.0060, 40.7128)
        self.assertTrue(4100 <= dist <= 4200)

if __name__ == "__main__":
    unittest.main()
