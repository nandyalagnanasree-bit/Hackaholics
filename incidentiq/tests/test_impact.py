import unittest

from impact import estimate_blast_radius


class BlastRadiusTests(unittest.TestCase):
    def test_database_incident_maps_downstream_services(self):
        result = estimate_blast_radius(
            "Database / storage",
            "ERROR database connection pool exhausted; postgres timeout"
        )
        self.assertEqual(result["level"], "Moderate")
        self.assertIn("Checkout service", result["potential_services"])
        self.assertIn("database", result["matched_signals"])

    def test_multiple_signals_raise_impact_level(self):
        result = estimate_blast_radius(
            "Network / timeout",
            "upstream network timeout; connection reset; DNS failure"
        )
        self.assertEqual(result["level"], "Elevated")

    def test_unknown_category_is_safe(self):
        result = estimate_blast_radius("Unknown", "some error")
        self.assertEqual(result["level"], "Unknown")
        self.assertTrue(result["notice"])

    def test_empty_log_is_tentative(self):
        result = estimate_blast_radius("Memory exhaustion", "")
        self.assertEqual(result["level"], "Tentative")
        self.assertEqual(result["matched_signals"], [])


if __name__ == "__main__":
    unittest.main()
