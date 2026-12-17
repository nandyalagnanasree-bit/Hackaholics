import unittest

from correlation import correlate_incidents


class IncidentCorrelationTests(unittest.TestCase):
    def test_groups_incidents_by_category(self):
        records = [
            {"id": 1, "category": "Database / storage", "severity": "High", "summary": "Pool exhausted"},
            {"id": 2, "category": "Database / storage", "severity": "Critical", "summary": "Connection refused"},
            {"id": 3, "category": "Network / timeout", "severity": "High", "summary": "Upstream timeout"},
        ]
        result = correlate_incidents(records)
        self.assertEqual(len(result["category_groups"]), 1)
        self.assertEqual(result["category_groups"][0]["count"], 2)
        self.assertEqual(result["category_groups"][0]["incident_ids"], [1, 2])

    def test_identifies_exact_fingerprint_repeats(self):
        records = [
            {"id": 1, "category": "Database / storage", "fingerprint": "abc"},
            {"id": 2, "category": "Database / storage", "fingerprint": "abc"},
            {"id": 3, "category": "Database / storage", "fingerprint": "xyz"},
        ]
        result = correlate_incidents(records)
        self.assertEqual(result["fingerprint_groups"][0]["fingerprint"], "abc")
        self.assertEqual(result["fingerprint_groups"][0]["count"], 2)

    def test_does_not_create_groups_for_single_incident(self):
        result = correlate_incidents([{"id": 1, "category": "Database / storage", "fingerprint": "abc"}])
        self.assertEqual(result["category_groups"], [])
        self.assertEqual(result["fingerprint_groups"], [])

    def test_empty_history_is_safe(self):
        result = correlate_incidents([])
        self.assertEqual(result["incidents_analyzed"], 0)
        self.assertEqual(result["category_groups"], [])


if __name__ == "__main__":
    unittest.main()
