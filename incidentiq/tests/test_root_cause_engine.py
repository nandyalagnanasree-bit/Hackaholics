import unittest
from root_cause_engine import analyze_root_cause

class RootCauseEngineTests(unittest.TestCase):
    def test_earliest_database_signal_is_candidate(self):
        logs = "ERROR database unavailable\nERROR checkout request failed\nWARN retrying request"
        result = analyze_root_cause(logs, "Database / storage")
        self.assertEqual(result["status"], "Candidate identified")
        self.assertEqual(result["candidate"], "Database connectivity or availability failure")
        self.assertEqual(result["evidence"][0]["line_number"], 1)
        self.assertGreaterEqual(len(result["downstream_symptoms"]), 1)

    def test_network_root_signal(self):
        result = analyze_root_cause("ERROR DNS resolution failed for api\nERROR request timed out", "Network / timeout")
        self.assertEqual(result["candidate"], "Network or name-resolution failure")

    def test_no_direct_signal_is_honest(self):
        result = analyze_root_cause("ERROR unknown subsystem", "Application code")
        self.assertEqual(result["status"], "Insufficient evidence")
        self.assertEqual(result["confidence"], "Low")

    def test_unknown_category_searches_known_patterns(self):
        result = analyze_root_cause("ERROR permission denied opening file", "Unknown")
        self.assertEqual(result["candidate"], "Access or authentication rejection")

if __name__ == "__main__":
    unittest.main()
