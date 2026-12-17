import unittest

from analyzer import analyze_rules, build_timeline, incident_fingerprint


class IncidentAnalysisTests(unittest.TestCase):
    def test_database_failure_is_detected(self):
        result = analyze_rules("ERROR Database connection failed")
        self.assertEqual(result["category"], "Database / storage")
        self.assertEqual(result["severity"], "High")
        self.assertIn("database", result["matched_signals"])
        self.assertIn("ERROR Database connection failed", result["evidence"])

    def test_memory_exhaustion_is_detected(self):
        result = analyze_rules("CRITICAL: out of memory while processing request")
        self.assertEqual(result["category"], "Memory exhaustion")
        self.assertEqual(result["severity"], "Critical")

    def test_permission_failure_is_detected(self):
        result = analyze_rules("ERROR: permission denied reading config")
        self.assertEqual(result["category"], "Permissions / authentication")

    def test_network_timeout_is_detected(self):
        result = analyze_rules("ERROR: upstream request timeout")
        self.assertEqual(result["category"], "Network / timeout")

    def test_unknown_error_uses_safe_fallback(self):
        result = analyze_rules("ERROR: unusual subsystem event")
        self.assertEqual(result["category"], "Unclassified incident")
        self.assertTrue(result["recommendations"])
        self.assertEqual(result["confidence"], 0.20)

    def test_no_error_is_low_severity(self):
        result = analyze_rules("INFO: service started successfully")
        self.assertEqual(result["severity"], "Low")
        self.assertEqual(result["error_count"], 0)
        self.assertEqual(result["confidence"], 0.0)

    def test_fingerprint_normalizes_timestamps_and_numbers(self):
        first = "2026-12-16 10:00:01 ERROR request 123 failed"
        second = "2026-12-17 11:45:22 ERROR request 987 failed"
        self.assertEqual(incident_fingerprint(first), incident_fingerprint(second))

    def test_fingerprint_changes_for_different_error_text(self):
        first = incident_fingerprint("ERROR database unavailable")
        second = incident_fingerprint("ERROR permission denied")
        self.assertNotEqual(first, second)

    def test_confidence_increases_with_matching_signals(self):
        one = analyze_rules("ERROR database unavailable")
        several = analyze_rules("ERROR database SQL connection pool unavailable")
        self.assertGreater(several["confidence"], one["confidence"])


    def test_timeline_orders_timestamped_events(self):
        logs = (
            "2026-12-17 10:02:00 ERROR database timeout\\n"
            "2026-12-17 10:01:00 INFO request started"
        )
        events = build_timeline(logs)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["level"], "Info")
        self.assertEqual(events[1]["level"], "Error")

    def test_timeline_preserves_order_without_timestamps(self):
        events = build_timeline("INFO started\\nERROR failed")
        self.assertEqual(events[0]["time_label"], "Log order 1")
        self.assertEqual(events[1]["level"], "Error")

    def test_timeline_skips_simulation_headers(self):
        events = build_timeline("# INCIDENTIQ SIMULATION ONLY\\n# Generated at now\\nERROR failed")
        self.assertEqual(len(events), 1)

    def test_multiple_failure_areas_are_reported(self):
        result = analyze_rules("ERROR database connection timeout")
        self.assertEqual(result["category"], "Database / storage")
        self.assertTrue(result["alternative_hypotheses"])
        self.assertEqual(result["alternative_hypotheses"][0]["category"], "Network / timeout")


if __name__ == "__main__":
    unittest.main()
