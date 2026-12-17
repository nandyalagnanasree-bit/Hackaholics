import unittest

from incident_priority import score_priority


class IncidentPriorityTests(unittest.TestCase):
    def test_critical_elevated_incident_is_top_priority(self):
        result = score_priority("Critical", "Elevated", 3, 2)
        self.assertEqual(result["priority"], "P1 - Critical")
        self.assertGreaterEqual(result["score"], 80)
        self.assertEqual(result["sla_status"], "Within target")

    def test_recurrence_increases_score(self):
        single = score_priority("High", "Moderate", 1)
        repeated = score_priority("High", "Moderate", 3)
        self.assertGreater(repeated["score"], single["score"])

    def test_sla_at_risk_and_breached(self):
        self.assertEqual(score_priority("High", age_minutes=45)["sla_status"], "At risk")
        self.assertEqual(score_priority("High", age_minutes=60)["sla_status"], "Breached")

    def test_score_is_bounded(self):
        result = score_priority("Critical", "Elevated", 100)
        self.assertLessEqual(result["score"], 100)
        self.assertGreaterEqual(result["score"], 0)

    def test_invalid_values_use_safe_defaults(self):
        result = score_priority("Unknown", "Unknown", "bad", "bad")
        self.assertEqual(result["priority"], "P4 - Low")
        self.assertEqual(result["sla_status"], "Within target")


if __name__ == "__main__":
    unittest.main()
