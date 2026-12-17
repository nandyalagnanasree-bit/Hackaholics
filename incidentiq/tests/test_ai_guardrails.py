import unittest

from ai_guardrails import sanitize_ai_result


class AIGuardrailTests(unittest.TestCase):
    def setUp(self):
        self.logs = "ERROR database connection failed\nINFO retry scheduled"
        self.fallback = {
            "severity": "High",
            "category": "Database / storage",
            "summary": "Rule-based summary",
            "root_cause": "Database may be unavailable.",
            "recommendations": ["Check database health."],
            "evidence": ["ERROR database connection failed"],
            "error_count": 1,
            "confidence": 0.65,
            "matched_signals": ["database"],
            "alternative_hypotheses": [],
        }

    def test_ai_evidence_must_exist_in_input(self):
        ai = {"evidence": ["ERROR database connection failed", "Invented ERROR line"]}
        result = sanitize_ai_result(ai, self.fallback, self.logs)
        self.assertEqual(result["evidence"], ["ERROR database connection failed"])

    def test_unknown_category_uses_rule_fallback(self):
        result = sanitize_ai_result({"category": "made up subsystem"}, self.fallback, self.logs)
        self.assertEqual(result["category"], "Database / storage")

    def test_confidence_is_bounded(self):
        result = sanitize_ai_result({"confidence": 8.5}, self.fallback, self.logs)
        self.assertEqual(result["confidence"], 1.0)

    def test_string_recommendation_is_normalized(self):
        result = sanitize_ai_result({"recommendations": "Check the database."}, self.fallback, self.logs)
        self.assertEqual(result["recommendations"], ["Check the database."])

    def test_invalid_severity_uses_fallback(self):
        result = sanitize_ai_result({"severity": "Apocalyptic"}, self.fallback, self.logs)
        self.assertEqual(result["severity"], "High")


if __name__ == "__main__":
    unittest.main()
