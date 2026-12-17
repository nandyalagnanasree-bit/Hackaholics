import unittest
from category_utils import normalize_category

class CategoryNormalizationTests(unittest.TestCase):
    def test_database_variants(self):
        for label in ("Database Failure", "SQL Connection Error", "PostgreSQL outage", "Database / storage"):
            self.assertEqual(normalize_category(label), "Database / storage")
    def test_other_known_variants(self):
        self.assertEqual(normalize_category("Authentication failure"), "Permissions / authentication")
        self.assertEqual(normalize_category("Out of memory"), "Memory exhaustion")
        self.assertEqual(normalize_category("Upstream timeout"), "Network / timeout")
        self.assertEqual(normalize_category("ModuleNotFoundError"), "Missing dependency")
    def test_unknown_label_is_not_guessed(self):
        self.assertIsNone(normalize_category("business logic incident"))

if __name__ == "__main__":
    unittest.main()
