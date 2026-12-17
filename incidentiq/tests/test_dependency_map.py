import unittest

from dependency_map import trace_dependency_chain


class DependencyMapTests(unittest.TestCase):
    def test_database_has_multiple_downstream_chains(self):
        result = trace_dependency_chain("Database / storage")
        self.assertEqual(result["root"], "Database")
        self.assertGreaterEqual(len(result["chains"]), 2)
        self.assertIn("Checkout workflow", result["downstream"])

    def test_chain_order_is_preserved(self):
        result = trace_dependency_chain("Network / timeout")
        self.assertEqual(result["chains"][0][0], "Payment provider")
        self.assertEqual(result["chains"][0][-1], "Customer order")

    def test_unknown_category_returns_safe_empty_graph(self):
        result = trace_dependency_chain("Unknown")
        self.assertEqual(result["chains"], [])
        self.assertTrue(result["notice"])


if __name__ == "__main__":
    unittest.main()
