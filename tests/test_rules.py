import unittest
from cyversec.detection.rules import evaluate_rules

class TestRuleEngine(unittest.TestCase):
    def setUp(self):
        self.thresholds = {
            "rules": {
                "brute_force": {
                    "failures_threshold": 3
                }
            }
        }
        
    def test_brute_force_trigger(self):
        row = {
            "ip_failures_5m": 5.0,
            "source_ip": "192.168.1.50"
        }
        triggered, max_sev, reasons = evaluate_rules(row, self.thresholds)
        self.assertIn("brute_force", reasons)
        self.assertGreaterEqual(max_sev, 0.8)
        
    def test_normal_no_trigger(self):
        row = {
            "ip_failures_5m": 0.0,
            "source_ip": "192.168.1.50"
        }
        triggered, max_sev, reasons = evaluate_rules(row, self.thresholds)
        self.assertEqual(len(triggered), 0)
        self.assertEqual(max_sev, 0.0)

if __name__ == "__main__":
    unittest.main()
