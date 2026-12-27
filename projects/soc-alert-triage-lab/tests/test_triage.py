import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from triage import triage

class TriageTests(unittest.TestCase):
    def test_login_burst(self):
        self.assertEqual(triage({"alert_id":"A","type":"failed_login_burst","count":9})["severity"], "HIGH")
    def test_tool_disabled(self):
        self.assertEqual(triage({"type":"security_tool_disabled"})["severity"], "CRITICAL")
    def test_unknown_event_is_manual_review(self):
        result = triage({"type":"other"})
        self.assertEqual(result["severity"], "LOW")
        self.assertIn("manual review", result["reasons"])

if __name__ == "__main__":
    unittest.main()