import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from triage import triage

class TriageTests(unittest.TestCase):
    def test_edr_tampering_is_critical(self):
        result = triage({"event_id": "T1", "endpoint_protection_disabled": True,
                         "privilege_change": True})
        self.assertEqual(result["suggested_severity"], "critical")

    def test_low_signal_stays_low(self):
        result = triage({"event_id": "T2", "failed_logins": 1})
        self.assertEqual(result["suggested_severity"], "low")

if __name__ == "__main__":
    unittest.main()
