import unittest
from triage import triage

class TriageTests(unittest.TestCase):
    def test_detects_defense_impairment(self):
        events = [{"host": "LAB-1", "event_type": "security_control_change",
                   "state": "disabled", "approved_job": False}]
        alerts = triage(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][0], "HIGH")

    def test_approved_job_is_not_alerted_for_control_change(self):
        events = [{"host": "LAB-1", "event_type": "security_control_change",
                   "state": "disabled", "approved_job": True}]
        self.assertEqual(triage(events), [])

    def test_authentication_burst(self):
        events = [{"host": "LAB-2", "event_type": "auth_failure"} for _ in range(3)]
        self.assertTrue(any("authentication failures" in alert[2] for alert in triage(events)))

if __name__ == "__main__":
    unittest.main()
