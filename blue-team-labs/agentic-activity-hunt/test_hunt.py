import unittest
from hunt import hunt


class HuntTests(unittest.TestCase):
    def test_correlated_automation_and_egress_alerts(self):
        events = [
            {"event_id": "1", "timestamp": "t1", "host": "lab1", "event_type": "process_burst"},
            {"event_id": "2", "timestamp": "t2", "host": "lab1", "event_type": "process_burst"},
            {"event_id": "3", "timestamp": "t3", "host": "lab1", "event_type": "external_ai_api_egress"},
        ]
        alerts = hunt(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertIn("external_api_egress_correlated_with_host_activity", alerts[0]["reasons"])

    def test_edr_disabled_is_high_priority(self):
        events = [{"event_id": "1", "timestamp": "t", "host": "lab2", "event_type": "edr_disabled"}]
        self.assertEqual(hunt(events)[0]["severity"], "high")

    def test_single_unusual_auth_event_is_not_escalated(self):
        events = [{"event_id": "1", "timestamp": "t", "host": "lab3", "event_type": "auth_failure_burst"}]
        self.assertEqual(hunt(events), [])

    def test_required_fields_are_validated(self):
        with self.assertRaises(ValueError):
            hunt([{"host": "lab", "event_type": "process_burst"}])


if __name__ == "__main__":
    unittest.main()
