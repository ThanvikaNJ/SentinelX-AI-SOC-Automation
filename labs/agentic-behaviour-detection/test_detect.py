import unittest
from detect import detect


class DetectionTests(unittest.TestCase):
    def test_correlated_signals_raise_high_severity(self):
        rows = [
            {"host": "LAB-1", "event_type": "process_burst",
             "timestamp": "2026-12-26T08:00:00Z", "details": "burst"},
            {"host": "LAB-1", "event_type": "security_tool_stopped",
             "timestamp": "2026-12-26T08:00:10Z", "details": "service stop"},
        ]
        alerts = detect(rows)
        self.assertEqual(len(alerts), 2)
        self.assertTrue(all(item["severity"] == "High" for item in alerts))

    def test_unknown_event_is_ignored(self):
        rows = [{"host": "LAB-2", "event_type": "normal",
                 "timestamp": "2026-12-26T09:00:00Z", "details": ""}]
        self.assertEqual(detect(rows), [])


if __name__ == "__main__":
    unittest.main()
