import pandas as pd
import pytest

from detector import analyze_logs


def test_bruteforce_alert_is_created():
    rows = []
    for i in range(6):
        rows.append({
            "timestamp": f"2026-11-13T08:0{i}:00Z",
            "source_ip": "198.51.100.9",
            "username": "admin",
            "event_type": "login",
            "status": "failed",
        })
    result = analyze_logs(pd.DataFrame(rows), failed_threshold=5, window_minutes=10)
    assert not result["alerts"].empty
    assert "Repeated failed logins" in result["alerts"].iloc[0]["title"]


def test_clean_log_has_no_rule_alert():
    df = pd.DataFrame([{
        "timestamp": "2026-11-13T08:00:00Z",
        "source_ip": "203.0.113.1",
        "username": "user",
        "event_type": "login",
        "status": "success",
    }])
    result = analyze_logs(df)
    assert result["metrics"]["alerts"] == 0


@pytest.mark.parametrize("threshold", [0, -1, True, 1.5])
def test_invalid_failed_threshold_is_rejected(threshold):
    df = pd.DataFrame(columns=["timestamp", "source_ip", "username", "event_type", "status"])
    with pytest.raises(ValueError, match="failed_threshold"):
        analyze_logs(df, failed_threshold=threshold)


@pytest.mark.parametrize("window", [0, -5, True, 2.5])
def test_invalid_window_is_rejected(window):
    df = pd.DataFrame(columns=["timestamp", "source_ip", "username", "event_type", "status"])
    with pytest.raises(ValueError, match="window_minutes"):
        analyze_logs(df, window_minutes=window)


def test_missing_columns_are_reported():
    with pytest.raises(ValueError, match="Missing required columns"):
        analyze_logs(pd.DataFrame({"timestamp": []}))


def test_invalid_timestamps_are_ignored():
    df = pd.DataFrame([{
        "timestamp": "not-a-timestamp",
        "source_ip": "203.0.113.10",
        "username": "user",
        "event_type": "login",
        "status": "failed",
    }])
    result = analyze_logs(df)
    assert result["metrics"]["events"] == 0
    assert result["metrics"]["alerts"] == 0
