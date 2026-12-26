"""Offline behavioural triage for synthetic SOC event CSV files."""
import argparse
import csv
from collections import defaultdict
from pathlib import Path

SIGNALS = {
    "process_burst": ("High-volume process activity", 2),
    "security_tool_stopped": ("Security control stopped", 3),
    "unusual_outbound": ("Unusual outbound connection", 2),
}


def detect(rows):
    grouped = defaultdict(list)
    for row in rows:
        host = row["host"].strip()
        event_type = row["event_type"].strip()
        if event_type in SIGNALS:
            grouped[host].append((event_type, row["timestamp"], row["details"]))
    alerts = []
    for host, events in grouped.items():
        score = sum(SIGNALS[kind][1] for kind, _, _ in events)
        for kind, timestamp, details in events:
            alerts.append({
                "host": host,
                "timestamp": timestamp,
                "signal": SIGNALS[kind][0],
                "severity": "High" if score >= 4 else "Medium",
                "host_risk_score": score,
                "evidence": details,
            })
    return sorted(alerts, key=lambda item: item["host_risk_score"], reverse=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input_csv", type=Path)
    args = parser.parse_args()
    with args.input_csv.open(newline="", encoding="utf-8") as handle:
        alerts = detect(csv.DictReader(handle))
    if not alerts:
        print("No configured behavioural signals found.")
        return
    for alert in alerts:
        print("[{severity}] {host} | score={host_risk_score} | {signal} | {timestamp} | {evidence}".format(**alert))


if __name__ == "__main__":
    main()
