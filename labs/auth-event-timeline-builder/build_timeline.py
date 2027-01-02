"""Build a chronological incident timeline from a local CSV export."""
import csv
import sys
from datetime import datetime

REQUIRED = {"timestamp", "username", "source_ip", "event", "status"}

def build_timeline(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        missing = REQUIRED - set(reader.fieldnames or [])
        if missing:
            raise ValueError("Missing columns: " + ", ".join(sorted(missing)))
        rows = list(reader)
    for row in rows:
        datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
    return sorted(rows, key=lambda row: row["timestamp"])

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python build_timeline.py auth_events.csv")
    for event in build_timeline(sys.argv[1]):
        print("{timestamp} | {username} | {source_ip} | {event} | {status}".format(**event))
