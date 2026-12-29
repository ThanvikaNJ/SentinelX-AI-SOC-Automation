#!/usr/bin/env python3
"""Triage synthetic JSONL events for burst activity, control changes and egress."""
import json
import sys
from collections import Counter
from pathlib import Path

def triage(events):
    counts = Counter()
    alerts = []
    for event in events:
        host = event.get("host", "unknown")
        kind = event.get("event_type", "unknown")
        counts[(host, kind)] += 1
        if kind == "security_control_change" and event.get("state") == "disabled" and not event.get("approved_job"):
            alerts.append(("HIGH", host, "Security control disabled outside an approved job"))
        if kind == "network_connection" and event.get("bytes_out", 0) >= 5_000_000 and not event.get("approved_job"):
            alerts.append(("MEDIUM", host, "Large outbound transfer requires validation"))
    for (host, kind), count in counts.items():
        if kind == "auth_failure" and count >= 3:
            alerts.append(("MEDIUM", host, f"{count} authentication failures in supplied sample"))
    return alerts

def main():
    if len(sys.argv) != 2:
        print("Usage: python3 triage.py sample_events.jsonl", file=sys.stderr)
        return 2
    try:
        events = [json.loads(line) for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if line.strip()]
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 1
    alerts = triage(events)
    print(json.dumps([{"severity": s, "host": h, "reason": r} for s, h, r in alerts], indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
