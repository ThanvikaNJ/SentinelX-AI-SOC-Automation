"""Explainable rule-based triage for synthetic SOC events."""
import json
import sys
from pathlib import Path

def triage(event: dict) -> dict:
    score, reasons = 0, []
    failed = int(event.get("failed_logins", 0))
    if failed >= 10:
        score += 40
        reasons.append("10 or more failed logins")
    if event.get("privilege_change") is True:
        score += 35
        reasons.append("privilege change observed")
    if event.get("endpoint_protection_disabled") is True:
        score += 50
        reasons.append("endpoint protection disabled")
    if event.get("rare_outbound_destination") is True:
        score += 25
        reasons.append("rare outbound destination")
    severity = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low"
    return {"event_id": event.get("event_id", "unknown"), "score": min(score, 100),
            "suggested_severity": severity, "reasons": reasons,
            "next_steps": ["Validate event source and timestamp",
                           "Correlate identity, endpoint, and network logs",
                           "Document evidence before escalation"]}

def run(path: str) -> None:
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            print(json.dumps(triage(json.loads(line))))

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python src/triage.py samples/events.jsonl")
    run(sys.argv[1])
