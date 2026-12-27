"""Offline, explainable triage for synthetic SOC alerts."""
import argparse
import csv
import json
from pathlib import Path

def triage(alert):
    kind = str(alert.get("type", "")).lower()
    count = int(alert.get("count", 1) or 1)
    reasons, checks = [], []
    severity = "LOW"
    if kind == "failed_login_burst" and count >= 8:
        severity = "HIGH"
        reasons.append(f"{count} failed logins exceed the illustrative threshold (8)")
        checks += ["Correlate source IP, account, and successful logins",
                   "Check MFA outcomes and identity-provider logs"]
    elif kind == "security_tool_disabled":
        severity = "CRITICAL"
        reasons.append("Security control reported as disabled")
        checks += ["Validate endpoint telemetry and change history",
                   "Escalate to the incident lead; preserve endpoint evidence"]
    elif kind == "unusual_outbound":
        severity = "MEDIUM"
        reasons.append("Outbound traffic flagged as unusual by the source alert")
        checks += ["Review destination reputation and process ownership",
                   "Compare volume and timing with the host baseline"]
    else:
        reasons.append("No matching rule; manual review required")
        checks.append("Review raw event and correlate with relevant log sources")
    return {
        "alert_id": str(alert.get("alert_id", "unknown")),
        "severity": severity,
        "priority": {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}[severity],
        "reasons": "; ".join(reasons),
        "next_checks": "; ".join(checks),
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    alerts = json.loads(Path(args.input).read_text(encoding="utf-8"))
    if not isinstance(alerts, list):
        raise SystemExit("Input must be a JSON array of alert objects")
    rows = [triage(item) for item in alerts]
    with Path(args.output).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else
                                 ["alert_id", "severity", "priority", "reasons", "next_checks"])
        writer.writeheader()
        writer.writerows(rows)

if __name__ == "__main__":
    main()