# Analyst Triage Playbook

Use this checklist for each SentinelX alert. It is designed for a controlled lab or authorised environment.

## 1. Validate the alert

- Confirm the timestamp range and source IP.
- Check whether the username is expected for the asset.
- Review the underlying events instead of relying only on the risk score.
- Record why the alert is being treated as a true positive, false positive, or inconclusive.

## 2. Check common false positives

- Password manager or mobile-network IP changes.
- Corporate VPN or proxy egress.
- Service accounts with scheduled jobs.
- Shared kiosks or test environments.
- Clock skew or duplicated log ingestion.

## 3. Escalation guidance

Escalate for analyst review when multiple signals align, such as repeated failures followed by a success, an unfamiliar device, and an unusual login time. Do not automatically disable accounts or block IPs based only on this project.

## 4. Evidence to capture

- Relevant event IDs and timestamps.
- Source IP and username.
- Detection rule or model signal that fired.
- Supporting context from approved identity, endpoint, or network logs.
- Analyst decision and confidence.

## 5. Privacy and safety

Use the minimum necessary data. Redact secrets and personal data before sharing screenshots or reports. Never run enrichment against IPs you are not authorised to investigate. Treat all automated output as a triage hint that requires human validation.
