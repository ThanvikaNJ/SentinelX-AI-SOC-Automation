# Alert Severity Rubric

This rubric helps analysts apply consistent, human-reviewed priority to SentinelX alerts.

## Suggested levels

| Level | Use when | Analyst action |
|---|---|---|
| Low | Single weak signal, expected asset/user context, no corroboration | Record the rationale and monitor |
| Medium | Multiple related signals or unusual behaviour with incomplete context | Enrich with approved telemetry and validate with the owner |
| High | Strong correlation, suspicious sequence, or sensitive asset involved | Escalate promptly with evidence and preserve timestamps |
| Critical | Credible active compromise indicators affecting a high-value system | Follow the organisation's incident process and obtain authorised containment approval |

## Review factors

Before changing a heuristic risk score, check:

1. **Signal quality:** Are timestamps, usernames, source addresses and event types complete?
2. **Correlation:** Do independent events support the same hypothesis?
3. **Asset criticality:** Is the destination a production, identity or sensitive system?
4. **User context:** Is there a maintenance window, travel, VPN or service-account explanation?
5. **Confidence limits:** Is the result based on a small sample, synthetic data or an uncalibrated model?
6. **Evidence handling:** Can the claim be reproduced from the original event records?

## Safety rules

- Severity is a prioritisation aid, not a verdict.
- Do not auto-block, disable accounts or notify external parties solely from this rubric.
- Avoid pasting secrets or unnecessary personal data into tickets.
- Use only telemetry you are authorised to access and retain.
