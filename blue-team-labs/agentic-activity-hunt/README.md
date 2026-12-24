# Agentic Activity Hunt — SOC Mini Lab

A small defensive SOC lab for correlating synthetic endpoint, identity and network events that may indicate highly automated intrusion activity. The project is inspired by CISA's 30 November 2026 alert, updated 15 December 2026, on malicious use of agentic offensive frameworks.

Reference: https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks

## What it does
- Groups events by host.
- Flags endpoint protection being disabled.
- Flags bursts of process automation, unusual external AI/API egress and privileged identity changes.
- Raises a higher-priority review when multiple independent signal types occur on one host.
- Produces explainable alerts with the evidence event IDs.

## Run locally
From the repository root:

```bash
python blue-team-labs/agentic-activity-hunt/hunt.py
python blue-team-labs/agentic-activity-hunt/hunt.py blue-team-labs/agentic-activity-hunt/sample_events.json alerts.json
python -m unittest discover -s blue-team-labs/agentic-activity-hunt -p 'test_*.py' -v
```

No network access, live scanning, exploitation or external enrichment is performed.

## Event schema
Each JSON event has `event_id`, `timestamp`, `host`, and `event_type`. Supported types: `process_burst`, `edr_disabled`, `external_ai_api_egress`, `auth_failure_burst`, and `privilege_change`.

## Detection logic
- EDR disabled: high-priority review.
- Two or more process-burst events on a host: automation burst signal.
- External AI/API egress plus process burst or privilege change: correlated review.
- Two or more distinct signal types on one host: raise priority to high.

These are generic hunting heuristics, not signatures for a named tool or proof of compromise. Tune thresholds against authorised telemetry and document a baseline before operational use.

## Analyst steps
1. Validate host, timestamps, event source and collection quality.
2. Compare activity with approved automation, CI/CD, IT administration and red-team windows.
3. Correlate endpoint, identity, DNS, proxy and firewall evidence.
4. Preserve event IDs and relevant log excerpts.
5. Escalate through the approved incident-response process.
6. Require authorised human approval for containment.

## Limitations and ethics
The included events are synthetic. Do not upload production logs or personal data. Use only telemetry you are authorised to access. A detection is a triage lead; never automatically disable accounts, isolate hosts or block destinations based solely on this output.
